/**
 * assumeUTXO: Fast startup by loading a serialized UTXO set snapshot.
 *
 * Implements:
 * - Snapshot format: serialized UTXO set at a specific block height with content hash
 * - Dual chainstate: snapshot chainstate (active) + background chainstate (validating from genesis)
 * - Background validation: gradually syncs from genesis using cooperative scheduling
 * - loadtxoutset/dumptxoutset RPCs
 *
 * Reference: Bitcoin Core validation.cpp (ActivateSnapshot, PopulateAndValidateSnapshot)
 * and node/utxo_snapshot.cpp
 */

import { promises as fsp } from "node:fs";
import { isSystemFault, SystemFaultError } from "./fatal.js";
import type { FileHandle } from "node:fs/promises";
import { sha256Hash, hash256 } from "../crypto/primitives.js";
import { BufferWriter, BufferReader, varIntSize } from "../wire/serialization.js";
import {
  serializeTxOutCompressed,
  deserializeTxOutCompressed,
  writeVarIntCore,
  readVarIntCore,
  decompressAmount,
  decompressScript,
  getSpecialScriptSize,
  NUM_SPECIAL_SCRIPTS,
  MAX_SCRIPT_SIZE,
} from "../wire/compressor.js";
import { MuHash3072 } from "../wire/muhash.js";
import { ChainDB, DBPrefix, BlockStatus, SnapshotLoadPhase } from "../storage/database.js";
import type { SnapshotCommit } from "../storage/database.js";
import type { ConsensusParams } from "../consensus/params.js";
import type { Coin, CoinsViewCache, CoinsViewDB } from "./utxo.js";
import { UTXOManager } from "./utxo.js";
import type { Block } from "../validation/block.js";
import { isCoinbase, getTxId } from "../validation/tx.js";

/**
 * Snapshot file magic bytes: 'utxo\xff'
 */
export const SNAPSHOT_MAGIC = Buffer.from([0x75, 0x74, 0x78, 0x6f, 0xff]);

/**
 * Current snapshot format version.
 */
export const SNAPSHOT_VERSION = 2;

/**
 * Batch size for loading coins (flush DB periodically to avoid OOM).
 */
const COINS_LOAD_BATCH_SIZE = 120_000;

/**
 * Maximum valid coin value (21M BTC in satoshis).
 * Mirrors Bitcoin Core's MAX_MONEY = 21_000_000 * COIN.
 */
const MAX_MONEY = 2_100_000_000_000_000n;

/**
 * Maximum valid vout index (uint32 max − 1).
 * Core's PopulateAndValidateSnapshot rejects outpoint.n >= UINT32_MAX to
 * avoid integer wrap-around in coinstats.cpp ApplyHash.
 */
const MAX_VOUT = 0xffff_ffff;

/**
 * assumeUTXO data hardcoded in chain parameters.
 */
export interface AssumeutxoData {
  /** Block height of the snapshot. */
  height: number;
  /** SHA256 hash of the serialized UTXO set (HASH_SERIALIZED). */
  hashSerialized: Buffer;
  /** Cumulative transaction count up to and including this block. */
  nChainTx: bigint;
  /** Block hash at this height. */
  blockHash: Buffer;
  /** 80-byte header of the snapshot base, when the fixture supplies it. */
  baseHeader?: Buffer;
  /** Cumulative nChainWork of the snapshot base, when known. */
  chainWork?: bigint;
  /**
   * Ascending 80-byte headers ending at the snapshot base. Last element
   * is the base itself. Empty/absent = pre-tail behaviour (header index
   * starts at the base with no ancestors).
   */
  baseTailHeaders?: Buffer[];
}

/**
 * Snapshot metadata header.
 */
export interface SnapshotMetadata {
  /** Network magic bytes (4 bytes). */
  networkMagic: number;
  /** Base block hash (32 bytes). */
  baseBlockHash: Buffer;
  /** Number of coins in the snapshot. */
  coinsCount: bigint;
}

/**
 * Result of loading a snapshot.
 */
export interface LoadSnapshotResult {
  /** Number of coins loaded. */
  coinsLoaded: bigint;
  /** Base block hash. */
  baseBlockHash: Buffer;
  /** Base block height. */
  baseHeight: number;
  /** Path to the snapshot file. */
  path: string;
  /**
   * HASH_SERIALIZED (internal byte order) folded during the load, when the
   * streaming hasher ran. Same digest gettxoutsetinfo must report at this
   * base before any later block connects.
   */
  hashSerialized?: Buffer;
  /** Distinct-txid count over the loaded coins (`gettxoutsetinfo.transactions`). */
  transactions?: bigint;
  /** Output count (`gettxoutsetinfo.txouts`). */
  txouts?: bigint;
  /** Core bogosize over the loaded coins. */
  bogosize?: bigint;
  /** Sum of loaded coin values, satoshis. */
  totalAmount?: bigint;
}

/**
 * Result of dumping a snapshot.
 */
export interface DumpSnapshotResult {
  /** Number of coins written. */
  coinsWritten: bigint;
  /** Base block hash, hex in DISPLAY order (Core: tip->GetBlockHash().ToString()). */
  baseHash: string;
  /** Base block height. */
  baseHeight: number;
  /** Path to the snapshot file. */
  path: string;
  /** UTXO set hash, hex in DISPLAY order (Core: hashSerialized.ToString()). */
  txoutsetHash: string;
  /** Cumulative transaction count. */
  nChainTx: bigint;
}

/**
 * Chainstate status for assumeUTXO.
 */
export enum ChainstateStatus {
  /** All blocks validated from genesis (normal IBD completion). */
  VALIDATED = "validated",
  /** Snapshot-based, not yet verified by background validation. */
  UNVALIDATED = "unvalidated",
  /** Snapshot validation failed (hash mismatch). */
  INVALID = "invalid",
}

/**
 * Result of background snapshot validation.
 */
export enum SnapshotValidationResult {
  /** Snapshot validation succeeded. */
  SUCCESS = "success",
  /** Validation conditions not met yet (still syncing). */
  SKIPPED = "skipped",
  /** No assumeutxo data for height. */
  MISSING_CHAINPARAMS = "missing_chainparams",
  /** Computing UTXO hash failed. */
  STATS_FAILED = "stats_failed",
  /** Computed hash != expected hash. */
  HASH_MISMATCH = "hash_mismatch",
}

/**
 * Serialize snapshot metadata header.
 */
export function serializeSnapshotMetadata(metadata: SnapshotMetadata): Buffer {
  const writer = new BufferWriter();

  // Magic bytes
  writer.writeBytes(SNAPSHOT_MAGIC);

  // Version (uint16)
  writer.writeUInt16LE(SNAPSHOT_VERSION);

  // Network magic (4 bytes)
  writer.writeUInt32LE(metadata.networkMagic);

  // Base block hash (32 bytes)
  writer.writeHash(metadata.baseBlockHash);

  // Coins count (uint64)
  writer.writeUInt64LE(metadata.coinsCount);

  return writer.toBuffer();
}

/**
 * Deserialize snapshot metadata header.
 */
export function deserializeSnapshotMetadata(reader: BufferReader, expectedMagic: number): SnapshotMetadata {
  // Magic bytes
  const magic = reader.readBytes(5);
  if (!magic.equals(SNAPSHOT_MAGIC)) {
    throw new Error(`Invalid snapshot magic: expected ${SNAPSHOT_MAGIC.toString("hex")}, got ${magic.toString("hex")}`);
  }

  // Version
  const version = reader.readUInt16LE();
  if (version !== SNAPSHOT_VERSION) {
    throw new Error(`Unsupported snapshot version: expected ${SNAPSHOT_VERSION}, got ${version}`);
  }

  // Network magic
  const networkMagic = reader.readUInt32LE();
  if (networkMagic !== expectedMagic) {
    throw new Error(`Network magic mismatch: expected ${expectedMagic.toString(16)}, got ${networkMagic.toString(16)}`);
  }

  // Base block hash
  const baseBlockHash = reader.readHash();

  // Coins count
  const coinsCount = reader.readUInt64LE();

  return {
    networkMagic,
    baseBlockHash,
    coinsCount,
  };
}

/**
 * Serialize a coin for snapshot storage in Bitcoin Core's wire-compatible
 * format (Coin::Serialize from src/coins.h):
 *
 *   VARINT(nHeight * 2 + fCoinBase) || TxOutCompression
 *
 * Where TxOutCompression =
 *   VARINT(CompressAmount(value)) || ScriptCompression(scriptPubKey)
 *
 * VARINT here is Pieter's variable-length encoding (NOT wire-protocol
 * CompactSize). See src/wire/compressor.ts.
 */
export function serializeCoinForSnapshot(coin: Coin): Buffer {
  const writer = new BufferWriter();

  // VARINT(code): height * 2 + fCoinBase.
  const code = BigInt(coin.height) * 2n + (coin.isCoinbase ? 1n : 0n);
  writeVarIntCore(writer, code);

  // TxOutCompression: compressed value + compressed script.
  serializeTxOutCompressed(writer, coin.txOut.value, coin.txOut.scriptPubKey);

  return writer.toBuffer();
}

/**
 * Serialize a coin into an existing BufferWriter (avoids allocating an
 * intermediate Buffer per coin during the dump fast-path).
 */
export function serializeCoinIntoWriter(writer: BufferWriter, coin: Coin): void {
  const code = BigInt(coin.height) * 2n + (coin.isCoinbase ? 1n : 0n);
  writeVarIntCore(writer, code);
  serializeTxOutCompressed(writer, coin.txOut.value, coin.txOut.scriptPubKey);
}

/**
 * Deserialize a coin from snapshot storage (Coin::Unserialize equivalent).
 *
 * Reads VARINT(code) || TxOutCompression and reconstructs height,
 * isCoinbase, and the original (decompressed) txOut.
 */
export function deserializeCoinFromSnapshot(reader: BufferReader): Coin {
  const codeBig = readVarIntCore(reader);
  // Height fits in 31 bits in Core; safe as a JS number.
  const height = Number(codeBig >> 1n);
  const isCoinbase = (codeBig & 1n) === 1n;

  const { value, scriptPubKey } = deserializeTxOutCompressed(reader);

  return {
    txOut: { value, scriptPubKey },
    height,
    isCoinbase,
  };
}

/**
 * Build the per-coin TxOutSer bytes that feed the UTXO-set hash.
 *
 * Layout, mirroring kernel/coinstats.cpp `TxOutSer`:
 *
 *   COutPoint  = txid (32 LE) || vout (uint32 LE)
 *   uint32     = (height << 1) + coinbase
 *   CTxOut     = int64 nValue (LE) || CScript (CompactSize len || bytes)
 *
 * Shared by `computeUTXOSetHash` (HASH_SERIALIZED, SHA256d via HashWriter)
 * and `computeUTXOSetMuHash` (MUHASH, used by gettxoutsetinfo only); both
 * hash types ingest the same canonical per-coin bytes — the difference is
 * only how the bytes are folded into a digest.
 */
function txOutSerBytes(
  txid: Buffer,
  vout: number,
  height: number,
  coinbase: boolean,
  amount: bigint,
  scriptPubKey: Buffer
): Buffer {
  const writer = new BufferWriter();
  writer.writeHash(txid);
  writer.writeUInt32LE(vout);
  writer.writeUInt32LE(((height << 1) + (coinbase ? 1 : 0)) >>> 0);
  writer.writeUInt64LE(amount);
  writer.writeVarBytes(scriptPubKey);
  return writer.toBuffer();
}

/**
 * Compute the UTXO set hash (HASH_SERIALIZED), Bitcoin Core compatible.
 *
 * Mirrors `kernel/coinstats.cpp::ApplyCoinHash(HashWriter&, ...)` +
 * `ComputeUTXOStats(... CoinStatsHashType::HASH_SERIALIZED ...)` at
 * `kernel/coinstats.cpp:161-163`:
 *
 *   HashWriter ss{};
 *   for each (outpoint, coin) in db iteration order:
 *     ss << outpoint                              // 32-byte txid + uint32 vout
 *     ss << uint32((coin.nHeight << 1) + coin.fCoinBase)
 *     ss << coin.out                              // int64 nValue + CScript
 *   return ss.GetHash();                          // double-SHA256
 *
 * Note: Core's `HashWriter::GetHash()` finalizes a SHA-256 then re-hashes
 * the digest (double-SHA256, see `hash.h`). The streaming `Bun.CryptoHasher`
 * below already produces the inner SHA-256 of the byte stream, so we apply
 * exactly ONE more SHA-256 (`sha256Hash`) — NOT `hash256()`, which would
 * cascade two more SHA-256s and yield triple-SHA256.
 *
 * **This is the function that backs the assumeutxo strict gate**
 * (`validation.cpp:5902-5914` calls `ComputeUTXOStats` with
 * `CoinStatsHashType::HASH_SERIALIZED`, then compares against
 * `m_assumeutxo_data.hash_serialized`). The four hardcoded mainnet hex
 * strings (`a2a5521b...` at 840k, `dbd19098...` at 880k, `4daf8a17...` at
 * 910k, `e4b90ef9...` at 935k) in `consensus/params.ts` are HASH_SERIALIZED
 * (SHA256d-via-HashWriter) outputs, NOT MuHash3072 outputs.
 *
 * MuHash3072 is reserved for `gettxoutsetinfo hash_type=muhash` (see
 * `computeUTXOSetMuHash`); it is NOT what assumeutxo commits to.
 *
 * Warning (verbatim from kernel/coinstats.cpp): "be very careful when
 * changing this!" — the assumeutxo commitment depends on this exact
 * byte layout (see `txOutSerBytes`).
 */
/** LevelDB iterator read-ahead budget for full UTXO-set scans (default in classic-level is 16 KiB). */
const UTXO_SCAN_HIGH_WATER_MARK_BYTES = 4 * 1024 * 1024;

/** Entries requested per `iterator.nextv()` batch during full UTXO-set scans. */
const UTXO_SCAN_BATCH_SIZE = 32768;

/** Scratch buffer size for batching SHA-256 updates in `computeUTXOSetStats`. */
const UTXO_SCAN_HASH_BUF_BYTES = 256 * 1024;

export async function computeUTXOSetHash(
  db: ChainDB,
  interruptCheck?: () => boolean
): Promise<{ hash: Buffer; coinsCount: bigint }> {
  const stats = await computeUTXOSetStats(db, "hash_serialized_3", interruptCheck);
  return { hash: stats.hash!, coinsCount: stats.txouts };
}

/**
 * Compute the UTXO set hash using MuHash3072 (CoinStatsHashType::MUHASH).
 *
 * Mirrors `kernel/coinstats.cpp::ApplyCoinHash(MuHash3072&, ...)` +
 * `ComputeUTXOStats(... CoinStatsHashType::MUHASH ...)`:
 *
 *   MuHash3072 muhash;
 *   for each (outpoint, coin) in db iteration order:
 *     DataStream ss; TxOutSer(ss, outpoint, coin); muhash.Insert(ss);
 *   muhash.Finalize(out);                         // SHA256(LE_384(num/den))
 *
 * MuHash is order-independent (multiset hash over a 3072-bit prime field).
 *
 * Used by `gettxoutsetinfo hash_type=muhash` ONLY. The assumeutxo strict
 * gate uses `computeUTXOSetHash` (HASH_SERIALIZED) instead — see
 * `validation.cpp:5902` (`CoinStatsHashType::HASH_SERIALIZED`).
 */
export async function computeUTXOSetMuHash(
  db: ChainDB,
  interruptCheck?: () => boolean
): Promise<{ hash: Buffer; coinsCount: bigint }> {
  const stats = await computeUTXOSetStats(db, "muhash", interruptCheck);
  return { hash: stats.hash!, coinsCount: stats.txouts };
}

/**
 * Database-independent UTXO "bogosize" of one coin, byte-for-byte mirroring
 * `kernel/coinstats.cpp::GetBogoSize`:
 *
 *   32  txid
 * +  4  vout index
 * +  4  height + coinbase
 * +  8  amount
 * +  2  scriptPubKey length field (Core uses a fixed 2, NOT the CompactSize len)
 * +  scriptPubKey.size()
 *
 * The metric is intentionally "meaningless" (Core's own wording) — it is a
 * database-independent proxy for UTXO-set size, so it must be computed with
 * Core's exact constants to match `gettxoutsetinfo`'s `bogosize` field.
 */
function getBogoSize(scriptPubKeyLen: number): bigint {
  return 32n + 4n + 4n + 8n + 2n + BigInt(scriptPubKeyLen);
}

/** Expand a 20-byte keyID to the 25-byte P2PKH scriptPubKey. */
function expandP2PKH(hash160: Buffer): Buffer {
  const out = Buffer.allocUnsafe(25);
  out[0] = 0x76;
  out[1] = 0xa9;
  out[2] = 0x14;
  hash160.copy(out, 3, 0, 20);
  out[23] = 0x88;
  out[24] = 0xac;
  return out;
}

/** Expand a 20-byte scriptID to the 23-byte P2SH scriptPubKey. */
function expandP2SH(hash160: Buffer): Buffer {
  const out = Buffer.allocUnsafe(23);
  out[0] = 0xa9;
  out[1] = 0x14;
  hash160.copy(out, 2, 0, 20);
  out[22] = 0x87;
  return out;
}

/**
 * Encode one UTXO value (uncompressed local layout) into `dest`.
 * Returns the number of bytes written. `dest` must be large enough
 * (13 + compactsize + script; 16 KiB covers MAX_SCRIPT_SIZE).
 */
function encodeUtxoValue(
  dest: Buffer,
  height: number,
  coinbase: boolean,
  amount: bigint,
  scriptPubKey: Buffer,
): number {
  dest.writeUInt32LE(height >>> 0, 0);
  dest[4] = coinbase ? 1 : 0;
  dest.writeBigUInt64LE(amount, 5);
  const spkLen = scriptPubKey.length;
  let pos = 13;
  if (spkLen <= 0xfc) {
    dest[pos++] = spkLen;
  } else if (spkLen <= 0xffff) {
    dest[pos++] = 0xfd;
    dest.writeUInt16LE(spkLen, pos);
    pos += 2;
  } else {
    dest[pos++] = 0xfe;
    dest.writeUInt32LE(spkLen, pos);
    pos += 4;
  }
  scriptPubKey.copy(dest, pos);
  return pos + spkLen;
}

type SnapshotHashCoin = {
  vout: number;
  height: number;
  coinbase: boolean;
  amount: bigint;
  scriptPubKey: Buffer;
};

/**
 * Fold one txid-group into the load-time HASH_SERIALIZED hasher.
 * Vouts are sorted numerically to match kernel/coinstats.cpp's std::map.
 */
type SnapshotLoadStats = {
  txouts: bigint;
  transactions: bigint;
  bogosize: bigint;
  totalAmount: bigint;
};

function flushSnapshotHashGroup(
  hasher: { update(data: Uint8Array): unknown } | null,
  txid: Buffer | null,
  group: SnapshotHashCoin[],
  stats?: SnapshotLoadStats,
): void {
  if (!txid || group.length === 0) {
    group.length = 0;
    return;
  }
  if (group.length > 1) {
    group.sort((a, b) => a.vout - b.vout);
  }
  if (stats) stats.transactions++;
  for (const c of group) {
    if (stats) {
      stats.txouts++;
      stats.totalAmount += c.amount;
      stats.bogosize += getBogoSize(c.scriptPubKey.length);
    }
    if (hasher) {
      hasher.update(
        txOutSerBytes(txid, c.vout, c.height, c.coinbase, c.amount, c.scriptPubKey),
      );
    }
  }
  group.length = 0;
}

/**
 * Full `gettxoutsetinfo` statistics over the chainstate UTXO set in ONE pass.
 *
 * Mirrors `kernel/coinstats.cpp::ComputeUTXOStats` +
 * `ApplyStats` (coinstats.cpp:96-107): a single coin-cursor walk that
 * simultaneously accumulates
 *
 *   - nTransactionOutputs (`txouts`)  — one per coin,
 *   - nTransactions (`transactions`)  — one per distinct txid group,
 *   - nBogoSize (`bogosize`)          — sum of per-coin `GetBogoSize`,
 *   - total_amount                    — sum of all unspent output values,
 *   - the set hash for `hash_type`    — HASH_SERIALIZED (default), MUHASH,
 *                                       or NONE (no hash).
 *
 * Coin-cursor order parity: Core iterates `std::map<uint32_t, Coin>` so within
 * a txid the vouts are numerically ordered; LevelDB hands them back in
 * LE-byte order on the [prefix][txid][vout-u32-LE] key, which differs for any
 * vout >= 256. We buffer each txid group and sort numerically before ingest —
 * identical to the fix already proven in `computeUTXOSetHash`. The grouping is
 * also what lets us count distinct-txid `transactions` correctly.
 *
 * For HASH_SERIALIZED the digest is `HashWriter::GetHash()` = SHA256(SHA256(
 * stream)); the streaming hasher produces the inner SHA256, so ONE more SHA256
 * finalizes the double-SHA256 (see `computeUTXOSetHash` for the cautionary
 * note about not using `hash256()` here). For MUHASH the digest is the
 * order-independent MuHash3072 finalize.
 */
export type UTXOSetHashType = "hash_serialized_3" | "muhash" | "none";

export interface UTXOSetStats {
  /** Number of unspent transaction outputs (`txouts`). */
  txouts: bigint;
  /** Number of distinct txids with at least one unspent output (`transactions`). */
  transactions: bigint;
  /** Database-independent UTXO-set-size proxy (`bogosize`). */
  bogosize: bigint;
  /** Sum of all unspent output values, in satoshis. */
  totalAmount: bigint;
  /**
   * 32-byte set hash for the requested `hashType`, or null when
   * `hashType === "none"`. Returned in INTERNAL byte order (the caller
   * reverses for hex display, matching Core's `uint256::GetHex`).
   */
  hash: Buffer | null;
}

export async function computeUTXOSetStats(
  db: ChainDB,
  hashType: UTXOSetHashType,
  interruptCheck?: () => boolean,
): Promise<UTXOSetStats> {
  // Hash accumulators — only the one for `hashType` is fed.
  const hasher =
    hashType === "hash_serialized_3" ? new Bun.CryptoHasher("sha256") : null;
  const muhash = hashType === "muhash" ? new MuHash3072() : null;

  let txouts = 0;
  let transactions = 0;
  let bogosize = 0;
  let totalAmount = 0n;
  // Accumulate 64-bit satoshi amounts in two plain JS numbers per batch to
  // avoid allocating a BigInt per coin (~166M-186M coins on mainnet). Each
  // batch is <= 32,768 entries, so batchLo/batchHi stay far below 2^53.
  let batchAmountLo = 0;
  let batchAmountHi = 0;

  const flushBatchAmount = () => {
    if (batchAmountLo !== 0 || batchAmountHi !== 0) {
      totalAmount += BigInt(batchAmountLo) + (BigInt(batchAmountHi) << 32n);
      batchAmountLo = 0;
      batchAmountHi = 0;
    }
  };

  const utxoPrefix = Buffer.from([DBPrefix.UTXO]);
  const utxoEnd = Buffer.from([DBPrefix.UTXO + 1]);
  const iterator = (db as any).db.iterator({
    gte: utxoPrefix,
    lt: utxoEnd,
    fillCache: false,
    highWaterMarkBytes: UTXO_SCAN_HIGH_WATER_MARK_BYTES,
  });

  // Reusable scratch buffers:
  //  - hashBuf batches TxOutSer bytes into 256 KiB chunks for SHA-256 so we
  //    avoid 166M native `hasher.update()` calls and 166M BufferWriter allocs.
  //  - muBuf holds one serialized TxOutSer for MuHash3072.add() (which reads
  //    synchronously and does not retain the slice).
  let hashBuf = hasher ? Buffer.allocUnsafe(UTXO_SCAN_HASH_BUF_BYTES) : null;
  let hashPos = 0;
  let muBuf = muhash ? Buffer.allocUnsafe(4096) : null;

  const emitCoin = (
    txid: Buffer,
    vout: number,
    height: number,
    coinbase: boolean,
    amountLo: number,
    amountHi: number,
    spkBuf: Buffer,
    spkLen: number,
  ) => {
    txouts++;
    batchAmountLo += amountLo;
    batchAmountHi += amountHi;
    bogosize += 50 + spkLen;

    if (hashBuf) {
      const csLen = spkLen < 0xfd ? 1 : spkLen <= 0xffff ? 3 : 5;
      const needed = 48 + csLen + spkLen;
      if (hashPos + needed > hashBuf.length) {
        if (hashPos > 0) {
          hasher!.update(hashBuf.subarray(0, hashPos));
          hashPos = 0;
        }
        if (needed > hashBuf.length) {
          hashBuf = Buffer.allocUnsafe(needed);
        }
      }
      txid.copy(hashBuf, hashPos, 0, 32);
      hashBuf.writeUInt32LE(vout >>> 0, hashPos + 32);
      hashBuf.writeUInt32LE(((height << 1) + (coinbase ? 1 : 0)) >>> 0, hashPos + 36);
      hashBuf.writeUInt32LE(amountLo >>> 0, hashPos + 40);
      hashBuf.writeUInt32LE(amountHi >>> 0, hashPos + 44);
      let p = hashPos + 48;
      if (spkLen < 0xfd) {
        hashBuf[p++] = spkLen;
      } else if (spkLen <= 0xffff) {
        hashBuf[p++] = 0xfd;
        hashBuf.writeUInt16LE(spkLen, p);
        p += 2;
      } else {
        hashBuf[p++] = 0xfe;
        hashBuf.writeUInt32LE(spkLen, p);
        p += 4;
      }
      if (spkLen > 0) {
        spkBuf.copy(hashBuf, p, 0, spkLen);
      }
      hashPos = p + spkLen;
    } else if (muBuf) {
      const csLen = spkLen < 0xfd ? 1 : spkLen <= 0xffff ? 3 : 5;
      const needed = 48 + csLen + spkLen;
      if (needed > muBuf.length) {
        muBuf = Buffer.allocUnsafe(needed);
      }
      txid.copy(muBuf, 0, 0, 32);
      muBuf.writeUInt32LE(vout >>> 0, 32);
      muBuf.writeUInt32LE(((height << 1) + (coinbase ? 1 : 0)) >>> 0, 36);
      muBuf.writeUInt32LE(amountLo >>> 0, 40);
      muBuf.writeUInt32LE(amountHi >>> 0, 44);
      let p = 48;
      if (spkLen < 0xfd) {
        muBuf[p++] = spkLen;
      } else if (spkLen <= 0xffff) {
        muBuf[p++] = 0xfd;
        muBuf.writeUInt16LE(spkLen, p);
        p += 2;
      } else {
        muBuf[p++] = 0xfe;
        muBuf.writeUInt32LE(spkLen, p);
        p += 4;
      }
      if (spkLen > 0) {
        spkBuf.copy(muBuf, p, 0, spkLen);
      }
      muhash!.add(muBuf.subarray(0, p + spkLen));
    }
  };

  // Single-coin-per-txid fast path: ~85% of txids in the UTXO set have only
  // one unspent output. Buffer that coin in scalars + a reusable script
  // buffer and only spill into `group` when a second coin shares `prevTxid`.
  const prevTxid = Buffer.allocUnsafe(32);
  let prevTxid0 = 0;
  let hasPrev = false;
  let pVout = 0;
  let pHeight = 0;
  let pCoinbase = false;
  let pAmountLo = 0;
  let pAmountHi = 0;
  let pSpkBuf = Buffer.allocUnsafe(1024);
  let pSpkLen = 0;

  const group: Array<{
    vout: number;
    height: number;
    coinbase: boolean;
    amountLo: number;
    amountHi: number;
    scriptPubKey: Buffer;
  }> = [];

  // Ingest one finished txid group: count it as one transaction, and for each
  // coin (vouts sorted numerically) update stats + feed the chosen hash.
  const flush = () => {
    if (!hasPrev) return;
    transactions++;
    if (group.length === 0) {
      emitCoin(prevTxid, pVout, pHeight, pCoinbase, pAmountLo, pAmountHi, pSpkBuf, pSpkLen);
    } else {
      group.sort((a, b) => a.vout - b.vout);
      for (let i = 0; i < group.length; i++) {
        const c = group[i]!;
        emitCoin(
          prevTxid,
          c.vout,
          c.height,
          c.coinbase,
          c.amountLo,
          c.amountHi,
          c.scriptPubKey,
          c.scriptPubKey.length,
        );
      }
      group.length = 0;
    }
  };

  const ingestEntry = (key: Buffer, value: Buffer) => {
    // Key format: prefix (1) + txid (32) + vout (4 LE).
    if (key.length !== 37) return;

    const vout = key.readUInt32LE(33);
    const height = value.readUInt32LE(0);
    const coinbase = value[4] === 1;
    const amountLo = value.readUInt32LE(5);
    const amountHi = value.readUInt32LE(9);
    const first = value[13]!;
    let spkLen: number;
    let spkOff: number;
    if (first < 0xfd) {
      spkLen = first;
      spkOff = 14;
    } else if (first === 0xfd) {
      spkLen = value.readUInt16LE(14);
      spkOff = 16;
    } else if (first === 0xfe) {
      spkLen = value.readUInt32LE(14);
      spkOff = 18;
    } else {
      spkLen = Number(value.readBigUInt64LE(14));
      spkOff = 22;
    }

    const k0 = key.readUInt32LE(1);
    if (!hasPrev || k0 !== prevTxid0 || prevTxid.compare(key, 1, 33, 0, 32) !== 0) {
      flush();
      key.copy(prevTxid, 0, 1, 33);
      prevTxid0 = k0;
      hasPrev = true;
      pVout = vout;
      pHeight = height;
      pCoinbase = coinbase;
      pAmountLo = amountLo;
      pAmountHi = amountHi;
      if (spkLen > pSpkBuf.length) {
        pSpkBuf = Buffer.allocUnsafe(spkLen);
      }
      if (spkLen > 0) {
        value.copy(pSpkBuf, 0, spkOff, spkOff + spkLen);
      }
      pSpkLen = spkLen;
    } else {
      if (group.length === 0) {
        const firstSpk = Buffer.allocUnsafe(pSpkLen);
        if (pSpkLen > 0) {
          pSpkBuf.copy(firstSpk, 0, 0, pSpkLen);
        }
        group.push({
          vout: pVout,
          height: pHeight,
          coinbase: pCoinbase,
          amountLo: pAmountLo,
          amountHi: pAmountHi,
          scriptPubKey: firstSpk,
        });
      }
      const spk = Buffer.allocUnsafe(spkLen);
      if (spkLen > 0) {
        value.copy(spk, 0, spkOff, spkOff + spkLen);
      }
      group.push({ vout, height, coinbase, amountLo, amountHi, scriptPubKey: spk });
    }
  };

  try {
    if (typeof iterator.nextv === "function") {
      while (true) {
        if (interruptCheck?.()) {
          throw new Error("Interrupted");
        }
        const entries: Array<[Buffer, Buffer]> = await iterator.nextv(UTXO_SCAN_BATCH_SIZE);
        if (entries.length === 0) break;
        if (interruptCheck?.()) {
          throw new Error("Interrupted");
        }
        for (let i = 0; i < entries.length; i++) {
          const entry = entries[i]!;
          ingestEntry(entry[0], entry[1]);
        }
        flushBatchAmount();
      }
    } else {
      let seen = 0;
      for await (const [key, value] of iterator) {
        if (interruptCheck?.()) {
          throw new Error("Interrupted");
        }
        ingestEntry(key, value);
        if ((++seen & 0x7fff) === 0) {
          flushBatchAmount();
        }
      }
    }
    flush();
    flushBatchAmount();
  } finally {
    await iterator.close();
  }

  let hash: Buffer | null = null;
  if (hasher) {
    if (hashPos > 0) {
      hasher.update(hashBuf!.subarray(0, hashPos));
    }
    // SHA256(SHA256(stream)) — one more SHA256 over the streamed inner digest.
    hash = sha256Hash(Buffer.from(hasher.digest()));
  } else if (muhash) {
    hash = muhash.finalize();
  }

  return {
    txouts: BigInt(txouts),
    transactions: BigInt(transactions),
    bogosize: BigInt(bogosize),
    totalAmount,
    hash,
  };
}

/**
 * Chainstate wrapper for assumeUTXO.
 *
 * Manages the dual chainstate model:
 * - Snapshot chainstate: validates from snapshot forward
 * - Background chainstate: validates from genesis to snapshot
 */
export class Chainstate {
  readonly db: ChainDB;
  readonly params: ConsensusParams;
  readonly utxoManager: UTXOManager;

  /** Status of this chainstate. */
  status: ChainstateStatus;

  /** If this is a snapshot chainstate, the base block hash. */
  snapshotBaseBlockHash: Buffer | null;

  /** Current chain tip hash. */
  tipHash: Buffer;

  /** Current chain tip height. */
  tipHeight: number;

  /** If this is a background chainstate, the target block hash. */
  targetBlockHash: Buffer | null;

  constructor(
    db: ChainDB,
    params: ConsensusParams,
    options?: {
      snapshotBaseBlockHash?: Buffer;
      status?: ChainstateStatus;
      maxCacheBytes?: number;
    }
  ) {
    this.db = db;
    this.params = params;
    this.utxoManager = new UTXOManager(db, options?.maxCacheBytes);
    this.status = options?.status ?? ChainstateStatus.VALIDATED;
    this.snapshotBaseBlockHash = options?.snapshotBaseBlockHash ?? null;
    this.tipHash = params.genesisBlockHash;
    this.tipHeight = 0;
    this.targetBlockHash = null;
  }

  /**
   * Check if this chainstate is based on a snapshot.
   */
  isSnapshot(): boolean {
    return this.snapshotBaseBlockHash !== null;
  }

  /**
   * Check if this is the background validation chainstate.
   */
  isBackground(): boolean {
    return this.targetBlockHash !== null;
  }

  /**
   * Check if background validation has reached the target.
   */
  hasReachedTarget(): boolean {
    if (!this.targetBlockHash) return false;
    return this.tipHash.equals(this.targetBlockHash);
  }

  /**
   * Flush UTXO changes to database.
   */
  async flush(): Promise<void> {
    await this.utxoManager.flush();
  }
}

/**
 * Streaming snapshot file reader.
 *
 * Reason for existing: V8 / Bun's `Buffer.alloc` and `arrayBuffer()` are
 * capped at 4 GiB (TypedArray-spec limit on `Buffer`/`Uint8Array`), so the
 * old `Buffer.from(await Bun.file(p).arrayBuffer())` path silently dies on
 * any mainnet `dumptxoutset` ≥ 4 GiB. Mainnet UTXO snapshots are ~9 GiB
 * (165M coins post-h=940k), so loading the whole file at once is no
 * longer viable on this runtime.
 *
 * This class holds a sliding 32 MiB window backed by a `node:fs` FileHandle
 * and exposes a synchronous parse API (`readBytes`, `readUInt8/16/32LE`,
 * `readUInt64LE`, `readVarInt`, `readVarIntBig`, `readHash`, `readVarIntCore`).
 * The only async method is `fillWindow`; the per-coin loop stays on the
 * fast path without a Promise per field. `readBytes` returns an owned copy;
 * `readBytesView` is a window slice valid until the next fill.
 *
 * Not exported: only loadSnapshot needs this codepath. Other consumers of
 * snapshot.ts call deserializeSnapshotMetadata with a small in-memory
 * Buffer and are unaffected.
 */
class StreamingBufferReader {
  private fh: FileHandle;
  private fileSize: number;
  private filePos: number;       // next byte in file to read into the window
  private window: Buffer;        // refill buffer
  private windowEnd: number;     // valid bytes [0, windowEnd) inside window
  private windowOff: number;     // next read offset within window
  private bytesConsumed: number; // total bytes returned to caller (== file pos of windowOff)
  private static readonly WINDOW_BYTES = 32 * 1024 * 1024;

  constructor(fh: FileHandle, fileSize: number) {
    this.fh = fh;
    this.fileSize = fileSize;
    this.filePos = 0;
    this.window = Buffer.alloc(StreamingBufferReader.WINDOW_BYTES);
    this.windowEnd = 0;
    this.windowOff = 0;
    this.bytesConsumed = 0;
  }

  get position(): number {
    return this.bytesConsumed;
  }

  remaining(): number {
    return this.windowEnd - this.windowOff;
  }

  /**
   * Returns true when the entire file has been consumed (no trailing bytes).
   */
  isEOF(): boolean {
    return (
      this.filePos >= this.fileSize &&
      this.windowOff >= this.windowEnd
    );
  }

  /**
   * Compact the unread tail and fill the window from disk. Does not throw
   * on a short read — callers check {@link remaining} and the sync readers
   * throw on a real underrun. This is the ONLY async method; the per-coin
   * parse is synchronous so a 168M-coin import does not allocate a billion
   * promises.
   */
  async fillWindow(): Promise<void> {
    const tailLen = this.windowEnd - this.windowOff;
    if (tailLen > 0 && this.windowOff > 0) {
      this.window.copy(this.window, 0, this.windowOff, this.windowEnd);
    }
    this.windowEnd = tailLen;
    this.windowOff = 0;
    while (this.windowEnd < this.window.length && this.filePos < this.fileSize) {
      const want = Math.min(
        this.window.length - this.windowEnd,
        this.fileSize - this.filePos,
      );
      const { bytesRead } = await this.fh.read(
        this.window,
        this.windowEnd,
        want,
        this.filePos,
      );
      if (bytesRead === 0) break;
      this.windowEnd += bytesRead;
      this.filePos += bytesRead;
    }
  }

  private require(n: number): void {
    if (n > this.window.length) {
      throw new Error(
        `StreamingBufferReader: requested ${n} bytes exceeds window ${this.window.length}`
      );
    }
    if (this.windowEnd - this.windowOff < n) {
      throw new Error(
        `StreamingBufferReader: underrun — wanted ${n} bytes but only ` +
          `${this.windowEnd - this.windowOff} available (file pos ` +
          `${this.bytesConsumed}, file size ${this.fileSize})`
      );
    }
  }

  readUInt8(): number {
    this.require(1);
    const v = this.window.readUInt8(this.windowOff);
    this.windowOff += 1;
    this.bytesConsumed += 1;
    return v;
  }

  readUInt16LE(): number {
    this.require(2);
    const v = this.window.readUInt16LE(this.windowOff);
    this.windowOff += 2;
    this.bytesConsumed += 2;
    return v;
  }

  readUInt32LE(): number {
    this.require(4);
    const v = this.window.readUInt32LE(this.windowOff);
    this.windowOff += 4;
    this.bytesConsumed += 4;
    return v;
  }

  readUInt64LE(): bigint {
    this.require(8);
    const v = this.window.readBigUInt64LE(this.windowOff);
    this.windowOff += 8;
    this.bytesConsumed += 8;
    return v;
  }

  /**
   * View into the window. Caller must copy before the next fillWindow.
   */
  readBytesView(n: number): Buffer {
    this.require(n);
    const view = this.window.subarray(this.windowOff, this.windowOff + n);
    this.windowOff += n;
    this.bytesConsumed += n;
    return view;
  }

  readBytes(n: number): Buffer {
    return Buffer.from(this.readBytesView(n));
  }

  readHash(): Buffer {
    return this.readBytes(32);
  }

  skip(n: number): void {
    this.require(n);
    this.windowOff += n;
    this.bytesConsumed += n;
  }

  readVarIntBig(): bigint {
    const first = this.readUInt8();
    if (first <= 0xfc) return BigInt(first);
    if (first === 0xfd) return BigInt(this.readUInt16LE());
    if (first === 0xfe) return BigInt(this.readUInt32LE());
    return this.readUInt64LE();
  }

  readVarInt(): number {
    const v = this.readVarIntBig();
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error("readVarInt: value exceeds Number.MAX_SAFE_INTEGER");
    }
    return Number(v);
  }

  /**
   * Read Bitcoin Core's per-byte VARINT (NOT CompactSize). Mirrors
   * wire/compressor.ts:readVarIntCore but driven by this stream.
   */
  readVarIntCore(): bigint {
    let n = 0n;
    while (true) {
      const ch = this.readUInt8();
      n = (n << 7n) | BigInt(ch & 0x7f);
      if ((ch & 0x80) === 0) return n;
      n += 1n;
    }
  }
}

/**
 * ChainstateManager manages dual chainstates for assumeUTXO.
 */
export class ChainstateManager {
  private params: ConsensusParams;
  private db: ChainDB;

  /** The active chainstate (either IBD or snapshot). */
  private activeChainstate: Chainstate;

  /** The background chainstate (validates from genesis). */
  private backgroundChainstate: Chainstate | null = null;

  /**
   * The REAL background validator (owns a SEPARATE ChainDB) wired up at snapshot
   * activation. Distinct from `backgroundChainstate` (a lightweight marker kept
   * for the legacy progress fields). This is the genesis->base re-validation
   * with its own coins store — Core's background chainstate from AddChainstate.
   */
  private backgroundValidator: BackgroundValidator | null = null;

  /** Cached terminal verdict of the background pass (drives getStatus). */
  private backgroundVerdict: SnapshotValidationResult | null = null;

  /** Whether background validation is running. */
  private backgroundValidationRunning = false;

  /** Callback for background validation progress. */
  onBackgroundProgress?: (height: number, targetHeight: number) => void;

  /** Cache budget propagated to every Chainstate this manager creates. */
  private maxCacheBytes?: number;

  /**
   * Filesystem path where the background chainstate's SEPARATE coins store is
   * opened. Must be a DIFFERENT path than the active `db`'s. Defaults under
   * `<active-db-path>-bgvalidate` when not given explicitly.
   */
  private bgDataDir?: string;

  constructor(db: ChainDB, params: ConsensusParams, maxCacheBytes?: number, bgDataDir?: string) {
    this.db = db;
    this.params = params;
    this.maxCacheBytes = maxCacheBytes;
    this.bgDataDir = bgDataDir;
    this.activeChainstate = new Chainstate(db, params, { maxCacheBytes });
  }

  /**
   * Set the on-disk directory for the background chainstate's SEPARATE coins
   * store (used by {@link startBackgroundValidation}). Must NOT be the active
   * db's path.
   */
  setBackgroundDataDir(dir: string): void {
    this.bgDataDir = dir;
  }

  /**
   * Get the current active chainstate.
   */
  current(): Chainstate {
    return this.activeChainstate;
  }

  /**
   * Get the background chainstate (if any).
   */
  background(): Chainstate | null {
    return this.backgroundChainstate;
  }

  /**
   * Load a UTXO snapshot from a file and activate it.
   */
  async loadSnapshot(
    filePath: string,
    interruptCheck?: () => boolean,
    opts?: {
      /**
       * Startup load into a store nobody else is writing: displace the rows
       * above the UTXO prefix for the import (see
       * {@link ChainDB.prepareSortedBulkLoad}). Not for RPC loadtxoutset,
       * where a running node reads CHAIN_WORK concurrently.
       */
      isolateBulkLoad?: boolean;
    }
  ): Promise<LoadSnapshotResult> {
    // BUG-5: double-activation guard.
    // Mirrors validation.cpp:5600 — "Can't activate a snapshot-based
    // chainstate more than once".
    if (this.activeChainstate.isSnapshot()) {
      throw new Error("Can't activate a snapshot-based chainstate more than once");
    }

    // BUG-6: work-vs-active-tip check.
    // Mirrors validation.cpp:5787-5789 — "Work does not exceed active
    // chainstate". We approximate chained-work comparison using height: the
    // snapshot height must be strictly greater than the current active tip
    // height so loading a stale snapshot is rejected.
    // Note: Core performs this check again at activation time inside
    // ActivateSnapshot() after PopulateAndValidateSnapshot succeeds.
    //
    // The in-memory tipHeight is 0 for a manager built at startup (cli) or
    // lazily by the RPC, so compare against the PERSISTED tip too (audit H9):
    // with only the in-memory value, `--load-snapshot` left on the command
    // line of a synced datadir reloaded over the live coins and rewound
    // CHAIN_STATE to the snapshot base. Core compares against the real
    // active tip (validation.cpp:5788).
    const persistedTip = await this.db.getChainState();
    const activeTipHeight = Math.max(
      this.activeChainstate.tipHeight,
      persistedTip?.bestHeight ?? 0,
    );

    let stat;
    try {
      stat = await fsp.stat(filePath);
    } catch {
      throw new Error(`Snapshot file not found: ${filePath}`);
    }

    // Stream the file via node:fs FileHandle. The previous implementation
    // tried `Buffer.from(await Bun.file(p).arrayBuffer())`, but `Buffer`
    // (and the underlying TypedArray) caps at 4 GiB on V8/Bun, so any
    // mainnet snapshot ≥4 GiB silently killed the process. Mainnet UTXO
    // dumps are ~9 GiB at h ≥940k, so we must stream.
    const fh = await fsp.open(filePath, "r");
    let coinsLoaded = 0n;
    let metadata: SnapshotMetadata;
    // null only on the HASHHOG_UNSAFE_SNAPSHOT_HEIGHT development bypass below,
    // where there is no chainparams entry (and so no hardcoded commitment).
    let auData: AssumeutxoData | null;
    let baseHeight: number;
    let snapshotChainstate: Chainstate;
    let streamedHash: Buffer | null = null;
    let bulkLoad: Awaited<ReturnType<ChainDB["prepareSortedBulkLoad"]>> = null;
    // Set once coins start going to disk (audit H9): where they go, and so
    // what undoing the load means. Core loads into a separate snapshot
    // coins DB and deletes it on any failure
    // (validation.cpp ActivateSnapshot); this store has one keyspace, so an
    // EMPTY live UTXO keyspace is loaded in place and cleared on failure, and
    // a non-empty one is left alone while the coins go to SNAPSHOT_STAGING.
    // A marker records the phase so startup can finish the job after a crash
    // (ChainDB.recoverSnapshotLoad).
    let loadPhase: SnapshotLoadPhase | null = null;
    let verified = false;
    let computedHash: Buffer = Buffer.alloc(0);
    const loadStats: SnapshotLoadStats = {
      txouts: 0n,
      transactions: 0n,
      bogosize: 0n,
      totalAmount: 0n,
    };
    try {
      const stream = new StreamingBufferReader(fh, stat.size);
      await stream.fillWindow();

      // Parse metadata (51 bytes).
      const headerLen = SNAPSHOT_MAGIC.length + 2 + 4 + 32 + 8;
      const headerBuf = stream.readBytes(headerLen);
      metadata = deserializeSnapshotMetadata(
        new BufferReader(headerBuf),
        this.params.networkMagic,
      );

      // Validate against assumeutxo parameters.
      //
      // HASHHOG_UNSAFE_SNAPSHOT_HEIGHT: development-only escape from the
      // chainparams assumeutxo whitelist. Core (and this node by default)
      // only accepts snapshots whose base blockhash is a hardcoded trust
      // anchor, because loadtxoutset is a trust shortcut for end users.
      // Setting this variable to the snapshot's base height accepts ANY
      // snapshot and takes that height on faith -- it exists so the fleet can
      // validate arbitrary block ranges in parallel from a locally generated
      // snapshot ladder, where correctness is established by checking the
      // range's OUTPUT utxo hash against an independent commitment, not by
      // trusting the input. ONLY whitelist membership and the associated
      // hardcoded hash_serialized comparison are bypassed; every other check
      // (magic, version, network, coin count, per-coin parse, MoneyRange,
      // vout/height bounds, trailing bytes) still runs.
      // Unset (the default, and what ships) = unchanged Core-equivalent
      // behaviour. Read through `process.env` at call time so it works under
      // both `bun run src/index.ts` and the bundled `node src/index.js`.
      const unsafeHeightEnv = process.env.HASHHOG_UNSAFE_SNAPSHOT_HEIGHT;
      const lookup = getAssumeutxoData(this.params, metadata.baseBlockHash);
      if (!lookup && !unsafeHeightEnv) {
        throw new Error(
          `No assumeutxo data for block ${metadata.baseBlockHash.toString("hex")}`,
        );
      }
      if (lookup) {
        auData = lookup;
        baseHeight = lookup.height;
      } else {
        const parsedHeight = Number(unsafeHeightEnv);
        if (!Number.isInteger(parsedHeight) || parsedHeight < 0) {
          throw new Error(
            `HASHHOG_UNSAFE_SNAPSHOT_HEIGHT=${unsafeHeightEnv} is not a valid block height`,
          );
        }
        auData = null;
        baseHeight = parsedHeight;
        console.warn(
          `WARNING: HASHHOG_UNSAFE_SNAPSHOT_HEIGHT=${parsedHeight} -- accepting an ` +
            `UNVERIFIED snapshot whose base blockhash ` +
            `${Buffer.from(metadata.baseBlockHash).reverse().toString("hex")} is NOT a ` +
            `chainparams trust anchor. The hardcoded hash_serialized comparison is ` +
            `SKIPPED and the base height is taken from the environment on faith. ` +
            `Development use only; never enable this in production.`,
        );
      }

      // BUG-6: work-vs-active-tip height guard (continued from precondition
      // above). Reject if the snapshot base height does not strictly exceed
      // the current active tip; a stale snapshot would regress the chain.
      if (baseHeight <= activeTipHeight) {
        throw new Error("Work does not exceed active chainstate");
      }

      // Create snapshot chainstate.
      snapshotChainstate = new Chainstate(this.db, this.params, {
        snapshotBaseBlockHash: metadata.baseBlockHash,
        status: ChainstateStatus.UNVALIDATED,
        maxCacheBytes: this.maxCacheBytes,
      });
      snapshotChainstate.tipHash = metadata.baseBlockHash;
      snapshotChainstate.tipHeight = baseHeight;

      loadPhase = (await this.db.isPrefixEmpty(DBPrefix.UTXO))
        ? SnapshotLoadPhase.LOADING_DIRECT
        : SnapshotLoadPhase.LOADING_STAGED;
      const coinPrefix =
        loadPhase === SnapshotLoadPhase.LOADING_DIRECT ? DBPrefix.UTXO : DBPrefix.SNAPSHOT_STAGING;
      // A staging area left by an earlier failed load would be merged in.
      if (loadPhase === SnapshotLoadPhase.LOADING_STAGED) {
        await this.db.clearPrefix(DBPrefix.SNAPSHOT_STAGING);
      }
      await this.db.putSnapshotLoadMarker(loadPhase);

      bulkLoad = opts?.isolateBulkLoad
        ? await this.db.prepareSortedBulkLoad(coinPrefix)
        : null;
      if (bulkLoad && bulkLoad.displaced > 0) {
        console.log(
          `[snapshot] displaced ${bulkLoad.displaced} row(s) above the UTXO prefix ` +
            `for the sorted import (restored after load)`
        );
      }

      let batch = this.db.newChainedBatch(coinPrefix);
      const valueScratch = Buffer.allocUnsafe(16 * 1024);
      const hasher = auData ? new Bun.CryptoHasher("sha256") : null;
      const hashGroup: SnapshotHashCoin[] = [];
      let hashTxid: Buffer | null = null;

      while (coinsLoaded < metadata.coinsCount) {
        if (interruptCheck?.()) {
          throw new Error("Interrupted");
        }

        if (stream.remaining() < 64) await stream.fillWindow();

        // Read transaction ID.
        const txid = stream.readHash();

        // Read number of outputs for this transaction (CompactSize).
        const numOutputs = stream.readVarInt();

        // BUG-1: per-txid overflow guard.
        // Mirrors validation.cpp:5804-5806 — coins_per_txid > coins_left
        // means the file claims more coins for this txid than the header
        // declared in total, which indicates corrupt snapshot data.
        if (BigInt(numOutputs) > metadata.coinsCount - coinsLoaded) {
          throw new Error(
            "Mismatch in coins count in snapshot metadata and actual snapshot data",
          );
        }

        flushSnapshotHashGroup(hasher, hashTxid, hashGroup, loadStats);
        hashTxid = txid;

        for (let i = 0; i < numOutputs; i++) {
          if (stream.remaining() < 64) await stream.fillWindow();

          // vout index — CompactSize.
          const vout = stream.readVarInt();

          // BUG-4: vout upper-bound check.
          // Mirrors validation.cpp:5815-5818 — outpoint.n >= UINT32_MAX is
          // rejected to avoid integer wrap-around in coinstats.cpp ApplyHash.
          // The CompactSize-encoded vout is read as a JS number, so we
          // compare against MAX_VOUT (0xFFFFFFFF = uint32_max).
          if (vout >= MAX_VOUT) {
            throw new Error(
              `Bad snapshot data after deserializing ${coinsLoaded} coins`,
            );
          }

          // Coin payload: VARINT(code) + VARINT(CompressAmount(value)) +
          // ScriptCompression(scriptPubKey). Mirrors
          // deserializeCoinFromSnapshot/deserializeTxOutCompressed but
          // driven by the streaming reader so we never allocate the full
          // 9 GiB file in memory.
          const codeBig = stream.readVarIntCore();
          const height = Number(codeBig >> 1n);
          const isCoinbase = (codeBig & 1n) === 1n;

          const compAmount = stream.readVarIntCore();
          const value = decompressAmount(compAmount);

          // BUG-3: per-coin MoneyRange check.
          // Mirrors validation.cpp:5820-5823 — !MoneyRange(coin.out.nValue).
          // MoneyRange: 0 ≤ value ≤ MAX_MONEY (2_100_000_000_000_000n sat).
          if (value < 0n || value > MAX_MONEY) {
            throw new Error(
              `Bad snapshot data after deserializing ${coinsLoaded} coins - bad tx out value`,
            );
          }

          const nSizeBig = stream.readVarIntCore();
          const nSize = Number(nSizeBig);
          let scriptPubKey: Buffer;
          if (nSize < NUM_SPECIAL_SCRIPTS) {
            const payloadLen = getSpecialScriptSize(nSize);
            if (stream.remaining() < payloadLen) await stream.fillWindow();
            const payload = stream.readBytesView(payloadLen);
            if (nSize === 0) {
              scriptPubKey = expandP2PKH(payload);
            } else if (nSize === 1) {
              scriptPubKey = expandP2SH(payload);
            } else {
              scriptPubKey = decompressScript(nSize, Buffer.from(payload));
            }
          } else {
            const rawSize = nSize - NUM_SPECIAL_SCRIPTS;
            if (rawSize > MAX_SCRIPT_SIZE) {
              // Overly long script: replace with OP_RETURN and consume the bytes,
              // mirroring compressor.h:ScriptCompression::Unser (lines 87-90).
              if (stream.remaining() < rawSize) await stream.fillWindow();
              stream.skip(rawSize);
              scriptPubKey = Buffer.from([0x6a]);
            } else {
              if (stream.remaining() < rawSize) await stream.fillWindow();
              scriptPubKey = stream.readBytes(rawSize);
            }
          }

          // Validate coin height (must be ≤ snapshot height).
          if (height > baseHeight) {
            throw new Error(
              `Invalid coin height ${height} > snapshot height ${baseHeight}`,
            );
          }

          const encodedLen = encodeUtxoValue(
            valueScratch,
            height,
            isCoinbase,
            value,
            scriptPubKey,
          );
          batch.putUTXO(txid, vout, Buffer.from(valueScratch.subarray(0, encodedLen)));

          hashGroup.push({
            vout,
            height,
            coinbase: isCoinbase,
            amount: value,
            scriptPubKey,
          });

          coinsLoaded++;

          if (batch.length >= COINS_LOAD_BATCH_SIZE) {
            await batch.write();
            batch = this.db.newChainedBatch(coinPrefix);
          }
        }
      }

      if (batch.length > 0) {
        await batch.write();
      }
      flushSnapshotHashGroup(hasher, hashTxid, hashGroup, loadStats);
      if (hasher) {
        streamedHash = sha256Hash(Buffer.from(hasher.digest()));
      }

      // BUG-2: trailing-bytes EOF check.
      // Mirrors validation.cpp:5872-5883 — after all declared coins are
      // read, attempt to read one more byte: if it succeeds the file has
      // extra data beyond what the header claimed, which indicates a
      // malformed or corrupted snapshot.
      if (!stream.isEOF()) {
        throw new Error(
          `Bad snapshot - coins left over after deserializing ${coinsLoaded} coins`,
        );
      }

      // Strict snapshot content-hash check.
      //
      // Mirrors Bitcoin Core validation.cpp:5902-5914
      // (PopulateAndValidateSnapshot):
      //
      //   maybe_stats = ComputeUTXOStats(
      //       CoinStatsHashType::HASH_SERIALIZED, ..., interruption_point);
      //   ...
      //   if (AssumeutxoHash{maybe_stats->hashSerialized} != au_data.hash_serialized) {
      //       return util::Error{Untranslated(strprintf(
      //           "Bad snapshot content hash: expected %s, got %s", ...))};
      //   }
      //
      // Core uses HASH_SERIALIZED (SHA256d via HashWriter, see
      // `kernel/coinstats.cpp:161-163`) for the strict gate, NOT MuHash3072.
      // MuHash is for `gettxoutsetinfo hash_type=muhash` only; the
      // `m_assumeutxo_data.hash_serialized` constants in chainparams.cpp are
      // SHA256d-via-HashWriter outputs. Refusing on mismatch is what makes
      // `loadtxoutset` strict — a malformed or out-of-band snapshot cannot
      // poison the chainstate.
      // The HASH_SERIALIZED folded during the load (same per-txid
      // numeric-vout order as computeUTXOSetHash) is the gate's input: the
      // streaming hasher runs whenever auData is set, and a DB walk would
      // hash the wrong set (staged coins are not in the live keyspace yet).
      // HASHHOG_UNSAFE_SNAPSHOT_HEIGHT leaves auData null and skips the
      // comparison entirely.
      computedHash = streamedHash ?? Buffer.alloc(0);

      // `auData === null` ONLY under the HASHHOG_UNSAFE_SNAPSHOT_HEIGHT bypass
      // above, where no chainparams entry exists and therefore no hardcoded
      // hash_serialized to compare against. That is the one and only check the
      // bypass drops (the loud warning above already said so); with the variable
      // unset this is byte-for-byte the previous strict gate.
      if (auData && !computedHash.equals(auData.hashSerialized)) {
        throw new Error(
          `Bad snapshot content hash: expected ${auData.hashSerialized.toString("hex")}, got ${computedHash.toString("hex")}`
        );
      }
      verified = true;

      // Commit: the coins become the live set and the snapshot base becomes
      // the tip in one final batch (ChainDB.commitSnapshotLoad), so a crash
      // can never leave snapshot coins under the old CHAIN_STATE. The same
      // values the callers stitch afterwards (cli runSnapshotLoad, RPC
      // loadtxoutset): the 80-byte base header when known, else zeros, and
      // the assumeutxo chain work, else nMinimumChainWork.
      const commit: SnapshotCommit = {
        baseHash: metadata.baseBlockHash,
        baseHeight,
        chainWork:
          auData?.chainWork && auData.chainWork > 0n
            ? auData.chainWork
            : this.params.nMinimumChainWork,
        header:
          auData?.baseHeader && auData.baseHeader.length >= 80
            ? auData.baseHeader.subarray(0, 80)
            : Buffer.alloc(80),
      };
      if (loadPhase === SnapshotLoadPhase.LOADING_DIRECT) {
        await this.db.commitSnapshotLoad(commit);
      } else {
        await this.db.putSnapshotLoadMarker(SnapshotLoadPhase.PROMOTE_CLEAR, commit);
        await this.db.promoteSnapshotLoad(commit, SnapshotLoadPhase.PROMOTE_CLEAR);
      }
    } catch (err) {
      // Not verified: drop every coin this load wrote. (A crash here leaves
      // the marker, and startup does the same.) Once verified, a failure is
      // left for startup recovery to finish rather than undone.
      if (loadPhase !== null && !verified) {
        await this.db.abortSnapshotLoad(loadPhase).catch((e) => {
          console.error(
            `[snapshot] rollback of the failed load did not finish (${
              e instanceof Error ? e.message : String(e)
            }); it completes at the next startup`,
          );
        });
      }
      throw err;
    } finally {
      await fh.close().catch(() => { /* close-on-error best-effort */ });
      // Put the displaced rows back whether the load succeeded or threw.
      await bulkLoad?.restore();
    }

    // Create background chainstate for validation from genesis
    this.backgroundChainstate = new Chainstate(this.db, this.params, {
      status: ChainstateStatus.VALIDATED,
      maxCacheBytes: this.maxCacheBytes,
    });
    this.backgroundChainstate.targetBlockHash = metadata.baseBlockHash;

    // Activate snapshot chainstate
    this.activeChainstate = snapshotChainstate;

    return {
      coinsLoaded,
      baseBlockHash: metadata.baseBlockHash,
      baseHeight,
      path: filePath,
      hashSerialized: streamedHash ?? (computedHash.length === 32 ? computedHash : undefined),
      transactions: loadStats.transactions,
      txouts: loadStats.txouts,
      bogosize: loadStats.bogosize,
      totalAmount: loadStats.totalAmount,
    };
  }

  /**
   * Dump the current UTXO set to a snapshot file.
   */
  async dumpSnapshot(
    filePath: string,
    interruptCheck?: () => boolean
  ): Promise<DumpSnapshotResult> {
    const chainstate = await this.db.getChainState();
    if (!chainstate) {
      throw new Error("No chain state available");
    }

    // Refuse to overwrite an existing destination — matches Bitcoin Core's
    // "<path> already exists. If you are sure this is what you want, move
    // it out of the way first." guard in rpc/blockchain.cpp::dumptxoutset.
    // The .incomplete temp is fine to overwrite (left over from a previous
    // crashed dump).
    try {
      await fsp.access(filePath);
      throw new Error(
        `${filePath} already exists. If you are sure this is what you want, move it out of the way first.`
      );
    } catch (e: any) {
      if (e?.code !== "ENOENT") throw e;
    }

    // Compute UTXO set hash and count
    const { hash, coinsCount } = await computeUTXOSetHash(this.db, interruptCheck);

    // Get block index for tip
    const blockIndex = await this.db.getBlockIndex(chainstate.bestBlockHash);
    if (!blockIndex) {
      throw new Error("Block index not found for chain tip");
    }

    // Create metadata
    const metadata: SnapshotMetadata = {
      networkMagic: this.params.networkMagic,
      baseBlockHash: chainstate.bestBlockHash,
      coinsCount,
    };

    // Atomic-write protocol: write to "<path>.incomplete", fsync the fd,
    // then atomically rename to <path>. Mirrors Bitcoin Core's flow in
    // rpc/blockchain.cpp::dumptxoutset (temppath = path + ".incomplete";
    // write; fsync; rename(temppath, path)). Until rename completes, the
    // final path doesn't exist on disk so an operator copying it never
    // sees a torn file.
    const tempPath = `${filePath}.incomplete`;
    let renamed = false;
    let fh: FileHandle | null = null;

    const cleanupTemp = async () => {
      try {
        await fsp.unlink(tempPath);
      } catch {
        // Best-effort: missing temp is fine, surface nothing.
      }
    };

    try {
      fh = await fsp.open(tempPath, "w");

      // Write header
      const header = serializeSnapshotMetadata(metadata);
      await fh.write(header);

      // Group coins by txid and write
      const utxoPrefix = Buffer.from([DBPrefix.UTXO]);
      const iterator = (this.db as any).db.iterator({
        gte: utxoPrefix,
        lt: Buffer.concat([Buffer.from([DBPrefix.UTXO + 1])]),
      });

      let currentTxid: Buffer | null = null;
      let currentCoins: Array<{ vout: number; coin: Coin }> = [];
      let coinsWritten = 0n;

      // Mirrors Bitcoin Core's write_coins_to_file lambda in
      // rpc/blockchain.cpp WriteUTXOSnapshot. The outer txid-group
      // framing (txid, count, [vout, coin]...) uses wire-protocol
      // CompactSize for count and vout, while each Coin uses Pieter's
      // VARINT and TxOutCompression internally (see
      // serializeCoinIntoWriter).
      //
      // CRITICAL ORDERING: Core's WriteUTXOSnapshot reads from a
      // `std::map<uint32_t, Coin>` keyed by vout, so per-txid the
      // vouts are emitted in NUMERIC order. LevelDB iterates this DB
      // in byte-lex order on the [prefix=0x75][txid 32B][vout
      // uint32_LE] key, which sorts vouts in LE-byte order — distinct
      // from numeric order for any vout >= 256. Sorting
      // `currentCoins` by `vout` numerically before flush restores
      // byte-identity with Core's dumptxoutset on chains that contain
      // high-vout txids (mainnet has 183,859 such txids at h=940k,
      // max vout 13,106).
      const flushTx = async () => {
        if (!currentTxid || currentCoins.length === 0) return;

        if (currentCoins.length > 1) {
          currentCoins.sort((a, b) => a.vout - b.vout);
        }

        const groupWriter = new BufferWriter();
        // txid (32 bytes, raw).
        groupWriter.writeBytes(currentTxid);
        // CompactSize: number of outputs in this group.
        groupWriter.writeVarInt(currentCoins.length);
        for (const { vout, coin } of currentCoins) {
          // CompactSize: vout index.
          groupWriter.writeVarInt(vout);
          // Coin: VARINT(code) || TxOutCompression.
          serializeCoinIntoWriter(groupWriter, coin);
        }
        await fh!.write(groupWriter.toBuffer());

        currentCoins = [];
      };

      try {
        for await (const [key, value] of iterator) {
          if (interruptCheck?.()) {
            throw new Error("Interrupted");
          }

          if (key.length !== 37) continue;

          const txid = key.subarray(1, 33);
          const vout = key.readUInt32LE(33);

          // Deserialize UTXO entry stored in the local DB
          // (uncompressed, matches UTXOManager.serializeUTXO format).
          const entryReader = new BufferReader(value);
          const height = entryReader.readUInt32LE();
          const coinbase = entryReader.readUInt8() === 1;
          const amount = entryReader.readUInt64LE();
          const scriptPubKey = entryReader.readVarBytes();

          const coin: Coin = {
            txOut: { value: amount, scriptPubKey },
            height,
            isCoinbase: coinbase,
          };

          // Check if new transaction
          if (!currentTxid || !txid.equals(currentTxid)) {
            await flushTx();
            currentTxid = Buffer.from(txid);
          }

          currentCoins.push({ vout, coin });
          coinsWritten++;
        }

        // Flush last transaction
        await flushTx();
      } finally {
        await iterator.close();
      }

      // Durability barrier: fsync the fd before the atomic rename.
      // Without this, a power loss between rename and dirty-page
      // flush could leave <path> visible with zero-length / torn
      // contents.
      await fh.sync();
      await fh.close();
      fh = null;

      // Atomic rename: temp -> final. After this point the snapshot
      // file is visible to any concurrent reader.
      await fsp.rename(tempPath, filePath);
      renamed = true;

      // Both reported hashes are rendered in DISPLAY order, matching Core's
      // rpc/blockchain.cpp WriteUTXOSnapshot:
      //   result.pushKV("base_hash", tip->GetBlockHash().ToString());
      //   result.pushKV("txoutset_hash", maybe_stats->hashSerialized.ToString());
      // uint256::ToString() is GetHex(), i.e. the byte-REVERSED hex. Both
      // values are held here in INTERNAL (wire, little-endian) order — the
      // chain-state record stores the tip hash as wire bytes, and
      // computeUTXOSetHash documents its digest as internal order — so each is
      // reversed exactly once, at this reporting boundary. The tell for the
      // pre-fix rendering: a real block hash carries its leading zeros at the
      // START, and the internal-order string carries them at the end.
      //
      // The snapshot FILE is unaffected: serializeSnapshotMetadata writes the
      // raw internal-order bytes, which is what Core serializes too.
      return {
        coinsWritten,
        baseHash: Buffer.from(chainstate.bestBlockHash).reverse().toString("hex"),
        baseHeight: chainstate.bestHeight,
        path: filePath,
        txoutsetHash: Buffer.from(hash).reverse().toString("hex"),
        nChainTx: 0n, // Would need to be computed from block index
      };
    } finally {
      // If we never made it to the rename, ensure the fd is closed
      // and the .incomplete temp is removed so a SIGKILL or thrown
      // exception leaves at most one orphan artifact (the temp,
      // which can be cleaned up out-of-band) — never a torn <path>.
      if (fh) {
        try {
          await fh.close();
        } catch {
          // Best-effort.
        }
      }
      if (!renamed) {
        await cleanupTemp();
      }
    }
  }

  /**
   * Start background validation — the REAL dual-chainstate pass.
   *
   * Builds a {@link BackgroundValidator} over a SEPARATE {@link ChainDB} (a
   * distinct LevelDB at `bgDataDir`, defaulting to `<active-db-path>-bgvalidate`)
   * and re-connects every block genesis -> base into that store via REAL block
   * connection (spend inputs / add outputs), then recomputes the bg store's
   * HASH_SERIALIZED and compares it to the assumeutxo commitment. MATCH ->
   * snapshot VALIDATED + bg retired; MISMATCH -> snapshot INVALID (never
   * silently accepted).
   *
   * This replaces the old counter loop that walked heights over the SAME `this.db`
   * with no real connection. Mirrors Core ActivateSnapshot/AddChainstate/
   * MaybeCompleteSnapshotValidation (validation.cpp) and the cross-impl pilots
   * (blockbrew bfd429a, lunarblock a39dd42, camlcoin 2675b31).
   *
   * @param getBlock      fn(height) -> canonical block for genesis+1..base
   *                      (shared block store; bg chainstate owns only its coins)
   * @param onComplete    optional callback fired with the terminal result
   * @returns the {@link SnapshotActivation} (snapshot chainstate + background
   *          validator) so a caller can inspect / drive it; null if not
   *          activatable (no snapshot loaded / no assumeutxo data).
   */
  async startBackgroundValidation(
    getBlock: (height: number) => Promise<Block | null>,
    onComplete?: (result: SnapshotValidationResult) => void,
  ): Promise<SnapshotActivation | null> {
    if (this.backgroundValidationRunning) {
      return null;
    }
    // Require an active snapshot with a known base + assumeutxo data.
    const baseHash = this.backgroundChainstate?.targetBlockHash
      ?? this.activeChainstate.snapshotBaseBlockHash;
    if (!baseHash) {
      return null;
    }
    const auData = getAssumeutxoData(this.params, baseHash);
    if (!auData) {
      // Also the terminal state for a snapshot accepted through the
      // HASHHOG_UNSAFE_SNAPSHOT_HEIGHT bypass: with no chainparams trust
      // anchor there is no commitment for the background pass to re-derive
      // and compare against, so it does not run and the snapshot stays
      // UNVALIDATED (getchainstates validated=false). Unchanged for every
      // whitelisted snapshot.
      this.backgroundVerdict = SnapshotValidationResult.MISSING_CHAINPARAMS;
      return null;
    }

    // Open the SEPARATE background coins store. MUST be a different path/object
    // than the active db.
    const bgDir = this.bgDataDir ?? `${this.db.path()}-bgvalidate`;
    const bgDB = new ChainDB(bgDir);
    await bgDB.open();

    let activation: SnapshotActivation;
    try {
      activation = activateSnapshotWithBackground(
        this.activeChainstate,
        bgDB,
        auData,
        getBlock,
        this.maxCacheBytes,
      );
    } catch (e) {
      await bgDB.close().catch(() => { /* best-effort */ });
      throw e;
    }

    this.backgroundValidator = activation.background;
    this.backgroundValidationRunning = true;
    this.backgroundVerdict = null;

    // Drive the real genesis->base connection + hash compare.
    const result = await activation.background.runToBase();

    if (this.onBackgroundProgress) {
      this.onBackgroundProgress(activation.background.currentHeight(), auData.height);
    }

    // Apply the verdict to the (active) snapshot chainstate.
    const { validated, error } = finishSnapshotActivation(activation);

    let verdict: SnapshotValidationResult;
    if (validated) {
      verdict = SnapshotValidationResult.SUCCESS;
      // Retire the bg chainstate (Core ValidatedSnapshotCleanup).
      this.backgroundChainstate = null;
    } else if (result === BackgroundValidationResult.INVALID) {
      verdict = SnapshotValidationResult.HASH_MISMATCH;
      if (error) {
        console.error(`AssumeUTXO background validation FAILED: ${error.message}`);
      }
    } else {
      verdict = SnapshotValidationResult.SKIPPED;
    }

    this.backgroundVerdict = verdict;
    this.backgroundValidationRunning = false;

    // Close the bg store regardless of verdict (Core retires the bg chainstate
    // on completion; on failure the node aborts so the store is discarded).
    await activation.background.close();
    this.backgroundValidator = null;

    onComplete?.(verdict);
    return activation;
  }

  /**
   * Stop background validation.
   */
  stopBackgroundValidation(): void {
    this.backgroundValidationRunning = false;
  }

  /**
   * Get status of assumeUTXO validation.
   */
  getStatus(): {
    hasSnapshot: boolean;
    snapshotValidated: boolean;
    backgroundRunning: boolean;
    backgroundProgress: number | null;
    backgroundTarget: number | null;
  } {
    const hasSnapshot = this.activeChainstate.isSnapshot();
    // A from-snapshot chainstate is `validated` (getchainstates) only AFTER the
    // background pass matches: false while UNVALIDATED / running, true once the
    // bg hash compare succeeds (Core's m_assumeutxo == VALIDATED).
    const snapshotValidated = this.activeChainstate.status === ChainstateStatus.VALIDATED;

    let backgroundProgress: number | null = null;
    let backgroundTarget: number | null = null;

    if (this.backgroundValidator) {
      // Live progress from the real validator.
      backgroundProgress = this.backgroundValidator.currentHeight();
      const baseHash = this.activeChainstate.snapshotBaseBlockHash;
      if (baseHash) {
        const auData = getAssumeutxoData(this.params, baseHash);
        if (auData) backgroundTarget = auData.height;
      }
    } else if (this.backgroundChainstate && this.backgroundChainstate.targetBlockHash) {
      backgroundProgress = this.backgroundChainstate.tipHeight;
      const auData = getAssumeutxoData(this.params, this.backgroundChainstate.targetBlockHash);
      if (auData) backgroundTarget = auData.height;
    }

    return {
      hasSnapshot,
      snapshotValidated,
      backgroundRunning: this.backgroundValidationRunning,
      backgroundProgress,
      backgroundTarget,
    };
  }

  /** The active background validator, if a real pass is wired up. */
  backgroundValidatorRef(): BackgroundValidator | null {
    return this.backgroundValidator;
  }

  /** Last terminal verdict of the background pass (null if never run). */
  backgroundValidationVerdict(): SnapshotValidationResult | null {
    return this.backgroundVerdict;
  }
}

/**
 * Get assumeUTXO data for a block hash from chain parameters.
 */
export function getAssumeutxoData(
  params: ConsensusParams,
  blockHash: Buffer
): AssumeutxoData | null {
  const assumeutxo = (params as any).assumeutxo as Map<string, AssumeutxoData> | undefined;
  if (!assumeutxo) return null;

  const key = blockHash.toString("hex");
  return assumeutxo.get(key) ?? null;
}

/** Regtest network magic (REGTEST.networkMagic in consensus/params.ts). */
const REGTEST_NETWORK_MAGIC = 0xdab5bffa;

/**
 * Register a regtest AssumeUTXO whitelist entry at runtime.
 *
 * Core's regtest chainparams DOES carry `m_assumeutxo_data` entries (heights
 * 110 / 200 / 299 in `bitcoin-core/src/kernel/chainparams.cpp`, explicitly
 * "for use by test/functional/feature_assumeutxo.py" and the snapshot fuzz
 * target). Those Core values are pinned to Core's deterministic regtest mining
 * chain; hotbuns's snapshot tests build their own short regtest chains, so the
 * regtest table is REGISTERABLE at runtime — exactly mirroring how Core's
 * regtest is a mockable chain whose assumeutxo data is purpose-built for the
 * snapshot tests rather than a permanent network commitment (camlcoin 3140ab9
 * `register_regtest_assumeutxo`, lunarblock a39dd42).
 *
 * REGTEST ONLY: refuses any non-regtest params so a mainnet/testnet4 whitelist
 * can never be mutated at runtime — those remain the hardcoded, immutable Core
 * values. Idempotent on the base block hash (re-registering replaces the prior
 * entry). The entry is keyed by `au.blockHash.toString("hex")`, the same key
 * {@link getAssumeutxoData} reads.
 */
export function registerRegtestAssumeutxo(
  params: ConsensusParams,
  au: AssumeutxoData,
): void {
  if (params.networkMagic !== REGTEST_NETWORK_MAGIC) {
    throw new Error(
      "registerRegtestAssumeutxo: refusing to mutate a non-regtest assumeutxo " +
        "whitelist (mainnet/testnet4 entries are immutable Core values)",
    );
  }
  let assumeutxo = (params as any).assumeutxo as Map<string, AssumeutxoData> | undefined;
  if (!assumeutxo) {
    assumeutxo = new Map<string, AssumeutxoData>();
    (params as any).assumeutxo = assumeutxo;
  }
  assumeutxo.set(au.blockHash.toString("hex"), au);
}

/**
 * Empty the regtest AssumeUTXO whitelist (test teardown hygiene so
 * registrations never leak across test cases). REGTEST ONLY.
 */
export function clearRegtestAssumeutxo(params: ConsensusParams): void {
  if (params.networkMagic !== REGTEST_NETWORK_MAGIC) {
    throw new Error(
      "clearRegtestAssumeutxo: refusing to clear a non-regtest assumeutxo whitelist",
    );
  }
  const assumeutxo = (params as any).assumeutxo as Map<string, AssumeutxoData> | undefined;
  if (assumeutxo) assumeutxo.clear();
}

/**
 * One entry of a campaign-assumeutxo fixture file (DISPLAY-order hex, as
 * printed by Bitcoin Core / `dumptxoutset`). See
 * `receipts/CAMPAIGN-SNAPSHOT-TABLE-SPEC.md` for the shared cross-impl
 * schema. `base_mtp` is accepted and ignored (MTP overlay is a follow-on);
 * `base_header` / `chainwork` / `base_tail_headers` are stored on
 * {@link AssumeutxoData} so snapshot-boot can pin the header-sync
 * pointer on the loaded base and seed the pre-base retarget band.
 */
interface CampaignAssumeutxoEntry {
  height: number;
  blockhash: string;
  hash_serialized: string;
  m_chain_tx_count: number;
  base_mtp?: number;
  base_header?: string;
  chainwork?: string;
  base_tail_headers?: string[];
}

const HASH_HEX_RE = /^[0-9a-fA-F]{64}$/;
const HEADER_HEX_RE = /^[0-9a-fA-F]{160}$/;

/**
 * Parse and validate a campaign entry's `base_tail_headers` hex list.
 *
 * Each string must be 160 hex chars (80 bytes). Headers are in ascending
 * height order, must chain (`prevBlock` of i equals hash of i-1), and the
 * last header's hash must equal `expectedBaseHash` (internal byte order).
 * An empty list is a no-op. The band must not start below genesis.
 *
 * Reference: rustoshi `campaign_assumeutxo::parse_base_tail_headers`.
 */
export function parseBaseTailHeaders(
  hexes: string[],
  expectedBaseHash: Buffer,
  baseHeight: number,
  entryIndex: number,
): Buffer[] {
  if (hexes.length === 0) return [];
  if (hexes.length - 1 > baseHeight) {
    throw new Error(
      `loadCampaignAssumeutxo: entry ${entryIndex} (height ${baseHeight}) ` +
        `base_tail_headers has ${hexes.length} entries but the base height ` +
        `is only ${baseHeight} (the band would start below genesis)`,
    );
  }

  const headers: Buffer[] = [];
  let prevHash: Buffer | null = null;
  for (let i = 0; i < hexes.length; i++) {
    const hex = hexes[i];
    if (typeof hex !== "string" || !HEADER_HEX_RE.test(hex)) {
      throw new Error(
        `loadCampaignAssumeutxo: entry ${entryIndex} base_tail_headers[${i}] ` +
          `is not 160 hex chars / 80 bytes`,
      );
    }
    const buf = Buffer.from(hex, "hex");
    const prevBlock = buf.subarray(4, 36);
    if (prevHash !== null && !prevBlock.equals(prevHash)) {
      throw new Error(
        `loadCampaignAssumeutxo: entry ${entryIndex}: base_tail_headers does ` +
          `not chain — header ${i}'s prev-hash does not link to [${i - 1}]`,
      );
    }
    prevHash = hash256(buf);
    headers.push(buf);
  }

  if (prevHash !== null && !prevHash.equals(expectedBaseHash)) {
    throw new Error(
      `loadCampaignAssumeutxo: entry ${entryIndex}: base_tail_headers' last ` +
        `header hashes to ${Buffer.from(prevHash).reverse().toString("hex")}, ` +
        `not the entry blockhash ${Buffer.from(expectedBaseHash).reverse().toString("hex")}`,
    );
  }
  return headers;
}

/**
 * Persist the pre-base tail band into BLOCK_INDEX so loadFromDB can
 * reconstruct it. Skips the last entry (the snapshot base), which the
 * caller already wrote with HAVE_DATA.
 */
export async function persistAssumeutxoTailHeaders(
  db: ChainDB,
  au: AssumeutxoData,
): Promise<number> {
  const tails = au.baseTailHeaders;
  if (!tails || tails.length <= 1) return 0;
  const n = tails.length;
  const startHeight = au.height - (n - 1);
  let written = 0;
  for (let i = 0; i < n - 1; i++) {
    const buf = tails[i];
    const hash = hash256(buf);
    await db.putBlockIndex(
      hash,
      {
        height: startHeight + i,
        header: buf,
        nTx: 0,
        status: BlockStatus.HEADER_VALID,
        dataPos: 0,
      },
      { writeHeightIndex: false },
    );
    written++;
  }
  return written;
}

/**
 * Load `HASHHOG_CAMPAIGN_ASSUMEUTXO=<abs-path.json>` (read ONCE, here) and
 * append its entries to the RUNNING network's assumeutxo allowlist.
 *
 * Design: `receipts/CAMPAIGN-SNAPSHOT-TABLE-SPEC.md`. Unset (the common
 * case, including every production launch today) does exactly one
 * `process.env` read and returns — bit-identical to before this function
 * existed. When set, the campaign entries are APPEND-ONLY: any collision
 * with an existing entry (same internal-order block hash OR same height,
 * built-in or previously-loaded-campaign) is refused with a thrown Error,
 * which aborts startup (`main().catch` in index.ts logs "Fatal error" and
 * exits 1) — campaign data may never override a production hash. The one
 * exception is an entry whose commitment (height, blockhash,
 * hash_serialized, m_chain_tx_count) is IDENTICAL to the existing row: that
 * is a confirmation, accepted with the commitment untouched, and its
 * verified base_header / chainwork / base_tail_headers fill only gaps in the
 * row (any contradiction still refuses). Callable
 * against ANY network's params (mainnet included: the M2 campaign boots
 * "mainnet params" by design), unlike {@link registerRegtestAssumeutxo},
 * which stays regtest-only and untouched by this function.
 *
 * Fixture hex is DISPLAY order (Core convention); converted to hotbuns's
 * INTERNAL (byte-reversed) convention on load, mirroring every hardcoded
 * entry in consensus/params.ts.
 */
export async function loadCampaignAssumeutxo(params: ConsensusParams): Promise<void> {
  const fixturePath = process.env.HASHHOG_CAMPAIGN_ASSUMEUTXO;
  if (!fixturePath) return;

  let raw: string;
  try {
    raw = await fsp.readFile(fixturePath, "utf8");
  } catch (err) {
    throw new Error(
      `loadCampaignAssumeutxo: failed to read HASHHOG_CAMPAIGN_ASSUMEUTXO=${fixturePath}: ${
        (err as Error).message
      }`,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `loadCampaignAssumeutxo: invalid JSON in ${fixturePath}: ${(err as Error).message}`,
    );
  }
  if (!Array.isArray(parsed)) {
    throw new Error(
      `loadCampaignAssumeutxo: ${fixturePath} must contain a top-level JSON array`,
    );
  }

  let assumeutxo = (params as any).assumeutxo as Map<string, AssumeutxoData> | undefined;
  if (!assumeutxo) {
    assumeutxo = new Map<string, AssumeutxoData>();
    (params as any).assumeutxo = assumeutxo;
  }

  const loadedHeights: number[] = [];
  const confirmedHeights: number[] = [];
  const fileSeen: { height: number; key: string }[] = [];
  for (const [i, entry] of (parsed as CampaignAssumeutxoEntry[]).entries()) {
    if (typeof entry !== "object" || entry === null) {
      throw new Error(`loadCampaignAssumeutxo: entry ${i} in ${fixturePath} is not an object`);
    }
    if (typeof entry.height !== "number" || !Number.isInteger(entry.height) || entry.height <= 0) {
      throw new Error(
        `loadCampaignAssumeutxo: entry ${i} has invalid height ${JSON.stringify(entry.height)}`,
      );
    }
    if (typeof entry.blockhash !== "string" || !HASH_HEX_RE.test(entry.blockhash)) {
      throw new Error(
        `loadCampaignAssumeutxo: entry ${i} (height ${entry.height}) has invalid blockhash`,
      );
    }
    if (typeof entry.hash_serialized !== "string" || !HASH_HEX_RE.test(entry.hash_serialized)) {
      throw new Error(
        `loadCampaignAssumeutxo: entry ${i} (height ${entry.height}) has invalid hash_serialized`,
      );
    }
    if (
      (typeof entry.m_chain_tx_count !== "number" && typeof entry.m_chain_tx_count !== "string") ||
      BigInt(entry.m_chain_tx_count) <= 0n
    ) {
      throw new Error(
        `loadCampaignAssumeutxo: entry ${i} (height ${entry.height}) has invalid m_chain_tx_count`,
      );
    }
    if (entry.base_header !== undefined && !/^[0-9a-fA-F]+$/.test(entry.base_header)) {
      throw new Error(
        `loadCampaignAssumeutxo: entry ${i} (height ${entry.height}) has non-hex base_header`,
      );
    }
    if (entry.chainwork !== undefined && !HASH_HEX_RE.test(entry.chainwork)) {
      throw new Error(
        `loadCampaignAssumeutxo: entry ${i} (height ${entry.height}) has invalid chainwork`,
      );
    }
    if (entry.base_tail_headers !== undefined && !Array.isArray(entry.base_tail_headers)) {
      throw new Error(
        `loadCampaignAssumeutxo: entry ${i} (height ${entry.height}) base_tail_headers is not an array`,
      );
    }

    const blockHash = Buffer.from(entry.blockhash, "hex").reverse();
    const hashSerialized = Buffer.from(entry.hash_serialized, "hex").reverse();
    const key = blockHash.toString("hex");
    let baseHeader: Buffer | undefined;
    if (entry.base_header) {
      const hdr = Buffer.from(entry.base_header, "hex");
      if (hdr.length !== 80) {
        throw new Error(
          `loadCampaignAssumeutxo: entry ${i} (height ${entry.height}) base_header is ${hdr.length} bytes, want 80`,
        );
      }
      baseHeader = hdr;
    }
    const chainWork = entry.chainwork ? BigInt("0x" + entry.chainwork) : undefined;
    const baseTailHeaders = entry.base_tail_headers
      ? parseBaseTailHeaders(entry.base_tail_headers, blockHash, entry.height, i)
      : [];
    if (baseHeader && baseTailHeaders.length > 0) {
      const last = baseTailHeaders[baseTailHeaders.length - 1];
      if (!last.equals(baseHeader)) {
        throw new Error(
          `loadCampaignAssumeutxo: entry ${i} (height ${entry.height}) base_header ` +
            `does not match the last base_tail_headers entry`,
        );
      }
    }
    if (!baseHeader && baseTailHeaders.length > 0) {
      baseHeader = baseTailHeaders[baseTailHeaders.length - 1];
    }

    // Refuse a duplicate inside the campaign file itself (by height OR
    // blockhash), before any comparison with the existing table — otherwise
    // a repeated confirming entry would be "confirmed" twice.
    for (const prev of fileSeen) {
      if (prev.height === entry.height || prev.key === key) {
        throw new Error(
          `loadCampaignAssumeutxo: entry ${i} (height ${entry.height}) duplicates an ` +
            `earlier entry in the same campaign file — refusing`,
        );
      }
    }
    fileSeen.push({ height: entry.height, key });

    // Collision with an existing (built-in) entry: campaign data may never
    // override a production hash. Checked by blockhash (any height) and by
    // height (any blockhash).
    //
    // The ONE non-refusal: an entry whose whole commitment — height,
    // blockhash, hash_serialized AND m_chain_tx_count — is IDENTICAL to the
    // existing row is not an override but a second source agreeing with the
    // first (Core keys an m_assumeutxo_data row by height+blockhash and checks
    // the snapshot against its hash_serialized; a byte-identical row adds no
    // trust). The R4 rung at 910,000 was minted by dumping a Core clone there
    // and came out equal to Core's own hardcoded anchor (kernel/chainparams.cpp,
    // mirrored in consensus/params.ts); refusing it BLOCKED slice 910000-920000.
    const nChainTx = BigInt(entry.m_chain_tx_count);
    let confirms: AssumeutxoData | undefined;
    for (const [existingKey, existing] of assumeutxo) {
      if (existingKey !== key && existing.height !== entry.height) continue;
      const identical =
        existingKey === key &&
        existing.height === entry.height &&
        existing.hashSerialized.equals(hashSerialized) &&
        existing.nChainTx === nChainTx;
      if (!identical) {
        throw new Error(
          `loadCampaignAssumeutxo: entry ${i} (height ${entry.height}, blockhash ` +
            `${entry.blockhash}) collides with an existing assumeutxo entry at height ` +
            `${existing.height} (blockhash/hash_serialized/m_chain_tx_count differ) — ` +
            `refusing to override a production/loaded hash`,
        );
      }
      confirms = existing;
    }

    if (confirms) {
      // Keep the existing commitment; fill ONLY gaps the boot path needs
      // (cli.ts snapshot stitch: baseHeader, chainWork, baseTailHeaders — the
      // built-in rows carry none, and a missing baseHeader is stitched as an
      // all-zero header). Any value the row already pins must agree.
      if (baseHeader && !hash256(baseHeader).equals(blockHash)) {
        throw new Error(
          `loadCampaignAssumeutxo: entry ${i} (height ${entry.height}) matches the existing ` +
            `commitment but its base_header hashes to ` +
            `${Buffer.from(hash256(baseHeader)).reverse().toString("hex")}, not ${entry.blockhash}`,
        );
      }
      const contradiction = (field: string) =>
        new Error(
          `loadCampaignAssumeutxo: entry ${i} (height ${entry.height}) matches the existing ` +
            `commitment but its ${field} contradicts the existing row — refusing`,
        );
      if (baseHeader && confirms.baseHeader && !confirms.baseHeader.equals(baseHeader)) {
        throw contradiction("base_header");
      }
      if (chainWork !== undefined && confirms.chainWork !== undefined && confirms.chainWork !== chainWork) {
        throw contradiction("chainwork");
      }
      if (baseTailHeaders.length > 0 && confirms.baseTailHeaders && confirms.baseTailHeaders.length > 0) {
        const a = confirms.baseTailHeaders;
        if (a.length !== baseTailHeaders.length || a.some((h, j) => !h.equals(baseTailHeaders[j]))) {
          throw contradiction("base_tail_headers");
        }
      }
      const filled: string[] = [];
      const merged: AssumeutxoData = { ...confirms };
      if (baseHeader && !confirms.baseHeader) { merged.baseHeader = baseHeader; filled.push("baseHeader"); }
      if (chainWork !== undefined && confirms.chainWork === undefined) { merged.chainWork = chainWork; filled.push("chainWork"); }
      if (baseTailHeaders.length > 0 && !(confirms.baseTailHeaders && confirms.baseTailHeaders.length > 0)) {
        merged.baseTailHeaders = baseTailHeaders;
        filled.push("baseTailHeaders");
      }
      // Replace the map value with a merged COPY: the built-in row object
      // (consensus/params.ts) is never mutated.
      assumeutxo.set(key, merged);
      console.log(
        `[CAMPAIGN-ASSUMEUTXO] entry ${i} height ${entry.height} is IDENTICAL to the existing ` +
          `assumeutxo commitment (blockhash, hash_serialized, m_chain_tx_count) — accepted as a ` +
          `confirmation; commitment kept, filled: [${filled.join(",")}]`,
      );
      confirmedHeights.push(entry.height);
      loadedHeights.push(entry.height);
      continue;
    }

    assumeutxo.set(key, {
      height: entry.height,
      hashSerialized,
      nChainTx,
      blockHash,
      baseHeader,
      chainWork,
      baseTailHeaders: baseTailHeaders.length > 0 ? baseTailHeaders : undefined,
    });
    loadedHeights.push(entry.height);
  }

  console.log(
    `[CAMPAIGN-ASSUMEUTXO] loaded ${loadedHeights.length} entries from ${fixturePath} ` +
      `heights=[${loadedHeights.join(",")}] (confirming existing: [${confirmedHeights.join(",")}])`,
  );
}

/**
 * Get assumeUTXO data for a height from chain parameters.
 */
export function getAssumeutxoDataByHeight(
  params: ConsensusParams,
  height: number
): AssumeutxoData | null {
  const assumeutxo = (params as any).assumeutxo as Map<string, AssumeutxoData> | undefined;
  if (!assumeutxo) return null;

  for (const data of assumeutxo.values()) {
    if (data.height === height) {
      return data;
    }
  }

  return null;
}

/**
 * Get all assumeUTXO snapshot heights from chain parameters, sorted ascending.
 *
 * Mirrors `ChainParams::GetAvailableSnapshotHeights()` from
 * `bitcoin-core/src/kernel/chainparams.cpp` — returns the heights at which
 * a hardcoded assumeutxo entry exists, used by `dumptxoutset rollback`
 * (no explicit height) to pick the latest snapshot height that
 * `loadtxoutset` could currently consume.
 */
export function getAvailableSnapshotHeights(params: ConsensusParams): number[] {
  const assumeutxo = (params as any).assumeutxo as Map<string, AssumeutxoData> | undefined;
  if (!assumeutxo) return [];

  const heights: number[] = [];
  for (const data of assumeutxo.values()) {
    heights.push(data.height);
  }
  heights.sort((a, b) => a - b);
  return heights;
}

/**
 * Get the latest assumeUTXO snapshot height ≤ the given current tip height.
 *
 * Used by `dumptxoutset` with `type="rollback"` and no explicit height —
 * matches Core's `dumptxoutset` behavior in `rpc/blockchain.cpp` (snapshot
 * type "rollback" picks `max(GetAvailableSnapshotHeights())`, with the
 * implicit constraint that the chosen height is reachable from the current
 * tip).
 */
export function getLatestSnapshotHeightForRollback(
  params: ConsensusParams,
  currentTipHeight: number
): number | null {
  const heights = getAvailableSnapshotHeights(params);
  let chosen: number | null = null;
  for (const h of heights) {
    if (h <= currentTipHeight) {
      chosen = h;
    }
  }
  return chosen;
}

// ─────────────────────────────────────────────────────────────────────────────
// AssumeUTXO dual-chainstate (REAL background 2nd chainstate)
//
// Core reference: bitcoin-core/src/validation.cpp.
//   * ActivateSnapshot (5588) loads the snapshot coins into a NEW chainstate
//     which becomes the active/tip-serving chainstate (m_assumeutxo =
//     UNVALIDATED).
//   * AddChainstate (6170) DEMOTES the original genesis-validated chainstate to
//     a BACKGROUND chainstate by setting its m_target_blockhash to the snapshot
//     base. The background chainstate keeps its OWN coins DB
//     (`prev_chainstate.m_coins_views`) and re-connects blocks genesis -> base
//     independently of the loaded snapshot coins.
//   * MaybeCompleteSnapshotValidation (5967) runs once the background chainstate
//     reaches the base: it computes the HASH_SERIALIZED of the BACKGROUND
//     chainstate's OWN coins (ComputeUTXOStats / kernel/coinstats.cpp) and
//     compares it to au_data.hash_serialized. MATCH -> the snapshot chainstate's
//     m_assumeutxo flips to VALIDATED and the background chainstate is retired
//     (ValidatedSnapshotCleanup, 6280). MISMATCH -> snapshot marked INVALID and
//     AbortNode (the handle-invalid-snapshot path) — NEVER silently accepted.
//
// The load-time HASH_SERIALIZED gate (loadSnapshot, the `computedHash !==
// auData.hashSerialized` check above) already authenticates the snapshot bytes.
// This background pass is the trustless re-verification by INDEPENDENT
// re-computation: it never trusts the loaded coins, it rebuilds the UTXO set
// from genesis in a SEPARATE coins store and checks that an honest replay
// arrives at the same committed hash.
//
// Replaces the old `ChainstateManager.startBackgroundValidation` counter loop
// (which had no callers, walked heights with no real block connection, and
// operated over the SAME `this.db` as the active store). The machinery below is
// a genuinely separate background chainstate with its OWN ChainDB.
//
// Cross-impl references for the same machinery: blockbrew bfd429a
// (BackgroundValidator / ActivateSnapshotWithBackground,
// internal/consensus/assumeutxo.go), lunarblock a39dd42
// (BackgroundValidator over new_memory_storage, src/utxo.lua), and camlcoin
// 2675b31 (make_background_chainstate / run_background_to_completion,
// lib/assume_utxo.ml).
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Terminal verdict of the background validation pass.
 */
export enum BackgroundValidationResult {
  /** The background pass has not yet reached the base height. */
  PENDING = "pending",
  /** Background-recomputed HASH_SERIALIZED MATCHED the assumeutxo commitment. */
  VALIDATED = "validated",
  /** Mismatch, or a block failed to connect — snapshot is INVALID / abort. */
  INVALID = "invalid",
}

/**
 * BackgroundValidator owns the SECOND (background) chainstate for AssumeUTXO
 * validation: a genesis-rooted chainstate with its OWN separate coins store.
 *
 * The store is a distinct {@link ChainDB} (a distinct LevelDB instance at a
 * distinct on-disk path / keyspace) wrapped in its own {@link UTXOManager} — it
 * is NOT the active snapshot chainstate's `db`, and a write to the active store
 * is INVISIBLE here (proven by the dual-chainstate aliasing falsification test).
 *
 * It re-connects every block genesis -> base into that store via REAL block
 * connection (`connectNext`: spend every non-coinbase input out of the bg store,
 * add every new output into the bg store — NOT a height counter), then
 * recomputes the HASH_SERIALIZED of its OWN coins ({@link computeUTXOSetHash}
 * over the bg ChainDB — the SAME kernel the load-time gate uses) and compares it
 * to the assumeutxo commitment.
 *
 * This is Core's background (validated, genesis-rooted) chainstate from
 * AddChainstate: it keeps its own m_coins_views and replays forward to
 * m_target_blockhash (the snapshot base).
 */
export class BackgroundValidator {
  /**
   * The background chainstate's OWN coins store — a genuinely separate
   * {@link ChainDB} from the active (snapshot) chainstate's `db`. Owned by this
   * validator; closed by {@link close}.
   */
  private readonly bgDB: ChainDB;

  /** Layered UTXO view over {@link bgDB} (spend/add/flush). */
  private readonly bgUTXO: UTXOManager;

  /** Snapshot base height (Core m_target_blockhash height). */
  private readonly targetHeight: number;

  /**
   * The assumeutxo HASH_SERIALIZED commitment (au_data.hash_serialized) the
   * recomputed bg hash is compared against.
   */
  private readonly targetHash: Buffer;

  /**
   * Reads canonical blocks for heights 1..base from the node's block store. The
   * bg chainstate only owns its coins, not block bodies (Core shares
   * BlockManager across chainstates), so blocks come from the shared store.
   */
  private readonly getBlock: (height: number) => Promise<Block | null>;

  private currentHeightVal = 0; // genesis-seeded: empty coins at height 0
  private resultVal: BackgroundValidationResult = BackgroundValidationResult.PENDING;
  private errVal: Error | null = null;
  private closed = false;

  /**
   * @param bgDB         the SEPARATE background coins store (a distinct ChainDB;
   *                     MUST NOT be the active snapshot store's db)
   * @param targetHeight snapshot base height to validate up to
   * @param targetHash   assumeutxo HASH_SERIALIZED commitment at the base
   * @param getBlock     fn(height) -> block for heights 1..targetHeight
   * @param maxCacheBytes optional cache budget for the bg UTXO view
   */
  constructor(
    bgDB: ChainDB,
    targetHeight: number,
    targetHash: Buffer,
    getBlock: (height: number) => Promise<Block | null>,
    maxCacheBytes?: number,
  ) {
    this.bgDB = bgDB;
    this.bgUTXO = new UTXOManager(bgDB, maxCacheBytes);
    this.targetHeight = targetHeight;
    this.targetHash = targetHash;
    this.getBlock = getBlock;
  }

  /** Background chainstate's current tip height. */
  currentHeight(): number {
    return this.currentHeightVal;
  }

  /** Terminal verdict (PENDING until {@link runToBase} completes). */
  result(): BackgroundValidationResult {
    return this.resultVal;
  }

  /** The connection / mismatch error, if any. */
  error(): Error | null {
    return this.errVal;
  }

  /**
   * The background chainstate's OWN coins ChainDB. Exposed so tests can prove
   * the store is genuinely separate from the active one (an active-store write
   * is NOT visible here).
   */
  backgroundDB(): ChainDB {
    return this.bgDB;
  }

  /** The layered UTXO view over the background store. */
  backgroundUTXO(): UTXOManager {
    return this.bgUTXO;
  }

  /**
   * Connect exactly one block (currentHeight+1) into the background
   * chainstate's OWN coins via REAL block connection. This is NOT a counter
   * bump: it spends every non-coinbase input out of the bg store and adds every
   * (spendable) new output into the bg store, mutating the independent coins
   * set.
   *
   * Mirrors the coins-layer half of Core's Chainstate::ConnectBlock
   * (validation.cpp): for each tx, `view.SpendCoin(prevout)` for every input
   * (coinbase excepted) then `AddCoins(tx, height)` for the outputs. An aliasing
   * bug (reading the active store) or a missing parent coin surfaces here as a
   * spend of a coin absent from THIS store.
   */
  private async connectNext(): Promise<void> {
    const next = this.currentHeightVal + 1;
    const block = await this.getBlock(next);
    if (!block) {
      // Gate 6: data we do not have is not evidence against the snapshot.
      throw new SystemFaultError(`background validation: missing block at height ${next}`);
    }

    const cache = this.bgUTXO.getCoinsViewCache();

    for (const tx of block.transactions) {
      const coinbase = isCoinbase(tx);

      // Spend inputs (coinbase has no real prevouts).
      if (!coinbase) {
        for (const input of tx.inputs) {
          const spent = await cache.spendCoin(input.prevOut);
          if (!spent) {
            throw new Error(
              `background validation: block ${next} spends a coin absent from the ` +
                `background store (${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}); ` +
                `connection is not real or the store is aliased`,
            );
          }
        }
      }

      // Add this tx's outputs (CoinsViewCache.addCoin skips unspendable
      // scripts, matching Core's AddCoins).
      const txid = getTxId(tx);
      for (let vout = 0; vout < tx.outputs.length; vout++) {
        const out = tx.outputs[vout];
        const coin: Coin = {
          txOut: { value: out.value, scriptPubKey: out.scriptPubKey },
          height: next,
          isCoinbase: coinbase,
        };
        // possibleOverwrite=coinbase mirrors Core's `AddCoins(tx, ..., overwrite)`
        // where overwrite is set for BIP-30 duplicate-coinbase handling.
        cache.addCoin({ txid, vout }, coin, coinbase);
      }
    }

    this.currentHeightVal = next;
  }

  /**
   * Recompute the background chainstate's HASH_SERIALIZED at the base and apply
   * the verdict (Core MaybeCompleteSnapshotValidation).
   *
   * Flushes the bg coins cache to the bg ChainDB, then runs
   * {@link computeUTXOSetHash} over THAT db — the same HASH_SERIALIZED kernel
   * the load-time gate uses (validation.cpp ComputeUTXOStats over the chainstate
   * cursor). Correct even if the cache has spilled to disk.
   */
  private async finalizeAtBase(): Promise<void> {
    let computed: Buffer;
    try {
      await this.bgUTXO.flush();
      const res = await computeUTXOSetHash(this.bgDB);
      computed = res.hash;
    } catch (e) {
      this.errVal = e instanceof Error ? e : new Error(String(e));
      // Gate 6: a flush / read fault while hashing says nothing about the
      // snapshot — stay PENDING (retry after restart), never INVALID.
      if (!isSystemFault(e)) this.resultVal = BackgroundValidationResult.INVALID;
      return;
    }

    if (computed.equals(this.targetHash)) {
      // MATCH: Core flips the snapshot chainstate to VALIDATED and retires bg.
      this.resultVal = BackgroundValidationResult.VALIDATED;
      return;
    }

    // MISMATCH: Core marks the snapshot INVALID and AbortNodes. Surface a hard
    // error; never silently accept. ("mismatch" kept in the message so external
    // tooling scraping it keeps working — cross-impl convention.)
    this.errVal = new Error(
      `background validation hash mismatch: background-recomputed HASH_SERIALIZED ` +
        `${computed.toString("hex")} != assumeutxo ${this.targetHash.toString("hex")}`,
    );
    this.resultVal = BackgroundValidationResult.INVALID;
  }

  /**
   * Synchronously drive the background validation to its terminal state:
   * connect every block genesis+1..base into the bg coins store, then recompute
   * the HASH_SERIALIZED and compare to the assumeutxo commitment. Returns the
   * terminal result. A live node could instead tick {@link connectNext} from a
   * maintenance loop and call finalize on reaching the base; this in-process
   * driver mirrors Core's validation-queue work synchronously.
   */
  async runToBase(): Promise<BackgroundValidationResult> {
    if (this.resultVal !== BackgroundValidationResult.PENDING) {
      return this.resultVal;
    }
    try {
      while (this.currentHeightVal < this.targetHeight) {
        await this.connectNext();
      }
    } catch (e) {
      this.errVal = e instanceof Error ? e : new Error(String(e));
      // Gate 6: an I/O fault or a block we do not have is not a verdict on the
      // snapshot (Core only invalidates on a hash mismatch / invalid block).
      if (!isSystemFault(e)) this.resultVal = BackgroundValidationResult.INVALID;
      return this.resultVal;
    }
    await this.finalizeAtBase();
    return this.resultVal;
  }

  /**
   * Close the background chainstate's OWN ChainDB. Called after the verdict is
   * applied (Core's ValidatedSnapshotCleanup retires the bg chainstate). Safe to
   * call more than once.
   */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    await this.bgDB.close().catch(() => { /* best-effort */ });
  }
}

/**
 * Pairs the active (snapshot) chainstate with the background validator that
 * re-derives its UTXO hash. Mirrors Core's triple through ActivateSnapshot /
 * AddChainstate: the UNVALIDATED snapshot chainstate, and the VALIDATED
 * background chainstate targeting the snapshot base.
 */
export interface SnapshotActivation {
  /**
   * The ACTIVE chainstate (snapshot-loaded). Starts UNVALIDATED (Core
   * Assumeutxo::UNVALIDATED); the background pass flips its `status` to
   * VALIDATED (match) or INVALID (mismatch) via {@link finishSnapshotActivation}.
   */
  snapshot: Chainstate;
  /** The genesis-rooted validator with its OWN separate coins store. */
  background: BackgroundValidator;
}

/**
 * Wire up a real dual-chainstate validation for an already-loaded snapshot
 * chainstate (Core ActivateSnapshot + AddChainstate).
 *
 * Performs NO block connection itself — exactly like Core's ActivateSnapshot,
 * which returns after demoting the prior chainstate and lets the validation
 * queue do the background work. Drive it with `background.runToBase()` and then
 * call {@link finishSnapshotActivation}.
 *
 * @param snapshotCS the ACTIVE chainstate produced by loading the snapshot (its
 *                   coins live in its OWN `db`). Forced to UNVALIDATED here.
 * @param bgDB       the BACKGROUND chainstate's OWN coins store — MUST be a
 *                   genuinely separate {@link ChainDB} from the snapshot
 *                   chainstate's `db`. Refuses to proceed if it is the same
 *                   object (aliasing guard, mirroring blockbrew's
 *                   "background coins store must be separate" check).
 * @param au         the assumeutxo entry for the base (its hashSerialized is the
 *                   commitment the background pass re-derives and checks).
 * @param getBlock   fn(height) -> block for genesis+1..base (shared block store).
 * @param maxCacheBytes optional cache budget for the bg UTXO view.
 */
export function activateSnapshotWithBackground(
  snapshotCS: Chainstate,
  bgDB: ChainDB,
  au: AssumeutxoData,
  getBlock: (height: number) => Promise<Block | null>,
  maxCacheBytes?: number,
): SnapshotActivation {
  if (!snapshotCS) {
    throw new Error("activateSnapshotWithBackground: nil snapshot chainstate");
  }
  if (!au) {
    throw new Error("activateSnapshotWithBackground: nil assumeutxo data");
  }
  if (!bgDB) {
    throw new Error("activateSnapshotWithBackground: nil background coins store");
  }
  // Aliasing guard: the bg coins store MUST be a different object from the
  // active store (Core's background chainstate keeps its OWN m_coins_views).
  if (bgDB === snapshotCS.db) {
    throw new Error(
      "activateSnapshotWithBackground: background coins store must be separate from " +
        "the active (snapshot) chainstate store",
    );
  }

  // The snapshot chainstate is the active, not-yet-validated one
  // (Core Assumeutxo::UNVALIDATED).
  snapshotCS.status = ChainstateStatus.UNVALIDATED;

  const background = new BackgroundValidator(bgDB, au.height, au.hashSerialized, getBlock, maxCacheBytes);
  return { snapshot: snapshotCS, background };
}

/**
 * Apply the background verdict to the snapshot chainstate (Core's flip of
 * unvalidated_cs.m_assumeutxo).
 *
 *   - VALIDATED match -> snapshot.status = VALIDATED, returns { validated: true }.
 *   - INVALID mismatch -> snapshot.status = INVALID, returns
 *     { validated: false, error } — the snapshot is NEVER silently accepted on a
 *     mismatch; the caller should treat the error as fatal (Core AbortNode).
 *   - still PENDING -> leaves the snapshot unchanged, returns
 *     { validated: false }.
 */
export function finishSnapshotActivation(
  activation: SnapshotActivation,
): { validated: boolean; error?: Error } {
  const bg = activation.background;
  switch (bg.result()) {
    case BackgroundValidationResult.VALIDATED:
      activation.snapshot.status = ChainstateStatus.VALIDATED;
      return { validated: true };
    case BackgroundValidationResult.INVALID:
      activation.snapshot.status = ChainstateStatus.INVALID;
      return {
        validated: false,
        error: bg.error() ?? new Error("background validation failed"),
      };
    default:
      // Still pending: not terminal. Do not flip the snapshot's status.
      return { validated: false };
  }
}
