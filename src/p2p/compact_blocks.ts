/**
 * BIP152 Compact Block Relay implementation.
 *
 * Compact blocks allow efficient block propagation by using short transaction IDs
 * computed via SipHash. Receiving nodes can reconstruct the full block using
 * transactions from their mempool, only requesting missing transactions.
 *
 * Key features:
 * - Short ID: 6-byte SipHash of wtxid, truncated
 * - High-bandwidth mode: send cmpctblock immediately without inv->getdata
 * - Low-bandwidth mode: send inv first, wait for getdata before cmpctblock
 * - Version 1: pre-segwit serialization
 * - Version 2: witness serialization (post-segwit)
 *
 * Reference: BIP 152
 */

import type { Block, BlockHeader } from "../validation/block.js";
import type { Transaction } from "../validation/tx.js";
import type { Mempool, MempoolEntry } from "../mempool/mempool.js";
import { getTxId, getWTxId } from "../validation/tx.js";
import {
  serializeBlockHeader,
  MAX_BLOCK_WEIGHT,
  MIN_SERIALIZABLE_TRANSACTION_WEIGHT,
  checkWitnessMalleation,
} from "../validation/block.js";
import { sha256Hash } from "../crypto/primitives.js";
import type {
  CmpctBlockPayload,
  GetBlockTxnPayload,
  BlockTxnPayload,
  PrefilledTx,
} from "./messages.js";

// ============================================================================
// BIP152 Constants
// ============================================================================

/** Short transaction ID length in bytes */
export const SHORT_TXID_LENGTH = 6;

/** BIP152 version 1: pre-segwit (non-witness serialization) */
export const COMPACT_BLOCK_VERSION_1 = 1n;

/** BIP152 version 2: segwit (witness serialization) */
export const COMPACT_BLOCK_VERSION_2 = 2n;

/** Maximum high-bandwidth peers (send cmpctblock directly) */
export const MAX_HIGH_BANDWIDTH_PEERS = 3;

/** Maximum extra transactions to search for collision resolution */
export const MAX_EXTRA_TXN = 100;

/**
 * Maximum depth from the chain tip at which we process received cmpctblocks.
 * Core net_processing.cpp:2466 — refuses to create cmpctblocks for blocks
 * deeper than tip-5; receivers apply the same guard to avoid reconstructing
 * stale or orphan blocks.
 */
export const MAX_CMPCTBLOCK_DEPTH = 5;

/**
 * Maximum depth from the chain tip at which we serve getblocktxn requests.
 * Core net_processing.cpp — peers requesting transaction data for compact
 * block reconstruction are ignored when the block is deeper than tip-10.
 */
export const MAX_BLOCKTXN_DEPTH = 10;

/**
 * Maximum partially-downloaded blocks retained per peer while awaiting
 * blocktxn. Each PartiallyDownloadedBlock can be MBs (prefilled txs +
 * short-ID maps); before 2026-07 entries were only deleted on successful
 * completion, so unanswered getblocktxn requests accumulated forever
 * (BUG-hotbuns-memleak-2026-07-20 S2). Sized to Core's per-peer in-flight
 * block bound, MAX_BLOCKS_IN_TRANSIT_PER_PEER = 16 (net_processing.cpp).
 */
export const MAX_PENDING_BLOCKS_PER_PEER = 16;

/** Mask for extracting 6-byte short ID from SipHash result */
const SHORT_ID_MASK = 0xffffffffffffn;

// ============================================================================
// Compact Block State
// ============================================================================

/**
 * Tracks compact block relay negotiation state for a peer.
 */
export interface CompactBlockState {
  /** Whether we've received sendcmpct from this peer */
  peerSupportsCompact: boolean;

  /** Whether we've sent sendcmpct to this peer */
  weSentCompact: boolean;

  /** Peer's preferred compact block version (1 or 2) */
  peerVersion: bigint;

  /** Whether peer wants high-bandwidth mode (receive cmpctblock immediately) */
  peerWantsHighBandwidth: boolean;

  /** Whether we want high-bandwidth mode from this peer */
  weWantHighBandwidth: boolean;

  /** Blocks we've requested getblocktxn for (hash -> missing indices) */
  pendingBlockTxn: Map<string, PartiallyDownloadedBlock>;
}

/**
 * Statistics for compact block performance tracking.
 */
export interface CompactBlockStats {
  /** Total compact blocks received */
  compactBlocksReceived: number;

  /** Blocks successfully reconstructed from mempool alone */
  successfulReconstructions: number;

  /** Blocks requiring getblocktxn requests */
  reconstructionsWithRequests: number;

  /** Blocks that failed reconstruction entirely */
  failedReconstructions: number;

  /** Total transactions found in mempool during reconstruction */
  mempoolHits: number;

  /** Total transactions that needed to be requested */
  mempoolMisses: number;
}

/**
 * Create initial compact block state for a new peer.
 */
export function createCompactBlockState(): CompactBlockState {
  return {
    peerSupportsCompact: false,
    weSentCompact: false,
    peerVersion: 0n,
    peerWantsHighBandwidth: false,
    weWantHighBandwidth: false,
    pendingBlockTxn: new Map(),
  };
}

/**
 * Create initial statistics.
 */
export function createCompactBlockStats(): CompactBlockStats {
  return {
    compactBlocksReceived: 0,
    successfulReconstructions: 0,
    reconstructionsWithRequests: 0,
    failedReconstructions: 0,
    mempoolHits: 0,
    mempoolMisses: 0,
  };
}

// ============================================================================
// SipHash Short ID Calculation
// ============================================================================

/**
 * Derive SipHash keys from block header and nonce.
 *
 * Per BIP152: k0, k1 = SHA256(header || nonce)[0:8], SHA256(header || nonce)[8:16]
 *
 * @param header - Serialized block header (80 bytes)
 * @param nonce - 64-bit nonce
 * @returns [k0, k1] as bigints
 */
export function deriveSipHashKeys(
  header: Buffer,
  nonce: bigint
): [bigint, bigint] {
  // Serialize header || nonce
  const nonceBuffer = Buffer.alloc(8);
  nonceBuffer.writeBigUInt64LE(nonce, 0);
  const keyData = Buffer.concat([header, nonceBuffer]);

  // SHA256(header || nonce)
  const hash = sha256Hash(keyData);

  // Extract k0 (bytes 0-7) and k1 (bytes 8-15) as little-endian 64-bit integers
  const k0 = hash.readBigUInt64LE(0);
  const k1 = hash.readBigUInt64LE(8);

  return [k0, k1];
}

/**
 * Zero-allocation pure signed-Int32 (hi, lo) SipHash-2-4 returning the low 48
 * bits as an exact JS number (0 <= n <= 2^48 - 1 < Number.MAX_SAFE_INTEGER).
 *
 * Keeping all state words as signed 32-bit Int32 (`| 0`) with bitwise carry
 * `(((a & b) | ((a | b) & ~lo)) >>> 31)` keeps every round inside JIT Int32
 * registers without double promotion or BigInt heap allocations across 100k+
 * mempool entries (~25x faster than BigInt sipHash24).
 */
function sipHash24ShortIdNum(
  k0Lo: number,
  k0Hi: number,
  k1Lo: number,
  k1Hi: number,
  data: Uint8Array
): number {
  let v0Hi = 0x736f6d65 ^ k0Hi;
  let v0Lo = 0x70736575 ^ k0Lo;
  let v1Hi = 0x646f7261 ^ k1Hi;
  let v1Lo = 0x6e646f6d ^ k1Lo;
  let v2Hi = 0x6c796765 ^ k0Hi;
  let v2Lo = 0x6e657261 ^ k0Lo;
  let v3Hi = 0x74656462 ^ k1Hi;
  let v3Lo = 0x79746573 ^ k1Lo;

  let lo = 0;
  let tHi = 0;
  let tLo = 0;

  const len = data.length;
  const blocks = len >> 3;

  for (let i = 0; i < blocks; i++) {
    const off = i << 3;
    const mLo =
      data[off]! |
      (data[off + 1]! << 8) |
      (data[off + 2]! << 16) |
      (data[off + 3]! << 24);
    const mHi =
      data[off + 4]! |
      (data[off + 5]! << 8) |
      (data[off + 6]! << 16) |
      (data[off + 7]! << 24);

    v3Hi ^= mHi;
    v3Lo ^= mLo;

    // 2 compression rounds
    for (let r = 0; r < 2; r++) {
      // v0 += v1
      lo = (v0Lo + v1Lo) | 0;
      v0Hi = (v0Hi + v1Hi + (((v0Lo & v1Lo) | ((v0Lo | v1Lo) & ~lo)) >>> 31)) | 0;
      v0Lo = lo;
      // v1 = ROTL(v1, 13); v1 ^= v0
      tHi = (v1Hi << 13) | (v1Lo >>> 19);
      tLo = (v1Lo << 13) | (v1Hi >>> 19);
      v1Hi = tHi ^ v0Hi;
      v1Lo = tLo ^ v0Lo;
      // v0 = ROTL(v0, 32)
      tHi = v0Hi;
      v0Hi = v0Lo;
      v0Lo = tHi;
      // v2 += v3
      lo = (v2Lo + v3Lo) | 0;
      v2Hi = (v2Hi + v3Hi + (((v2Lo & v3Lo) | ((v2Lo | v3Lo) & ~lo)) >>> 31)) | 0;
      v2Lo = lo;
      // v3 = ROTL(v3, 16); v3 ^= v2
      tHi = (v3Hi << 16) | (v3Lo >>> 16);
      tLo = (v3Lo << 16) | (v3Hi >>> 16);
      v3Hi = tHi ^ v2Hi;
      v3Lo = tLo ^ v2Lo;
      // v0 += v3
      lo = (v0Lo + v3Lo) | 0;
      v0Hi = (v0Hi + v3Hi + (((v0Lo & v3Lo) | ((v0Lo | v3Lo) & ~lo)) >>> 31)) | 0;
      v0Lo = lo;
      // v3 = ROTL(v3, 21); v3 ^= v0
      tHi = (v3Hi << 21) | (v3Lo >>> 11);
      tLo = (v3Lo << 21) | (v3Hi >>> 11);
      v3Hi = tHi ^ v0Hi;
      v3Lo = tLo ^ v0Lo;
      // v2 += v1
      lo = (v2Lo + v1Lo) | 0;
      v2Hi = (v2Hi + v1Hi + (((v2Lo & v1Lo) | ((v2Lo | v1Lo) & ~lo)) >>> 31)) | 0;
      v2Lo = lo;
      // v1 = ROTL(v1, 17); v1 ^= v2
      tHi = (v1Hi << 17) | (v1Lo >>> 15);
      tLo = (v1Lo << 17) | (v1Hi >>> 15);
      v1Hi = tHi ^ v2Hi;
      v1Lo = tLo ^ v2Lo;
      // v2 = ROTL(v2, 32)
      tHi = v2Hi;
      v2Hi = v2Lo;
      v2Lo = tHi;
    }

    v0Hi ^= mHi;
    v0Lo ^= mLo;
  }

  // Final padded block with (len & 0xff) in the top byte (bits 56..63).
  let mHi = (len & 0xff) << 24;
  let mLo = 0;
  const tail = blocks << 3;
  switch (len & 7) {
    case 7:
      mHi |= data[tail + 6]! << 16;
    // falls through
    case 6:
      mHi |= data[tail + 5]! << 8;
    // falls through
    case 5:
      mHi |= data[tail + 4]!;
    // falls through
    case 4:
      mLo |= data[tail + 3]! << 24;
    // falls through
    case 3:
      mLo |= data[tail + 2]! << 16;
    // falls through
    case 2:
      mLo |= data[tail + 1]! << 8;
    // falls through
    case 1:
      mLo |= data[tail]!;
    // falls through
    default:
      break;
  }

  v3Hi ^= mHi;
  v3Lo ^= mLo;
  for (let r = 0; r < 2; r++) {
    lo = (v0Lo + v1Lo) | 0;
    v0Hi = (v0Hi + v1Hi + (((v0Lo & v1Lo) | ((v0Lo | v1Lo) & ~lo)) >>> 31)) | 0;
    v0Lo = lo;
    tHi = (v1Hi << 13) | (v1Lo >>> 19);
    tLo = (v1Lo << 13) | (v1Hi >>> 19);
    v1Hi = tHi ^ v0Hi;
    v1Lo = tLo ^ v0Lo;
    tHi = v0Hi;
    v0Hi = v0Lo;
    v0Lo = tHi;
    lo = (v2Lo + v3Lo) | 0;
    v2Hi = (v2Hi + v3Hi + (((v2Lo & v3Lo) | ((v2Lo | v3Lo) & ~lo)) >>> 31)) | 0;
    v2Lo = lo;
    tHi = (v3Hi << 16) | (v3Lo >>> 16);
    tLo = (v3Lo << 16) | (v3Hi >>> 16);
    v3Hi = tHi ^ v2Hi;
    v3Lo = tLo ^ v2Lo;
    lo = (v0Lo + v3Lo) | 0;
    v0Hi = (v0Hi + v3Hi + (((v0Lo & v3Lo) | ((v0Lo | v3Lo) & ~lo)) >>> 31)) | 0;
    v0Lo = lo;
    tHi = (v3Hi << 21) | (v3Lo >>> 11);
    tLo = (v3Lo << 21) | (v3Hi >>> 11);
    v3Hi = tHi ^ v0Hi;
    v3Lo = tLo ^ v0Lo;
    lo = (v2Lo + v1Lo) | 0;
    v2Hi = (v2Hi + v1Hi + (((v2Lo & v1Lo) | ((v2Lo | v1Lo) & ~lo)) >>> 31)) | 0;
    v2Lo = lo;
    tHi = (v1Hi << 17) | (v1Lo >>> 15);
    tLo = (v1Lo << 17) | (v1Hi >>> 15);
    v1Hi = tHi ^ v2Hi;
    v1Lo = tLo ^ v2Lo;
    tHi = v2Hi;
    v2Hi = v2Lo;
    v2Lo = tHi;
  }
  v0Hi ^= mHi;
  v0Lo ^= mLo;

  // Finalization: v2 ^= 0xff, 4 rounds
  v2Lo ^= 0xff;
  for (let r = 0; r < 4; r++) {
    lo = (v0Lo + v1Lo) | 0;
    v0Hi = (v0Hi + v1Hi + (((v0Lo & v1Lo) | ((v0Lo | v1Lo) & ~lo)) >>> 31)) | 0;
    v0Lo = lo;
    tHi = (v1Hi << 13) | (v1Lo >>> 19);
    tLo = (v1Lo << 13) | (v1Hi >>> 19);
    v1Hi = tHi ^ v0Hi;
    v1Lo = tLo ^ v0Lo;
    tHi = v0Hi;
    v0Hi = v0Lo;
    v0Lo = tHi;
    lo = (v2Lo + v3Lo) | 0;
    v2Hi = (v2Hi + v3Hi + (((v2Lo & v3Lo) | ((v2Lo | v3Lo) & ~lo)) >>> 31)) | 0;
    v2Lo = lo;
    tHi = (v3Hi << 16) | (v3Lo >>> 16);
    tLo = (v3Lo << 16) | (v3Hi >>> 16);
    v3Hi = tHi ^ v2Hi;
    v3Lo = tLo ^ v2Lo;
    lo = (v0Lo + v3Lo) | 0;
    v0Hi = (v0Hi + v3Hi + (((v0Lo & v3Lo) | ((v0Lo | v3Lo) & ~lo)) >>> 31)) | 0;
    v0Lo = lo;
    tHi = (v3Hi << 21) | (v3Lo >>> 11);
    tLo = (v3Lo << 21) | (v3Hi >>> 11);
    v3Hi = tHi ^ v0Hi;
    v3Lo = tLo ^ v0Lo;
    lo = (v2Lo + v1Lo) | 0;
    v2Hi = (v2Hi + v1Hi + (((v2Lo & v1Lo) | ((v2Lo | v1Lo) & ~lo)) >>> 31)) | 0;
    v2Lo = lo;
    tHi = (v1Hi << 17) | (v1Lo >>> 15);
    tLo = (v1Lo << 17) | (v1Hi >>> 15);
    v1Hi = tHi ^ v2Hi;
    v1Lo = tLo ^ v2Lo;
    tHi = v2Hi;
    v2Hi = v2Lo;
    v2Lo = tHi;
  }

  const outHi16 = (v0Hi ^ v1Hi ^ v2Hi ^ v3Hi) & 0xffff;
  const outLo = (v0Lo ^ v1Lo ^ v2Lo ^ v3Lo) >>> 0;
  return outHi16 * 0x100000000 + outLo;
}

function shortIdBufToNumber(shortId: Buffer): number {
  if (shortId.length !== 6) {
    throw new Error(`Invalid short ID length: ${shortId.length}`);
  }
  const lo =
    (shortId[0]! | (shortId[1]! << 8) | (shortId[2]! << 16) | (shortId[3]! << 24)) >>>
    0;
  const hi16 = shortId[4]! | (shortId[5]! << 8);
  return hi16 * 0x100000000 + lo;
}

/**
 * Compute short transaction ID for compact blocks (BIP152).
 *
 * shortid = SipHash-2-4(k0, k1, wtxid) & 0xffffffffffff (6 bytes)
 *
 * IMPORTANT: Uses witness hash (wtxid), not regular txid.
 *
 * @param k0 - First SipHash key
 * @param k1 - Second SipHash key
 * @param wtxid - Witness transaction ID (32 bytes)
 * @returns 6-byte short ID as Buffer
 */
export function computeShortTxId(
  k0: bigint,
  k1: bigint,
  wtxid: Buffer
): Buffer {
  const shortIdNum = sipHash24ShortIdNum(
    Number(k0 & 0xffffffffn) | 0,
    Number((k0 >> 32n) & 0xffffffffn) | 0,
    Number(k1 & 0xffffffffn) | 0,
    Number((k1 >> 32n) & 0xffffffffn) | 0,
    wtxid
  );
  const result = Buffer.allocUnsafe(SHORT_TXID_LENGTH);
  result.writeUInt32LE(shortIdNum % 0x100000000, 0);
  result.writeUInt16LE(Math.floor(shortIdNum / 0x100000000), 4);
  return result;
}

/**
 * Compute short ID and return as bigint (useful for map lookups).
 */
export function computeShortTxIdValue(
  k0: bigint,
  k1: bigint,
  wtxid: Buffer
): bigint {
  const shortIdNum = sipHash24ShortIdNum(
    Number(k0 & 0xffffffffn) | 0,
    Number((k0 >> 32n) & 0xffffffffn) | 0,
    Number(k1 & 0xffffffffn) | 0,
    Number((k1 >> 32n) & 0xffffffffn) | 0,
    wtxid
  );
  return BigInt(shortIdNum);
}

/**
 * Convert 6-byte short ID buffer to bigint.
 */
export function shortIdToValue(shortId: Buffer): bigint {
  if (shortId.length !== 6) {
    throw new Error(`Invalid short ID length: ${shortId.length}`);
  }
  // Read as 8 bytes padded with zeros
  const padded = Buffer.alloc(8);
  shortId.copy(padded, 0);
  return padded.readBigUInt64LE(0);
}

/**
 * Convert bigint short ID to 6-byte buffer.
 */
export function valueToShortId(value: bigint): Buffer {
  const temp = Buffer.alloc(8);
  temp.writeBigUInt64LE(value & SHORT_ID_MASK, 0);
  return temp.subarray(0, 6);
}

// ============================================================================
// Compact Block Creation
// ============================================================================

/**
 * Create a compact block from a full block.
 *
 * Per BIP152:
 * - Coinbase is always prefilled (index 0)
 * - Other transactions are represented by short IDs
 * - Transactions not expected to be in peer's mempool should be prefilled
 *
 * @param block - Full block to compact
 * @param nonce - Random nonce for short ID calculation
 * @param peerMempoolTxids - Optional set of wtxid hex strings expected in peer's mempool
 * @param version - BIP152 version (1 or 2)
 * @returns Compact block payload
 */
export function createCompactBlockFromBlock(
  block: Block,
  nonce: bigint,
  peerMempoolTxids: Set<string> = new Set(),
  version: bigint = COMPACT_BLOCK_VERSION_2
): CmpctBlockPayload {
  const headerSerialized = serializeBlockHeader(block.header);
  const [k0, k1] = deriveSipHashKeys(headerSerialized, nonce);

  const shortIds: Buffer[] = [];
  const prefilledTxns: PrefilledTx[] = [];

  for (let i = 0; i < block.transactions.length; i++) {
    const tx = block.transactions[i];

    // Always prefill coinbase
    if (i === 0) {
      prefilledTxns.push({ index: i, tx });
      continue;
    }

    // Use wtxid for short ID (BIP152 uses witness hash)
    const wtxid = getWTxId(tx);
    const wtxidHex = wtxid.toString("hex");

    // If transaction not expected in peer's mempool, prefill it
    if (peerMempoolTxids.size > 0 && !peerMempoolTxids.has(wtxidHex)) {
      prefilledTxns.push({ index: i, tx });
    } else {
      // Add short ID
      shortIds.push(computeShortTxId(k0, k1, wtxid));
    }
  }

  return {
    header: block.header,
    nonce,
    shortIds,
    prefilledTxns,
  };
}

// ============================================================================
// Partially Downloaded Block
// ============================================================================

/**
 * Status of compact block processing.
 */
export enum ReadStatus {
  /** Successfully processed */
  OK = 0,
  /** Invalid data from peer (misbehavior) */
  INVALID = 1,
  /** Failed to process (not necessarily misbehavior) */
  FAILED = 2,
}

/**
 * Represents a partially downloaded block from compact block relay.
 *
 * Holds the header and available transactions, tracking which slots
 * still need to be filled from getblocktxn responses.
 */
export class PartiallyDownloadedBlock {
  /** Block header */
  header: BlockHeader;

  /** Block hash (hex) */
  readonly blockHash: string;

  /** Total transaction count */
  readonly txCount: number;

  /** Available transactions (undefined = missing) */
  private txnAvailable: (Transaction | undefined)[];

  /** Pre-split 32-bit SipHash keys for zero-allocation short ID computation */
  private k0Lo: number;
  private k0Hi: number;
  private k1Lo: number;
  private k1Hi: number;

  /** Map from 48-bit short ID (exact safe JS number) to transaction index */
  private shortIdToIndex: Map<number, number>;

  /** Indices of missing transactions */
  private missingIndices: number[];

  /** Statistics */
  prefilledCount: number = 0;
  mempoolCount: number = 0;

  constructor(compact: CmpctBlockPayload, blockHash: string) {
    this.header = compact.header;
    this.blockHash = blockHash;
    this.txCount = compact.shortIds.length + compact.prefilledTxns.length;
    this.txnAvailable = new Array(this.txCount);
    this.shortIdToIndex = new Map();
    this.missingIndices = [];

    // Derive SipHash keys and split into signed int32 halves once per block
    const headerSerialized = serializeBlockHeader(compact.header);
    const [k0, k1] = deriveSipHashKeys(headerSerialized, compact.nonce);
    this.k0Lo = Number(k0 & 0xffffffffn) | 0;
    this.k0Hi = Number((k0 >> 32n) & 0xffffffffn) | 0;
    this.k1Lo = Number(k1 & 0xffffffffn) | 0;
    this.k1Hi = Number((k1 >> 32n) & 0xffffffffn) | 0;
  }

  /**
   * Initialize the partially downloaded block from a compact block.
   *
   * Mirrors Bitcoin Core PartiallyDownloadedBlock::InitData()
   * (blockencodings.cpp:59-181).
   *
   * Gates checked (Core line refs):
   *  G1  header.IsNull() || both lists empty  → INVALID  (L62-63)
   *  G2  BlockTxCount > MAX_BLOCK_WEIGHT / MIN_SERIALIZABLE_TRANSACTION_WEIGHT → INVALID (L64-65)
   *  G3  BlockTxCount > uint16_t::max → INVALID  (serializer gate, L125-128)
   *  G4  prefilled tx IsNull() → INVALID  (L74-76)
   *  G5  prefilled absolute index overflow uint16_t → INVALID  (L77-79)
   *  G6  prefilled index > available slots → INVALID  (L80-85)
   *  G7  short-ID bucket size > 12 → FAILED  (L110-111, DoS gate)
   *  G8  short-ID set collision (map.size != count) → FAILED  (L115-116)
   *
   * @param compact - Compact block payload (with absolute-decoded prefilled indices)
   * @returns Status code
   */
  initData(compact: CmpctBlockPayload): ReadStatus {
    // G1: header null or both lists empty
    if (this.txCount === 0) {
      return ReadStatus.INVALID;
    }

    // G2: max tx count = MAX_BLOCK_WEIGHT / MIN_SERIALIZABLE_TRANSACTION_WEIGHT
    // Core: blockencodings.cpp:64-65
    const MAX_CMPCT_TX_COUNT = Math.floor(MAX_BLOCK_WEIGHT / MIN_SERIALIZABLE_TRANSACTION_WEIGHT);
    if (this.txCount > MAX_CMPCT_TX_COUNT) {
      return ReadStatus.INVALID;
    }

    // G3: BlockTxCount must fit in uint16_t (65535)
    // Core: blockencodings.h:125-128 serializer gate
    if (this.txCount > 0xffff) {
      return ReadStatus.INVALID;
    }

    // Place prefilled transactions
    let lastPrefilledIndex = -1;
    for (let i = 0; i < compact.prefilledTxns.length; i++) {
      const prefilled = compact.prefilledTxns[i];

      // G4: prefilled tx must not be null/empty
      // Core: blockencodings.cpp:74-76
      if (!prefilled.tx) {
        return ReadStatus.INVALID;
      }

      const absoluteIndex = prefilled.index;

      // G5: absolute index must fit in uint16_t
      // Core: blockencodings.cpp:77-79 (lastprefilledindex > uint16_t max)
      if (absoluteIndex > 0xffff) {
        return ReadStatus.INVALID;
      }

      // G6: index must not exceed available slots
      // Core: blockencodings.cpp:80-85
      // "If inserting at an index greater than shorttxids.size() + prefilled inserted so far"
      if (absoluteIndex > compact.shortIds.length + i) {
        return ReadStatus.INVALID;
      }

      if (absoluteIndex >= this.txCount) {
        return ReadStatus.INVALID;
      }

      // Indices must be strictly increasing
      if (absoluteIndex <= lastPrefilledIndex) {
        return ReadStatus.INVALID;
      }

      this.txnAvailable[absoluteIndex] = prefilled.tx;
      lastPrefilledIndex = absoluteIndex;
    }
    this.prefilledCount = compact.prefilledTxns.length;

    // Build short ID -> index mapping with bucket-size DoS guard.
    // Core uses std::unordered_map with default load-factor=1.0, bucket_size().
    // We simulate the bucket-size-12 gate with a collision-count map.
    // Core: blockencodings.cpp:94-116
    //
    // G7: bucket-size > 12 → READ_STATUS_FAILED
    //   With S short IDs and load factor 1.0, bucket count ≈ S.
    //   P(any bucket > 12) ≈ 0 for honest traffic; adversarial input can
    //   force collisions deterministically — bail early at depth 12.
    //
    // G8: size mismatch after insert (exact duplicate short ID) → FAILED
    const bucketCollisionCount = new Map<number, number>();
    let shortIdIdx = 0;

    for (let i = 0; i < this.txCount; i++) {
      if (this.txnAvailable[i] === undefined) {
        if (shortIdIdx >= compact.shortIds.length) {
          return ReadStatus.INVALID;
        }

        const shortIdValue = shortIdBufToNumber(compact.shortIds[shortIdIdx]);

        // G7: bucket-size check — each unique short ID maps to one bucket;
        // collisions increment that bucket's count.
        const prev = bucketCollisionCount.get(shortIdValue) ?? 0;
        if (prev >= 12) {
          return ReadStatus.FAILED;
        }
        bucketCollisionCount.set(shortIdValue, prev + 1);

        this.shortIdToIndex.set(shortIdValue, i);
        shortIdIdx++;
      }
    }

    // G8: exact duplicate detection — if any short ID appeared more than once,
    // shortIdToIndex.size < compact.shortIds.length.
    // Core: blockencodings.cpp:115-116
    if (this.shortIdToIndex.size !== compact.shortIds.length) {
      return ReadStatus.FAILED;
    }

    return ReadStatus.OK;
  }

  /**
   * Try to fill missing transactions from mempool and extra pool.
   *
   * Mirrors Bitcoin Core PartiallyDownloadedBlock::InitData() mempool scan
   * and extra_txn scan (blockencodings.cpp:118-176).
   *
   * Key correctness invariants (Core line refs):
   *  - have_txn[] tracks which slots are claimed, preventing a third mempool
   *    tx from re-filling a slot that was already cleared by a collision
   *    (L125-136).  Without this a 3-way collision can silently fill a slot
   *    with the wrong tx.
   *  - extra_txn collision gate: only clear when the new tx's witness hash
   *    differs from the previously-installed one (L163-165).  Avoids thrashing
   *    on duplicate extra entries that carry the same tx.
   *  - Early exit when all short-ID slots are filled (L142-144, L174-176).
   *
   * @param mempool - Mempool to search for transactions
   * @param extraTxn - Extra transactions to search (e.g., recently evicted, orphan pool)
   * @returns List of missing indices after mempool search
   */
  fillFromMempool(
    mempool: { getTransaction(txid: Buffer): MempoolEntry | null; getAllEntries?(): Iterable<MempoolEntry> },
    extraTxn: Transaction[] = []
  ): number[] {
    // have_txn[i] tracks whether slot i has been claimed (filled OR collided-and-cleared).
    // Core: blockencodings.cpp:118 `std::vector<bool> have_txn(txn_available.size())`
    const haveTxn: boolean[] = new Array(this.txCount).fill(false);

    // Pre-mark prefilled slots as "have" so they are not re-filled.
    for (let i = 0; i < this.txCount; i++) {
      if (this.txnAvailable[i] !== undefined) {
        haveTxn[i] = true;
      }
    }

    // Search mempool — iterate all entries and compute short IDs.
    // Core: blockencodings.cpp:120-145
    if (mempool.getAllEntries) {
      const k0Lo = this.k0Lo;
      const k0Hi = this.k0Hi;
      const k1Lo = this.k1Lo;
      const k1Hi = this.k1Hi;
      for (const entry of mempool.getAllEntries()) {
        const wtxid = entry.wtxid ?? getWTxId(entry.tx);
        const shortId = sipHash24ShortIdNum(k0Lo, k0Hi, k1Lo, k1Hi, wtxid);
        const idx = this.shortIdToIndex.get(shortId);

        if (idx !== undefined) {
          if (!haveTxn[idx]) {
            // First match for this slot — fill it.
            this.txnAvailable[idx] = entry.tx;
            haveTxn[idx] = true;
            this.mempoolCount++;
          } else {
            // Collision: a second mempool tx hashes to the same short ID.
            // Clear the slot; request via getblocktxn.
            // haveTxn[idx] stays true to prevent a third tx refilling the slot.
            // Core: blockencodings.cpp:132-136
            if (this.txnAvailable[idx] !== undefined) {
              this.txnAvailable[idx] = undefined;
              this.mempoolCount--;
            }
            // (if already undefined, this is a 3rd+ collision — no-op)
          }
        }

        // Early exit: all short-ID slots are filled (Core L142-144).
        if (this.mempoolCount === this.shortIdToIndex.size) {
          break;
        }
      }
    }

    // Search extra transactions (recently received, recently evicted, etc.)
    // Core: blockencodings.cpp:147-176
    for (const tx of extraTxn) {
      const wtxid = getWTxId(tx);
      const shortId = sipHash24ShortIdNum(this.k0Lo, this.k0Hi, this.k1Lo, this.k1Hi, wtxid);
      const idx = this.shortIdToIndex.get(shortId);

      if (idx !== undefined) {
        if (!haveTxn[idx]) {
          // First match — fill from extra pool.
          this.txnAvailable[idx] = tx;
          haveTxn[idx] = true;
          this.mempoolCount++;
        } else {
          // Collision between extra_txn and an already-filled slot.
          // Only clear if the witness hashes differ — avoids thrashing on
          // duplicate entries that carry the same transaction.
          // Core: blockencodings.cpp:163-168
          if (
            this.txnAvailable[idx] !== undefined &&
            !getWTxId(this.txnAvailable[idx]!).equals(wtxid)
          ) {
            this.txnAvailable[idx] = undefined;
            this.mempoolCount--;
          }
          // (if already undefined, or same wtxid, no-op)
        }
      }

      // Early exit (Core L174-176).
      if (this.mempoolCount === this.shortIdToIndex.size) {
        break;
      }
    }

    // Compute missing indices
    this.missingIndices = [];
    for (let i = 0; i < this.txCount; i++) {
      if (this.txnAvailable[i] === undefined) {
        this.missingIndices.push(i);
      }
    }

    return this.missingIndices;
  }

  /**
   * Check if a transaction slot is available.
   */
  isTxAvailable(index: number): boolean {
    return index < this.txCount && this.txnAvailable[index] !== undefined;
  }

  /**
   * Get missing transaction indices.
   */
  getMissingIndices(): number[] {
    return this.missingIndices;
  }

  /**
   * Fill missing transactions from a blocktxn response.
   *
   * @param txns - Transactions from blocktxn message
   * @returns true if block is now complete
   */
  fillFromBlockTxn(txns: Transaction[]): boolean {
    if (txns.length !== this.missingIndices.length) {
      return false;
    }

    for (let i = 0; i < txns.length; i++) {
      const idx = this.missingIndices[i];
      this.txnAvailable[idx] = txns[i];
    }

    this.missingIndices = [];
    return true;
  }

  /**
   * Check if the block is fully reconstructed.
   */
  isComplete(): boolean {
    return this.missingIndices.length === 0;
  }

  /**
   * Get the fully reconstructed block, with optional mutation check.
   *
   * Mirrors Bitcoin Core PartiallyDownloadedBlock::FillBlock()
   * (blockencodings.cpp:191-237).
   *
   * After filling all slots, Core calls IsBlockMutated(block, segwit_active)
   * to detect short-ID collisions that produced a formally-complete but
   * internally-inconsistent block (e.g. wrong merkle root or bad witness
   * commitment).  On failure it returns READ_STATUS_FAILED ("Possible Short
   * ID collision", L221).
   *
   * segwitActive defaults to true — callers that know segwit is not active
   * for this block height may pass false to skip the witness commitment check.
   *
   * @param segwitActive - Whether segwit is active at this block's height
   * @returns Block if complete and not mutated, null otherwise
   */
  getBlock(segwitActive: boolean = true): Block | null {
    if (!this.isComplete()) {
      return null;
    }

    // Verify all slots are filled
    const transactions: Transaction[] = [];
    for (let i = 0; i < this.txCount; i++) {
      const tx = this.txnAvailable[i];
      if (tx === undefined) {
        return null;
      }
      transactions.push(tx);
    }

    const block: Block = {
      header: this.header,
      transactions,
    };

    // IsBlockMutated check: verify merkle root and (if segwit active) witness
    // commitment.  A short-ID collision can produce a syntactically valid
    // compact block that reconstructs into a mutated full block.
    // Core: blockencodings.cpp:219-221
    const malleation = checkWitnessMalleation(block, segwitActive);
    if (!malleation.valid) {
      // READ_STATUS_FAILED — possible short-ID collision
      return null;
    }

    return block;
  }
}

// ============================================================================
// Compact Block Manager
// ============================================================================

/**
 * Manages BIP152 compact block relay for a node.
 *
 * Handles:
 * - Negotiating compact block support with peers
 * - Tracking high-bandwidth and low-bandwidth peers
 * - Creating compact blocks for relay
 * - Reconstructing received compact blocks
 * - Requesting missing transactions
 */
export class CompactBlockManager {
  /** Per-peer compact block state */
  private peerStates: Map<string, CompactBlockState> = new Map();

  /** Global statistics */
  private stats: CompactBlockStats = createCompactBlockStats();

  /** High-bandwidth peers (max 3) that receive cmpctblock immediately */
  private highBandwidthPeers: Set<string> = new Set();

  /** Our supported version */
  private ourVersion: bigint = COMPACT_BLOCK_VERSION_2;

  /**
   * Get or create state for a peer.
   */
  getState(peerId: string): CompactBlockState {
    let state = this.peerStates.get(peerId);
    if (!state) {
      state = createCompactBlockState();
      this.peerStates.set(peerId, state);
    }
    return state;
  }

  /**
   * Handle received sendcmpct message.
   *
   * Core net_processing.cpp:3907 — immediately returns for any version other
   * than CMPCTBLOCKS_VERSION (2). Only version 2 (witness serialization) is
   * supported; version 1 (pre-segwit) and unknown future versions are ignored.
   *
   * @param peerId - Peer identifier
   * @param enabled - Whether peer enables compact blocks
   * @param version - BIP152 version peer supports
   */
  handleSendCmpct(peerId: string, enabled: boolean, version: bigint): void {
    // Drop sendcmpct for any version other than 2.
    // Core: if (sendcmpct_version != CMPCTBLOCKS_VERSION) return;  (net_processing.cpp:3907)
    if (version !== COMPACT_BLOCK_VERSION_2) {
      return;
    }
    const state = this.getState(peerId);
    state.peerSupportsCompact = enabled;
    state.peerVersion = version;
    state.peerWantsHighBandwidth = enabled;
  }

  /**
   * Process our sendcmpct to a peer.
   *
   * @param peerId - Peer identifier
   * @param highBandwidth - Whether we want high-bandwidth mode
   */
  sentSendCmpct(peerId: string, highBandwidth: boolean): void {
    const state = this.getState(peerId);
    state.weSentCompact = true;
    state.weWantHighBandwidth = highBandwidth;

    if (highBandwidth && this.highBandwidthPeers.size < MAX_HIGH_BANDWIDTH_PEERS) {
      this.highBandwidthPeers.add(peerId);
    }
  }

  /**
   * Check if peer supports compact blocks.
   */
  peerSupportsCompact(peerId: string): boolean {
    const state = this.peerStates.get(peerId);
    return state?.peerSupportsCompact ?? false;
  }

  /**
   * Get the negotiated version with a peer.
   * Returns the minimum of our version and peer's version.
   */
  getNegotiatedVersion(peerId: string): bigint {
    const state = this.peerStates.get(peerId);
    if (!state?.peerSupportsCompact) {
      return 0n;
    }
    return state.peerVersion < this.ourVersion ? state.peerVersion : this.ourVersion;
  }

  /**
   * Check if peer is a high-bandwidth peer.
   */
  isHighBandwidthPeer(peerId: string): boolean {
    return this.highBandwidthPeers.has(peerId);
  }

  /**
   * Add peer to high-bandwidth set (if space available).
   */
  addHighBandwidthPeer(peerId: string): boolean {
    if (this.highBandwidthPeers.size >= MAX_HIGH_BANDWIDTH_PEERS) {
      return false;
    }
    this.highBandwidthPeers.add(peerId);
    return true;
  }

  /**
   * Remove peer from high-bandwidth set.
   */
  removeHighBandwidthPeer(peerId: string): void {
    this.highBandwidthPeers.delete(peerId);
  }

  /**
   * Number of peers currently promoted to high-bandwidth compact block mode.
   */
  getHighBandwidthPeerCount(): number {
    return this.highBandwidthPeers.size;
  }

  /**
   * Whether we have an active pending partial block awaiting blocktxn from peerId.
   */
  hasPendingBlockTxn(peerId: string, blockHashHex: string): boolean {
    return this.peerStates.get(peerId)?.pendingBlockTxn.has(blockHashHex) ?? false;
  }

  /**
   * Whether any peer currently has an active pending partial block awaiting
   * blocktxn for blockHashHex.
   */
  hasAnyPendingBlockTxn(blockHashHex: string): boolean {
    for (const state of this.peerStates.values()) {
      if (state.pendingBlockTxn.has(blockHashHex)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Clear a pending partial block entry (e.g., once fully reconstructed from mempool).
   */
  clearPendingBlockTxn(peerId: string, blockHashHex: string): void {
    this.peerStates.get(peerId)?.pendingBlockTxn.delete(blockHashHex);
  }

  /**
   * Create a compact block for sending to a peer.
   *
   * @param block - Full block
   * @param peerId - Target peer
   * @param peerMempoolTxids - Set of wtxid hex strings expected in peer's mempool
   * @returns Compact block payload and nonce
   */
  createCompactBlock(
    block: Block,
    peerId: string,
    peerMempoolTxids: Set<string> = new Set()
  ): CmpctBlockPayload {
    // Generate random nonce
    const nonceBuffer = crypto.getRandomValues(new Uint8Array(8));
    const nonce = Buffer.from(nonceBuffer).readBigUInt64LE(0);

    const version = this.getNegotiatedVersion(peerId) || COMPACT_BLOCK_VERSION_2;

    return createCompactBlockFromBlock(block, nonce, peerMempoolTxids, version);
  }

  /**
   * Start processing a received compact block.
   *
   * @param compact - Received compact block
   * @param blockHash - Block hash (hex)
   * @param peerId - Sending peer
   * @param depth - Depth of this block below the chain tip (0 = tip, 1 = tip-1, …)
   *                If depth > MAX_CMPCTBLOCK_DEPTH (5), reconstruction is refused to
   *                avoid wasting resources on stale or orphan compact blocks.
   *                Core: net_processing.cpp MAX_CMPCTBLOCK_DEPTH=5.
   * @returns PartiallyDownloadedBlock or null if invalid or too old
   */
  startBlockReconstruction(
    compact: CmpctBlockPayload,
    blockHash: string,
    peerId: string,
    depth: number = 0
  ): PartiallyDownloadedBlock | null {
    // Depth guard: refuse to reconstruct compact blocks that are too far behind
    // the tip — they are either stale or orphans and wasting bandwidth/CPU.
    // Core: net_processing.cpp MAX_CMPCTBLOCK_DEPTH = 5.
    if (depth > MAX_CMPCTBLOCK_DEPTH) {
      return null;
    }

    this.stats.compactBlocksReceived++;

    const partial = new PartiallyDownloadedBlock(compact, blockHash);
    const status = partial.initData(compact);

    if (status === ReadStatus.INVALID) {
      this.stats.failedReconstructions++;
      return null;
    }

    if (status === ReadStatus.FAILED) {
      // Short ID collision - fall back to full block request
      this.stats.failedReconstructions++;
      return null;
    }

    // Store in pending state for this peer.
    // Bound the per-peer pending map (BUG-hotbuns-memleak-2026-07-20 S2):
    // a PartiallyDownloadedBlock holds prefilled txs + short-ID maps (MBs
    // each) and was previously deleted only on successful completion, so a
    // peer that never answered getblocktxn stranded block-sized garbage
    // forever. Evict the oldest pending entry once the cap is hit (Map
    // preserves insertion order). Core bounds in-flight blocks per peer at
    // MAX_BLOCKS_IN_TRANSIT_PER_PEER = 16 (net_processing.cpp).
    const state = this.getState(peerId);
    while (state.pendingBlockTxn.size >= MAX_PENDING_BLOCKS_PER_PEER) {
      const oldest = state.pendingBlockTxn.keys().next().value;
      if (oldest === undefined) break;
      state.pendingBlockTxn.delete(oldest);
    }
    state.pendingBlockTxn.set(blockHash, partial);

    return partial;
  }

  /**
   * Try to complete block reconstruction using mempool.
   *
   * @param partial - Partially downloaded block
   * @param mempool - Mempool to search
   * @param extraTxn - Additional transactions to search
   * @returns Missing indices (empty if complete)
   */
  tryFillFromMempool(
    partial: PartiallyDownloadedBlock,
    mempool: { getTransaction(txid: Buffer): MempoolEntry | null; getAllEntries?(): Iterable<MempoolEntry> },
    extraTxn: Transaction[] = []
  ): number[] {
    const missing = partial.fillFromMempool(mempool, extraTxn);

    this.stats.mempoolHits += partial.mempoolCount;
    this.stats.mempoolMisses += missing.length;

    if (missing.length === 0) {
      this.stats.successfulReconstructions++;
    } else {
      this.stats.reconstructionsWithRequests++;
    }

    return missing;
  }

  /**
   * Create getblocktxn request for missing transactions.
   *
   * @param blockHash - Block hash
   * @param missingIndices - Indices of missing transactions
   * @returns GetBlockTxnPayload
   */
  createGetBlockTxn(
    blockHash: Buffer,
    missingIndices: number[]
  ): GetBlockTxnPayload {
    return {
      blockHash,
      indexes: missingIndices,
    };
  }

  /**
   * Handle received blocktxn message.
   *
   * @param peerId - Sending peer
   * @param payload - BlockTxn payload
   * @returns Reconstructed block or null
   */
  handleBlockTxn(
    peerId: string,
    payload: BlockTxnPayload,
    segwitActive: boolean = true
  ): Block | null {
    const state = this.peerStates.get(peerId);
    if (!state) {
      return null;
    }

    const blockHashHex = payload.blockHash.toString("hex");
    const partial = state.pendingBlockTxn.get(blockHashHex);
    if (!partial) {
      return null;
    }

    if (!partial.fillFromBlockTxn(payload.transactions)) {
      return null;
    }

    // Remove from pending
    state.pendingBlockTxn.delete(blockHashHex);

    return partial.getBlock(segwitActive);
  }

  /**
   * Clean up peer state on disconnect.
   */
  removePeer(peerId: string): void {
    this.peerStates.delete(peerId);
    this.highBandwidthPeers.delete(peerId);
  }

  /**
   * Number of peers with compact-block state.
   * Exposed for leak monitoring / tests (BUG-hotbuns-memleak-2026-07-20 S2).
   */
  getPeerStateCount(): number {
    return this.peerStates.size;
  }

  /**
   * Reap state for peers no longer in `activePeerIds` ("host:port" keys).
   *
   * Belt-and-braces sweeper from BUG-hotbuns-memleak-2026-07-20 (S2,
   * fix-plan item 2): every disconnect path MUST call removePeer(), but if
   * an integration forgets to, each stale CompactBlockState (and its
   * pendingBlockTxn partial blocks) leaks forever under peer churn.
   * Running this periodically against the peer-manager's live key set turns
   * any such regression into bounded staleness instead of an OOM.
   *
   * @param activePeerIds - "host:port" keys of currently-connected peers
   * @returns number of stale peer states reaped
   */
  sweep(activePeerIds: Iterable<string>): number {
    const active = new Set(activePeerIds);
    let reaped = 0;
    for (const peerId of this.peerStates.keys()) {
      if (active.has(peerId)) continue;
      this.peerStates.delete(peerId);
      this.highBandwidthPeers.delete(peerId);
      reaped++;
    }
    return reaped;
  }

  /**
   * Get current statistics.
   */
  getStats(): CompactBlockStats {
    return { ...this.stats };
  }

  /**
   * Get reconstruction success rate.
   */
  getSuccessRate(): number {
    const total = this.stats.successfulReconstructions +
                  this.stats.reconstructionsWithRequests +
                  this.stats.failedReconstructions;
    if (total === 0) return 1.0;
    return this.stats.successfulReconstructions / total;
  }

  /**
   * Get mempool hit rate.
   */
  getMempoolHitRate(): number {
    const total = this.stats.mempoolHits + this.stats.mempoolMisses;
    if (total === 0) return 1.0;
    return this.stats.mempoolHits / total;
  }
}

// ============================================================================
// Helper for creating blocktxn response
// ============================================================================

/**
 * Create a blocktxn response for a getblocktxn request.
 *
 * @param block - Full block
 * @param request - GetBlockTxn request
 * @returns BlockTxn response or null if block doesn't match
 */
export function createBlockTxnResponse(
  block: Block,
  request: GetBlockTxnPayload
): BlockTxnPayload | null {
  const transactions: Transaction[] = [];

  for (const idx of request.indexes) {
    if (idx >= block.transactions.length) {
      return null; // Invalid index
    }
    transactions.push(block.transactions[idx]);
  }

  return {
    blockHash: request.blockHash,
    transactions,
  };
}

// Re-export types from messages for convenience
export type {
  CmpctBlockPayload,
  GetBlockTxnPayload,
  BlockTxnPayload,
  PrefilledTx,
} from "./messages.js";
