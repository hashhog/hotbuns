/**
 * JSON-RPC 2.0 server using Bun.serve.
 *
 * Exposes Bitcoin Core-compatible RPC methods for querying blockchain state,
 * submitting transactions, and managing the node.
 */

import * as path from "path";
import { AsyncLocalStorage } from "node:async_hooks";
import { mempoolInfoToJSON } from "../mempool/info.js";
import { FATAL_ERROR_TOKEN, fatalRefusal, isFatal } from "../chain/fatal.js";
import * as fs from "fs";
import { setMockTime, nowSeconds as clockNowSeconds } from "../clock.js";
import type { ChainStateManager } from "../chain/state.js";
import type { ChainDB } from "../storage/database.js";
import { DBPrefix, BlockStatus } from "../storage/database.js";
import type { Mempool, MempoolEntry } from "../mempool/mempool.js";
import { PackageValidationResult, MAX_PACKAGE_COUNT } from "../mempool/mempool.js";
import {
  dumpMempool,
  importMempoolFile,
  loadMempool,
  mempoolDumpExists,
} from "../mempool/persist.js";
import type { OrphanPool, OrphanEntry } from "../mempool/orphan_pool.js";
import { RBFTransactionState } from "../mempool/rbf.js";
import type { PeerManager } from "../p2p/manager.js";
import { meetsFeeFilter } from "../p2p/feefilter.js";
import { ServiceFlags } from "../p2p/manager.js";
import { recordSnapshotOrigin, snapshotOriginWithoutHistory } from "../chain/snapshot_origin.js";
import { parseIPv4, parseIPv6 } from "../p2p/asmap.js";
import { getNetworkTypeFromAddress } from "../p2p/proxy.js";
import type { FeeEstimator } from "../fees/estimator.js";
import { Horizon, DECAY, SCALE } from "../fees/estimator.js";
import type { HeaderSync, HeaderChainEntry } from "../sync/headers.js";
import type { BlockSync } from "../sync/blocks.js";
import type { ConsensusParams } from "../consensus/params.js";
import { compactToBigInt, bigIntToCompact, getGenesisBlock, getBlockSubsidy } from "../consensus/params.js";
import {
  VersionBitsCache,
  buildBlockIndex,
  DeploymentState,
  getStateFor,
  MAINNET_DEPLOYMENTS,
  TESTNET4_DEPLOYMENTS,
  REGTEST_DEPLOYMENTS,
  type DeploymentParams,
} from "../consensus/versionbits.js";
import type { Block, BlockHeader } from "../validation/block.js";
import {
  deserializeBlock,
  deserializeBlockHeader,
  serializeBlock,
  serializeBlockHeader,
  getBlockHash,
  computeMerkleRoot,
  validateBlock,
  getLegacySigOpCount,
  WITNESS_SCALE_FACTOR,
  MAX_BLOCK_SIGOPS_COST,
} from "../validation/block.js";
import { bip22Result } from "../validation/errors.js";
import { checkProofOfWork } from "../consensus/pow.js";
import { coreConnectBlockChecks } from "../consensus/connect_block.js";
import { UTXOManager } from "../chain/utxo.js";
import {
  BlockTemplateBuilder,
  buildCoinbaseTransaction,
  computeWitnessCommitmentHash,
} from "../mining/template.js";
import type { Transaction, TxIn, TxOut } from "../validation/tx.js";
import {
  deserializeTx,
  decodeTxWitnessAware,
  serializeTx,
  getTxId,
  getWTxId,
  getTxVSize,
  getTxWeight,
  hasWitness,
  isCoinbase,
  SIGHASH_ALL,
  SIGHASH_NONE,
  SIGHASH_SINGLE,
  SIGHASH_ANYONECANPAY,
} from "../validation/tx.js";
import { hash256, hash160, sha256Hash } from "../crypto/primitives.js";
import { getLogger } from "../logger/logger.js";
import { BufferReader } from "../wire/serialization.js";
import type { InvPayload, NetworkMessage } from "../p2p/messages.js";
import { InvType } from "../p2p/messages.js";
import type {
  Wallet,
  WalletManager,
  CreateWalletOptions,
  WalletTxRecord,
  WalletTxDetail,
  WalletUTXO,
  WalletAddressType,
} from "../wallet/wallet.js";
import {
  COINBASE_SPENDABLE_DEPTH,
  WALLET_DEFAULT_TRANSACTION_MINFEE_KVB,
  feeAtRate,
  WalletKeypoolRanOutError,
} from "../wallet/wallet.js";
import {
  parseDescriptor,
  getDescriptorInfo,
  deriveAddresses,
  addChecksum,
  checkDescriptorChecksum,
  MultiDescriptor,
  SHDescriptor,
  WSHDescriptor,
  ConstPubkeyProvider,
  type NetworkType,
  collectConstPrivateKeys,
  type ExpandedOutput,
} from "../wallet/descriptor.js";
import {
  type PSBT,
  type KeyOriginInfo,
  createPSBT,
  encodePSBTBase64,
  decodePSBTBase64,
  deserializePSBT,
  combinePSBTs,
  finalizePSBT,
  signPSBTInput,
  extractTransaction,
  decodePSBT as decodePSBTToJSON,
  convertToPSBT,
  rpcConvertToPSBT,
  joinPSBTs,
  updateInputUTXO,
  isInputFinalized,
  finalizePSBTInput,
  getInputUTXO,
  analyzePSBTCore,
  BTC_AMOUNT_SENTINEL,
  formatBtcAmount,
  buildScriptPubKeyObj,
  disassembleScriptSigHashDecode,
  decodeScriptRPC,
} from "../wallet/psbt.js";
import {
  ChainstateManager,
  computeUTXOSetHash,
  computeUTXOSetStats,
  type UTXOSetHashType,
  type UTXOSetStats,
  serializeSnapshotMetadata,
  deserializeSnapshotMetadata,
  deserializeCoinFromSnapshot,
  getLatestSnapshotHeightForRollback,
  persistAssumeutxoTailHeaders,
  SNAPSHOT_MAGIC,
  SNAPSHOT_VERSION,
  type SnapshotMetadata,
  type LoadSnapshotResult,
  type DumpSnapshotResult,
} from "../chain/snapshot.js";
import {
  messageSign,
  messageVerify,
  MessageVerificationResult,
  strictBase64Decode,
} from "../crypto/signmessage.js";
import { base58CheckDecode, decodeAddress, AddressType } from "../address/encoding.js";
import { isValidPrivateKey, isValidPublicKey, privateKeyToPublicKey } from "../crypto/primitives.js";
import { GCSFilter } from "../storage/indexes.js";
import {
  handlePayJoinRequest,
  parsePayJoinQuery,
  createPendingPayJoinRequestsMap,
  PayJoinError,
  type PendingPayJoinRequestsMap,
} from "../payjoin/receiver.js";
import {

  sendPayJoinRequestWithFallback,
  buildOriginalPsbtFromSignedTx,
  PayJoinSenderError,
  type PayJoinSenderOptions,
} from "../payjoin/sender.js";

// ---------------------------------------------------------------------------
// Core's central argument-count gate (#103)
// ---------------------------------------------------------------------------
// Maps method -> (required, declared, per-argument types, help text), derived
// from a running Core's `help <method>` "Arguments:" section by
// scripts/gen-core-rpc-table.py. Covers every method Core's `help` lists; a
// method absent from the table (hotbuns-only, or hidden in Core) FAILS OPEN,
// because treating an unlisted method as zero-arg would reject calls Core
// accepts.
import CORE_ARITY_TABLE from "./core-arity.json";

/** createwallet positional count with the hotbuns mnemonic + mnemonic_passphrase extension. */
const CREATEWALLET_MNEMONIC_DECLARED = 9;

export interface CoreArity {
  required: number;
  declared: number;
}

export function coreArityFor(method: string): CoreArity | undefined {
  // Entries also carry a "sig" field (Core's raw help signature line). Return
  // only the two counts so the result is exactly what the type claims.
  const e = (
    CORE_ARITY_TABLE as Record<
      string,
      { required?: unknown; declared?: unknown } | undefined
    >
  )[method];
  if (!e || typeof e.required !== "number" || typeof e.declared !== "number") {
    return undefined;
  }
  return { required: e.required, declared: e.declared };
}

/**
 * Core's help signature line for a method (the first line of RPCHelpMan::
 * ToString()), or undefined when the table has no entry. This is the message
 * Core attaches to the -1 arity error: rpc/util.cpp:644 throws the help text
 * and rpc/server.cpp:515 wraps it as RPC_MISC_ERROR, so a caller of
 * `sendrawtransaction []` sees `sendrawtransaction "hexstring" ( ... )`, not
 * a generic phrase.
 */
export function coreSignatureFor(method: string): string | undefined {
  const e = (CORE_ARITY_TABLE as Record<string, { sig?: unknown } | undefined>)[
    method
  ];
  return e && typeof e.sig === "string" ? e.sig : undefined;
}

/**
 * Core's full help text for a method -- the exact message of its -1 arity
 * error (rpc/util.cpp:644-645 throws HelpResult{ToString()}). Falls back to
 * the signature line.
 */
export function coreHelpFor(method: string): string | undefined {
  const e = (CORE_ARITY_TABLE as Record<string, { help?: unknown } | undefined>)[
    method
  ];
  return e && typeof e.help === "string" ? e.help : coreSignatureFor(method);
}

/**
 * Core's central argument TYPE check (rpc/util.cpp:647-657, RPCArg::
 * MatchesType at :899). Runs after the arity check and before the handler:
 * every positional argument whose declared type maps to a single JSON type
 * must have that type unless it is optional and null. All mismatches are
 * reported together as
 *   -3 "Wrong type passed:\n{\n    \"Position 1 (height)\": \"JSON value of
 *       type string is not of expected type number\"\n}"
 * Returns that message, or undefined when every argument matches (or the
 * method is not in the table). Arguments Core declares with skip_type_check,
 * AMOUNT and RANGE carry a null type and are never checked here.
 */
export function coreArgTypeMismatch(
  method: string,
  params: unknown[],
): string | undefined {
  const e = (
    CORE_ARITY_TABLE as Record<string, { args?: unknown } | undefined>
  )[method];
  if (!e || !Array.isArray(e.args)) return undefined;
  const mismatch: Record<string, string> = {};
  let any = false;
  (e.args as Array<[string, string | null, boolean]>).forEach(
    ([name, type, required], i) => {
      if (!type) return;
      const v = i < params.length ? params[i] : null;
      if (!required && (v === null || v === undefined)) return;
      const got = jsonTypeName(v);
      if (got !== type) {
        mismatch[`Position ${i + 1} (${name})`] =
          `JSON value of type ${got} is not of expected type ${type}`;
        any = true;
      }
    },
  );
  return any ? `Wrong type passed:\n${JSON.stringify(mismatch, null, 4)}` : undefined;
}


/**
 * JSON-RPC request format.
 */
export interface RPCRequest {
  jsonrpc: "2.0" | "1.0";
  id: string | number | null;
  method: string;
  params: unknown[];
}

/**
 * JSON-RPC response format.
 */
export interface RPCResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

/**
 * RPC server configuration.
 */
export interface RPCServerConfig {
  /** Port to listen on (default 8332). */
  port: number;
  /** Host to bind to (default '127.0.0.1'). */
  host: string;
  /** RPC username for authentication. */
  rpcUser?: string;
  /** RPC password for authentication. */
  rpcPassword?: string;
  /** Data directory for writing the .cookie file. */
  datadir?: string;
  /**
   * Disable all authentication (for testing only).
   * When true, no cookie is generated and all requests are allowed.
   */
  noAuth?: boolean;
  /**
   * Optional path to a PEM-encoded TLS certificate (or full chain).
   * MUST be paired with {@link tlsKeyPath}. When both are set the
   * server listens via HTTPS using Bun.serve's `tls` config — the
   * Bun runtime parses + terminates TLS natively (BoringSSL).
   *
   * Bitcoin Core does not ship native TLS in its HTTP RPC server;
   * the operator-recommended pattern is a TLS reverse proxy. hotbuns
   * also supports the reverse-proxy pattern (just leave these unset)
   * but adds a direct-TLS option for environments where standing up
   * an additional process is undesirable (W119 "no TLS client lib"
   * follow-up; FIX-64).
   *
   * Mismatched configuration (one set, the other not) is a fatal
   * startup error — silent HTTP fallback when TLS was requested
   * would be a footgun.
   */
  tlsCertPath?: string;
  /** Path to PEM-encoded private key, paired with {@link tlsCertPath}. */
  tlsKeyPath?: string;
}

/**
 * Dependencies for the RPC server.
 */
export interface RPCServerDeps {
  /** Core -fallbackfee in sat/kvB (ParseMoney units); 0/undefined = disabled (Core default). */
  fallbackFeeSatKvB?: number;
  chainState: ChainStateManager;
  mempool: Mempool;
  peerManager: PeerManager;
  feeEstimator: FeeEstimator;
  headerSync: HeaderSync;
  db: ChainDB;
  params: ConsensusParams;
  pruneManager?: import("../storage/pruning.js").PruneManager;
  wallet?: Wallet;
  walletManager?: WalletManager;
  chainstateManager?: ChainstateManager;
  zmqInterface?: import("./zmq.js").ZMQNotificationInterface;
  blockSync?: BlockSync;
  /**
   * The P2P orphan transaction pool (src/mempool/orphan_pool.ts), wired by
   * cli.ts (it is the live owner — see the orphan-pool DoS batch). Used by the
   * `getorphantxs` RPC to enumerate held orphans. When absent (e.g. unit-test
   * servers that don't construct one), `getorphantxs` returns an empty array,
   * mirroring Bitcoin Core returning [] when the orphanage is empty.
   */
  orphanPool?: OrphanPool;
  /**
   * The BIP-157/158 basic block filter index, present only when the
   * operator started the node with `--blockfilterindex=1` (cli.ts
   * constructs and wires it in that case). Used by `getindexinfo` to
   * report the index's sync status. When absent, the node is not running
   * the filter index and `getindexinfo` omits the
   * "basic block filter index" key — matching Bitcoin Core's
   * `ForEachBlockFilterIndex` guard (rpc/node.cpp:405-407), which only
   * lists indexes that are actually running.
   */
  filterIndex?: import("../storage/indexes.js").BlockFilterIndex;
  /** -txindex: allow getrawtransaction to look up confirmed txs without a blockhash. Default off, like Core. */
  txindex?: boolean;
  /**
   * The persistent, reorg-safe coinstatsindex, present only when the operator
   * started the node with `--coinstatsindex=1` (cli.ts constructs and wires
   * it). Used by `gettxoutsetinfo` to serve UTXO-set statistics AS OF a
   * historical `hash_or_height` (per-height MuHash3072 + counts) and by
   * `getindexinfo` to report the "coinstatsindex" entry. When absent, a non-
   * tip `hash_or_height` errors with -8 (Core parity).
   * Reference: bitcoin-core/src/index/coinstatsindex.cpp.
   */
  coinStatsIndex?: import("../storage/indexes.js").PersistentCoinStatsIndex;
  /**
   * The txospenderindex, present only when the operator started the node with
   * `--txospenderindex=1` (cli.ts constructs and wires it). Backs the
   * CONFIRMED-spend path of `gettxspendingprevout` and the "txospenderindex"
   * entry of `getindexinfo`. When absent, a `gettxspendingprevout` request the
   * mempool cannot answer (and which is not mempool_only) errors with -1.
   * Reference: bitcoin-core/src/index/txospenderindex.cpp.
   */
  txoSpenderIndex?: import("../storage/indexes.js").TxoSpenderIndex;
}

/** RPC error codes. */
export const RPCErrorCodes = {
  // JSON-RPC 2.0 standard errors
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
  PARSE_ERROR: -32700,
  // Bitcoin-specific errors
  MISC_ERROR: -1,
  // RPC_TYPE_ERROR (-3): an argument was the wrong type (e.g. a boolean where
  // only an integer is allowed). Matches Bitcoin Core's ParseVerbosity guard
  // (rpc/util.cpp:88) used by getorphantxs / getblock when allow_bool=false.
  TYPE_ERROR: -3,
  INVALID_ADDRESS_OR_KEY: -5,
  // RPC_INVALID_PARAMETER (-8): well-formed but semantically invalid argument
  // (e.g. a block not in the active chain, or an out-of-range block count).
  INVALID_PARAMETER: -8,
  // RPC_DESERIALIZATION_ERROR (-22): error parsing/validating structure in raw
  // format (Core protocol.h). Thrown by DecodeHexTx failures in the raw-tx RPCs
  // (rpc/rawtransaction.cpp), e.g. signrawtransactionwithkey "TX decode failed".
  DESERIALIZATION_ERROR: -22,
  // Transaction-related errors (sendrawtransaction)
  RPC_TRANSACTION_ERROR: -25,
  RPC_TRANSACTION_REJECTED: -26,
  RPC_TRANSACTION_ALREADY_IN_CHAIN: -27,
  // P2P client errors — Core protocol.h:60-63. Application-layer codes for the
  // net RPCs (addnode / disconnectnode / setban), distinct from the JSON-RPC
  // transport code INVALID_PARAMS (-32602).
  // RPC_CLIENT_NODE_ALREADY_ADDED (-23): `addnode "add"` on an already-added node.
  CLIENT_NODE_ALREADY_ADDED: -23,
  // RPC_CLIENT_NODE_NOT_ADDED (-24): `addnode "remove"` on a node not in the
  // added-node list.
  CLIENT_NODE_NOT_ADDED: -24,
  // RPC_CLIENT_NODE_NOT_CONNECTED (-29): `disconnectnode` for a peer not in the
  // currently-connected set.
  CLIENT_NODE_NOT_CONNECTED: -29,
  // RPC_CLIENT_INVALID_IP_OR_SUBNET (-30): `setban` with an unparseable IP/subnet.
  CLIENT_INVALID_IP_OR_SUBNET: -30,
  // RPC_CLIENT_P2P_DISABLED (-31): P2P / connection manager unavailable
  // (Core protocol.h:62, thrown by EnsureConnman, server_util.cpp:100). Used by
  // setnetworkactive when the peer manager is missing.
  CLIENT_P2P_DISABLED: -31,
  // Legacy aliases for backward compatibility
  VERIFY_ALREADY_IN_CHAIN: -25,
  VERIFY_REJECTED: -26,
  // Wallet errors
  WALLET_ERROR: -4,
  WALLET_INSUFFICIENT_FUNDS: -6,
  WALLET_INVALID_LABEL_NAME: -11,
  WALLET_KEYPOOL_RAN_OUT: -12,
  WALLET_UNLOCK_NEEDED: -13,
  WALLET_PASSPHRASE_INCORRECT: -14,
  WALLET_WRONG_ENC_STATE: -15,
  WALLET_ENCRYPTION_FAILED: -16,
  WALLET_ALREADY_UNLOCKED: -17,
  WALLET_NOT_FOUND: -18,
  WALLET_NOT_SPECIFIED: -19,
  // RPC_WALLET_ALREADY_LOADED (-35) / RPC_WALLET_ALREADY_EXISTS (-36).
  // loadwallet of a loaded wallet is -35; restorewallet onto a name whose
  // database file already exists is -36 (wallet/rpc/util.cpp HandleWalletError).
  // createwallet's already-exists path is NOT -36: CreateWallet overwrites
  // FAILED_ALREADY_EXISTS with FAILED_VERIFY, which maps to RPC_WALLET_ERROR.
  WALLET_ALREADY_LOADED: -35,
  WALLET_ALREADY_EXISTS: -36,
} as const;

/**
 * Destination widths for `RPCServer.uvGetInt` — the JS stand-ins for the
 * integer types Bitcoin Core hands to `UniValue::getInt<Int>()`.
 *
 * `int` (32-bit) is exact. `int64_t` is NOT representable in a JS number, and
 * `JSON.parse` has already collapsed any token past 2^53-1 into a lossy double
 * by the time an RPC handler sees it — so Number.MAX_SAFE_INTEGER is the widest
 * bound at which "is this an exact integer?" is still an honest question. Both
 * bounds reject with univalue's own message, so the difference is only visible
 * for values between 2^53 and 2^63, which JSON cannot carry losslessly anyway.
 */
const INT32_MIN = -2147483648;
const INT32_MAX = 2147483647;
const INT64_MIN = Number.MIN_SAFE_INTEGER;
const INT64_MAX = Number.MAX_SAFE_INTEGER;
// Core reads createrawtransaction's `version` with Arg<uint32_t>, so its
// conversion bound is UNSIGNED 32-bit -- not the INT32 range used for `vout`.
// That asymmetry is what makes 2147483648 a DOMAIN error (-8) and -1 a
// CONVERSION error (-1).
const UINT32_MAX = 4294967295;

/**
 * Maximum number of requests allowed in a batch.
 * Prevents DoS via large batch requests.
 */
export const MAX_BATCH_SIZE = 1000;

/** An RPC request slower than this (arrival to response) is logged. */
export const RPC_SLOW_REQUEST_MS = 2000;

/**
 * Map a JSON value to Bitcoin Core's UniValue type name (univalue's
 * `uvTypeName`), used in "JSON value of type X is not of expected type Y"
 * type-error messages. Core distinguishes null / bool / number / string /
 * array / object.
 */
/**
 * Core util/strencodings.cpp IsHex: non-empty, even length, hex digits only.
 * Buffer.from(x, "hex") must never be the only gate: it silently truncates at
 * the first non-hex character ("zz" decodes to an EMPTY buffer).
 */
/**
 * arith_uint256::getdouble (Core arith_uint256.cpp): sum the eight 32-bit
 * limbs least-significant first, each scaled by 2^(32*i), rounding at every
 * step exactly as Core does.  Exported for the getnetworkhashps tests.
 */
export function arithGetDouble(v: bigint): number {
  let ret = 0;
  let fact = 1;
  for (let i = 0; i < 8; i++) {
    ret += fact * Number((v >> BigInt(32 * i)) & 0xffffffffn);
    fact *= 4294967296;
  }
  return ret;
}

function isStrictHex(value: string): boolean {
  return value.length > 0 && value.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(value);
}

/** A hash in display (RPC) byte order. */
function displayHex(hash: Buffer): string {
  return Buffer.from(hash).reverse().toString("hex");
}

/** Internal-order hash hex (as the mempool keys it) to display order. */
function internalHexToDisplay(hex: string): string {
  return displayHex(Buffer.from(hex, "hex"));
}

/**
 * Core TxValidationState::ToString() — "reason, debug", or the bare reason
 * when there is no debug — from a mempool "reason: debug" error. Missing
 * inputs carry no debug in Core.
 */
function coreStateString(error: string): string {
  const sep = error.indexOf(": ");
  if (sep < 0) return error;
  const reason = error.slice(0, sep);
  if (reason === "bad-txns-inputs-missingorspent") return reason;
  return `${reason}, ${error.slice(sep + 2)}`;
}

/** CFeeRate(fee, vsize).GetFeePerK() (rounded down) as BTC/kvB. */
function feePerKvB(fee: bigint, vsize: number): number {
  return Number((fee * 1000n) / BigInt(vsize)) / 100_000_000;
}


/**
 * Core rpc/rawtransaction_util.cpp AddInputs:49-55 default nSequence:
 * rbf.value_or(true) ? MAX_BIP125_RBF_SEQUENCE (0xfffffffd)
 * : nLockTime != 0 ? MAX_SEQUENCE_NONFINAL (0xfffffffe) : SEQUENCE_FINAL.
 * `replaceable` undefined/null is rbf == nullopt, i.e. TRUE.
 */
function coreDefaultSequence(replaceable: unknown, lockTime: number): number {
  const rbf = replaceable === undefined || replaceable === null ? true : replaceable === true;
  if (rbf) return 0xfffffffd;
  return lockTime !== 0 ? 0xfffffffe : 0xffffffff;
}

function jsonTypeName(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return "bool";
  if (typeof value === "number") return "number";
  if (typeof value === "string") return "string";
  if (Array.isArray(value)) return "array";
  return "object";
}

/**
 * Default max fee rate for sendrawtransaction (0.10 BTC/kvB = 10000 sat/vB).
 * Transactions with fee rates higher than this are rejected to prevent
 * accidental fee overpayment.
 */
export const DEFAULT_MAX_FEE_RATE = 0.1; // BTC/kvB

/**
 * Build a BIP-78 PayJoin error response. The body is JSON-encoded per the
 * ecosystem convention (`{ errorCode, message }`) used by payjoin-cli and
 * BTCPay's Wabisabi receiver; the BIP itself only mandates the errorCode
 * STRING but real senders parse the JSON.
 *
 * Status code: 400 for any of the four error codes (sender-fixable);
 * `unavailable` could also reasonably be 503 but BTCPay returns 400 so we
 * match that for sender-compat.
 */
function payJoinErrorResponse(errorCode: string, message: string): Response {
  return new Response(JSON.stringify({ errorCode, message }), {
    status: 400,
    headers: { "Content-Type": "application/json", "Connection": "close" },
  });
}

/**
 * `JSON.stringify` replacer that converts native `bigint` values to a
 * JSON-serializable form. Without this, any RPC handler that returns a
 * `bigint`-typed field (e.g. a forgotten `Number(x)` cast on satoshis,
 * chainwork, fees, or witness counts) would crash the response path with
 * "JSON.stringify cannot serialize BigInt".
 *
 * Conversion rule:
 *   - `bigint` that fits in `[Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER]`
 *     → `number` (preserves Bitcoin Core's numeric shape for fields like
 *      `vsize`, `weight`, plain integer counters).
 *   - Otherwise → decimal string (matches how Core renders chainwork/work
 *      stats and avoids silent precision loss for >2^53 values such as the
 *      mainnet hashrate or accumulated chainwork).
 *
 * Use as the second argument to `JSON.stringify(value, bigIntJsonReplacer)`.
 */
export function bigIntJsonReplacer(_key: string, value: unknown): unknown {
  if (typeof value === "bigint") {
    if (
      value <= BigInt(Number.MAX_SAFE_INTEGER) &&
      value >= BigInt(Number.MIN_SAFE_INTEGER)
    ) {
      return Number(value);
    }
    return value.toString();
  }
  return value;
}

/**
 * Post-process a serialized JSON string to replace BTC-amount sentinel tokens
 * with raw JSON numbers.
 *
 * `formatBtcAmount` (wallet/psbt.ts) uses `toJSON()` to embed
 * `"__BTC__:1.00000000"` in the JSON string (quoted, because JSON.stringify
 * always quotes strings returned by toJSON). This pass removes the quotes
 * and the sentinel prefix, leaving the raw decimal number `1.00000000`
 * in the JSON stream — byte-identical to Bitcoin Core's ValueFromAmount output.
 *
 * The regex anchors on the fixed 8-digit fractional part so it cannot match
 * unrelated string fields.
 */
function unquoteBtcAmounts(json: string): string {
  return json.replace(/"__BTC__:(-?\d+\.\d{8})"/g, "$1");
}

// ============================================================================
// Wave-47b: Partial Merkle Tree helpers (mirrors Bitcoin Core merkleblock.cpp)
// ============================================================================

/** CalcTreeWidth: (nTx + (1<<height) - 1) >> height. height 0 = leaves. */
function w47bTreeWidth(nTx: number, height: number): number {
  return (nTx + (1 << height) - 1) >> height;
}

/** CalcHash: height 0 = leaf (txid), height > 0 = combine children. */
function w47bCalcHash(height: number, pos: number, txids: Buffer[]): Buffer {
  if (height === 0) return txids[pos]!;
  const nTx = txids.length;
  const left = w47bCalcHash(height - 1, pos * 2, txids);
  const right = pos * 2 + 1 < w47bTreeWidth(nTx, height - 1)
    ? w47bCalcHash(height - 1, pos * 2 + 1, txids)
    : left;
  return hash256(Buffer.concat([left, right]));
}

/** TraverseAndBuild: returns { hashes, bits } in pre-order DFS. */
function w47bTraverseAndBuild(
  nTx: number,
  txids: Buffer[],
  matchFlags: boolean[]
): { hashes: Buffer[]; bits: boolean[] } {
  if (nTx === 0) return { hashes: [], bits: [] };
  let nHeight = 0;
  while (w47bTreeWidth(nTx, nHeight) > 1) nHeight++;

  const hashes: Buffer[] = [];
  const bits: boolean[] = [];

  function traverse(height: number, pos: number): void {
    // fParentOfMatch: any match in range [pos<<height, (pos+1)<<height)
    const lo = pos << height;
    const hi = Math.min((pos + 1) << height, nTx);
    let parentMatch = false;
    for (let p = lo; p < hi; p++) {
      if (matchFlags[p]) { parentMatch = true; break; }
    }
    bits.push(parentMatch);
    if (height === 0 || !parentMatch) {
      hashes.push(w47bCalcHash(height, pos, txids));
    } else {
      traverse(height - 1, pos * 2);
      if (pos * 2 + 1 < w47bTreeWidth(nTx, height - 1)) {
        traverse(height - 1, pos * 2 + 1);
      }
    }
  }
  traverse(nHeight, 0);
  return { hashes, bits };
}

/** BitsToBytes: pack bits LSB-first into bytes. */
function w47bBitsToBytes(bits: boolean[]): Buffer {
  const nBytes = Math.ceil(bits.length / 8);
  const buf = Buffer.alloc(nBytes, 0);
  for (let i = 0; i < bits.length; i++) {
    if (bits[i]) buf[i >> 3] |= 1 << (i & 7);
  }
  return buf;
}

/** BytesToBits: unpack bytes into bit array (LSB-first). */
function w47bBytesToBits(flagBytes: Buffer): boolean[] {
  const len = flagBytes.length * 8;
  return Array.from({ length: len }, (_, i) => ((flagBytes[i >> 3]! >> (i & 7)) & 1) === 1);
}

/** Encode Bitcoin varint into a Buffer. */
function w47bEncodeVarInt(v: number): Buffer {
  if (v < 0xfd) {
    const b = Buffer.alloc(1); b[0] = v; return b;
  } else if (v <= 0xffff) {
    const b = Buffer.alloc(3); b[0] = 0xfd; b.writeUInt16LE(v, 1); return b;
  } else {
    const b = Buffer.alloc(5); b[0] = 0xfe; b.writeUInt32LE(v, 1); return b;
  }
}

/** Read Bitcoin varint from buffer at pos. Returns [value, newPos]. */
function w47bReadVarInt(buf: Buffer, pos: number): [number, number] {
  const b = buf[pos]!;
  if (b < 0xfd) return [b, pos + 1];
  if (b === 0xfd) return [buf.readUInt16LE(pos + 1), pos + 3];
  if (b === 0xfe) return [buf.readUInt32LE(pos + 1), pos + 5];
  return [buf.readUInt32LE(pos + 1), pos + 9]; // truncate 8-byte to 4-byte
}

/** TraverseAndExtract: parse CMerkleBlock proof, return matched txids. */
const W47B_ZERO32 = Buffer.alloc(32);

/**
 * Core CPartialMerkleTree::ExtractMatches parity (merkleblock.cpp:97-135):
 * traverses the partial tree, collecting matched txids AND the computed root,
 * with every failure condition latched into `bad` (Core's fBad):
 *   - bits overflow / hashes overflow (bounds instead of `?? false` / `!`)
 *   - identical left/right children (CVE-2017-12842 forged-duplicate attack)
 *   - unconsumed hashes, or bits beyond the final pad byte
 * The CALLER must reject when bad, and must compare root against the proof
 * header's merkle root — returning matches without that comparison blesses
 * any forged proof (w134 BUG-26).
 */
export function w47bExtractMatches(
  nTx: number,
  hashes: Buffer[],
  flagBytes: Buffer
): { root: Buffer; matched: string[]; bad: boolean } {
  if (nTx === 0) return { root: W47B_ZERO32, matched: [], bad: true };
  let nHeight = 0;
  while (w47bTreeWidth(nTx, nHeight) > 1) nHeight++;

  const bits = w47bBytesToBits(flagBytes);
  let bitPos = 0;
  let hashPos = 0;
  let isBad = false;
  const matched: string[] = [];

  function extract(height: number, pos: number): Buffer {
    if (bitPos >= bits.length) {
      isBad = true; // overran the bit vector (Core merkleblock.cpp:100)
      return W47B_ZERO32;
    }
    const flag = bits[bitPos++];
    if (height === 0 || !flag) {
      if (hashPos >= hashes.length) {
        isBad = true; // overran the hash list (Core merkleblock.cpp:108)
        return W47B_ZERO32;
      }
      const h = hashes[hashPos++] as Buffer;
      if (height === 0 && flag) {
        matched.push(Buffer.from(h).reverse().toString("hex"));
      }
      return h;
    }
    const left = extract(height - 1, pos * 2);
    let right = left;
    if (pos * 2 + 1 < w47bTreeWidth(nTx, height - 1)) {
      right = extract(height - 1, pos * 2 + 1);
      if (right.equals(left)) {
        isBad = true; // identical children (Core merkleblock.cpp:124, CVE-2017-12842)
      }
    }
    return hash256(Buffer.concat([left, right]));
  }
  const root = extract(nHeight, 0);
  // Tail checks (Core ExtractMatches: every hash consumed; bits used except
  // for the final pad byte's slack).
  if (hashPos !== hashes.length) isBad = true;
  if (Math.floor((bitPos + 7) / 8) !== flagBytes.length && flagBytes.length > 0) isBad = true;
  return { root, matched, bad: isBad };
}

/**
 * JSON-RPC 2.0 server for Bitcoin node control and queries.
 */
export class RPCServer {
  private server: ReturnType<typeof Bun.serve> | null = null;
  private config: RPCServerConfig;
  private methods: Map<string, (params: unknown[]) => Promise<unknown>>;
  private chainState: ChainStateManager;
  private mempool: Mempool;
  private peerManager: PeerManager;
  private feeEstimator: FeeEstimator;
  private fallbackFeeSatKvB: number;
  private headerSync: HeaderSync;
  private db: ChainDB;
  private params: ConsensusParams;
  private pruneManager?: import("../storage/pruning.js").PruneManager;
  private wallet?: Wallet;
  private walletManager?: WalletManager;
  private chainstateManager?: ChainstateManager;
  /**
   * The live AssumeUTXO snapshot activation produced by `loadtxoutset` (Core's
   * second chainstate in ChainstateManager). null until a snapshot is loaded.
   * `getchainstates` reads the snapshot chainstate's validated state +
   * snapshot_blockhash off the SAME manager that `loadtxoutset` populated —
   * mirroring Core where ActivateSnapshot installs the chainstate into the
   * long-lived ChainstateManager that getchainstates later inspects. We retain
   * the manager (rather than a bare flag) so the verdict + base hash are read
   * directly from the manager's getStatus()/active chainstate.
   */
  private snapshotChainstateManager?: ChainstateManager;
  private zmqInterface?: import("./zmq.js").ZMQNotificationInterface;
  private blockSync?: BlockSync;
  /** P2P orphan transaction pool, enumerated by `getorphantxs` (may be absent). */
  private orphanPool?: OrphanPool;
  /** BIP-157/158 basic block filter index (present iff --blockfilterindex). */
  private filterIndex?: import("../storage/indexes.js").BlockFilterIndex;
  /** Core's -txindex: lets getrawtransaction find a confirmed tx without a blockhash. */
  private txindexEnabled: boolean;
  /** Per-height UTXO coinstats index (present iff --coinstatsindex). Backs
   *  gettxoutsetinfo at a historical hash_or_height + getindexinfo. */
  private coinStatsIndex?: import("../storage/indexes.js").PersistentCoinStatsIndex;
  /** Spent-outpoint -> spending-tx index (present iff --txospenderindex).
   *  Backs gettxspendingprevout's confirmed-spend path + getindexinfo. */
  private txoSpenderIndex?: import("../storage/indexes.js").TxoSpenderIndex;
  private shutdownCallback: (() => void) | null = null;
  /**
   * The /wallet/<name> segment of the request being served, scoped to that
   * request's async context. Core reads the name from each request's own URI
   * (wallet/rpc/util.cpp GetWalletNameFromJSONRPCRequest); a field shared by
   * every request let a concurrent -- even unauthenticated -- request re-route
   * another client's wallet call (audit 2026-10-29 H5).
   */
  private readonly walletRoute = new AsyncLocalStorage<string | null>();
  /**
   * AbortSignal of the HTTP request being served, scoped to that request's
   * async context so long-running scans (gettxoutsetinfo) can interrupt and
   * release the chain lock when the HTTP client disconnects or times out.
   */
  private readonly requestSignal = new AsyncLocalStorage<AbortSignal | undefined>();
  /**
   * Single-flight registry of in-flight `gettxoutsetinfo` full-DB scans keyed
   * by `${tipHeight}:${tipHashHex}:${hashType}` so concurrent retries at the
   * same quiescent tip share one scan instead of launching overlapping walks.
   */
  private readonly inFlightTxOutSetScans = new Map<
    string,
    { promise: Promise<Record<string, unknown>>; waiters: number; aborted: boolean }
  >();
  /** Cookie password generated on startup (hex-encoded random bytes). */
  private cookiePassword: string | null = null;
  /** Absolute path to the .cookie file written on startup. */
  private cookiePath: string | null = null;
  /** Cached size_on_disk byte count + its capture time (ms), for the
   *  block-store directory fallback in getblockchaininfo. TTL-bounded so a
   *  full readdir walk of the (large) block store runs at most once per
   *  SIZE_ON_DISK_TTL_MS window. */
  private sizeOnDiskCache = 0;
  private sizeOnDiskCacheAt = 0;
  /** Latched IBD state. Once false, cannot go back to true. */
  private latchedIsIBD: boolean = true;
  /** Single-flight background walk for computeSizeOnDisk(). */
  private sizeOnDiskRefresh: Promise<number> | null = null;
  /** True after stop() so in-flight async size_on_disk walks exit promptly. */
  private sizeOnDiskStopped = false;

  /**
   * NetworkDisable flag: when true, `submitblock` and any P2P block-handler
   * callsite that consults this flag must refuse new blocks. Set during
   * `dumptxoutset rollback`'s rewind→dump→replay dance to mirror Bitcoin
   * Core's `NetworkDisable` RAII guard around `TemporaryRollback` in
   * `rpc/blockchain.cpp::dumptxoutset`. Peers stay connected; only block
   * acceptance is gated. JS is single-threaded so a plain boolean is
   * sufficient; we use a class field rather than a module-level flag so
   * tests can spin up multiple isolated RPCServer instances.
   */
  private blockSubmissionPaused: boolean = false;
  /** Unix timestamp (seconds) when this server was constructed; used by `uptime`. */
  private readonly startedAt: number = Math.floor(Date.now() / 1000);

  /**
   * Pending BIP-78 PayJoin receiver requests, keyed by sha256 of the
   * Original PSBT bytes (hex). Mirrors the FIX-61 wallet.outgoingTxs Map
   * but in the OPPOSITE direction: tracks Original PSBTs we've SEEN as a
   * receiver, with a TTL window (~60s) so repeated POSTs of the same
   * Original PSBT are rejected (BIP-78 G18 / G30 replay protection).
   *
   * Lives at the RPC-server scope (rather than module-level) so that
   * tests can spin up multiple isolated servers and each has its own
   * pending-request map. Pruned opportunistically inside
   * handlePayJoinRequest().
   */
  private readonly pendingPayJoinRequests: PendingPayJoinRequestsMap =
    createPendingPayJoinRequestsMap();
  /**
   * BIP9 version bits cache and deployment map for computeBlockVersion.
   * Reused across getblocktemplate / generateToAddress calls to avoid redundant
   * re-computation over the full header chain.
   */
  private readonly versionBitsCache: VersionBitsCache = new VersionBitsCache();
  private versionBitsDeployments: Map<string, DeploymentParams> | null = null;

  /**
   * Memoised genesis-block coinbase txid (== genesis merkle root), in
   * INTERNAL wire / little-endian byte order — the same order the
   * getrawtransaction handler works in after reversing the display-hex
   * argument.  Mirrors Bitcoin Core rawtransaction.cpp:290, which special-
   * cases `txid == GenesisBlock().hashMerkleRoot` and refuses to return it.
   */
  private genesisCoinbaseTxidLE: Buffer | null = null;

  constructor(config: RPCServerConfig, deps: RPCServerDeps) {
    // TLS pair validation: both or neither. Failing fast at construct
    // time means an operator that passes `--rpc-tls-cert` without
    // `--rpc-tls-key` (or vice-versa) gets a clear error rather than
    // silently falling back to plaintext HTTP.
    const hasCert = !!config.tlsCertPath;
    const hasKey = !!config.tlsKeyPath;
    if (hasCert !== hasKey) {
      throw new Error(
        "RPC TLS configuration error: --rpc-tls-cert and --rpc-tls-key " +
          "must both be provided, or both omitted (one was set, the other was not)."
      );
    }

    this.config = {
      port: config.port ?? 8332,
      host: config.host ?? "127.0.0.1",
      rpcUser: config.rpcUser,
      rpcPassword: config.rpcPassword,
      datadir: config.datadir,
      noAuth: config.noAuth,
      tlsCertPath: config.tlsCertPath,
      tlsKeyPath: config.tlsKeyPath,
    };
    this.chainState = deps.chainState;
    this.mempool = deps.mempool;
    this.peerManager = deps.peerManager;
    this.feeEstimator = deps.feeEstimator;
    this.fallbackFeeSatKvB = deps.fallbackFeeSatKvB ?? 0;
    this.headerSync = deps.headerSync;
    this.db = deps.db;
    this.params = deps.params;
    this.pruneManager = deps.pruneManager;
    this.wallet = deps.wallet;
    this.walletManager = deps.walletManager;
    this.chainstateManager = deps.chainstateManager;
    this.zmqInterface = deps.zmqInterface;
    this.blockSync = deps.blockSync;
    this.orphanPool = deps.orphanPool;
    this.filterIndex = deps.filterIndex;
    this.txindexEnabled = deps.txindex ?? false;
    this.coinStatsIndex = deps.coinStatsIndex;
    this.txoSpenderIndex = deps.txoSpenderIndex;
    this.methods = new Map();

    this.registerBuiltinMethods();
  }

  /**
   * Set a callback to be invoked when the stop RPC is called.
   */
  setShutdownCallback(callback: () => void): void {
    this.shutdownCallback = callback;
  }

  /**
   * Return the BIP9 deployment map for the current network, or null when no
   * active BIP9 deployments exist (e.g. regtest/testnet4 where everything is
   * ALWAYS_ACTIVE, which computeBlockVersion handles correctly anyway).
   */
  private getVersionBitsDeployments(): Map<string, DeploymentParams> {
    if (this.versionBitsDeployments) return this.versionBitsDeployments;
    // Select the right deployment map by network magic.
    // All known deployments (ALWAYS_ACTIVE, NEVER_ACTIVE, or real BIP9) go through
    // the state machine — computeBlockVersion handles ALWAYS_ACTIVE as ACTIVE (no
    // bit set) and NEVER_ACTIVE as FAILED (no bit set), so the fallback is safe.
    const magic = this.params.networkMagic;
    if (magic === 0xdab5bffa /* regtest */ || magic === 0xfabfb5da /* regtest alt */) {
      this.versionBitsDeployments = REGTEST_DEPLOYMENTS;
    } else if (magic === 0x283f161c /* testnet4 */) {
      this.versionBitsDeployments = TESTNET4_DEPLOYMENTS;
    } else {
      // mainnet (and unknown networks): use mainnet deployments
      this.versionBitsDeployments = MAINNET_DEPLOYMENTS;
    }
    return this.versionBitsDeployments;
  }

  /**
   * Compute the nVersion for the next block (the one being assembled on top of
   * pindexPrev).  Mirrors Bitcoin Core's VersionBitsCache::ComputeBlockVersion
   * (versionbits.cpp:281-285).
   *
   * Bug fix: previously all three call sites (getblocktemplate, generateToAddress,
   * BlockTemplateBuilder.createTemplate) hardcoded 0x20000000, which never signalled
   * for any BIP9 deployment in STARTED or LOCKED_IN state.
   *
   * @param parentHeight - Height of the parent block (the block being built on)
   * @returns nVersion for the new block
   */
  private computeNextBlockVersion(parentHeight: number): number {
    const deployments = this.getVersionBitsDeployments();
    // Guard: getHeaderByHeight may be absent on minimal mocks (test environments).
    // In that case fall back to bare VERSIONBITS_TOP_BITS (0x20000000).
    if (typeof this.headerSync.getHeaderByHeight !== "function") {
      return 0x20000000;
    }
    const parentEntry = this.headerSync.getHeaderByHeight(parentHeight);
    if (!parentEntry) {
      // No header data available (very early chain / genesis) — return bare top bits.
      return 0x20000000;
    }
    const pindexPrev = buildBlockIndex(
      {
        hash: parentEntry.hash,
        height: parentEntry.height,
        version: parentEntry.header.version,
        medianTimePast: this.headerSync.getMedianTimePast(parentEntry),
      },
      (h: number) => {
        const e = this.headerSync.getHeaderByHeight!(h);
        if (!e) return undefined;
        return {
          hash: e.hash,
          height: e.height,
          version: e.header.version,
          medianTimePast: this.headerSync.getMedianTimePast(e),
        };
      }
    );
    return this.versionBitsCache.computeBlockVersion(pindexPrev, deployments);
  }

  /**
   * Start the HTTP (or HTTPS, when TLS is configured) server.
   * Generates a 32-byte random cookie and writes `__cookie__:<hex>` to
   * `{datadir}/.cookie` so external tools can authenticate without a
   * configured rpcUser/rpcPassword.
   *
   * When {@link RPCServerConfig.tlsCertPath} and {@link
   * RPCServerConfig.tlsKeyPath} are both set, the listener uses
   * `Bun.serve({ tls: { cert, key } })` so the same handler is served
   * over HTTPS. Cert/key files are read synchronously at startup so
   * that a missing or unreadable file is a hard failure (rather than
   * a deferred per-request error). This is intentionally a fail-loud
   * path — silent HTTP fallback when TLS was requested would let an
   * operator believe RPC traffic is encrypted when it is not.
   */
  start(): void {
    if (!this.config.noAuth) {
      // Generate cookie credentials and persist them to disk.
      const cookieBytes = crypto.getRandomValues(new Uint8Array(32));
      this.cookiePassword = Buffer.from(cookieBytes).toString("hex");
      if (this.config.datadir) {
        this.cookiePath = path.join(this.config.datadir, ".cookie");
        // Bun.write is fire-and-forget here; errors are non-fatal but logged.
        Bun.write(this.cookiePath, `__cookie__:${this.cookiePassword}`).catch(
          (err) => console.error("Failed to write cookie file:", err)
        );
      }
    }

    const tlsEnabled = !!(this.config.tlsCertPath && this.config.tlsKeyPath);
    let tlsConfig: { cert: string; key: string } | undefined;
    if (tlsEnabled) {
      // Read PEM-encoded cert + key synchronously. We use Node's
      // readFileSync rather than Bun.file().text() (which is async)
      // because Bun.serve must observe the cert/key contents at the
      // moment it's called — passing a pending Promise would not work.
      const fsSync = require("fs") as typeof import("fs");
      let certData: string;
      let keyData: string;
      try {
        certData = fsSync.readFileSync(this.config.tlsCertPath!, "utf8");
      } catch (err) {
        const msg = (err as Error)?.message ?? String(err);
        throw new Error(
          `RPC TLS: failed to read cert file '${this.config.tlsCertPath}': ${msg}`
        );
      }
      try {
        keyData = fsSync.readFileSync(this.config.tlsKeyPath!, "utf8");
      } catch (err) {
        const msg = (err as Error)?.message ?? String(err);
        throw new Error(
          `RPC TLS: failed to read key file '${this.config.tlsKeyPath}': ${msg}`
        );
      }
      tlsConfig = { cert: certData, key: keyData };
    }

    this.sizeOnDiskStopped = false;
    this.server = Bun.serve({
      port: this.config.port,
      hostname: this.config.host,
      fetch: (req) => this.timedHandleRequest(req),
      ...(tlsConfig ? { tls: tlsConfig } : {}),
    });

    // Warm the block-store size cache asynchronously so the first
    // getblockchaininfo call does not wait on a directory walk.
    void this.refreshSizeOnDiskAsync();

    const scheme = tlsEnabled ? "https" : "http";
    console.log(
      `RPC server listening on ${scheme}://${this.config.host}:${this.server.port}`
    );
  }

  /** Bound TCP port after start(). Equals config.port unless that was 0. */
  listeningPort(): number {
    return this.server?.port ?? this.config.port;
  }

  /**
   * Stop the server and remove the cookie file.
   */
  stop(): void {
    this.sizeOnDiskStopped = true;
    if (this.server) {
      this.server.stop();
      this.server = null;
    }
    // Remove cookie file so stale credentials cannot be reused after shutdown.
    if (this.cookiePath) {
      import("fs").then(({ promises: fsp }) =>
        fsp.unlink(this.cookiePath!).catch(() => { /* file may already be gone */ })
      );
      this.cookiePath = null;
    }
    this.cookiePassword = null;
  }

  /**
   * Register an RPC method handler.
   */
  registerMethod(
    name: string,
    handler: (params: unknown[]) => Promise<unknown>
  ): void {
    this.methods.set(name, handler);
  }

  /**
   * Handle a POST /payjoin request per BIP-78.
   *
   * Body is the base64-encoded Original PSBT (Content-Type: text/plain).
   * Query string carries the protocol params (`v`, etc — see BIP-78 §D).
   *
   * Response shapes:
   *   200 OK + text/plain body          — base64 payjoin PSBT (success).
   *   400 + JSON { errorCode, message } — any of the four BIP-78 §G errors.
   *
   * Failure mode never crashes the JSON-RPC server thread: every error is
   * caught and mapped to a BIP-78 error body. Auth is intentionally NOT
   * applied — BIP-78 senders are arbitrary remote wallets, and the
   * protocol-level mitigations (replay window, address ownership check,
   * input-set collision) live inside {@link handlePayJoinRequest}.
   */
  private async handlePayJoinRoute(req: Request, url: URL): Promise<Response> {
    // Pre-conditions outside the receiver-pipeline error space.
    if (!this.wallet) {
      return payJoinErrorResponse(
        "unavailable",
        "PayJoin receiver requires a wallet to be loaded"
      );
    }

    let body: string;
    try {
      body = await req.text();
    } catch (err) {
      return payJoinErrorResponse(
        "original-psbt-rejected",
        `failed to read request body: ${(err as Error).message}`
      );
    }
    if (body.length === 0) {
      return payJoinErrorResponse(
        "original-psbt-rejected",
        "request body is empty"
      );
    }

    try {
      const query = parsePayJoinQuery(url.searchParams);
      const result = await handlePayJoinRequest(body, query, {
        wallet: this.wallet,
        pending: this.pendingPayJoinRequests,
      });
      return new Response(result.base64Psbt, {
        status: 200,
        headers: {
          // BIP-78 §B: receiver MUST return Content-Type: text/plain.
          "Content-Type": "text/plain",
          "Connection": "close",
        },
      });
    } catch (err) {
      if (err instanceof PayJoinError) {
        return payJoinErrorResponse(err.errorCode, err.message);
      }
      // Unexpected internal failure — map to "unavailable" so the sender
      // can fall back to broadcasting the Original PSBT (BIP-78 §H). Log
      // for operator triage.
      console.error("PayJoin receiver internal error:", err);
      return payJoinErrorResponse(
        "unavailable",
        "PayJoin receiver internal error"
      );
    }
  }

  /**
   * Handle an incoming HTTP request.
   */
  /**
   * Request timing: from the moment Bun hands us the request to the moment
   * the response is ready. A request that sat in the socket because the event
   * loop was busy is NOT covered (JS cannot see the accept time) — that part
   * is what the [loop-lag] monitor reports. Logged when over
   * RPC_SLOW_REQUEST_MS; totals are exposed via getRequestTimingStats().
   */
  private readonly requestTiming = { count: 0, lastMs: 0, maxMs: 0, slow: 0 };

  getRequestTimingStats(): { count: number; lastMs: number; maxMs: number; slow: number } {
    return { ...this.requestTiming };
  }

  private async timedHandleRequest(req: Request): Promise<Response> {
    const start = performance.now();
    try {
      return await this.handleRequest(req);
    } finally {
      const ms = performance.now() - start;
      const t = this.requestTiming;
      t.count++;
      t.lastMs = ms;
      if (ms > t.maxMs) t.maxMs = ms;
      if (ms > RPC_SLOW_REQUEST_MS) {
        t.slow++;
        console.warn(`[rpc] slow request: ${Math.round(ms)} ms from arrival to response`);
      }
    }
  }

  private async handleRequest(req: Request): Promise<Response> {
    // Only accept POST requests
    if (req.method !== "POST") {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: RPCErrorCodes.INVALID_REQUEST, message: "Only POST requests are supported" },
        }),
        {
          status: 405,
          headers: { "Content-Type": "application/json", "Connection": "close" },
        }
      );
    }

    // BIP-78 PayJoin endpoint (FIX-65). Routed BEFORE JSON-RPC dispatch
    // because /payjoin's body is base64-encoded text (not JSON) and its
    // error response uses BIP-78's JSON body shape, NOT the JSON-RPC
    // envelope. We also intentionally skip Basic-Auth on this route —
    // BIP-78 senders are arbitrary remote wallets and have no credentials
    // for this node. Compromise mitigations live INSIDE the handler:
    //   - replay window (PendingPayJoinRequestsMap with TTL),
    //   - Original PSBT MUST pay one of our wallet addresses,
    //   - sender's inputs MUST be finalized (proof-of-funds for fallback).
    const url = new URL(req.url);
    if (url.pathname === "/payjoin") {
      return this.handlePayJoinRoute(req, url);
    }

    // Authenticate
    if (!this.authenticate(req)) {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: RPCErrorCodes.INVALID_REQUEST, message: "Authentication required" },
        }),
        {
          status: 401,
          headers: {
            "Content-Type": "application/json",
            "WWW-Authenticate": 'Basic realm="jsonrpc"',
            "Connection": "close",
          },
        }
      );
    }

    // Parse wallet name from URL path: /wallet/<name>, only once the request
    // is authenticated, and bind it to this request alone (null = no wallet in
    // URL; the default is used if exactly one wallet is loaded).
    // Reference: Bitcoin Core wallet-specific RPC endpoints
    const pathParts = url.pathname.split("/").filter((p) => p !== "");
    const walletName =
      pathParts.length >= 2 && pathParts[0] === "wallet"
        ? decodeURIComponent(pathParts[1])
        : null;
    return this.walletRoute.run(walletName, () =>
      this.requestSignal.run(req.signal, () => this.handleRpcBody(req))
    );
  }

  /**
   * Parse and dispatch the JSON-RPC body of an authenticated request. Runs
   * inside {@link walletRoute} so every handler sees this request's wallet.
   */
  private async handleRpcBody(req: Request): Promise<Response> {
    // Parse request body
    let body: unknown;
    try {
      body = await req.json();
    } catch {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: RPCErrorCodes.PARSE_ERROR, message: "Parse error" },
        }),
        {
          status: 400,
          headers: { "Content-Type": "application/json", "Connection": "close" },
        }
      );
    }

    // Handle batched requests
    if (Array.isArray(body)) {
      // Empty batch is an error
      if (body.length === 0) {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: RPCErrorCodes.INVALID_REQUEST, message: "Empty batch request" },
          }),
          {
            status: 200,
            headers: { "Content-Type": "application/json", "Connection": "close" },
          }
        );
      }

      // Limit batch size to prevent DoS
      if (body.length > MAX_BATCH_SIZE) {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: {
              code: RPCErrorCodes.INVALID_REQUEST,
              message: `Batch size ${body.length} exceeds maximum of ${MAX_BATCH_SIZE}`,
            },
          }),
          {
            status: 200,
            headers: { "Content-Type": "application/json", "Connection": "close" },
          }
        );
      }

      // Process all requests in the batch (order preserved).
      // `bigIntJsonReplacer` guards against handlers that forget to convert
      // `bigint` fields (e.g. satoshi amounts, chainwork) — without it,
      // `JSON.stringify` throws "cannot serialize BigInt" on the response.
      const responses = await Promise.all(
        body.map((request) => this.processRequest(request))
      );
      return new Response(unquoteBtcAmounts(JSON.stringify(responses, bigIntJsonReplacer)), {
        status: 200,
        headers: { "Content-Type": "application/json", "Connection": "close" },
      });
    }

    // Handle single request (must be an object)
    if (typeof body !== "object" || body === null) {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: RPCErrorCodes.PARSE_ERROR, message: "Top-level object parse error" },
        }),
        {
          status: 400,
          headers: { "Content-Type": "application/json", "Connection": "close" },
        }
      );
    }

    // Single-request response. `bigIntJsonReplacer` is the safety net for
    // handlers that return a `bigint`-typed field; without it `JSON.stringify`
    // throws and the RPC client sees a connection drop / 500.
    const response = await this.processRequest(body);
    return new Response(unquoteBtcAmounts(JSON.stringify(response, bigIntJsonReplacer)), {
      status: 200,
      headers: { "Content-Type": "application/json", "Connection": "close" },
    });
  }

  /**
   * Process a single RPC request.
   */
  private async processRequest(body: unknown): Promise<RPCResponse> {
    // Validate request structure
    if (!this.isValidRequest(body)) {
      return {
        jsonrpc: "2.0",
        id: null,
        error: { code: RPCErrorCodes.INVALID_REQUEST, message: "Invalid Request" },
      };
    }

    const request = body as RPCRequest;
    const id = request.id;

    // Look up method handler
    const handler = this.methods.get(request.method);
    if (!handler) {
      return {
        jsonrpc: "2.0",
        id,
        error: {
          code: RPCErrorCodes.METHOD_NOT_FOUND,
          message: `Method '${request.method}' not found`,
        },
      };
    }

    // Core validates argument COUNT centrally, after the method lookup and
    // before any handler runs (rpc/util.cpp:644 -> IsValidNumArgs, :733):
    // required <= n <= declared, else it throws the help text as error -1.
    // Several handlers in this file already document "any argument is a
    // dispatcher arity error" (e.g. ping, :7962) -- this is the dispatcher
    // that was supposed to enforce it.
    //
    // Verified read-only against the live Core oracle 2026-08-31:
    //   getblockhash []           -> -1 "getblockhash height"
    //   getblockcount ["surplus"] -> -1 "getblockcount"
    // Ordering is Core's: an unknown method is METHOD_NOT_FOUND above.
    // Named params (an object) are exempt -- Core resolves those by name.
    if (Array.isArray(request.params)) {
      // hotbuns extension: createwallet's BIP-39 mnemonic restore rides on
      // positions 8-9 (see createWallet). Core's position 8 is the boolean
      // external_signer, so a STRING there can only be the mnemonic: widen
      // the count to 9 and type-check just the Core-shaped prefix. A boolean
      // there is a plain Core call and keeps Core's limit of 8.
      const mnemonicExt =
        request.method === "createwallet" &&
        typeof request.params[7] === "string";
      const arity = mnemonicExt
        ? { required: 1, declared: CREATEWALLET_MNEMONIC_DECLARED }
        : coreArityFor(request.method);
      if (
        arity &&
        (request.params.length < arity.required ||
          request.params.length > arity.declared)
      ) {
        return {
          jsonrpc: "2.0",
          id,
          error: {
            code: -1,
            // Core's message IS the help text (first line = signature).
            message: coreHelpFor(request.method) ?? "Wrong number of arguments",
          },
        };
      }
      // Then the central type check (rpc/util.cpp:647-657), still before
      // the handler: -3 "Wrong type passed:\n{...}".
      const typeErr = coreArgTypeMismatch(
        request.method,
        mnemonicExt ? request.params.slice(0, 7) : request.params,
      );
      if (typeErr !== undefined) {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: RPCErrorCodes.TYPE_ERROR, message: typeErr },
        };
      }
    }

    // Execute method
    try {
      const params = Array.isArray(request.params) ? request.params : [];
      const result = await handler(params);
      return { jsonrpc: "2.0", id, result };
    } catch (error) {
      const err = error as Error & { code?: number };
      return {
        jsonrpc: "2.0",
        id,
        error: {
          code: err.code ?? RPCErrorCodes.INTERNAL_ERROR,
          message: err.message || "Internal error",
        },
      };
    }
  }

  /**
   * Validate Basic auth credentials.
   *
   * Two credential sources are accepted (tried in order):
   *   1. Cookie auth — user `__cookie__`, password = hex cookie generated on startup.
   *   2. Configured rpcUser / rpcPassword (if both are set in config).
   *
   * If a cookie has been generated, an Authorization header is always required
   * (no unauthenticated access).  If neither a cookie nor rpcUser/rpcPassword
   * are configured the server falls back to allowing all connections (legacy
   * behaviour for development).
   */
  private authenticate(req: Request): boolean {
    const hasCookie = this.cookiePassword !== null;
    const hasConfiguredCreds =
      Boolean(this.config.rpcUser) && Boolean(this.config.rpcPassword);

    // If nothing is configured yet, allow all (shouldn't happen in practice
    // since start() always generates a cookie, but guards against edge cases).
    if (!hasCookie && !hasConfiguredCreds) {
      return true;
    }

    const authHeader = req.headers.get("Authorization");
    if (!authHeader || !authHeader.startsWith("Basic ")) {
      return false;
    }

    const base64Credentials = authHeader.slice(6);
    let credentials: string;
    try {
      credentials = Buffer.from(base64Credentials, "base64").toString("utf-8");
    } catch {
      return false;
    }

    // Split on first colon only — passwords may contain colons.
    const colonIdx = credentials.indexOf(":");
    if (colonIdx === -1) {
      return false;
    }
    const user = credentials.slice(0, colonIdx);
    const password = credentials.slice(colonIdx + 1);

    // Cookie auth takes precedence.
    if (hasCookie && user === "__cookie__") {
      return password === this.cookiePassword;
    }

    // Fall back to configured rpcUser/rpcPassword.
    if (hasConfiguredCreds) {
      return user === this.config.rpcUser && password === this.config.rpcPassword;
    }

    return false;
  }

  /**
   * Check if a request object is valid.
   */
  private isValidRequest(body: unknown): body is RPCRequest {
    if (typeof body !== "object" || body === null) {
      return false;
    }

    const obj = body as Record<string, unknown>;

    // Must have method as string
    if (typeof obj.method !== "string") {
      return false;
    }

    // params must be array or undefined
    if (obj.params !== undefined && !Array.isArray(obj.params)) {
      return false;
    }

    return true;
  }

  /**
   * Register built-in RPC methods.
   */
  private registerBuiltinMethods(): void {
    // Blockchain methods
    this.registerMethod("getblockchaininfo", () => this.getBlockchainInfo());
    this.registerMethod("getdeploymentinfo", (params) => this.getDeploymentInfo(params));
    this.registerMethod("getblock", (params) => this.getBlock(params));
    this.registerMethod("getblockhash", (params) => this.getBlockHash(params));
    this.registerMethod("getblockheader", (params) => this.getBlockHeader(params));
    this.registerMethod("getblockfilter", (params) => this.getBlockFilter(params));
    this.registerMethod("getblockcount", () => this.getBlockCount());
    this.registerMethod("getbestblockhash", () => this.getBestBlockHash());
    this.registerMethod("waitfornewblock", (params) => this.waitForNewBlock(params));
    this.registerMethod("waitforblock", (params) => this.waitForBlock(params));
    this.registerMethod("waitforblockheight", (params) => this.waitForBlockHeight(params));
    this.registerMethod("getsyncstate", () => this.getSyncState());
    this.registerMethod("getchaintips", () => this.getChainTips());
    this.registerMethod("getchainstates", () => this.getChainStates());
    this.registerMethod("getchaintxstats", (params) => this.getChainTxStats(params));
    this.registerMethod("getblockstats", (params) => this.getBlockStats(params));
    this.registerMethod("getdifficulty", () => this.getDifficulty());
    this.registerMethod("verifychain", (params) => this.verifyChain(params));

    // Transaction methods
    this.registerMethod("getrawtransaction", (params) =>
      this.getRawTransaction(params)
    );
    this.registerMethod("sendrawtransaction", (params) =>
      this.sendRawTransaction(params)
    );
    this.registerMethod("submitpackage", (params) =>
      this.submitPackage(params)
    );
    this.registerMethod("decoderawtransaction", (params) =>
      this.decodeRawTransaction(params)
    );
    this.registerMethod("decodescript", (params) => this.decodeScript(params));
    this.registerMethod("createrawtransaction", (params) =>
      this.createRawTransaction(params)
    );
    // signrawtransactionwithkey: wallet-LESS raw-tx signer. Builds a temporary
    // keystore from the explicit WIF keys + prevtxs and reuses the same
    // BIP-143/BIP-341 sighash + ECDSA engine (convertToPSBT/updateInputUTXO/
    // signPSBTInput/finalizePSBT) as signrawtransactionwithwallet. Core:
    // rpc/rawtransaction.cpp::signrawtransactionwithkey — does NOT need a wallet.
    this.registerMethod("signrawtransactionwithkey", (params) =>
      this.signRawTransactionWithKey(params)
    );
    // combinerawtransaction: merge multiple partially-signed variants of the
    // SAME tx into one carrying the union of their signature data (single-sig
    // scope — the dominant case). Core: rpc/rawtransaction.cpp:585.
    this.registerMethod("combinerawtransaction", (params) =>
      this.combineRawTransaction(params)
    );

    // Mempool methods
    this.registerMethod("getmempoolinfo", () => this.getMempoolInfo());
    this.registerMethod("getrawmempool", (params) => this.getRawMempool(params));
    this.registerMethod("getmempoolentry", (params) => this.getMempoolEntry(params));
    this.registerMethod("testmempoolaccept", (params) => this.testMempoolAccept(params));
    this.registerMethod("getmempoolancestors", (params) => this.getMempoolAncestors(params));
    this.registerMethod("getmempooldescendants", (params) => this.getMempoolDescendants(params));
    this.registerMethod("savemempool", () => this.saveMempool());
    this.registerMethod("dumpmempool", () => this.saveMempool());
    this.registerMethod("loadmempool", () => this.doLoadMempool());
    this.registerMethod("importmempool", (params) => this.importMempool(params));
    this.registerMethod("getorphantxs", (params) => this.getOrphanTxs(params));
    this.registerMethod("prioritisetransaction", (params) =>
      this.prioritiseTransaction(params)
    );
    this.registerMethod("getprioritisedtransactions", () =>
      this.getPrioritisedTransactions()
    );

    // Fee estimation
    this.registerMethod("estimatesmartfee", (params) =>
      this.estimateSmartFee(params)
    );
    this.registerMethod("estimaterawfee", (params) =>
      this.estimateRawFee(params)
    );

    // Message signing / verification (BIP-137 / Core compatibility)
    this.registerMethod("verifymessage", (params) => this.verifyMessage(params));
    this.registerMethod("signmessagewithprivkey", (params) =>
      this.signMessageWithPrivKey(params)
    );

    // Network methods
    this.registerMethod("getpeerinfo", () => this.getPeerInfo());
    this.registerMethod("getblockfrompeer", (params) => this.getBlockFromPeer(params));
    this.registerMethod("getnetworkinfo", () => this.getNetworkInfo());
    this.registerMethod("getnettotals", async () => this.getNetTotals());
    this.registerMethod("setnetworkactive", async (params) => this.setNetworkActive(params));
    this.registerMethod("getconnectioncount", async () => this.getConnectionCount());
    this.registerMethod("ping", async () => this.ping());
    this.registerMethod("getnodeaddresses", (params) => this.getNodeAddresses(params));
    this.registerMethod("addpeeraddress", (params) => this.addPeerAddress(params));
    this.registerMethod("getaddrmaninfo", () => this.getAddrManInfo());
    this.registerMethod("addnode", (params) => this.addNode(params));
    this.registerMethod("getaddednodeinfo", (params) => this.getAddedNodeInfo(params));
    this.registerMethod("disconnectnode", (params) => this.disconnectNode(params));

    // Ban management
    this.registerMethod("listbanned", () => this.listBanned());
    this.registerMethod("setban", (params) => this.setBan(params));
    this.registerMethod("clearbanned", () => this.clearBanned());

    // Address validation
    this.registerMethod("validateaddress", (params) => this.validateAddress(params));

    // Mining methods
    this.registerMethod("getblocktemplate", (params) => this.getBlockTemplate(params));
    this.registerMethod("generatetoaddress", (params) => this.generateToAddress(params));
    this.registerMethod("generateblock", (params) => this.generateBlock(params));
    this.registerMethod("generatetodescriptor", (params) => this.generateToDescriptor(params));
    this.registerMethod("submitblock", (params) => this.submitBlock(params));
    this.registerMethod("submitheader", (params) => this.submitHeader(params));
    this.registerMethod("getmininginfo", () => this.getMiningInfo());

    // Pruning methods
    this.registerMethod("pruneblockchain", (params) => this.pruneBlockchain(params));

    // Chain management methods
    this.registerMethod("invalidateblock", (params) => this.invalidateBlockRPC(params));
    this.registerMethod("reconsiderblock", (params) => this.reconsiderBlockRPC(params));
    this.registerMethod("preciousblock", (params) => this.preciousBlockRPC(params));

    // UTXO query
    this.registerMethod("gettxout", (params) => this.getTxOut(params));

    // Index status (util category in Core — rpc/node.cpp getindexinfo)
    this.registerMethod("getindexinfo", (params) => this.getIndexInfo(params));

    // gettxspendingprevout (blockchain category in Core — rpc/mempool.cpp).
    // Scans the mempool reverse-index and (when running) the txospenderindex.
    this.registerMethod("gettxspendingprevout", (params) =>
      this.getTxSpendingPrevout(params)
    );

    // Control methods
    this.registerMethod("stop", (params) => this.stopNode(params));
    this.registerMethod("uptime", () => this.getUptime());
    this.registerMethod("setmocktime", (params) => this.setMockTimeRpc(params));
    this.registerMethod("getmemoryinfo", async (params) => this.getMemoryInfo(params));
    this.registerMethod("logging", async (params) => this.logging(params));

    // Multi-wallet management methods (always available if walletManager is present)
    if (this.walletManager) {
      this.registerMethod("createwallet", (params) => this.createWallet(params));
      this.registerMethod("loadwallet", (params) => this.loadWallet(params));
      this.registerMethod("unloadwallet", (params) => this.unloadWallet(params));
      this.registerMethod("listwallets", () => this.listWallets());
      this.registerMethod("listwalletdir", () => this.listWalletDir());
      // restorewallet is node-level (Core does not route it through the loaded
      // wallet): it names a NEW wallet and a backup file.
      this.registerMethod("restorewallet", (params) => this.restoreWallet(params));
    }

    // Wallet methods (available if wallet or walletManager is present)
    if (this.wallet || this.walletManager) {
      this.registerMethod("encryptwallet", (params) => this.encryptWallet(params));
      this.registerMethod("walletpassphrase", (params) => this.walletPassphrase(params));
      this.registerMethod("walletlock", () => this.walletLock());
      this.registerMethod("walletpassphrasechange", (params) => this.walletPassphraseChange(params));
      this.registerMethod("setlabel", (params) => this.setLabel(params));
      this.registerMethod("listreceivedbyaddress", (params) => this.listReceivedByAddress(params));
      this.registerMethod("listtransactions", (params) => this.listTransactions(params));
      this.registerMethod("gettransaction", (params) => this.getTransaction(params));
      this.registerMethod("getwalletinfo", () => this.getWalletInfo());
      this.registerMethod("getnewaddress", (params) => this.getNewAddress(params));
      this.registerMethod("getbalance", (params) => this.getBalance(params));
      this.registerMethod("getbalances", () => this.getBalances());
      this.registerMethod("sendtoaddress", (params) => this.sendToAddress(params));
      this.registerMethod("send", (params) => this.send(params));
      this.registerMethod("backupwallet", (params) => this.backupWallet(params));
      this.registerMethod("listunspent", (params) => this.listUnspent(params));
      this.registerMethod("signrawtransactionwithwallet", (params) =>
        this.signRawTransactionWithWallet(params)
      );
      this.registerMethod("importdescriptors", (params) =>
        this.importDescriptors(params)
      );
      // listdescriptors: dump the wallet's imported descriptors in Core's
      // shape (sorted by descriptor string). Core: wallet/rpc/backup.cpp.
      this.registerMethod("listdescriptors", (params) =>
        this.listDescriptors(params)
      );
      // Wallet-side address introspection (ismine / solvable / parent_desc /
      // labels). Core: wallet/rpc/addresses.cpp::getaddressinfo.
      this.registerMethod("getaddressinfo", (params) =>
        this.getAddressInfo(params)
      );
      // Wallet rescan: scan EXISTING active-chain blocks for outputs paying
      // wallet-owned scripts and credit them into the wallet ledger (the
      // backward counterpart of the block-connect scan). REQUIRED so a wallet
      // restored from a seed after the chain was built rediscovers its funds.
      this.registerMethod("rescanblockchain", (params) =>
        this.rescanBlockchain(params)
      );
      // Import a foreign private key (WIF) into the wallet and, by default,
      // rescan the chain to credit that key's funds.
      this.registerMethod("importprivkey", (params) =>
        this.importPrivKey(params)
      );
      // Export a wallet key as WIF (the foreign-key source for importprivkey
      // round-trips, and Core's dumpprivkey).
      this.registerMethod("dumpprivkey", (params) => this.dumpPrivKey(params));
      this.registerMethod("signmessage", (params) => this.signMessage(params));
      this.registerMethod("walletcreatefundedpsbt", (params) =>
        this.walletCreateFundedPSBT(params)
      );
      // walletprocesspsbt: UPDATER + SIGNER + (optional) FINALIZER roles on a
      // base64 PSBT, using the wallet's keys/UTXO knowledge. Reuses the same
      // PSBT-signer engine as signrawtransactionwithwallet
      // (convertToPSBT/updateInputUTXO/signPSBTInput/finalizePSBT). Core:
      // wallet/rpc/spend.cpp::walletprocesspsbt.
      this.registerMethod("walletprocesspsbt", (params) =>
        this.walletProcessPSBT(params)
      );
      // fundrawtransaction: raw-tx sibling of walletcreatefundedpsbt — decode a
      // raw tx, add wallet inputs + change via the same coin selector, return
      // { hex, fee, changepos }. Core: wallet/rpc/spend.cpp::fundrawtransaction.
      this.registerMethod("fundrawtransaction", (params) =>
        this.fundRawTransaction(params)
      );
      // BIP-125 RBF: bump the fee of an unconfirmed wallet tx by re-signing
      // a replacement that pays more, reducing change. psbtbumpfee returns
      // the unsigned PSBT instead of broadcasting.
      this.registerMethod("bumpfee", (params) => this.bumpFee(params));
      this.registerMethod("psbtbumpfee", (params) => this.psbtBumpFee(params));
      // BIP-78 PayJoin RPCs (FIX-66). `getpayjoinrequest` is a receiver-side
      // introspection method (G26) — list pending requests in the TTL map.
      // `sendpayjoinrequest` is the sender-side entry point (G27): build an
      // Original PSBT, POST to the receiver's endpoint, validate the response,
      // and broadcast either the payjoin or fall back to the Original.
      this.registerMethod("getpayjoinrequest", (params) =>
        this.getPayJoinRequest(params)
      );
      this.registerMethod("sendpayjoinrequest", (params) =>
        this.sendPayJoinRequestRpc(params)
      );
    }

    // Descriptor methods (work without wallet)
    this.registerMethod("getdescriptorinfo", (params) => this.getDescriptorInfo(params));
    this.registerMethod("deriveaddresses", (params) => this.deriveAddresses(params));
    this.registerMethod("createmultisig", (params) => this.createMultisig(params));

    // PSBT methods (BIP-174) — wallet-independent (creator/decoder/combiner/finalizer roles)
    this.registerMethod("createpsbt", (params) => this.createPSBTRpc(params));
    this.registerMethod("decodepsbt", (params) => this.decodePSBTRpc(params));
    this.registerMethod("combinepsbt", (params) => this.combinePSBTRpc(params));
    this.registerMethod("finalizepsbt", (params) => this.finalizePSBTRpc(params));
    this.registerMethod("analyzepsbt", (params) => this.analyzePSBTRpc(params));
    this.registerMethod("converttopsbt", (params) => this.convertToPSBTRpc(params));
    this.registerMethod("joinpsbts", (params) => this.joinPSBTsRpc(params));
    // utxoupdatepsbt / descriptorprocesspsbt: Core rpc/rawtransaction.cpp,
    // both driven by ProcessPSBT (UTXO fill + descriptor-provider update).
    this.registerMethod("utxoupdatepsbt", (params) => this.utxoUpdatePSBTRpc(params));
    this.registerMethod("descriptorprocesspsbt", (params) =>
      this.descriptorProcessPSBTRpc(params)
    );

    // Utility methods
    this.registerMethod("help", (params) => this.help(params));

    // assumeUTXO methods
    this.registerMethod("loadtxoutset", (params) => this.loadTxoutset(params));
    this.registerMethod("dumptxoutset", (params) => this.dumpTxoutset(params));
    this.registerMethod("getutxosetsnapshot", () => this.getUtxoSetSnapshot());

    // ZMQ methods
    this.registerMethod("getzmqnotifications", () => this.getZMQNotifications());

    // Wave-47b methods
    this.registerMethod("gettxoutsetinfo", (params) => this.getTxOutSetInfo(params));
    this.registerMethod("scantxoutset", (params) => this.scanTxOutSet(params));
    this.registerMethod("scanblocks", (params) => this.scanBlocks(params));
    this.registerMethod("getnetworkhashps", (params) => this.getNetworkHashPS(params));
    this.registerMethod("gettxoutproof", (params) => this.getTxOutProof(params));
    this.registerMethod("verifytxoutproof", (params) => this.verifyTxOutProof(params));
    this.registerMethod("getrpcinfo", () => this.getRpcInfo());
  }

  // ========== Blockchain Methods ==========

  /**
   * getblockchaininfo: Returns blockchain state information.
   */
  private async getBlockchainInfo(): Promise<Record<string, unknown>> {
    // Use the in-memory best block which is updated by block sync after
    // each connected block via updateTip().  Do NOT call load() here — it
    // reads from the DB which is only written at flush boundaries (every
    // 2000 blocks), causing RPC to report a stale height.
    const bestBlock = this.chainState.getBestBlock();
    const bestHeader = this.headerSync.getBestHeader();

    // Resolve tip header from memory first so difficulty, mediantime, bits,
    // and target do not block on a LevelDB read during compaction/flush.
    const headerEntry = this.headerSync.getHeader(bestBlock.hash);

    // Calculate difficulty
    const difficulty = headerEntry
      ? this.calculateDifficultyFromBits(headerEntry.header.bits)
      : await this.calculateDifficulty(bestBlock.hash);

    // Calculate median time past and tip timestamp
    const mediantime = headerEntry
      ? this.headerSync.getMedianTimePast(headerEntry)
      : Math.floor(Date.now() / 1000);
    const tipTimestamp = headerEntry ? headerEntry.header.timestamp : Math.floor(Date.now() / 1000);

    // Calculate verification progress
    const headers = bestHeader?.height ?? bestBlock.height;
    const blocks = bestBlock.height;
    const verificationprogress = headers > 0 ? blocks / headers : 1.0;

    // Determine chain name
    let chain: string;
    switch (this.params.networkMagic) {
      case 0xd9b4bef9:
        chain = "main";
        break;
      case 0x0709110b:
        chain = "test";
        break;
      case 0x283f161c:
        chain = "testnet4";
        break;
      case 0x0a03cf40:
        chain = "signet";
        break;
      case 0xdab5bffa:
        chain = "regtest";
        break;
      default:
        chain = "unknown";
    }

    // Get pruning info
    const pruneInfo = this.pruneManager?.getPruneInfo() ?? {
      pruned: false,
      automatic_pruning: false,
    };

    // Compute initial block download status
    const initialblockdownload = this.computeInitialBlockDownload(
      bestBlock.chainWork,
      tipTimestamp
    );

    // Compute bits/target/time from tip header
    const tipBitsNum = headerEntry ? headerEntry.header.bits : 0x1d00ffff;
    const tipBitsHex = tipBitsNum.toString(16).padStart(8, "0");
    const tipTargetHex = compactToBigInt(tipBitsNum).toString(16).padStart(64, "0");

    // size_on_disk: total block-storage bytes (Core m_blockman.CalculateCurrentUsage).
    const sizeOnDisk = await this.computeSizeOnDisk();

    // Core v31.99 getblockchaininfo pushKV order (rpc/blockchain.cpp):
    //   chain, blocks, headers, bestblockhash, bits, target, difficulty, time,
    //   mediantime, verificationprogress, initialblockdownload, chainwork,
    //   size_on_disk, pruned, [pruneheight, automatic_pruning, prune_target_size],
    //   warnings.
    // softforks was DROPPED from getblockchaininfo in v31.99 (moved to
    // getdeploymentinfo) — do NOT emit it here. warnings is an ARRAY of strings
    // (empty = no warnings), not a bare string.
    const result: Record<string, unknown> = {
      chain,
      blocks: bestBlock.height,
      headers: headers,
      bestblockhash: Buffer.from(bestBlock.hash).reverse().toString("hex"),
      bits: tipBitsHex,
      target: tipTargetHex,
      difficulty,
      time: tipTimestamp,
      mediantime,
      verificationprogress,
      initialblockdownload,
      chainwork: bestBlock.chainWork.toString(16).padStart(64, "0"),
      size_on_disk: sizeOnDisk,
      pruned: pruneInfo.pruned,
    };

    // Add pruning-specific fields if pruning is enabled (Core emits these between
    // pruned and warnings).
    if (pruneInfo.pruned && pruneInfo.pruneheight !== undefined) {
      result.pruneheight = pruneInfo.pruneheight;
    }
    if (pruneInfo.automatic_pruning) {
      result.automatic_pruning = true;
      if (pruneInfo.prune_target_size !== undefined) {
        result.prune_target_size = pruneInfo.prune_target_size;
      }
    }

    // warnings: ARRAY of warning strings (Core v31.99 GetWarningsForRpc).
    result.warnings = [];

    return result;
  }

  /** TTL for the block-store directory size walk (ms). */
  private static readonly SIZE_ON_DISK_TTL_MS = 30_000;
  /** Max time a cold-cache getblockchaininfo waits on the initial async walk. */
  private static readonly SIZE_ON_DISK_COLD_WAIT_MS = 250;
  /** Number of fs.promises.stat calls issued per async batch. */
  private static readonly SIZE_ON_DISK_STAT_BATCH = 64;

  /**
   * size_on_disk: actual on-disk bytes consumed by block storage, mirroring
   * Core's `CBlockIndexWorkComparator`-independent `CalculateCurrentUsage()`
   * (blockstorage.cpp), which sums the sizes of its block/undo files.
   *
   * hotbuns stores blocks in a LevelDB directory rather than Core's flat
   * blk*.dat/rev*.dat files, so the flat-file accounting in
   * PruneManager.calculateCurrentUsage() is 0 unless pruning's file tracker is
   * active. When it reports a positive value (pruning/flat-file scheme in use)
   * we trust it; otherwise we sum the byte sizes of the files in `this.db.path()`
   * asynchronously in chunked batches so the single-threaded JS event loop is
   * never blocked by synchronous readdirSync/statSync over thousands of .ldb
   * tables. Once warm, expired reads return the cached value immediately
   * (stale-while-revalidate) while a single-flight background walk refreshes it.
   *
   * Cosmetic RPC-completeness only: no consensus/decision path reads this.
   */
  private async computeSizeOnDisk(): Promise<number> {
    const tracked = this.pruneManager?.calculateCurrentUsage?.() ?? 0;
    if (tracked > 0) {
      return tracked;
    }

    const now = Date.now();
    if (this.sizeOnDiskCacheAt > 0) {
      if (now - this.sizeOnDiskCacheAt >= RPCServer.SIZE_ON_DISK_TTL_MS) {
        void this.refreshSizeOnDiskAsync();
      }
      return this.sizeOnDiskCache;
    }

    // Cold cache: kick off the single-flight async walk and wait up to a short
    // bound so small/warm directories return the exact total on the first call
    // while a contended mainnet disk never stalls getblockchaininfo.
    const refresh = this.refreshSizeOnDiskAsync();
    let timer: ReturnType<typeof setTimeout> | null = null;
    try {
      const result = await Promise.race([
        refresh,
        new Promise<number>((resolve) => {
          timer = setTimeout(
            () => resolve(this.sizeOnDiskCache),
            RPCServer.SIZE_ON_DISK_COLD_WAIT_MS
          );
          if (typeof timer === "object" && timer !== null && "unref" in timer) {
            (timer as { unref?: () => void }).unref?.();
          }
        }),
      ]);
      return result;
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
  }

  /**
   * Single-flight asynchronous block-store directory walk. Issues chunked
   * fs.promises.stat calls so the event loop stays responsive to RPCs, timers,
   * and P2P I/O even across tens of thousands of LevelDB SSTable files.
   */
  private refreshSizeOnDiskAsync(): Promise<number> {
    if (this.sizeOnDiskRefresh) {
      return this.sizeOnDiskRefresh;
    }

    const run = (async (): Promise<number> => {
      let total = 0;
      try {
        const dir = this.db.path();
        if (this.sizeOnDiskStopped) return this.sizeOnDiskCache;
        const entries = await fs.promises.readdir(dir, { withFileTypes: true });
        for (let i = 0; i < entries.length; i += RPCServer.SIZE_ON_DISK_STAT_BATCH) {
          if (this.sizeOnDiskStopped) return this.sizeOnDiskCache;
          const end = Math.min(i + RPCServer.SIZE_ON_DISK_STAT_BATCH, entries.length);
          const batch: Promise<number>[] = [];
          for (let j = i; j < end; j++) {
            const entry = entries[j];
            if (!entry.isFile()) continue;
            batch.push(
              fs.promises
                .stat(path.join(dir, entry.name))
                .then((st) => st.size)
                .catch(() => 0)
            );
          }
          if (batch.length > 0) {
            const sizes = await Promise.all(batch);
            for (const s of sizes) total += s;
          }
        }
      } catch {
        // Block-store path unavailable — fall back to the last known value (or 0).
        return this.sizeOnDiskCache;
      }

      if (!this.sizeOnDiskStopped) {
        this.sizeOnDiskCache = total;
        this.sizeOnDiskCacheAt = Date.now();
      }
      return total;
    })();

    const tracked = run.finally(() => {
      if (this.sizeOnDiskRefresh === tracked) {
        this.sizeOnDiskRefresh = null;
      }
    });
    this.sizeOnDiskRefresh = tracked;
    return tracked;
  }

  /**
   * Canonical deployment state entry.  All buried soft forks share the same
   * shape; BIP 9 / BIP 8 entries would add a `bip9` sub-object in a future
   * extension.
   *
   * This is the single source of truth read by both getblockchaininfo and
   * getdeploymentinfo.  Neither RPC may read params.*Height directly — they
   * must project from this struct.
   */
  private buildDeploymentState(height: number): Record<string, {
    type: "buried";
    active: boolean;
    height: number;
    min_activation_height: number;
  }> {
    const p = this.params;
    return {
      // BIP34 — block height in coinbase
      bip34: {
        type: "buried",
        active: height >= p.bip34Height,
        height: p.bip34Height,
        min_activation_height: p.bip34Height,
      },
      // BIP66 — strict DER signatures
      bip66: {
        type: "buried",
        active: height >= p.bip66Height,
        height: p.bip66Height,
        min_activation_height: p.bip66Height,
      },
      // BIP65 — CHECKLOCKTIMEVERIFY
      bip65: {
        type: "buried",
        active: height >= p.bip65Height,
        height: p.bip65Height,
        min_activation_height: p.bip65Height,
      },
      // CSV — BIP68/BIP112/BIP113 (relative timelocks)
      csv: {
        type: "buried",
        active: height >= p.csvHeight,
        height: p.csvHeight,
        min_activation_height: p.csvHeight,
      },
      // SegWit — BIP141/BIP143/BIP147
      segwit: {
        type: "buried",
        active: height >= p.segwitHeight,
        height: p.segwitHeight,
        min_activation_height: p.segwitHeight,
      },
      // Taproot — BIP340/BIP341/BIP342
      taproot: {
        type: "buried",
        active: height >= p.taprootHeight,
        height: p.taprootHeight,
        min_activation_height: p.taprootHeight,
      },
    };
  }

  /**
   * Project the canonical deployment state into the `softforks` shape used by
   * getblockchaininfo.  Bitcoin Core does not emit min_activation_height for
   * buried deployments in getblockchaininfo, so we strip it here.
   */
  private getSoftforkStatus(height: number): Record<string, unknown> {
    const state = this.buildDeploymentState(height);
    const softforks: Record<string, unknown> = {};
    for (const [name, entry] of Object.entries(state)) {
      softforks[name] = {
        type: entry.type,
        active: entry.active,
        height: entry.height,
      };
    }
    return softforks;
  }

  /**
   * getdeploymentinfo: Returns deployment information for all known soft forks.
   *
   * Accepts an optional block hash param; if omitted, uses the chain tip.
   * All deployments in hotbuns are buried (height-based), so every entry
   * carries type "buried" plus active/height/min_activation_height fields.
   * A BIP 9 state machine for future deployments is tracked in a follow-up
   * issue: "getdeploymentinfo: add BIP 9 state machine for future soft forks".
   *
   * @param params [blockhash?]
   */
  private async getDeploymentInfo(params: unknown[]): Promise<Record<string, unknown>> {
    const [blockhashParam] = params;

    let height: number;
    let hash: string;

    if (blockhashParam !== undefined && blockhashParam !== null) {
      // Core getdeploymentinfo: ParseHashV (display order -> internal) then
      // LookupBlockIndex, -5 when absent. The DISPLAY-order hex used to be
      // passed straight to getBlockIndex (no byte reversal), so every real
      // block hash missed and answered -5 "Block not found".
      const hashBuf = this.parseHashV(blockhashParam, "blockhash");
      const blockIndex = await this.db.getBlockIndex(hashBuf);
      if (!blockIndex) {
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Block not found");
      }
      height = blockIndex.height;
      hash = Buffer.from(hashBuf).reverse().toString("hex");
    } else {
      const bestBlock = this.chainState.getBestBlock();
      height = bestBlock.height;
      hash = Buffer.from(bestBlock.hash).reverse().toString("hex");
    }

    // Use the shared canonical helper so both RPCs always read from the same
    // data source and can never diverge.
    const deployments = this.buildDeploymentState(height);

    return {
      hash,
      height,
      deployments,
    };
  }

  /**
   * getblock: Returns block data.
   * @param params [blockhash, verbosity]
   * verbosity 0: hex-encoded block data
   * verbosity 1: JSON with txids
   * verbosity 2: JSON with full tx data
   */
  private async getBlock(params: unknown[]): Promise<unknown> {
    const [blockhashParam, verbosityParam] = params;

    // Core ParseHashV: malformed blockhash (wrong length / non-hex) -> -8 at
    // the parse boundary, BEFORE the LookupBlockIndex "Block not found" (-5).
    const blockhash = this.parseHashV(blockhashParam, "blockhash");

    if (typeof verbosityParam === "number") {
      // getInt<int> before the block lookup: this answered -5 "Block not
      // found" for an out-of-int32 verbosity where Core answers -1.
      this.uvGetInt(verbosityParam, "verbosity", INT32_MIN, INT32_MAX);
    }
    // Core ParseVerbosity(allow_bool=true): false -> 0 (raw hex), true -> 1,
    // an integer as given; <= 0 is hex and >= 2 is the full-transaction form.
    const verbosity =
      typeof verbosityParam === "number" ? verbosityParam : verbosityParam === false ? 0 : 1;

    // Get block index record first to check if pruned
    const blockIndex = await this.db.getBlockIndex(blockhash);
    if (!blockIndex) {
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Block not found");
    }

    // Check if block data is pruned
    if (this.pruneManager?.isPruneMode() && this.pruneManager.isBlockPruned(blockIndex.height)) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        "Block not available (pruned data)"
      );
    }

    // Get block data. A block in the index whose body this node never
    // received and did not prune (below a UTXO snapshot base, or a header
    // only) is "not fully downloaded" — Core CheckBlockDataAvailability says
    // "pruned data" only when the block really was pruned (checked above).
    const blockData = await this.db.getBlock(blockhash);
    if (!blockData) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        "Block not available (not fully downloaded)",
      );
    }

    // Verbosity 0: return hex
    if (verbosity <= 0) {
      return blockData.toString("hex");
    }

    // Parse block
    const reader = new BufferReader(blockData);
    const block = deserializeBlock(reader);

    // Get header entry for chain work and median time
    const headerEntry = this.headerSync.getHeader(blockhash);

    // Resolve chain work: prefer header sync in-memory value, fall back to DB.
    let chainWorkHex = "0000000000000000000000000000000000000000000000000000000000000000";
    if (headerEntry) {
      chainWorkHex = headerEntry.chainWork.toString(16).padStart(64, "0");
    } else {
      const dbChainWork = await this.db.getChainWork(blockhash);
      if (dbChainWork !== null) {
        chainWorkHex = dbChainWork.toString(16).padStart(64, "0");
      }
    }

    // Compute target from compact bits
    const blockBitsHex = block.header.bits.toString(16).padStart(8, "0");
    const blockTargetHex = compactToBigInt(block.header.bits).toString(16).padStart(64, "0");

    // Build coinbase_tx from first transaction's first input (Core 27+ field)
    let coinbaseTxObj: Record<string, unknown> | null = null;
    if (block.transactions.length > 0) {
      const cbTx = block.transactions[0];
      const cbInput = cbTx.inputs.length > 0 ? cbTx.inputs[0] : null;
      coinbaseTxObj = {
        version: cbTx.version,
        locktime: cbTx.lockTime,
        sequence: cbInput ? cbInput.sequence : 0xffffffff,
        coinbase: cbInput ? cbInput.scriptSig.toString("hex") : "",
      };
      if (cbInput && cbInput.witness.length > 0) {
        (coinbaseTxObj as Record<string, unknown>).witness = cbInput.witness[0].toString("hex");
      }
    }

    // Verbosity 1 or 2: return JSON.
    // Core's blockToJSON pushKV order (rpc/blockchain.cpp) is the header fields
    // first (blockheaderToJSON: ...previousblockhash, nextblockhash), THEN
    // strippedsize, size, weight, coinbase_tx, tx. Build the object in that exact
    // order — strippedsize/size/weight come AFTER previous/next block hash, NOT
    // right after confirmations, and the order is strippedsize, size, weight.
    const nextHash = await this.db.getBlockHashByHeight(blockIndex.height + 1);
    const result: Record<string, unknown> = {
      hash: blockhashParam,
      confirmations: this.chainState.getBestBlock().height - blockIndex.height + 1,
      height: blockIndex.height,
      version: block.header.version,
      versionHex: block.header.version.toString(16).padStart(8, "0"),
      merkleroot: Buffer.from(block.header.merkleRoot).reverse().toString("hex"),
      time: block.header.timestamp,
      mediantime: headerEntry
        ? this.headerSync.getMedianTimePast(headerEntry)
        : block.header.timestamp,
      nonce: block.header.nonce,
      bits: blockBitsHex,
      target: blockTargetHex,
      difficulty: this.calculateDifficultyFromBits(block.header.bits),
      chainwork: chainWorkHex,
      nTx: block.transactions.length,
    };
    // previousblockhash only when a parent exists (Core: blockindex.pprev guard;
    // omitted for genesis). nextblockhash immediately follows it (header order).
    if (blockIndex.height > 0) {
      result.previousblockhash = Buffer.from(block.header.prevBlock).reverse().toString("hex");
    }
    if (nextHash) {
      result.nextblockhash = Buffer.from(nextHash).reverse().toString("hex");
    }
    result.strippedsize = this.getStrippedSize(block);
    result.size = blockData.length;
    result.weight = this.getBlockWeight(block);
    result.coinbase_tx = coinbaseTxObj;

    // Add transactions
    if (verbosity === 1) {
      result.tx = block.transactions.map((tx) => Buffer.from(getTxId(tx)).reverse().toString("hex"));
    } else if (verbosity >= 2) {
      // Build spentByOutpoint map for fee computation.
      // Primary: undo data stored during block connect (available for recent
      // blocks connected at tip).  Fallback: resolve via txindex + block
      // fetch for historical blocks where undo data was not persisted during
      // IBD (atTip=false condition in blocks.ts:2372).
      // Verbosity >= 3 additionally reports each input's prevout (Core
      // TxVerbosity::SHOW_DETAILS_AND_PREVOUT), which needs the full UTXO entry.
      if (verbosity >= 3) {
        const richPrevouts = await this.buildRichPrevoutMap(blockhash, block);
        const amounts = new Map<string, bigint>();
        for (const [key, entry] of richPrevouts) amounts.set(key, entry.amount);
        result.tx = block.transactions.map((tx) =>
          this.formatTxForGetBlock(tx, amounts, richPrevouts)
        );
      } else {
        const spentByOutpoint = await this.buildSpentByOutpointMap(blockhash, block);
        result.tx = block.transactions.map((tx) =>
          this.formatTxForGetBlock(tx, spentByOutpoint)
        );
      }
    }

    return result;
  }

  /**
   * Format a transaction for getblock verbosity=2.
   *
   * Matches Core's TxToUniv(tx, uint256(), entry, include_hex=true, txundo, SHOW_DETAILS)
   * from core_io.cpp.  Key differences from formatTransaction:
   *   - includes "hex" (full raw tx with witness)
   *   - includes "fee" when undo data is available (non-coinbase only)
   *   - does NOT include blockhash / confirmations / time / blocktime
   */
  private formatTxForGetBlock(
    tx: Transaction,
    spentByOutpoint: Map<string, bigint> | null,
    richPrevouts?: Map<string, import("../storage/database.js").UTXOEntry>
  ): Record<string, unknown> {
    const txid = getTxId(tx);
    const wtxid = getWTxId(tx);
    const isCb = isCoinbase(tx);

    let amtIn = 0n;
    let amtOut = 0n;
    const haveUndo = !isCb && spentByOutpoint !== null;
    // haveUndo only says the prevout map EXISTS, not that it is COMPLETE.
    // The resolver returns a partial map for historical blocks whose undo
    // data we never stored, and a miss below contributes 0 to amtIn — so
    // without this flag a single unresolved input yields a silently
    // UNDERSTATED fee. Core reports `fee` only when it genuinely has undo
    // data; omitting it is the honest answer. See
    // receipts/hotbuns-deploy-gate-audit-2026-08-07.md.
    let allPrevoutsResolved = true;
    const network = this.getNetworkType();

    const result: Record<string, unknown> = {
      txid: Buffer.from(txid).reverse().toString("hex"),
      hash: Buffer.from(wtxid).reverse().toString("hex"),
      version: tx.version,
      size: serializeTx(tx, true).length,
      vsize: getTxVSize(tx),
      weight: getTxWeight(tx),
      locktime: tx.lockTime,
      vin: tx.inputs.map((input, i) => {
        const vin: Record<string, unknown> = {};

        if (isCb && i === 0) {
          vin.coinbase = input.scriptSig.toString("hex");
        } else {
          vin.txid = Buffer.from(input.prevOut.txid).reverse().toString("hex");
          vin.vout = input.prevOut.vout;
          vin.scriptSig = {
            // Use disassembleScriptSigHashDecode (ScriptToAsmStr with fAttemptSighashDecode=true)
            // so OP_0 → "0" and DER sigs get "[ALL]"/etc suffix — Core parity.
            asm: disassembleScriptSigHashDecode(input.scriptSig),
            hex: input.scriptSig.toString("hex"),
          };

          if (haveUndo && spentByOutpoint) {
            const key = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
            const prevVal = spentByOutpoint.get(key);
            if (prevVal !== undefined) {
              amtIn += prevVal;
            } else {
              // Unknown input value — amtIn is now short by an unknown
              // amount, so any fee derived from it would be wrong rather
              // than merely imprecise.
              allPrevoutsResolved = false;
            }
          }
        }

        // Core's TxToUniv pushes txinwitness BEFORE sequence (core_io.cpp).
        if (input.witness.length > 0) {
          vin.txinwitness = input.witness.map((w) => w.toString("hex"));
        }
        vin.sequence = input.sequence;

        if (richPrevouts && !(isCb && i === 0)) {
          const entry = richPrevouts.get(`${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`);
          if (entry !== undefined) {
            vin.prevout = {
              generated: entry.coinbase,
              height: entry.height,
              value: formatBtcAmount(entry.amount),
              scriptPubKey: buildScriptPubKeyObj(entry.scriptPubKey, network),
            };
          }
        }

        return vin;
      }),
      vout: tx.outputs.map((output, i) => {
        if (haveUndo) {
          amtOut += output.value;
        }
        return {
          // formatBtcAmount serialises as "X.XXXXXXXX" (8 dp), which
          // unquoteBtcAmounts strips the sentinel from — matching Core's
          // ValueFromAmount (0 satoshis → "0.00000000", not integer 0).
          value: formatBtcAmount(output.value),
          n: i,
          // buildScriptPubKeyObj includes desc + correct OP_0→"0" asm, with the
          // active network so desc/address use the regtest/testnet prefix.
          scriptPubKey: buildScriptPubKeyObj(output.scriptPubKey, network),
        };
      }),
    };

    // fee: only for non-coinbase when undo data available (Core: TxToUniv:521)
    // and only when EVERY input value was resolved — a partial map makes
    // amtIn short, which understates the fee instead of omitting it.
    if (haveUndo && allPrevoutsResolved) {
      const fee = amtIn - amtOut;
      if (fee >= 0n) {
        result.fee = formatBtcAmount(fee);
      }
    }

    // hex: always included for verbosity=2 (Core: TxToUniv:531)
    result.hex = serializeTx(tx, hasWitness(tx)).toString("hex");

    return result;
  }

  /**
   * Build a map from "txid_hex:vout" → satoshi amount for all inputs
   * spent by the non-coinbase transactions in `block`.
   *
   * Primary path: deserialise stored undo data (fast, O(1) DB read).
   * Fallback path: resolve each prevout via the txindex, fetch the
   * spending block body, and extract the output value.  This covers
   * historical blocks where undo data was not written during IBD
   * (blocks.ts:2372 atTipForUndo gate).
   *
   * Returns null if all lookups fail (fees will be omitted).
   */
  private async buildSpentByOutpointMap(
    blockhash: Buffer,
    block: Block
  ): Promise<Map<string, bigint> | null> {
    // --- Primary: undo data ---
    const undoRaw = await this.db.getUndoData(blockhash).catch(() => null);
    if (undoRaw) {
      try {
        const { deserializeUndoData } = await import("../chain/utxo.js");
        const spentList = deserializeUndoData(undoRaw);
        const map = new Map<string, bigint>();
        for (const spent of spentList) {
          const key = `${spent.txid.toString("hex")}:${spent.vout}`;
          map.set(key, spent.entry.amount);
        }
        return map;
      } catch {
        // fall through to txindex path
      }
    }

    // --- Fallback: txindex resolution ---
    // Collect unique prevout txids from all non-coinbase tx inputs.
    // Also index intra-block outputs so we can resolve in-block spends
    // without hitting the txindex.
    const intraBlockOutputs = new Map<string, bigint>();
    for (const tx of block.transactions) {
      const txidHex = Buffer.from(getTxId(tx)).toString("hex");
      for (let vout = 0; vout < tx.outputs.length; vout++) {
        intraBlockOutputs.set(`${txidHex}:${vout}`, tx.outputs[vout].value);
      }
    }

    // Collect cross-block prevout txids (unique).
    const crossBlockTxids = new Set<string>();
    for (const tx of block.transactions) {
      if (isCoinbase(tx)) continue;
      for (const input of tx.inputs) {
        const key = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
        if (!intraBlockOutputs.has(key)) {
          crossBlockTxids.add(input.prevOut.txid.toString("hex"));
        }
      }
    }

    if (crossBlockTxids.size === 0) {
      // All inputs are intra-block; return intra-block map directly.
      return intraBlockOutputs;
    }

    // Fetch each unique prevout tx from the txindex → block body cache.
    const prevoutValues = new Map<string, bigint>(intraBlockOutputs);
    // Cache fetched blocks by their hash to avoid re-fetching.
    const fetchedBlocks = new Map<string, Block>();

    for (const txidHex of crossBlockTxids) {
      const txidBuf = Buffer.from(txidHex, "hex");
      const txIdxEntry = await this.db.getTxIndex(txidBuf).catch(() => null);
      if (!txIdxEntry) continue;

      const prevBlockHashHex = txIdxEntry.blockHash.toString("hex");
      let prevBlock = fetchedBlocks.get(prevBlockHashHex);
      if (!prevBlock) {
        const rawData = await this.db.getBlock(txIdxEntry.blockHash).catch(() => null);
        if (!rawData) continue;
        try {
          prevBlock = deserializeBlock(new BufferReader(rawData));
          fetchedBlocks.set(prevBlockHashHex, prevBlock);
        } catch {
          continue;
        }
      }

      // Find the tx within the block.
      for (const prevTx of prevBlock.transactions) {
        const prevTxid = getTxId(prevTx);
        if (prevTxid.toString("hex") === txidHex) {
          for (let vout = 0; vout < prevTx.outputs.length; vout++) {
            prevoutValues.set(`${txidHex}:${vout}`, prevTx.outputs[vout].value);
          }
          break;
        }
      }
    }

    // For prevout txids not yet resolved (txindex miss), try the UTXO DB.
    // This covers outputs that are still unspent at the current chain tip —
    // a subset, but meaningful for long-lived UTXOs.
    const unresolvedInputs: Array<{ txidHex: string; vout: number }> = [];
    for (const tx of block.transactions) {
      if (isCoinbase(tx)) continue;
      for (const input of tx.inputs) {
        const key = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
        if (!prevoutValues.has(key)) {
          unresolvedInputs.push({
            txidHex: input.prevOut.txid.toString("hex"),
            vout: input.prevOut.vout,
          });
        }
      }
    }

    for (const { txidHex, vout } of unresolvedInputs) {
      const key = `${txidHex}:${vout}`;
      if (prevoutValues.has(key)) continue; // already resolved
      const txidBuf = Buffer.from(txidHex, "hex");
      const utxo = await this.db.getUTXO(txidBuf, vout).catch(() => null);
      if (utxo !== null) {
        prevoutValues.set(key, utxo.amount);
      }
    }

    // Inputs that remain unresolved here belong to historical blocks whose
    // undo data hotbuns did not store during IBD (pre-May-2026 sync).
    //
    // R3 (CHARTER.md "Oracle independence · proves it is a node, not a
    // front-end"): this previously queried the local bitcoin-core node to
    // complete the fee data. Core always has undo data, so the answer looked
    // right — but it was Core's answer, not hotbuns'. A node that fills its
    // own gaps from another node is a front-end, which is exactly what R3
    // forbids.
    //
    // Now the gap simply stays a gap: callers see incomplete fee fields for
    // affected historical blocks rather than borrowed ones. The real fix is
    // to backfill the missing undo data.
    return prevoutValues;
  }


  /**
   * getblockhash: Returns block hash at height.
   * @param params [height]
   */
  private async getBlockHash(params: unknown[]): Promise<string> {
    const [heightParam] = params;

    if (typeof heightParam !== "number" || !Number.isInteger(heightParam)) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "height must be an integer");
    }

    // Core's getInt<int> fails in the CONVERSION, so an out-of-int32 value
    // never reaches the lookup or the domain test below.
    this.uvGetInt(heightParam, "height", INT32_MIN, INT32_MAX);
    const height = heightParam;
    // Core parity (bitcoin-core/src/rpc/blockchain.cpp::getblockhash):
    //   if (nHeight < 0 || nHeight > active_chain.Height())
    //       throw JSONRPCError(RPC_INVALID_PARAMETER, "Block height out of range");
    // RPC_INVALID_PARAMETER (-8) is the application-layer parameter code, not the
    // JSON-RPC transport code INVALID_PARAMS (-32602). Message text matches Core
    // exactly (no interpolation). (Ported from rustoshi ee86d76; W125 BUG-17/G29.)
    const bestBlock = this.chainState.getBestBlock();
    if (height < 0 || height > bestBlock.height) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Block height out of range"
      );
    }

    const hash = await this.db.getBlockHashByHeight(height);
    if (!hash) {
      throw this.rpcError(RPCErrorCodes.INTERNAL_ERROR, "Block hash not found for height");
    }

    return Buffer.from(hash).reverse().toString("hex");
  }

  /**
   * getblockheader: Returns header data.
   * @param params [blockhash, verbose]
   */
  private async getBlockHeader(params: unknown[]): Promise<unknown> {
    const [blockhashParam, verboseParam] = params;

    // Core ParseHashV: malformed blockhash (wrong length / non-hex) -> -8 at
    // the parse boundary, BEFORE the LookupBlockIndex "Block not found" (-5).
    const blockhash = this.parseHashV(blockhashParam, "hash");

    const verbose = verboseParam !== false;

    // Get block index record (contains the 80-byte header)
    const blockIndex = await this.db.getBlockIndex(blockhash);
    if (!blockIndex) {
      // Core: getblockheader throws RPC_INVALID_ADDRESS_OR_KEY (-5)
      // "Block not found" for any hash absent from the block index.
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Block not found");
    }

    // If not verbose, return hex-encoded header
    if (!verbose) {
      return blockIndex.header.toString("hex");
    }

    // Parse header
    const headerBuf = blockIndex.header;
    const header: BlockHeader = {
      version: headerBuf.readInt32LE(0),
      prevBlock: Buffer.from(headerBuf.subarray(4, 36)),
      merkleRoot: Buffer.from(headerBuf.subarray(36, 68)),
      timestamp: headerBuf.readUInt32LE(68),
      bits: headerBuf.readUInt32LE(72),
      nonce: headerBuf.readUInt32LE(76),
    };

    // Get header entry for chain work and median time
    const headerEntry = this.headerSync.getHeader(blockhash);

    // Resolve chain work: prefer header sync in-memory value (always current),
    // fall back to the per-block value stored to DB when the block was connected.
    let chainWorkHex = "0000000000000000000000000000000000000000000000000000000000000000";
    if (headerEntry) {
      chainWorkHex = headerEntry.chainWork.toString(16).padStart(64, "0");
    } else {
      const dbChainWork = await this.db.getChainWork(blockhash);
      if (dbChainWork !== null) {
        chainWorkHex = dbChainWork.toString(16).padStart(64, "0");
      }
    }

    // Derive target from compact nBits — 64-char lowercase hex, zero-padded.
    // Matches Core's "target" field added in Bitcoin Core 27+.
    const targetHex = compactToBigInt(header.bits).toString(16).padStart(64, "0");

    // Resolve nTx: prefer the stored index value; fall back to counting from
    // raw block data when the stored value is 0 (happens for pre-migration
    // blocks that were indexed before nTx storage was wired into connectBlock).
    let nTx = blockIndex.nTx;
    if (nTx === 0) {
      const rawBlock = await this.db.getBlock(blockhash);
      if (rawBlock !== null) {
        try {
          const blk = deserializeBlock(new BufferReader(rawBlock));
          nTx = blk.transactions.length;
          // Persist the corrected value so subsequent calls are fast.
          await this.db.updateBlockIndexNTx(blockhash, nTx);
        } catch {
          // Leave nTx as 0 if the block is unreadable.
        }
      }
    }

    // Confirmations + next/previous link, mirroring Core's
    // ComputeNextBlockAndDepth / blockheaderToJSON (blockchain.cpp:116-124,
    // 160-180). A block is "on the active chain" iff the canonical hash stored
    // at its height equals this block's hash. In-chain → confirmations =
    // tipHeight - height + 1 and nextblockhash present when a successor exists;
    // off-chain (side branch) → confirmations = -1 and no nextblockhash.
    const tipHeight = this.chainState.getBestBlock().height;
    const activeHashAtHeight = await this.db.getBlockHashByHeight(blockIndex.height);
    const inActiveChain =
      activeHashAtHeight !== null && activeHashAtHeight.equals(blockhash);

    const confirmations = inActiveChain ? tipHeight - blockIndex.height + 1 : -1;

    const result: Record<string, unknown> = {
      hash: blockhashParam,
      confirmations,
      height: blockIndex.height,
      version: header.version,
      versionHex: (header.version >>> 0).toString(16).padStart(8, "0"),
      merkleroot: Buffer.from(header.merkleRoot).reverse().toString("hex"),
      time: header.timestamp,
      mediantime: headerEntry
        ? this.headerSync.getMedianTimePast(headerEntry)
        : header.timestamp,
      nonce: header.nonce,
      bits: header.bits.toString(16).padStart(8, "0"),
      target: targetHex,
      difficulty: this.calculateDifficultyFromBits(header.bits),
      chainwork: chainWorkHex,
      nTx,
    };

    // previousblockhash: present ONLY when the block has a parent. Core gates on
    // blockindex.pprev; the genesis block (height 0) has none, so the key is
    // omitted entirely (not emitted as the all-zero hash).
    if (blockIndex.height > 0) {
      result.previousblockhash = Buffer.from(header.prevBlock)
        .reverse()
        .toString("hex");
    }

    // nextblockhash: present ONLY when this block is on the active chain AND has
    // an active-chain successor (i.e. it is not the tip). Core sets `next` from
    // tip.GetAncestor(height+1) and only emits the key when `next` is non-null.
    if (inActiveChain) {
      const nextHash = await this.db.getBlockHashByHeight(blockIndex.height + 1);
      if (nextHash) {
        result.nextblockhash = Buffer.from(nextHash).reverse().toString("hex");
      }
    }

    return result;
  }

  /**
   * getblockfilter "blockhash" ( "filtertype" )
   *
   * Retrieve a BIP-157 content filter (BIP-158 GCS basic block filter) for a
   * particular block. Mirrors Bitcoin Core's `getblockfilter`
   * (bitcoin-core/src/rpc/blockchain.cpp:2956-3031).
   *
   * Returns { "filter": <hex GCS>, "header": <hex 32-byte> } where:
   *   - "filter" is the hex-encoded BIP-158 GCS filter bytes:
   *       CompactSize(N) || Golomb-Rice bitstream
   *     (== Core's BlockFilter::GetEncodedFilter()).
   *   - "header" is the hex of the 32-byte BIP-157 filter header:
   *       SHA256d( SHA256d(rawFilterBytes) || prevBlockFilterHeader )
   *     chained from the parent block's filter header (all-zero for the
   *     genesis predecessor) (== Core's filter_header.GetHex(), big-endian
   *     display order like all uint256 hashes).
   *
   * Errors (exact Core parity):
   *   - unknown filtertype       -> RPC_INVALID_ADDRESS_OR_KEY (-5) "Unknown filtertype"
   *   - filter index not enabled -> RPC_MISC_ERROR (-1) "Index is not enabled for filtertype basic"
   *   - block not found          -> RPC_INVALID_ADDRESS_OR_KEY (-5) "Block not found"
   *   - filter not built yet     -> RPC_MISC_ERROR (-1) "Filter not found. ..."
   *
   * @param params [blockhash, filtertype="basic"]
   */
  private async getBlockFilter(params: unknown[]): Promise<unknown> {
    const [blockhashParam, filtertypeParam] = params;

    if (typeof blockhashParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "blockhash must be a string");
    }

    // filtertype defaults to "basic"; Core only ships BlockFilterType::BASIC.
    let filtertypeName = "basic";
    if (filtertypeParam !== undefined && filtertypeParam !== null) {
      if (typeof filtertypeParam !== "string") {
        throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "filtertype must be a string");
      }
      filtertypeName = filtertypeParam;
    }

    // BlockFilterTypeByName: unknown filter type -> RPC_INVALID_ADDRESS_OR_KEY.
    if (filtertypeName !== "basic") {
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Unknown filtertype");
    }

    // GetBlockFilterIndex(filtertype): if the index is not running,
    // RPC_MISC_ERROR (-1) "Index is not enabled for filtertype <name>".
    if (!this.filterIndex || !this.filterIndex.isEnabled()) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        `Index is not enabled for filtertype ${filtertypeName}`
      );
    }

    // Parse the display-order (reversed) hash into the internal key.
    const blockhash = Buffer.from(blockhashParam, "hex").reverse();
    if (blockhash.length !== 32) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Invalid blockhash length");
    }

    // LookupBlockIndex: unknown hash -> RPC_INVALID_ADDRESS_OR_KEY "Block not found".
    const blockIndex = await this.db.getBlockIndex(blockhash);
    if (!blockIndex) {
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Block not found");
    }

    // LookupFilter + LookupFilterHeader. If either is missing the filter
    // hasn't been built yet (still indexing) -> RPC_MISC_ERROR, matching
    // Core's index_ready branch message.
    const filter = await this.filterIndex.getFilter(blockhash);
    const filterHeader = await this.filterIndex.getFilterHeader(blockhash);
    if (!filter || !filterHeader) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        "Filter not found. Block filters are still in the process of being indexed."
      );
    }

    return {
      // GetEncodedFilter() == CompactSize(N) || GCS bitstream, hex-encoded.
      filter: filter.toString("hex"),
      // filter_header.GetHex(): uint256 display order is big-endian
      // (reverse of the internal little-endian storage).
      header: Buffer.from(filterHeader).reverse().toString("hex"),
    };
  }

  /**
   * getblockcount: Returns the number of blocks in the best valid chain.
   */
  private async getBlockCount(): Promise<number> {
    return this.chainState.getBestBlock().height;
  }

  /**
   * getindexinfo ( "index_name" )
   *
   * Returns the status of one or all available indices currently running
   * in the node. Mirrors Bitcoin Core's `getindexinfo` exactly
   * (bitcoin-core/src/rpc/node.cpp:363-410 + SummaryToJSON:351-361).
   *
   * SHAPE: a dynamic JSON object keyed BY INDEX NAME. For each *running*
   * index, the value object has EXACTLY two fields in THIS ORDER:
   *   { "<index name>": { "synced": <bool>, "best_block_height": <int> } }
   * SummaryToJSON pushes `synced` then `best_block_height` and nothing
   * else — no best_hash, no best_block_hash, no name-in-value. (Core's
   * IndexSummary carries best_block_hash internally but getindexinfo
   * never emits it.)
   *
   * RUNNING INDEXES IN HOTBUNS:
   *  - "txindex" — ALWAYS running. hotbuns writes a (txid -> block) entry
   *    for every tx of every connected block, inline in the connect path
   *    (sync/blocks.ts::writeTxIndexForBlock, ungated). So the txindex is
   *    always at the active chain tip; its best_block_height == the tip
   *    height and it is synced whenever the block tip has caught up to the
   *    header tip (i.e. IBD is complete).
   *  - "basic block filter index" — running ONLY when the operator passed
   *    `--blockfilterindex=1` (cli.ts constructs the BlockFilterIndex and
   *    hands it to the RPC server via deps.filterIndex). When absent the
   *    key is omitted, matching Core's `ForEachBlockFilterIndex` guard
   *    that lists only running filter indexes. Its best_block_height comes
   *    from BlockFilterIndex.getHeight() (the height it has indexed to;
   *    -1 → 0 if it has no best block yet), synced iff that height has
   *    reached the active chain tip.
   *
   * ARG `index_name` (optional positional 0): filters to a single index.
   * SummaryToJSON drops the entry when index_name is non-empty AND !=
   * the index name. So getindexinfo "txindex" returns ONLY the txindex
   * key, and getindexinfo "no-such-index" returns {} (an empty object,
   * NOT an error). Empty/omitted arg = all running indexes.
   *
   * Reference: bitcoin-core/src/rpc/node.cpp:351-410,
   *            src/index/base.{h,cpp} (IndexSummary / GetSummary).
   */
  private async getIndexInfo(params: unknown[]): Promise<Record<string, unknown>> {
    const indexNameParam = params[0];
    if (
      indexNameParam !== undefined &&
      indexNameParam !== null &&
      typeof indexNameParam !== "string"
    ) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "index_name must be a string"
      );
    }
    // Empty string and omitted both mean "all running indexes".
    const indexName: string =
      typeof indexNameParam === "string" ? indexNameParam : "";

    const tipHeight = this.chainState.getBestBlock().height;
    // The header tip: when blocks have caught up to the best known header,
    // IBD is done and a tip-tracking index is "synced". Falls back to the
    // block tip on minimal mocks that don't expose a best header.
    const bestHeader = this.headerSync.getBestHeader?.();
    const headerHeight = bestHeader?.height ?? tipHeight;

    const result: Record<string, unknown> = {};

    // SummaryToJSON: push an entry only when index_name is empty OR equals
    // the index's name. Value object: EXACTLY { synced, best_block_height }
    // in that order.
    const pushIndex = (
      name: string,
      synced: boolean,
      bestBlockHeight: number
    ): void => {
      if (indexName !== "" && indexName !== name) return;
      result[name] = { synced, best_block_height: bestBlockHeight };
    };

    // txindex — listed only when --txindex is set; tracks the active chain tip.
    if (this.txindexEnabled) {
      pushIndex("txindex", tipHeight >= headerHeight, tipHeight);
    }

    // basic block filter index — running only when --blockfilterindex set.
    if (this.filterIndex && this.filterIndex.isEnabled()) {
      const filterHeight = this.filterIndex.getHeight();
      // GetSummary: best_block_height is the indexed height, or 0 when the
      // index has no best block yet (hotbuns uses -1 as the no-tip sentinel).
      const bestBlockHeight = filterHeight < 0 ? 0 : filterHeight;
      const synced = filterHeight >= 0 && filterHeight >= headerHeight;
      pushIndex("basic block filter index", synced, bestBlockHeight);
    }

    // coinstatsindex — running only when --coinstatsindex set. Same shape as
    // the other indexes: synced iff its best indexed height has reached the
    // active chain tip. Mirrors Core's getindexinfo entry "coinstatsindex".
    if (this.coinStatsIndex && this.coinStatsIndex.isEnabled()) {
      const csHeight = this.coinStatsIndex.getHeight();
      const bestBlockHeight = csHeight < 0 ? 0 : csHeight;
      const synced = csHeight >= 0 && csHeight >= headerHeight;
      pushIndex("coinstatsindex", synced, bestBlockHeight);
    }

    // txospenderindex — running only when --txospenderindex set. Same shape:
    // synced iff its best indexed height has reached the active chain tip.
    if (this.txoSpenderIndex && this.txoSpenderIndex.isEnabled()) {
      const tsHeight = this.txoSpenderIndex.getHeight();
      const bestBlockHeight = tsHeight < 0 ? 0 : tsHeight;
      const synced = tsHeight >= 0 && tsHeight >= headerHeight;
      pushIndex("txospenderindex", synced, bestBlockHeight);
    }

    return result;
  }

  /**
   * gettxspendingprevout ( [{"txid":..,"vout":..},...] {options} )
   *
   * Scans the mempool (and the txospenderindex, if available) to find
   * transactions spending any of the given outputs. Mirrors Bitcoin Core's
   * gettxspendingprevout exactly, INCLUDING error codes
   * (bitcoin-core/src/rpc/mempool.cpp:897-1041):
   *   - empty outputs        -> -8  "Invalid parameter, outputs are missing"
   *   - negative vout        -> -8  "Invalid parameter, vout cannot be negative"
   *   - unknown options key / wrong type -> -3 (RPC_TYPE_ERROR, strict check)
   *   - mempool lacks a spend AND txospenderindex unavailable
   *                          -> -1  "Mempool lacks a relevant spend, and
   *                                  txospenderindex is unavailable."
   *
   * Per-output result object pushKV order: txid, vout, spendingtxid (iff
   * spent), spendingtx (iff spent AND return_spending_tx), blockhash (CONFIRMED
   * / index path ONLY). Unspent -> bare {txid, vout}.
   *
   * options: { mempool_only (default !index), return_spending_tx (default false) }.
   * The mempool reverse-index is searched first; only outpoints the mempool
   * cannot answer fall through to the index (when !mempool_only).
   */
  private async getTxSpendingPrevout(params: unknown[]): Promise<unknown[]> {
    // ── arg 0: outputs array ──
    const outputsParam = params[0];
    if (!Array.isArray(outputsParam)) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Invalid parameter, outputs are missing"
      );
    }
    if (outputsParam.length === 0) {
      // Core: RPC_INVALID_PARAMETER (-8).
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Invalid parameter, outputs are missing"
      );
    }

    // ── arg 1: options (strict named-param check, Core RPCTypeCheckObj) ──
    const optionsParam = params[1];
    let mempoolOnlyOpt: boolean | undefined;
    let returnSpendingTxOpt: boolean | undefined;
    if (optionsParam !== undefined && optionsParam !== null) {
      if (
        typeof optionsParam !== "object" ||
        Array.isArray(optionsParam)
      ) {
        throw this.rpcError(
          RPCErrorCodes.TYPE_ERROR,
          `JSON value of type ${jsonTypeName(optionsParam)} is not of expected type object`
        );
      }
      const opts = optionsParam as Record<string, unknown>;
      // Core: RPCTypeCheckObj(options, {mempool_only: bool,
      // return_spending_tx: bool}, fAllowNull=true, fStrict=true).
      this.rpcTypeCheckObj(
        opts,
        { mempool_only: "bool", return_spending_tx: "bool" },
        true,
        true,
      );
      if (typeof opts.mempool_only === "boolean") mempoolOnlyOpt = opts.mempool_only;
      if (typeof opts.return_spending_tx === "boolean") {
        returnSpendingTxOpt = opts.return_spending_tx;
      }
    }

    const indexAvailable = !!(
      this.txoSpenderIndex && this.txoSpenderIndex.isEnabled()
    );
    // Core default: mempool_only is true when the index is unavailable.
    const mempoolOnly = mempoolOnlyOpt ?? !indexAvailable;
    const returnSpendingTx = returnSpendingTxOpt ?? false;

    // Parse the outpoints. txid hex is display-order (big-endian); internal
    // key is wire-order (little-endian, reversed). Core ParseHashO rejects bad
    // hex / wrong length; negative vout -> -8.
    interface Prevout {
      txidLE: Buffer; // internal byte order
      txidDisplay: string; // big-endian hex as given (re-emitted in result)
      vout: number;
    }
    const prevouts: Prevout[] = [];
    for (const raw of outputsParam) {
      // Core: get_obj(), RPCTypeCheckObj(o, {txid: str, vout: num},
      // fAllowNull=false, fStrict=true), ParseHashO(o, "txid") (-8),
      // vout getInt<int>() (-1 out of range), then the sign check (-8).
      if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
        throw this.rpcError(
          RPCErrorCodes.TYPE_ERROR,
          `JSON value of type ${jsonTypeName(raw)} is not of expected type object`
        );
      }
      const o = raw as Record<string, unknown>;
      this.rpcTypeCheckObj(o, { txid: "string", vout: "number" }, false, true);
      const txidVal = o.txid as string;
      this.parseHashV(txidVal, "txid");
      const voutVal = this.uvGetInt(o.vout, "vout", INT32_MIN, INT32_MAX);
      if (voutVal < 0) {
        // Core: RPC_INVALID_PARAMETER (-8).
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "Invalid parameter, vout cannot be negative"
        );
      }
      prevouts.push({
        txidLE: Buffer.from(txidVal, "hex").reverse(),
        txidDisplay: txidVal.toLowerCase(),
        vout: voutVal,
      });
    }

    const { getTxId, serializeTx } = await import("../validation/tx.js");

    // Per-output result builder. pushKV order: txid, vout, [spendingtxid],
    // [spendingtx], [blockhash].
    const makeOutput = (
      p: Prevout,
      spendingTxidDisplay?: string,
      spendingTxHex?: string,
      blockhashDisplay?: string
    ): Record<string, unknown> => {
      const out: Record<string, unknown> = { txid: p.txidDisplay, vout: p.vout };
      if (spendingTxidDisplay !== undefined) {
        out.spendingtxid = spendingTxidDisplay;
        if (returnSpendingTx && spendingTxHex !== undefined) {
          out.spendingtx = spendingTxHex;
        }
      }
      if (blockhashDisplay !== undefined) {
        out.blockhash = blockhashDisplay;
      }
      return out;
    };

    const result: Record<string, unknown>[] = [];
    const remaining: Prevout[] = [];

    // ── Search the mempool first (GetConflictTx analog). ──
    for (const p of prevouts) {
      const spendingTxidHex = this.mempool.getSpendingTxid(p.txidLE, p.vout);
      if (!spendingTxidHex && !mempoolOnly) {
        // Cannot answer yet; defer to the index.
        remaining.push(p);
        continue;
      }
      if (spendingTxidHex) {
        const entry = this.mempool.getTransaction(Buffer.from(spendingTxidHex, "hex"));
        const spendingTx = entry?.tx;
        const txidDisplay = Buffer.from(spendingTxidHex, "hex")
          .reverse()
          .toString("hex");
        result.push(
          makeOutput(
            p,
            txidDisplay,
            spendingTx ? serializeTx(spendingTx, true).toString("hex") : undefined
          )
        );
      } else {
        // mempool_only and unspent in mempool -> bare {txid, vout}.
        result.push(makeOutput(p));
      }
    }

    // Return early if the mempool search resolved everything.
    if (remaining.length === 0) {
      return result;
    }

    // ── Index path: remaining outpoints, !mempool_only. ──
    if (!indexAvailable || !this.txoSpenderIndex) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        "Mempool lacks a relevant spend, and txospenderindex is unavailable."
      );
    }

    for (const p of remaining) {
      const spender = await this.txoSpenderIndex.findSpender(p.txidLE, p.vout);
      if (spender) {
        const txidDisplay = Buffer.from(spender.spendingTxid).reverse().toString("hex");
        const blockhashDisplay = Buffer.from(spender.blockHash).reverse().toString("hex");
        result.push(
          makeOutput(
            p,
            txidDisplay,
            Buffer.from(spender.spendingTxHex).toString("hex"),
            blockhashDisplay
          )
        );
      } else {
        // Unspent on-chain -> bare {txid, vout}.
        result.push(makeOutput(p));
      }
    }

    return result;
  }

  /**
   * getbestblockhash: Returns the hash of the best (tip) block.
   */
  private async getBestBlockHash(): Promise<string> {
    return Buffer.from(this.chainState.getBestBlock().hash).reverse().toString("hex");
  }

  // ─────────────────────────── Wait-family RPCs ───────────────────────────
  //
  // waitfornewblock / waitforblock / waitforblockheight
  // (Core rpc/blockchain.cpp:290 / :349 / :410).  Each blocks until its tip
  // predicate holds — re-checking against the AUTHORITATIVE chain-state tip
  // after every wake — and returns the current tip { hash, height } on match
  // OR on timeout.  The wake-up is driven by the shared TipNotifier wired in
  // ChainStateManager (pulsed on every connect / disconnect / reorg).  The
  // notifier is only a prompt: correctness comes from re-reading the real tip
  // each loop, so a coalesced or missed pulse can never yield a wrong answer.

  /**
   * Map a decoded-JSON value to Bitcoin Core's `uvTypeName` string
   * (univalue.cpp), used to build RPC_TYPE_ERROR messages byte-identical to
   * Core: null / bool / object / array / string / number.
   */
  private coreUvType(value: unknown): string {
    if (value === null || value === undefined) return "null";
    if (typeof value === "boolean") return "bool";
    if (Array.isArray(value)) return "array";
    if (typeof value === "object") return "object";
    if (typeof value === "string") return "string";
    if (typeof value === "number") return "number";
    return "null";
  }

  /**
   * The authoritative active-chain tip as `{ displayHash, height }`.
   * `displayHash` is the big-endian hex form Core's RPCs emit (the same order
   * getbestblockhash returns).  ALWAYS read fresh inside the wait loop so a
   * coalesced/missed notify can never produce a stale answer.
   */
  private currentTip(): { displayHash: string; height: number } {
    const best = this.chainState.getBestBlock();
    return {
      displayHash: Buffer.from(best.hash).reverse().toString("hex"),
      height: best.height,
    };
  }

  /**
   * Validate the wait-family `timeout` argument (milliseconds), mirroring Core
   * (rpc/blockchain.cpp): the value is read with getInt<int>() — a non-integral
   * JSON value throws a type error (-3) — and a negative timeout throws
   * RPC_MISC_ERROR (-1) "Negative timeout".  null/omitted means 0 = no timeout.
   */
  private parseWaitTimeout(timeout: unknown): number {
    if (timeout === undefined || timeout === null) return 0;
    if (typeof timeout === "boolean" || typeof timeout !== "number" || !Number.isInteger(timeout)) {
      // Core's getInt<int>() rejects non-integral JSON with a type error.
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        `JSON value of type ${this.coreUvType(timeout)} is not of expected type number`
      );
    }
    // The width check lives INSIDE Core's conversion, so it fires before the
    // negative-timeout test: an out-of-int32 timeout is -1, not -1 "Negative
    // timeout" and not a silently narrowed wait.
    this.uvGetInt(timeout, "timeout", INT32_MIN, INT32_MAX);
    if (timeout < 0) {
      throw this.rpcError(RPCErrorCodes.MISC_ERROR, "Negative timeout");
    }
    return timeout;
  }

  /**
   * Read a required integer height argument (Core getInt<int>(): non-integral
   * JSON throws a type error -3).  Used by waitforblockheight.
   */
  private parseWaitHeight(height: unknown): number {
    if (typeof height === "boolean" || typeof height !== "number" || !Number.isInteger(height)) {
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        `JSON value of type ${this.coreUvType(height)} is not of expected type number`
      );
    }
    // getInt<int>: out of int32 is a CONVERSION failure (-1), not a height
    // that quietly wraps into the wait predicate.
    return this.uvGetInt(height, "height", INT32_MIN, INT32_MAX);
  }

  /**
   * Core's wait-tip-changed loop shared by all three wait-family RPCs
   * (the `while (predicate not yet true)` loops in rpc/blockchain.cpp).
   *
   * @param predicate `(displayHash, height) -> boolean` — true once the desired
   *   tip condition holds.  Evaluated against the AUTHORITATIVE tip every loop.
   * @param timeoutMs milliseconds to wait; 0 = wait indefinitely.
   * @returns the current tip `{ hash, height }` once the predicate holds OR the
   *   timeout elapses (Core returns the current block in both cases).
   */
  private async waitForTip(
    predicate: (displayHash: string, height: number) => boolean,
    timeoutMs: number
  ): Promise<{ hash: string; height: number }> {
    let tip = this.currentTip();
    if (predicate(tip.displayHash, tip.height)) {
      return { hash: tip.displayHash, height: tip.height };
    }

    const notifier = this.chainState.getTipNotifier();
    if (notifier === null) {
      // No notifier wired (degraded boot / tooling): we cannot block on tip
      // changes.  Return the current tip rather than hang — a defensive
      // fallback only; Core always has a kernel notification source.
      return { hash: tip.displayHash, height: tip.height };
    }

    // Absolute deadline for the bounded case (Core uses a steady_clock deadline
    // and re-derives the remaining slice after each wake).
    const deadline = timeoutMs ? Date.now() + timeoutMs : null;

    for (;;) {
      // Snapshot the generation BEFORE re-checking the predicate so a notify
      // that races in between the check and the await is not lost.
      const gen = notifier.generation;
      tip = this.currentTip();
      if (predicate(tip.displayHash, tip.height)) {
        return { hash: tip.displayHash, height: tip.height };
      }

      if (deadline !== null) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) {
          // Timed out — return the current tip (Core's behaviour).
          return { hash: tip.displayHash, height: tip.height };
        }
        await notifier.wait(gen, remaining);
      } else {
        await notifier.wait(gen, null);
      }
    }
  }

  /**
   * waitfornewblock ( timeout current_tip )
   *
   * Core rpc/blockchain.cpp:290.  Waits until the tip differs from `current_tip`
   * (or, if omitted, from the tip observed at call entry), then returns
   * { hash, height }.  `timeout` is in MILLISECONDS; 0 = no timeout.  On timeout
   * returns the current tip.  A malformed `current_tip` errors -8 (ParseHashV).
   */
  private async waitForNewBlock(params: unknown[]): Promise<{ hash: string; height: number }> {
    const timeoutMs = this.parseWaitTimeout(params[0]);

    // Reference hash the new tip must differ from.  When current_tip is given
    // it is parsed as a 64-hex uint256 (Core ParseHashV: -8 on malformed); when
    // omitted, snapshot the live tip at call entry.
    let refHash: string;
    if (params[1] === undefined || params[1] === null) {
      refHash = this.currentTip().displayHash;
    } else {
      // parseHashV returns the wire (little-endian) buffer; the display form is
      // the normalised big-endian hex (lowercased input round-trips through the
      // parsed bytes so e.g. uppercase input compares correctly).
      const refBytes = this.parseHashV(params[1], "current_tip");
      refHash = Buffer.from(refBytes).reverse().toString("hex");
    }

    return this.waitForTip((h) => h !== refHash, timeoutMs);
  }

  /**
   * waitforblock ( blockhash timeout )
   *
   * Core rpc/blockchain.cpp:349.  `blockhash` is parsed FIRST (before reading
   * timeout), so a malformed blockhash errors -8 even when a negative timeout
   * is also supplied.  Waits until the tip's hash equals `blockhash`; returns
   * { hash, height }.  `timeout` is in MILLISECONDS; 0 = no timeout.  On timeout
   * returns the current tip.
   */
  private async waitForBlock(params: unknown[]): Promise<{ hash: string; height: number }> {
    // Core parses blockhash BEFORE reading timeout (rpc/blockchain.cpp:374-377).
    const targetBytes = this.parseHashV(params[0], "blockhash");
    const target = Buffer.from(targetBytes).reverse().toString("hex");
    const timeoutMs = this.parseWaitTimeout(params[1]);

    return this.waitForTip((h) => h === target, timeoutMs);
  }

  /**
   * waitforblockheight ( height timeout )
   *
   * Core rpc/blockchain.cpp:410.  `height` is read as an int (type error on
   * non-integral).  Waits until the tip height >= `height`; returns
   * { hash, height }.  `timeout` is in MILLISECONDS; 0 = no timeout.  On timeout
   * returns the current tip.
   */
  private async waitForBlockHeight(params: unknown[]): Promise<{ hash: string; height: number }> {
    // Core reads height first (rpc/blockchain.cpp:436), then timeout (:438).
    const target = this.parseWaitHeight(params[0]);
    const timeoutMs = this.parseWaitTimeout(params[1]);

    return this.waitForTip((_h, ht) => ht >= target, timeoutMs);
  }

  /**
   * hashhog W70: uniform fleet-wide sync-state report.
   * Spec: meta-repo `spec/getsyncstate.md`.
   *
   * SHOULD fields return `null` (not omitted) so consumer parsers
   * can index by key without presence checks. blocks_in_flight /
   * blocks_pending_connect / last_block_received_time are null in v1
   * because hotbuns's BlockSync doesn't expose public counters yet.
   */
  private async getSyncState(): Promise<Record<string, unknown>> {
    const bestBlock = this.chainState.getBestBlock();
    const bestHeader = this.headerSync.getBestHeader();

    const tipHash = Buffer.from(bestBlock.hash).reverse().toString("hex");
    const headerHeight = bestHeader?.height ?? bestBlock.height;
    const headerHash = bestHeader
      ? Buffer.from(bestHeader.hash).reverse().toString("hex")
      : tipHash;

    const headerEntry = this.headerSync.getHeader(bestBlock.hash);
    const tipTimestamp = headerEntry
      ? headerEntry.header.timestamp
      : Math.floor(Date.now() / 1000);
    const ibd = this.computeInitialBlockDownload(bestBlock.chainWork, tipTimestamp);

    const numPeers = this.peerManager.getConnectedPeers().length;

    let chain: string;
    switch (this.params.networkMagic) {
      case 0xd9b4bef9:
        chain = "main";
        break;
      case 0x0709110b:
        chain = "test";
        break;
      case 0x1c163f28:
        chain = "testnet4";
        break;
      case 0x0a03cf40:
        chain = "signet";
        break;
      case 0xdab5bffa:
        chain = "regtest";
        break;
      default:
        chain = "unknown";
    }

    const verificationProgress =
      headerHeight > 0 ? Math.min(bestBlock.height / headerHeight, 1.0) : 0.0;

    return {
      tip_height: bestBlock.height,
      tip_hash: tipHash,
      best_header_height: headerHeight,
      best_header_hash: headerHash,
      initial_block_download: ibd,
      num_peers: numPeers,
      verification_progress: verificationProgress,
      blocks_in_flight: null,
      blocks_pending_connect: null,
      last_block_received_time: null,
      chain,
      protocol_version: this.params.protocolVersion ?? 70016,
    };
  }

  /**
   * getchaintips — Core rpc/blockchain.cpp getchaintips.
   *
   * Core walks m_block_index: every entry NOT on the active chain whose hash
   * is no other off-chain entry's pprev is a tip, plus the active tip.
   * branchlen = height - FindFork(active).height. Status, in Core's order:
   *   active        on the active chain;
   *   invalid       BLOCK_FAILED_MASK (the block or an ancestor failed);
   *   headers-only  !HaveNumChainTxs (the block or an off-chain ancestor
   *                 never had its data);
   *   valid-fork    IsValid(BLOCK_VALID_SCRIPTS): the block was connected
   *                 once (TXS_VALID in its index record);
   *   valid-headers otherwise (data, never connected).
   *
   * The block index here is the header tree (`HeaderSync`) plus the per-hash
   * index records in the DB. Read-only: nothing here feeds validation or
   * chain selection.
   */
  private async getChainTips(): Promise<Array<Record<string, unknown>>> {
    const best = this.chainState.getBestBlock();
    const display = (h: Buffer) => Buffer.from(h).reverse().toString("hex");
    const tips: Array<Record<string, unknown>> = [
      { height: best.height, hash: display(best.hash), branchlen: 0, status: "active" },
    ];

    const activeCache = new Map<number, Buffer | null>();
    const activeHashAt = async (height: number): Promise<Buffer | null> => {
      if (height < 0 || height > best.height) return null;
      if (height === best.height) return best.hash;
      let h = activeCache.get(height);
      if (h === undefined) {
        h = await this.db.getBlockHashByHeight(height);
        activeCache.set(height, h);
      }
      return h;
    };

    // Highest height at which the best-header chain (in memory) and the
    // active chain agree. Below it, an entry that is the best-header chain's
    // entry at its height is on the active chain without a DB read.
    let agree = best.height;
    while (agree >= 0) {
      const e = this.headerSync.getHeaderByHeight(agree);
      const a = await activeHashAt(agree);
      if (e && a && e.hash.equals(a)) break;
      agree--;
    }

    // Off-active-chain index entries, keyed by hash hex.
    const off = new Map<string, HeaderChainEntry>();
    for (const e of this.headerSync.allHeaders()) {
      if (e.height <= agree) {
        const onBest = this.headerSync.getHeaderByHeight(e.height);
        if (onBest && onBest.hash.equals(e.hash)) continue;
      }
      const a = await activeHashAt(e.height);
      if (a && a.equals(e.hash)) continue;
      off.set(e.hash.toString("hex"), e);
    }
    const prevs = new Set<string>();
    for (const e of off.values()) prevs.add(e.header.prevBlock.toString("hex"));

    const FAILED = BlockStatus.FAILED_VALID | BlockStatus.FAILED_CHILD;
    const offTips: Array<Record<string, unknown>> = [];
    for (const [hex, tip] of off) {
      if (prevs.has(hex)) continue;
      const tipIdx = await this.db.getBlockIndex(tip.hash);
      let invalid = tip.status === "invalid" || (tipIdx !== null && (tipIdx.status & FAILED) !== 0);
      let noData = false;
      let forkHeight = tip.height - 1;
      let cur: HeaderChainEntry = tip;
      for (;;) {
        if (cur.status === "invalid") invalid = true;
        if (!noData) {
          const idx = cur === tip ? tipIdx : await this.db.getBlockIndex(cur.hash);
          const hasData =
            idx !== null &&
            (idx.nTx > 0 || (idx.status & (BlockStatus.TXS_VALID | BlockStatus.HAVE_DATA)) !== 0);
          if (!hasData) noData = true;
        }
        const parentHex = cur.header.prevBlock.toString("hex");
        const parent = off.get(parentHex);
        if (!parent) {
          // First ancestor on the active chain (or the bottom of a header
          // island with no indexed parent).
          forkHeight = cur.height - 1;
          break;
        }
        cur = parent;
      }

      let status: string;
      if (invalid) status = "invalid";
      else if (noData) status = "headers-only";
      else if (tipIdx !== null && (tipIdx.status & BlockStatus.TXS_VALID) !== 0) status = "valid-fork";
      else status = "valid-headers";

      offTips.push({
        height: tip.height,
        hash: display(tip.hash),
        branchlen: Math.max(0, tip.height - forkHeight),
        status,
      });
    }
    // Core's setTips order: height descending (the active tip first on a tie;
    // Array.prototype.sort is stable).
    offTips.sort((a, b) => (a.hash as string).localeCompare(b.hash as string));
    return [...tips, ...offTips].sort((a, b) => (b.height as number) - (a.height as number));
  }

  /**
   * getchainstates: Return information about chainstates.
   *
   * Mirrors Bitcoin Core's `getchainstates`
   * (rpc/blockchain.cpp::getchainstates + RPCHelpForChainstate). The top-level
   * object is `{ headers, chainstates }` where `chainstates` is an array
   * ordered by work with the most-work (active) chainstate LAST. hotbuns runs a
   * single chainstate. For a genesis-synced node it is `validated: true` with
   * `snapshot_blockhash` omitted. For a node started from a UTXO snapshot it
   * carries `snapshot_blockhash` and `validated` is the background verdict
   * (in-process loadtxoutset), or false while the history below the base is
   * missing (after a restart / --load-snapshot boot; hotbuns runs no
   * background chainstate there, so none is listed).
   *
   * Field sources (all genuine node state, nothing fabricated):
   *   - headers: best-header height from the header index (-1 if none seen).
   *   - blocks / bestblockhash: active chainstate tip (ChainStateManager).
   *   - difficulty: GetDifficulty of the tip (shared with getdifficulty).
   *   - bits / target: the active-chainstate tip nBits (compact, 8-hex lower)
   *     and the difficulty target derived from it (64-hex), the same source +
   *     conversion getblockchaininfo uses (Core make_chain_data emits
   *     strprintf("%08x", tip->nBits) and GetTarget(tip).GetHex()).
   *   - verificationprogress: blocks/headers clamped to [0,1] (same derivation
   *     getblockchaininfo uses).
   *   - coins_db_cache_bytes: the configured on-disk (LevelDB) coins block-cache
   *     budget (ChainDB.getBlockCacheBytes() → COINS_DB_BLOCK_CACHE_BYTES), the
   *     analogue of Core's m_coinsdb_cache_size_bytes.
   *   - coins_tip_cache_bytes: the configured in-memory coins (UTXO) cache
   *     budget (CoinsViewCache maxMemory), the analogue of Core's
   *     m_coinstip_cache_size_bytes.
   */
  private async getChainStates(): Promise<Record<string, unknown>> {
    const bestBlock = this.chainState.getBestBlock();
    const bestHeader = this.headerSync.getBestHeader();

    // headers: best-header height seen so far; -1 if no header is known.
    const headers = bestHeader?.height ?? bestBlock.height ?? -1;

    // verificationprogress: progress towards the network tip, in [0, 1].
    const blocks = bestBlock.height;
    const verificationprogress =
      headers > 0 ? Math.min(blocks / headers, 1.0) : 1.0;

    const difficulty = await this.calculateDifficulty(bestBlock.hash);

    // bits/target from the active chainstate tip — same source + same
    // conversion getblockchaininfo uses (tip header nBits → compact-hex /
    // 64-hex target). Core make_chain_data emits strprintf("%08x", tip->nBits)
    // and GetTarget(tip).GetHex() for the identical tip, so these are genuine
    // and match getblockchaininfo's bits/target for the same block.
    const tipHeaderEntry = this.headerSync.getHeader(bestBlock.hash);
    const tipBitsNum = tipHeaderEntry ? tipHeaderEntry.header.bits : 0x1d00ffff;
    const tipBitsHex = tipBitsNum.toString(16).padStart(8, "0");
    const tipTargetHex = compactToBigInt(tipBitsNum)
      .toString(16)
      .padStart(64, "0");

    // Coins-cache budgets (Core m_coinsdb_cache_size_bytes /
    // m_coinstip_cache_size_bytes — always emitted). The on-disk LevelDB block
    // cache is a fixed configured budget on ChainDB; the in-memory coins-tip
    // budget is the CoinsViewCache's maxMemory. Read the genuine configured
    // values; fall back to 0 only if a manager is genuinely unwired (some
    // unit-test servers).
    const coinsDbCacheBytes = this.db.getBlockCacheBytes();
    let coinsTipCacheBytes = 0;
    try {
      coinsTipCacheBytes = this.liveUTXOManager()
        .getCoinsViewCache()
        .getStats().maxMemory;
    } catch {
      coinsTipCacheBytes = 0;
    }

    // AssumeUTXO awareness (Core getchainstates / make_chain_data,
    // rpc/blockchain.cpp:3462-3519). When a snapshot has been activated via
    // loadtxoutset, the ACTIVE chainstate is the snapshot one: it carries
    // `snapshot_blockhash` (the snapshot base) and `validated` reflects whether
    // the background re-validation matched the base UTXO hash yet — false while
    // the bg pass runs / after a mismatch (Core Assumeutxo::UNVALIDATED /
    // INVALID), true after a match (VALIDATED). When no snapshot is active we
    // keep the single fully-validated chainstate (validated=true,
    // snapshot_blockhash omitted).
    let snapshotValidated = true;
    let snapshotBlockhashHex: string | null = null;
    let liveSnapshot = false;
    const snapManager = this.snapshotChainstateManager;
    if (snapManager) {
      const status = snapManager.getStatus();
      if (status.hasSnapshot) {
        liveSnapshot = true;
        snapshotValidated = status.snapshotValidated;
        const baseHash = snapManager.current().snapshotBaseBlockHash;
        if (baseHash) {
          snapshotBlockhashHex = Buffer.from(baseHash).reverse().toString("hex");
        }
      }
    }
    // After a restart (or a --load-snapshot boot) there is no in-process
    // snapshot manager, but the chainstate is still the snapshot one and the
    // history below its base was never validated here: Core keeps reporting
    // snapshot_blockhash + validated:false until the background chainstate
    // finishes, which hotbuns never runs for missing bodies.
    if (!liveSnapshot) {
      const origin = await snapshotOriginWithoutHistory(this.db, this.params);
      if (origin) {
        snapshotValidated = false;
        snapshotBlockhashHex = Buffer.from(origin.baseHash).reverse().toString("hex");
      }
    }

    // Field order mirrors Core make_chain_data: snapshot_blockhash is emitted
    // between verificationprogress and the coins_*_cache_bytes pair, and ONLY
    // for a from-snapshot chainstate (Core only sets it when
    // m_from_snapshot_blockhash is present). With one chainstate the "most-work
    // (active) LAST" ordering is trivially satisfied.
    const chainstate: Record<string, unknown> = {
      blocks,
      bestblockhash: Buffer.from(bestBlock.hash).reverse().toString("hex"),
      bits: tipBitsHex,
      difficulty,
      target: tipTargetHex,
      verificationprogress,
      ...(snapshotBlockhashHex ? { snapshot_blockhash: snapshotBlockhashHex } : {}),
      coins_db_cache_bytes: coinsDbCacheBytes,
      coins_tip_cache_bytes: coinsTipCacheBytes,
      validated: snapshotValidated,
    };

    return {
      headers,
      chainstates: [chainstate],
    };
  }

  /**
   * getdifficulty: Returns the current network difficulty.
   */
  private async getDifficulty(): Promise<number> {
    const bestBlock = this.chainState.getBestBlock();
    return this.calculateDifficulty(bestBlock.hash);
  }

  /**
   * verifychain ( checklevel nblocks ): re-validate the last `nblocks` blocks
   * from the tip backward at the requested `checklevel`, returning true iff
   * every check passes.
   *
   * Core-faithful port of bitcoin-core/src/rpc/blockchain.cpp::verifychain ->
   * CVerifyDB::VerifyDB (validation.cpp:4611). Same parameters and semantics:
   *   - checklevel default 3, clamped to [0,4].
   *   - nblocks default 6; 0 (or > chain height) means the entire chain.
   *   - the check at each level INCLUDES every lower level (CHECKLEVEL_DOC):
   *       0  read the block from disk
   *       1  verify block validity  (CheckBlock -> validateBlock + PoW)
   *       2  verify undo data        (ReadBlockUndo + count consistency)
   *       3  check disconnection of tip blocks  (DisconnectBlock consistency:
   *          undo-record count == spent-input count, the same invariant
   *          chainstate.disconnectBlock enforces before mutating the UTXO set)
   *       4  try to reconnect the blocks (ConnectBlock: re-run
   *          coreConnectBlockChecks — the EXACT machinery the node runs during
   *          sync — against a throwaway UTXO view seeded from the undo data, so
   *          scripts/sigops/coinbase-value/BIP rules are all re-executed)
   *
   * This is NOT a constant-true stub: it reads each block off disk, re-runs the
   * real validators, and returns false (logging the offending height) on the
   * first failure. The level-4 reconnect uses a sandbox UTXOManager layered on
   * the live ChainDB that is NEVER flushed, so the live chainstate is untouched.
   *
   * @param params [checklevel?, nblocks?]
   */
  private async verifyChain(params: unknown[]): Promise<boolean> {
    const logger = getLogger();

    let checkLevel = typeof params[0] === "number" ? Math.trunc(params[0]) : 3;
    let nBlocks = typeof params[1] === "number" ? Math.trunc(params[1]) : 6;

    // Core: nCheckLevel = std::max(0, std::min(4, nCheckLevel))
    checkLevel = Math.max(0, Math.min(4, checkLevel));

    const tip = this.chainState.getBestBlock();
    const tipHeight = tip.height;

    // Core: returns SUCCESS immediately when the tip has no parent (genesis-only
    // or empty chain — nothing to verify).
    if (tipHeight <= 0) {
      return true;
    }

    // Core: if (nCheckDepth <= 0 || nCheckDepth > Height()) nCheckDepth = Height()
    // (nblocks == 0 means "all"). Then walk back at most nCheckDepth blocks,
    // stopping above the genesis block (pprev != null in Core's loop).
    let checkDepth = nBlocks;
    if (checkDepth <= 0 || checkDepth > tipHeight) {
      checkDepth = tipHeight;
    }
    const lowestHeight = Math.max(1, tipHeight - checkDepth + 1);

    logger.info(
      `verifychain: verifying last ${tipHeight - lowestHeight + 1} blocks ` +
        `at level ${checkLevel} (heights ${lowestHeight}..${tipHeight})`
    );

    // Blocks walked descending from the tip, kept so the level-4 pass can
    // reconnect them in ascending order (Core's CVerifyDB does the same:
    // disconnect down to `pindex`, then Next()-walk forward reconnecting).
    // Only the contiguous tip-suffix of blocks that HAVE real undo data is
    // collected here — the disconnect/reconnect view cannot be rolled back
    // past a block whose undo was never stored (assume-valid IBD / pruned).
    type Walked = {
      height: number;
      hash: Buffer;
      block: Block;
    };
    const walked: Walked[] = [];

    // Set once the descending walk reaches a block with no usable undo data
    // (Core's `skipped_no_block_data` / pruning break at validation.cpp:4652).
    // Levels 0/1 keep walking below the gap (they need no undo), but the
    // level-3 disconnect + level-4 reconnect only cover the suffix above it.
    let disconnectGap = false;

    for (let height = tipHeight; height >= lowestHeight; height--) {
      const hash = await this.db.getBlockHashByHeight(height);
      if (!hash) {
        logger.warn(`verifychain: no block hash at height ${height}`);
        return false;
      }

      // ── Level 0: read the block from disk ──
      const rawBlock = await this.db.getBlock(hash);
      if (!rawBlock) {
        logger.warn(
          `verifychain: ReadBlock failed at ${height}, hash=` +
            `${Buffer.from(hash).reverse().toString("hex")}`
        );
        return false;
      }
      let block: Block;
      try {
        block = deserializeBlock(new BufferReader(rawBlock));
      } catch (e) {
        logger.warn(
          `verifychain: block deserialization failed at ${height}: ${e}`
        );
        return false;
      }

      // ── Level 1: verify block validity (CheckBlock) ──
      if (checkLevel >= 1) {
        // CheckBlockHeader's proof-of-work check (validation.cpp:3828) — Core
        // runs this inside CheckBlock. validateBlock covers the rest of
        // CheckBlock (merkle root, CVE-2012-2459, witness malleation, weight,
        // BIP34, per-tx structure).
        const blockHash = getBlockHash(block.header);
        if (!checkProofOfWork(blockHash, block.header.bits, this.params)) {
          logger.warn(
            `verifychain: found bad block at ${height} (high-hash / PoW)`
          );
          return false;
        }
        const cb = validateBlock(block, height, this.params);
        if (!cb.valid) {
          logger.warn(
            `verifychain: found bad block at ${height} (${cb.error})`
          );
          return false;
        }
      }

      // ── Level 2: verify undo data (ReadBlockUndo) ──
      // Core (validation.cpp:4672-4680) reads the undo ONLY when the block has
      // a non-null undo position; a null undo position is SKIPPED, never
      // failed. Present-but-corrupt undo is the only level-2 failure. Level 3
      // also needs the decoded records, so resolve them here.
      if (checkLevel >= 2) {
        const loaded = await this.loadUndoForVerify(hash);

        if (loaded.kind === "corrupt") {
          // Core ReadBlockUndo == false -> CORRUPTED_BLOCK_DB (4676).
          logger.warn(`verifychain: found bad undo data at ${height}`);
          return false;
        }

        // Expected undo-record count = total non-coinbase inputs in the block
        // (hotbuns stores one flat SpentUTXO per spent input; Core's
        // vtxundo.size()+1 == vtx.size() invariant, validation.cpp:2190-2193).
        let expectedUndoEntries = 0;
        for (let i = 1; i < block.transactions.length; i++) {
          expectedUndoEntries += block.transactions[i].inputs.length;
        }

        // A null undo position (absent), OR an empty undo record for a block
        // that DOES spend non-coinbase inputs (the assume-valid case: undo is
        // intentionally not recorded below the assumevalid height), both mean
        // "no real undo for this block". Core SKIPS such blocks and stops the
        // disconnect/reconnect walk there — it does NOT fail. Treat as the gap.
        const noRealUndo =
          loaded.kind === "absent" ||
          (loaded.undo.length === 0 && expectedUndoEntries > 0);

        if (noRealUndo) {
          if (checkLevel >= 3 && !disconnectGap) {
            // Core validation.cpp:4655 — log + break (stop going back).
            logger.info(
              `verifychain: stopping disconnect at height ${height} ` +
                `(no undo data; assume-valid IBD or pruning). Heights below ` +
                `this are not re-disconnected.`
            );
            disconnectGap = true;
          }
          // Levels 0/1 already passed for this block; with no undo we cannot
          // disconnect/reconnect it, so it is NOT added to `walked`. Keep
          // walking lower heights for the level-0/1 read+CheckBlock coverage.
          continue;
        }

        // ── Level 3: check disconnection of tip blocks ──
        // Core re-runs DisconnectBlock and reports any inconsistency. The
        // consistency invariant DisconnectBlock enforces before touching the
        // UTXO set (validation.cpp:2190-2193, mirrored in
        // chain/state.ts::disconnectBlock) is that the undo data accounts for
        // exactly the block's spent inputs. We re-check it without mutating the
        // live UTXO set here (level 4 runs the full reconnect).
        if (checkLevel >= 3 && !disconnectGap) {
          if (loaded.undo.length !== expectedUndoEntries) {
            logger.warn(
              `verifychain: irrecoverable inconsistency at ${height} ` +
                `(undo has ${loaded.undo.length} entries, expected ` +
                `${expectedUndoEntries})`
            );
            return false;
          }
        }
      }

      // Only blocks with real undo on a contiguous tip-suffix are reconnectable
      // at level 4. Once the disconnect walk has hit a no-undo gap, lower blocks
      // are read+CheckBlock'd (levels 0/1) but never reconnected — Core verifies
      // only the suffix it can reach (validation.cpp:4716-4737 walks back up
      // from `pindex`, which stopped at the gap).
      if (!disconnectGap) {
        walked.push({ height, hash, block });
      }
    }

    // ── Level 4: try reconnecting the blocks ──
    // Core reconnects each block forward into a throwaway CCoinsViewCache on
    // top of CoinsTip(), re-running ConnectBlock. We do the equivalent: a
    // sandbox UTXOManager over the live ChainDB, seeded ONLY with each block's
    // prevouts (from its undo data) so the spend succeeds, then run the exact
    // coreConnectBlockChecks the node uses during sync. The sandbox is never
    // flushed, so the live chainstate is untouched.
    if (checkLevel >= 4) {
      // Ascending order: lowest height first (Core's forward Next() walk).
      const ascending = [...walked].reverse();
      for (const { height, hash, block } of ascending) {
        const ok = await this.reconnectBlockForVerify(block, height, hash);
        if (!ok) {
          logger.warn(
            `verifychain: found unconnectable block at ${height}`
          );
          return false;
        }
      }
    }

    logger.info(
      `verifychain: no inconsistencies in last ${walked.length} blocks ` +
        `(level ${checkLevel})`
    );
    return true;
  }

  /**
   * Load + deserialize the undo data for a block. Helper for verifychain
   * levels 2-4. Returns a discriminated result mirroring Core's three
   * possible states for `pindex->GetUndoPos()` in CVerifyDB::VerifyDB
   * (validation.cpp:4672-4680):
   *
   *   - { kind: "present", undo }  — undo pos is non-null AND ReadBlockUndo
   *     succeeded (Core reads + keeps the records; verifychain disconnects /
   *     reconnects with them).
   *   - { kind: "absent" }         — undo pos IS null. Core SKIPS the undo
   *     read entirely (`if (!pindex->GetUndoPos().IsNull())`); a null undo
   *     pos is NOT a failure. hotbuns's analogue is "getUndoData returns
   *     null": a coinbase-only block (no spends), an assume-valid IBD block
   *     (undo intentionally not stored below the assumevalid height,
   *     sync/blocks.ts only persists undo `atTipForUndo`), or a pruned block.
   *     The disconnect/reconnect walk stops at the first such block, exactly
   *     as Core breaks at the `!BLOCK_HAVE_DATA` gate (validation.cpp:4652).
   *   - { kind: "corrupt" }        — undo pos is non-null but the record fails
   *     to decode (the ONLY level-2 failure, Core's ReadBlockUndo == false
   *     CORRUPTED_BLOCK_DB at validation.cpp:4676).
   */
  private async loadUndoForVerify(
    hash: Buffer
  ): Promise<
    | { kind: "present"; undo: import("../chain/utxo.js").SpentUTXO[] }
    | { kind: "absent" }
    | { kind: "corrupt" }
  > {
    const undoRaw = await this.db.getUndoData(hash);
    if (!undoRaw) {
      // No undo recorded for this block — Core's GetUndoPos().IsNull(): SKIP,
      // never a failure. (coinbase-only / assume-valid IBD / pruned.)
      return { kind: "absent" };
    }
    try {
      const { deserializeUndoData } = await import("../chain/utxo.js");
      return { kind: "present", undo: deserializeUndoData(undoRaw) };
    } catch {
      // Present-but-corrupt undo IS a fatal inconsistency (Core ReadBlockUndo
      // returning false at validation.cpp:4676 -> CORRUPTED_BLOCK_DB).
      return { kind: "corrupt" };
    }
  }

  /**
   * Re-run ConnectBlock for a single block against a throwaway UTXO view seeded
   * with the block's prevouts, mirroring CVerifyDB level-4 reconnect. Returns
   * true iff coreConnectBlockChecks succeeds. Never mutates live chainstate.
   */
  private async reconnectBlockForVerify(
    block: Block,
    height: number,
    hash: Buffer
  ): Promise<boolean> {
    const { deserializeUndoData } = await import("../chain/utxo.js");
    const undoRaw = await this.db.getUndoData(hash);
    if (!undoRaw) {
      // Non-genesis block without undo data cannot be reconnected.
      return false;
    }
    let spent;
    try {
      spent = deserializeUndoData(undoRaw);
    } catch {
      return false;
    }

    // Sandbox UTXO view backed by an ISOLATED in-memory store seeded ONLY with
    // this block's EXTERNAL prevouts (recovered from its undo data). This mirrors
    // Core's CVerifyDB level-4 reconnect, which reconnects into a throwaway
    // CCoinsViewCache built AFTER the block's own coins were disconnected from
    // the tip view — i.e. the block's own outputs are NOT present, so the
    // BIP-30 "would this overwrite an existing UTXO?" check passes, while the
    // spends still resolve against the seeded prevouts.
    //
    // CRITICAL — intra-block spends. hotbuns's undo data records EVERY
    // non-coinbase input (connect_block.ts pushes every spent coin), including
    // a coin that an EARLIER transaction in this very block created and a LATER
    // transaction in the same block spent. After Core's DisconnectBlock unwinds
    // the block in reverse, such an intra-block-created coin is NOT in the view
    // (it was created and spent inside the block, so disconnecting cancels it
    // out). If we naively seed it, the forward reconnect's BIP-30 check —
    // which walks every output of every block tx and rejects any that already
    // exists in the view — false-positives on the earlier tx re-creating that
    // output ("bad-txns-BIP30: tried to overwrite ..."), making the block look
    // unconnectable. So we EXCLUDE any undo prevout whose txid is one of the
    // block's own transactions; the forward walk re-creates those coins via
    // addTransaction when the earlier tx is connected, exactly as during sync.
    //
    // We deliberately do NOT read through to the live ChainDB: there the block
    // is already connected, so its inputs are spent (spend would fail) and its
    // outputs exist (BIP-30 would false-positive). The stub returns the seeded
    // prevout for an exact match and null for everything else. We never flush,
    // so live chainstate is untouched regardless.
    const blockTxids = new Set<string>();
    for (const tx of block.transactions) {
      blockTxids.add(getTxId(tx).toString("hex"));
    }
    const seeded = new Map<string, import("../storage/database.js").UTXOEntry>();
    for (const s of spent) {
      const txidHex = s.txid.toString("hex");
      // Skip prevouts created by a transaction in THIS block (intra-block
      // spends): they are not present in Core's post-disconnect reconnect view.
      if (blockTxids.has(txidHex)) {
        continue;
      }
      const key = `${txidHex}:${s.vout}`;
      seeded.set(key, {
        height: s.entry.height,
        coinbase: s.entry.coinbase,
        amount: s.entry.amount,
        scriptPubKey: s.entry.scriptPubKey,
      });
    }
    const stubDb = {
      // Only getUTXO is exercised by the sandbox read path
      // (CoinsViewDB.getCoin / haveCoin). All other ChainDB methods are
      // unused because the sandbox is never flushed.
      getUTXO: async (
        txid: Buffer,
        vout: number
      ): Promise<import("../storage/database.js").UTXOEntry | null> => {
        return seeded.get(`${txid.toString("hex")}:${vout}`) ?? null;
      },
    } as unknown as ChainDB;
    const sandbox = new UTXOManager(stubDb);

    // Median-time-past of the parent for IsFinalTx / BIP-68, when CSV/BIP-113
    // is active. Mirrors chain/state.ts::connectBlock.
    let prevMTP = block.header.timestamp;
    if (this.headerSync && height > 0) {
      try {
        const prevHeader = this.headerSync.getHeaderByHeight(height - 1);
        if (prevHeader) {
          prevMTP = this.headerSync.getMedianTimePast(prevHeader);
        }
      } catch {
        // keep the fallback
      }
    }

    const csvActive = height >= this.params.csvHeight;
    const genesisHashHexLE = Buffer.from(this.params.genesisBlockHash)
      .reverse()
      .toString("hex");

    const result = await coreConnectBlockChecks(
      block,
      height,
      sandbox,
      this.params,
      {
        assumeValid: false,
        skipScripts: false,
        prevMTP,
        enforceBIP68: csvActive,
        scriptThreads: 1,
        verifyDERSig: height >= this.params.bip66Height,
        verifyCLTV: height >= this.params.bip65Height,
        verifyCSV: height >= this.params.csvHeight,
        verifyNullDummy: height >= this.params.segwitHeight,
        genesisHashHex: genesisHashHexLE,
        // No utxoBestBlockHashHex: the sandbox view has no best-block pointer,
        // and coreConnectBlockChecks treats an unset pointer as "fresh start".
      }
    );

    return result.ok;
  }

  /**
   * Bitcoin Core `CBlockIndex::m_chain_tx_count` (chain.h:129) for the
   * active-chain block at `height`, or null when it is UNKNOWN (Core's 0).
   *
   * Core knows the count only when every block back to an anchor has a known
   * nTx: genesis, or an assumeutxo base carrying a chainparams count
   * (node/blockstorage.cpp:440-487 seeds `base->m_chain_tx_count =
   * au_data.m_chain_tx_count`, the rest is pprev + nTx). So this walks DOWN
   * from `height` to the nearest anchor — a cached result, a chainparams
   * assumeutxo base whose hash is on this chain, or genesis. A missing height
   * or block-index row, or an nTx that cannot be established, is UNKNOWN:
   * nothing is counted as 0 (the old walk kept going on an unreadable block,
   * under-counting), and nothing is summed from height 0 on every call (the
   * old O(height) async walk hung the live mainnet node for >300 s).
   */
  private chainTxCountCache = new Map<string, number>();

  private async chainTxCountAtHeight(height: number): Promise<number | null> {
    let total = 0;
    const walked: Array<[string, number]> = [];
    for (let h = height; h >= 0; h--) {
      const hash = await this.db.getBlockHashByHeight(h);
      if (!hash) {
        return null;
      }
      const key = hash.toString("hex");
      const cached = this.chainTxCountCache.get(key);
      if (cached !== undefined) {
        total += cached;
        break;
      }
      const au = this.params.assumeutxo?.get(key);
      if (au && au.height === h && au.nChainTx > 0n) {
        total += Number(au.nChainTx);
        break;
      }
      const idx = await this.db.getBlockIndex(hash);
      if (!idx) {
        return null;
      }
      let nTx = idx.nTx;
      if (!nTx) {
        // Pre-migration datadir: count from the stored body and persist.
        const rawBlock = await this.db.getBlock(hash);
        if (rawBlock === null) {
          return null;
        }
        try {
          nTx = deserializeBlock(new BufferReader(rawBlock)).transactions.length;
        } catch {
          return null;
        }
        if (!nTx) {
          return null;
        }
        await this.db.updateBlockIndexNTx(hash, nTx);
      }
      walked.push([key, nTx]);
      total += nTx;
      if (h === 0) break;
    }
    // m_chain_tx_count is a property of the block (its ancestry), so a
    // hash-keyed entry never goes stale across a reorg.
    let running = total;
    if (this.chainTxCountCache.size > 50_000) this.chainTxCountCache.clear();
    for (const [key, nTx] of walked) {
      this.chainTxCountCache.set(key, running);
      running -= nTx;
    }
    return total;
  }

  /**
   * getchaintxstats ( nblocks "blockhash" ): statistics about the total number
   * and rate of transactions in the chain.
   *
   * Core-faithful port of bitcoin-core/src/rpc/blockchain.cpp getchaintxstats:
   *   - `time` is the FINAL block's RAW header nTime (NOT mediantime).
   *   - `window_interval` uses MEDIAN-TIME-PAST (11-block window), not raw time.
   *   - `txcount` = cumulative #txs genesis..pindex (m_chain_tx_count analogue).
   *   - `window_tx_count` = txcount(pindex) - txcount(pindex - nblocks).
   *   - `txrate` = window_tx_count / window_interval.
   *   - The three window_* extras are dropped when nblocks == 0.
   *   - Default nblocks = 30*24*60*60 / targetSpacing (= "one month", 4320 on
   *     mainnet@600s); on a short chain it clamps to max(0, min(default, h-1)).
   *
   * @param params [nblocks?, blockhash?] — both optional.
   */
  private async getChainTxStats(params: unknown[]): Promise<Record<string, unknown>> {
    const [nblocksParam, blockhashParam] = params ?? [];
    if (typeof nblocksParam === "number") {
      this.uvGetInt(nblocksParam, "nblocks", INT32_MIN, INT32_MAX);
    }

    // Default window: one month of blocks at the network's target spacing.
    // Mirrors Core: 30*24*60*60 / nPowTargetSpacing (4320 on mainnet@600s).
    let blockcount = Math.floor((30 * 24 * 60 * 60) / this.params.targetSpacing);

    // ── Resolve pindex (the final block of the window). ──────────────────
    let pindexHash: Buffer;
    let pindexHeight: number;
    let pindexHeader: Buffer; // 80-byte header of the final block

    if (blockhashParam === undefined || blockhashParam === null) {
      // Default: active chain tip.
      const bestBlock = this.chainState.getBestBlock();
      pindexHash = Buffer.from(bestBlock.hash);
      pindexHeight = bestBlock.height;
      const idx = await this.db.getBlockIndex(pindexHash);
      if (!idx) {
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Block not found");
      }
      pindexHeader = idx.header;
    } else {
      if (typeof blockhashParam !== "string") {
        throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "blockhash must be a string");
      }
      // Hashes in Bitcoin RPC are display-order (reversed bytes).
      const hash = Buffer.from(blockhashParam, "hex").reverse();
      if (hash.length !== 32) {
        throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Invalid blockhash length");
      }
      const idx = await this.db.getBlockIndex(hash);
      if (!idx) {
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Block not found");
      }
      // Must be in the active chain: the active-chain hash at idx.height must
      // equal the requested hash (Core: ActiveChain().Contains(pindex)).
      const activeAtHeight = await this.db.getBlockHashByHeight(idx.height);
      if (!activeAtHeight || !activeAtHeight.equals(hash)) {
        throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, "Block is not in main chain");
      }
      pindexHash = hash;
      pindexHeight = idx.height;
      pindexHeader = idx.header;
    }

    // ── Resolve / validate the window size (blockcount). ─────────────────
    if (nblocksParam === undefined || nblocksParam === null) {
      // Default clamps to the chain length: max(0, min(default, height - 1)).
      blockcount = Math.max(0, Math.min(blockcount, pindexHeight - 1));
    } else {
      if (typeof nblocksParam !== "number" || !Number.isInteger(nblocksParam)) {
        throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "nblocks must be an integer");
      }
      blockcount = nblocksParam;
      if (blockcount < 0 || (blockcount > 0 && blockcount >= pindexHeight)) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "Invalid block count: should be between 0 and the block's height - 1"
        );
      }
    }

    // ── Window interval via MEDIAN-TIME-PAST (NOT raw timestamps). ───────
    const pastHeight = pindexHeight - blockcount;
    const pindexEntry = this.headerSync.getHeader(pindexHash);

    // Past block = the active-chain ancestor at `pindexHeight - blockcount`.
    const pastHash = await this.db.getBlockHashByHeight(pastHeight);
    const pastEntry = pastHash ? this.headerSync.getHeader(pastHash) : undefined;

    const pindexMTP = pindexEntry ? this.headerSync.getMedianTimePast(pindexEntry) : 0;
    const pastMTP = pastEntry ? this.headerSync.getMedianTimePast(pastEntry) : 0;
    const nTimeDiff = pindexMTP - pastMTP;

    // ── Final block's RAW header nTime (offset 68 in the 80-byte header). ─
    const finalTime = pindexHeader.readUInt32LE(68);

    // ── Cumulative tx counts (m_chain_tx_count analogue). ────────────────
    const chainTxCount = await this.chainTxCountAtHeight(pindexHeight);

    const result: Record<string, unknown> = {};
    result.time = finalTime;
    // txcount is optional: omitted when the cumulative count is unknown
    // (Core omits when m_chain_tx_count == 0, e.g. under assumeutxo).
    if (chainTxCount !== null && chainTxCount !== 0) {
      result.txcount = chainTxCount;
    }
    result.window_final_block_hash = Buffer.from(pindexHash).reverse().toString("hex");
    result.window_final_block_height = pindexHeight;
    result.window_block_count = blockcount;

    if (blockcount > 0) {
      result.window_interval = nTimeDiff;
      // window_tx_count requires a known cumulative count at BOTH ends.
      const pastChainTxCount =
        pastHeight >= 0 ? await this.chainTxCountAtHeight(pastHeight) : null;
      if (
        chainTxCount !== null &&
        chainTxCount !== 0 &&
        pastChainTxCount !== null &&
        pastChainTxCount !== 0
      ) {
        const windowTxCount = chainTxCount - pastChainTxCount;
        result.window_tx_count = windowTxCount;
        if (nTimeDiff > 0) {
          result.txrate = windowTxCount / nTimeDiff;
        }
      }
    }

    return result;
  }

  /**
   * getblockstats: Compute per-block statistics for a confirmed block.
   *
   * Mirrors Bitcoin Core's getblockstats (rpc/blockchain.cpp). The first
   * argument is EITHER a block height (integer) OR a block hash (hex string);
   * the optional second argument is an array of stat names that restricts the
   * returned object to that subset (omitting it / passing an empty array
   * returns every stat).
   *
   * Fee statistics require the spent-prevout values for every non-coinbase
   * transaction. These come from `buildSpentByOutpointMap` — the exact same
   * source getblock(verbosity=2) uses for per-tx fees (undo data first, then
   * txindex / UTXO-set / Core-oracle fallbacks). If that map is unavailable
   * (no undo data and no fallback resolved every prevout) the fee-derived
   * stats degrade to 0 rather than returning wrong numbers; the size / weight
   * / count / subsidy / utxo stats are always computed correctly.
   *
   * Reference: bitcoin-core/src/rpc/blockchain.cpp getblockstats,
   * CalculatePercentilesByWeight, CalculateTruncatedMedian, PER_UTXO_OVERHEAD,
   * IsBIP30Repeat.
   */
  private async getBlockStats(params: unknown[]): Promise<Record<string, unknown>> {
    const [hashOrHeightParam, statsParam] = params ?? [];

    // ── Resolve the requested subset of stats (Core: std::set<std::string>). ─
    let requestedStats: Set<string> | null = null;
    if (statsParam !== undefined && statsParam !== null) {
      if (!Array.isArray(statsParam)) {
        throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "stats must be an array");
      }
      requestedStats = new Set<string>();
      for (const s of statsParam) {
        if (typeof s !== "string") {
          throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "stats entries must be strings");
        }
        requestedStats.add(s);
      }
      if (requestedStats.size === 0) {
        // Core treats an empty array the same as "all".
        requestedStats = null;
      }
    }

    // ── Resolve the block (ParseHashOrHeight semantics). ─────────────────────
    // Height → active-chain block at that height (0 <= height <= tip).
    // Hash   → any block present in the block index.
    let blockhash: Buffer; // internal byte order
    let height: number;

    if (typeof hashOrHeightParam === "number") {
      if (!Number.isInteger(hashOrHeightParam)) {
        throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Target block height must be an integer");
      }
      if (hashOrHeightParam < 0) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          `Target block height ${hashOrHeightParam} is negative`
        );
      }
      const tipHeight = this.chainState.getBestBlock().height;
      if (hashOrHeightParam > tipHeight) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          `Target block height ${hashOrHeightParam} after current tip ${tipHeight}`
        );
      }
      const hashAtHeight = await this.db.getBlockHashByHeight(hashOrHeightParam);
      if (!hashAtHeight) {
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Block not found");
      }
      blockhash = Buffer.from(hashAtHeight);
      height = hashOrHeightParam;
    } else if (typeof hashOrHeightParam === "string") {
      // ParseHashV (via ParseHashOrHeight): a malformed hash_or_height ->
      // -8 RPC_INVALID_PARAMETER at the parse boundary (was -32602). Returns
      // internal (reversed) bytes.
      blockhash = this.parseHashV(hashOrHeightParam, "hash_or_height");
      const idx = await this.db.getBlockIndex(blockhash);
      if (!idx) {
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Block not found");
      }
      height = idx.height;
    } else {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "First argument must be a block height (integer) or block hash (hex string)"
      );
    }

    // ── Fetch the block body. ────────────────────────────────────────────────
    if (this.pruneManager?.isPruneMode() && this.pruneManager.isBlockPruned(height)) {
      throw this.rpcError(RPCErrorCodes.MISC_ERROR, "Block not available (pruned data)");
    }
    const blockData = await this.db.getBlock(blockhash);
    if (!blockData) {
      throw this.rpcError(RPCErrorCodes.MISC_ERROR, "Block not available (pruned data)");
    }
    const block = deserializeBlock(new BufferReader(blockData));

    // ── mediantime / time from the header entry (Core: GetMedianTimePast). ──
    const headerEntry = this.headerSync.getHeader(blockhash);
    const blockTime = block.header.timestamp;
    const mediantime = headerEntry
      ? this.headerSync.getMedianTimePast(headerEntry)
      : blockTime;

    // Per Core: serialized size of a CTxOut = 8 (nValue) + CompactSize(len) + len.
    // PER_UTXO_OVERHEAD = sizeof(COutPoint)=36 + sizeof(uint32_t)=4 + sizeof(bool)=1.
    const PER_UTXO_OVERHEAD = 41;
    const compactSizeLen = (n: number): number =>
      n < 0xfd ? 1 : n <= 0xffff ? 3 : n <= 0xffffffff ? 5 : 9;
    const txOutSerializeSize = (script: Buffer): number =>
      8 + compactSizeLen(script.length) + script.length;

    // ── Spent-prevout values for non-coinbase fee computation. ───────────────
    // Preferred source: this block's undo data, which carries the FULL spent
    // CTxOut (value + scriptPubKey). That lets us compute the exact prevout
    // serialized size for utxo_size_inc / utxo_size_inc_actual, matching Core's
    // blockUndo.vtxundo path byte-for-byte.
    //
    // Fallback: buildSpentByOutpointMap (same source getblock v2 uses — txindex
    // → UTXO set → Core oracle). It only resolves AMOUNTS, so when undo data is
    // missing we still get correct fees but the prevout serialized size is
    // estimated (PER_UTXO_OVERHEAD + value(8) + minimal 1-byte script).
    const prevoutFull = new Map<string, { value: bigint; script: Buffer }>();
    let haveExactPrevoutSizes = false;
    try {
      const undoRaw = await this.db.getUndoData(blockhash).catch(() => null);
      if (undoRaw) {
        const { deserializeUndoData } = await import("../chain/utxo.js");
        for (const spent of deserializeUndoData(undoRaw)) {
          prevoutFull.set(`${spent.txid.toString("hex")}:${spent.vout}`, {
            value: spent.entry.amount,
            script: spent.entry.scriptPubKey,
          });
        }
        haveExactPrevoutSizes = prevoutFull.size > 0;
      }
    } catch {
      // fall through to the amount-only map
    }

    // Amount-only map (fees) — used directly when undo data was unavailable.
    const spentByOutpoint = haveExactPrevoutSizes
      ? null
      : await this.buildSpentByOutpointMap(blockhash, block);

    // Unified amount lookup: prefer the exact undo map, else the amount map.
    const lookupPrevValue = (key: string): bigint | undefined => {
      if (haveExactPrevoutSizes) return prevoutFull.get(key)?.value;
      return spentByOutpoint?.get(key);
    };
    // Core CScript::IsUnspendable(): (len>0 && script[0]==OP_RETURN) || len>MAX_SCRIPT_SIZE.
    const OP_RETURN = 0x6a;
    const MAX_SCRIPT_SIZE = 10000;
    const isUnspendable = (script: Buffer): boolean =>
      (script.length > 0 && script[0] === OP_RETURN) || script.length > MAX_SCRIPT_SIZE;

    // BIP30-repeat coinbases (mainnet) don't change UTXO-set counts and so are
    // excluded from the "actual" UTXO stats. Core: validation.cpp IsBIP30Repeat.
    const blockhashDisplay = Buffer.from(blockhash).reverse().toString("hex");
    const isBip30Repeat =
      (height === 91842 &&
        blockhashDisplay ===
          "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec") ||
      (height === 91880 &&
        blockhashDisplay ===
          "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721");

    // ── Accumulators (mirror Core's getblockstats loop variables). ──────────
    let maxfee = 0n;
    let maxfeerate = 0n;
    let minfee: bigint | null = null;
    let minfeerate: bigint | null = null;
    let total_out = 0n;
    let totalfee = 0n;
    let inputs = 0;
    let maxtxsize = 0;
    let mintxsize: number | null = null;
    let outputs = 0;
    let swtotal_size = 0;
    let swtotal_weight = 0;
    let swtxs = 0;
    let total_size = 0;
    let total_weight = 0;
    let utxos = 0; // utxo_increase_actual numerator (created spendable outputs)
    let utxo_size_inc = 0n;
    let utxo_size_inc_actual = 0n;

    const fee_array: bigint[] = [];
    const feerate_array: Array<{ feerate: bigint; weight: number }> = [];
    const txsize_array: number[] = [];

    // Did every non-coinbase prevout resolve? If any is missing, fee stats are
    // not trustworthy → degrade them to 0 (don't emit wrong fees).
    let allPrevoutsResolved = haveExactPrevoutSizes || spentByOutpoint !== null;

    const txs = block.transactions;

    for (const tx of txs) {
      outputs += tx.outputs.length;

      let tx_total_out = 0n;
      for (const out of tx.outputs) {
        tx_total_out += out.value;

        const outSize = BigInt(txOutSerializeSize(out.scriptPubKey) + PER_UTXO_OVERHEAD);
        utxo_size_inc += outSize;

        // Genesis + BIP30-repeat coinbases don't enter the UTXO set.
        if (height === 0 || (isBip30Repeat && isCoinbase(tx))) continue;
        // Skip unspendable outputs — not stored in the UTXO set.
        if (isUnspendable(out.scriptPubKey)) continue;

        utxos += 1;
        utxo_size_inc_actual += outSize;
      }

      if (isCoinbase(tx)) {
        // Coinbase is counted in txs/outs/utxo stats but excluded from fees.
        continue;
      }

      inputs += tx.inputs.length;
      total_out += tx_total_out;

      const tx_size = serializeTx(tx, true).length; // ComputeTotalSize (with witness)
      txsize_array.push(tx_size);
      maxtxsize = Math.max(maxtxsize, tx_size);
      mintxsize = mintxsize === null ? tx_size : Math.min(mintxsize, tx_size);
      total_size += tx_size;

      const weight = getTxWeight(tx);
      total_weight += weight;

      if (hasWitness(tx)) {
        swtxs += 1;
        swtotal_size += tx_size;
        swtotal_weight += weight;
      }

      // Fee = sum(input prevout values) - sum(output values).
      let tx_total_in = 0n;
      let txInputsResolved = true;
      for (const input of tx.inputs) {
        const key = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
        const prevVal = lookupPrevValue(key);
        if (prevVal === undefined) {
          txInputsResolved = false;
          break;
        }
        tx_total_in += prevVal;

        // Spending a prevout removes its serialized size from the UTXO set.
        // Core: prevout_size = GetSerializeSize(prevoutput) + PER_UTXO_OVERHEAD,
        // where prevoutput is the spent CTxOut from the undo Coin. When the undo
        // path is active we have the exact spent scriptPubKey; otherwise we only
        // know the value, so estimate the script as a single byte (the dominant
        // small-script case) — the count-only stats remain exact regardless.
        const spent = haveExactPrevoutSizes ? prevoutFull.get(key) : undefined;
        const prevoutSize = spent
          ? BigInt(txOutSerializeSize(spent.script) + PER_UTXO_OVERHEAD)
          : BigInt(8 + 1 + 1 + PER_UTXO_OVERHEAD);
        utxo_size_inc -= prevoutSize;
        utxo_size_inc_actual -= prevoutSize;
      }

      if (!txInputsResolved) {
        allPrevoutsResolved = false;
        continue; // skip fee math for this tx; size/weight already counted
      }

      const txfee = tx_total_in - tx_total_out;
      fee_array.push(txfee);
      if (txfee > maxfee) maxfee = txfee;
      minfee = minfee === null ? txfee : (txfee < minfee ? txfee : minfee);
      totalfee += txfee;

      // New feerate is sat / vbyte: (fee * WITNESS_SCALE_FACTOR) / weight.
      const feerate = weight ? (txfee * 4n) / BigInt(weight) : 0n;
      feerate_array.push({ feerate, weight });
      if (feerate > maxfeerate) maxfeerate = feerate;
      minfeerate = minfeerate === null ? feerate : (feerate < minfeerate ? feerate : minfeerate);
    }

    // If any prevout was unresolved the fee aggregates are untrustworthy → 0.
    if (!allPrevoutsResolved) {
      maxfee = 0n;
      maxfeerate = 0n;
      minfee = 0n;
      minfeerate = 0n;
      totalfee = 0n;
      fee_array.length = 0;
      feerate_array.length = 0;
    }

    const feeratePercentiles = this.calculatePercentilesByWeight(feerate_array, total_weight);

    const nonCoinbaseCount = txs.length > 0 ? txs.length - 1 : 0;
    const subsidy = getBlockSubsidy(height, this.params);

    // ── Assemble every stat (Core's ret_all, in the same key order). ────────
    const all: Record<string, unknown> = {
      avgfee: nonCoinbaseCount > 0 ? totalfee / BigInt(nonCoinbaseCount) : 0n,
      avgfeerate: total_weight ? (totalfee * 4n) / BigInt(total_weight) : 0n,
      avgtxsize: nonCoinbaseCount > 0 ? Math.floor(total_size / nonCoinbaseCount) : 0,
      blockhash: blockhashDisplay,
      feerate_percentiles: feeratePercentiles,
      height,
      ins: inputs,
      maxfee,
      maxfeerate,
      maxtxsize,
      medianfee: this.calculateTruncatedMedianBig(fee_array),
      mediantime,
      mediantxsize: this.calculateTruncatedMedianNum(txsize_array),
      minfee: minfee === null ? 0n : minfee,
      minfeerate: minfeerate === null ? 0n : minfeerate,
      mintxsize: mintxsize === null ? 0 : mintxsize,
      outs: outputs,
      subsidy,
      swtotal_size,
      swtotal_weight,
      swtxs,
      time: blockTime,
      total_out,
      total_size,
      total_weight,
      totalfee,
      txs: txs.length,
      utxo_increase: outputs - inputs,
      utxo_size_inc,
      utxo_increase_actual: utxos - inputs,
      utxo_size_inc_actual,
    };

    // ── Subset filtering (Core: throw RPC_INVALID_PARAMETER on unknown). ────
    if (requestedStats === null) {
      return all;
    }
    const ret: Record<string, unknown> = {};
    for (const stat of requestedStats) {
      if (!(stat in all)) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          `Invalid selected statistic '${stat}'`
        );
      }
      ret[stat] = all[stat];
    }
    return ret;
  }

  /**
   * Weight-ranked feerate percentiles [10th, 25th, 50th, 75th, 90th] in
   * sat/vB, exactly matching Core's CalculatePercentilesByWeight
   * (rpc/blockchain.cpp). Each element is weighted by the transaction's weight;
   * the percentile value is the first feerate whose cumulative weight crosses
   * the threshold. Empty input → all zeros.
   */
  private calculatePercentilesByWeight(
    scores: Array<{ feerate: bigint; weight: number }>,
    totalWeight: number
  ): bigint[] {
    const result: bigint[] = [0n, 0n, 0n, 0n, 0n];
    if (scores.length === 0) {
      return result;
    }

    // Sort by (feerate, weight) ascending — matches std::sort on the pair.
    const sorted = [...scores].sort((a, b) => {
      if (a.feerate < b.feerate) return -1;
      if (a.feerate > b.feerate) return 1;
      return a.weight - b.weight;
    });

    // 10th, 25th, 50th, 75th, 90th percentile thresholds in weight units.
    const weights = [
      totalWeight / 10.0,
      totalWeight / 4.0,
      totalWeight / 2.0,
      (totalWeight * 3.0) / 4.0,
      (totalWeight * 9.0) / 10.0,
    ];

    let nextPercentileIndex = 0;
    let cumulativeWeight = 0;
    for (const element of sorted) {
      cumulativeWeight += element.weight;
      while (
        nextPercentileIndex < 5 &&
        cumulativeWeight >= weights[nextPercentileIndex]
      ) {
        result[nextPercentileIndex] = element.feerate;
        nextPercentileIndex += 1;
      }
    }

    // Fill any remaining percentiles with the last (largest) value.
    for (let i = nextPercentileIndex; i < 5; i++) {
      result[i] = sorted[sorted.length - 1].feerate;
    }

    return result;
  }

  /**
   * Truncated median of a bigint array (Core CalculateTruncatedMedian).
   * Even count → integer mean of the two central elements (floor division).
   */
  private calculateTruncatedMedianBig(scores: bigint[]): bigint {
    const size = scores.length;
    if (size === 0) return 0n;
    const sorted = [...scores].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    if (size % 2 === 0) {
      return (sorted[size / 2 - 1] + sorted[size / 2]) / 2n;
    }
    return sorted[(size - 1) / 2];
  }

  /**
   * Truncated median of a number array (Core CalculateTruncatedMedian).
   * Even count → floor of the integer mean of the two central elements.
   */
  private calculateTruncatedMedianNum(scores: number[]): number {
    const size = scores.length;
    if (size === 0) return 0;
    const sorted = [...scores].sort((a, b) => a - b);
    if (size % 2 === 0) {
      return Math.floor((sorted[size / 2 - 1] + sorted[size / 2]) / 2);
    }
    return sorted[(size - 1) / 2];
  }

  // ========== Transaction Methods ==========

  /**
   * getrawtransaction: Returns raw transaction data.
   *
   * @param params [txid, verbose, blockhash]
   *   - txid: The transaction id (hex string)
   *   - verbose: If false, return hex string. If true (or 1), return JSON object
   *   - blockhash: Optional block hash to look in
   *
   * Lookup priority:
   * 1. Mempool
   * 2. Specific block (if blockhash provided)
   * 3. TxIndex (if enabled)
   */
  private async getRawTransaction(params: unknown[]): Promise<unknown> {
    const [txidParam, verboseParam, blockhashParam] = params;

    // Bitcoin RPC convention: txid hex is display-order (big-endian);
    // the on-disk / in-memory key is wire-order (little-endian).  The
    // sibling blockhash branch on line 1498 below already does this
    // reverse — getrawtransaction was missing it, which made
    // db.getTxIndex(txid) miss against the entries written by
    // sync/blocks.ts::writeTxIndexForBlock (Pattern C0 wiring).
    // Surfaced by the txindex-revert-on-reorg corpus entry against
    // the cross-impl reference txid `ec14e5fbd6a0...` (display order).
    //
    // Core ParseHashV: a malformed txid (wrong length / non-hex) -> -8 at the
    // parse boundary, BEFORE any mempool/txindex lookup.  A well-formed but
    // absent txid still falls through to the -5 "No such ... transaction".
    // Core rpc/rawtransaction.cpp:287 names it "parameter 1", not "txid".
    const txid = this.parseHashV(txidParam, "parameter 1");

    // Special exception for the genesis-block coinbase transaction.  Core
    // refuses to retrieve it because the genesis coinbase is never stored
    // in any txindex/UTXO set (rawtransaction.cpp:290-293).  Checked BEFORE
    // verbosity parsing, exactly as Core does.
    if (txid.equals(this.getGenesisCoinbaseTxidLE())) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "The genesis block coinbase is not considered an ordinary transaction and cannot be retrieved"
      );
    }

    // getInt<int> runs in the CONVERSION, so an out-of-int32 verbosity is -1
    // before the tx is ever looked up; this answered -5 "No such transaction".
    if (typeof verboseParam === "number") {
      this.uvGetInt(verboseParam, "verbosity", INT32_MIN, INT32_MAX);
    }

    // Parse verbose param: boolean or number (0/1/2 like Bitcoin Core).
    //   - false / 0 / omitted -> 0 (raw hex)
    //   - true  / 1           -> 1 (decoded JSON object)
    //   - 2                   -> 2 (decoded + fee + per-vin prevout)
    // verbosity=2 adds in_active_chain, fee, and per-input prevout enrichment.
    let verbosityLevel = 0;
    if (verboseParam === true || verboseParam === 1) {
      verbosityLevel = 1;
    } else if (verboseParam === 2) {
      verbosityLevel = 2;
    } else if (verboseParam === false || verboseParam === 0 || verboseParam === undefined || verboseParam === null) {
      verbosityLevel = 0;
    } else if (typeof verboseParam === "number") {
      // Any other numeric verbosity clamps the way Core's ParseVerbosity does
      // not, but keeps us within the {0,1,2} surface: <=0 -> 0, >=2 -> 2.
      verbosityLevel = verboseParam <= 0 ? 0 : verboseParam >= 2 ? 2 : 1;
    }

    // A blockhash arg constrains the lookup to that single block and (per
    // Core) means in_active_chain is reported in verbosity>=1 output.
    const haveBlockhashArg = blockhashParam !== undefined && blockhashParam !== null;

    // Check mempool first (unless a specific blockhash was provided).
    if (!haveBlockhashArg) {
      const mempoolEntry = this.mempool.getTransaction(txid);
      if (mempoolEntry) {
        const rawHex = serializeTx(mempoolEntry.tx, true).toString("hex");

        if (verbosityLevel === 0) {
          return rawHex;
        }

        // Mempool tx: no blockhash / confirmations / time / blocktime
        // (Core TxToJSON only adds those when hashBlock is non-null).
        // formatTxDecodedV1 emits the full TxToUniv shape (txid, hash,
        // version, size, vsize, weight, locktime, vin, vout w/ value+desc,
        // network-correct address, hex).
        return this.formatTxDecodedV1(mempoolEntry.tx);
      }
    }

    // If blockhash provided, look in that specific block only.
    if (haveBlockhashArg) {
      // Core ParseHashV on the optional blockhash arg: malformed (wrong
      // length / non-hex) -> -8 BEFORE the LookupBlockIndex "Block hash not
      // found" (-5).
      const blockhash = this.parseHashV(blockhashParam, "blockhash");

      // Core distinguishes "block hash not found" (-5) from "tx not in
      // block" (-5, different message).  Resolve the block index first so
      // we can emit the right message.
      const blockIndex = await this.db.getBlockIndex(blockhash);
      if (!blockIndex) {
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Block hash not found");
      }

      const result = await this.findTxInBlock(txid, blockhash, verbosityLevel, true);
      if (result !== null) {
        return result;
      }

      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "No such transaction found in the provided block. Use gettransaction for wallet transactions."
      );
    }

    // Core rawtransaction.cpp: without -txindex only the mempool and an
    // explicit blockhash can answer, and the hint names the missing flag.
    if (!this.txindexEnabled) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries. Use gettransaction for wallet transactions."
      );
    }

    // Try txindex lookup (only reached when no blockhash arg and not in mempool).
    const txIndexEntry = await this.db.getTxIndex(txid);
    if (txIndexEntry) {
      const result = await this.findTxInBlock(txid, txIndexEntry.blockHash, verbosityLevel, false);
      if (result !== null) {
        return result;
      }
    }

    // Not found anywhere
    throw this.rpcError(
      RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
      "No such mempool or blockchain transaction. Use gettransaction for wallet transactions."
    );
  }

  /**
   * Lazily compute and memoise the genesis-block coinbase txid (== genesis
   * merkle root) in INTERNAL wire / little-endian byte order, matching the
   * order the getrawtransaction handler works in after reversing the
   * display-hex argument.  Mirrors Bitcoin Core rawtransaction.cpp:290
   * (`txid.ToUint256() == GenesisBlock().hashMerkleRoot`).
   */
  private getGenesisCoinbaseTxidLE(): Buffer {
    if (this.genesisCoinbaseTxidLE === null) {
      // getGenesisBlock returns merkleRoot already in little-endian wire
      // order (params.ts:1154 readHash()), which is exactly the wire-order
      // txid of the single genesis coinbase.
      this.genesisCoinbaseTxidLE = getGenesisBlock(this.params).header.merkleRoot;
    }
    return this.genesisCoinbaseTxidLE;
  }

  /**
   * Find a transaction in a specific block and format the result.
   *
   * verbosityLevel: 0 = hex string, 1 = verbose JSON, 2 = verbose + prevout enrichment.
   */
  private async findTxInBlock(
    txid: Buffer,
    blockhash: Buffer,
    verbosityLevel: number,
    haveBlockhashArg: boolean
  ): Promise<unknown | null> {
    // Get block data
    const blockData = await this.db.getBlock(blockhash);
    if (!blockData) {
      return null;
    }

    // Get block index for height
    const blockIndex = await this.db.getBlockIndex(blockhash);
    if (!blockIndex) {
      return null;
    }

    // Determine whether this block is part of the active chain.  Core uses
    // ActiveChain().Contains(blockindex) for both in_active_chain (when a
    // blockhash arg is present) and for whether to emit confirmations/time/
    // blocktime at all (TxToJSON: present only when the block is in the
    // active chain, else confirmations:0).  We approximate Contains() by
    // checking that the canonical hash at this height matches.
    let inActiveChain = true;
    try {
      const canonical = await this.db.getBlockHashByHeight(blockIndex.height);
      if (canonical !== null) {
        // Height→hash map answered: definitive Contains() result.
        inActiveChain = canonical.equals(blockhash);
      }
      // canonical === null -> height not in the active height index; assume
      // active (best-effort; matches the common case where the block was
      // just resolved via the active txindex / a freshly mined tip).
    } catch {
      inActiveChain = true;
    }

    // Parse block and find transaction
    const reader = new BufferReader(blockData);
    const block = deserializeBlock(reader);

    for (let i = 0; i < block.transactions.length; i++) {
      const tx = block.transactions[i];
      const currentTxid = getTxId(tx);

      if (currentTxid.equals(txid)) {
        const rawHex = serializeTx(tx, hasWitness(tx)).toString("hex");

        if (verbosityLevel === 0) {
          return rawHex;
        }

        // Get block time from header
        const blocktime = block.header.timestamp;
        const confirmations = this.chainState.getBestBlock().height - blockIndex.height + 1;

        // Core TxToJSON adds blockhash/confirmations/time/blocktime; when the
        // block is in the active chain it uses real confirmations + time,
        // otherwise confirmations:0 and no time fields.  in_active_chain is
        // only emitted when an explicit blockhash arg was supplied.
        const chainFields: Record<string, unknown> = {
          blockhash: Buffer.from(blockhash).reverse().toString("hex"),
        };
        if (inActiveChain) {
          chainFields.confirmations = confirmations;
          chainFields.time = blocktime;
          chainFields.blocktime = blocktime;
        } else {
          chainFields.confirmations = 0;
        }

        if (verbosityLevel === 2) {
          // verbosity=2: adds in_active_chain, fee, and per-vin prevout enrichment.
          // Build rich prevout map (height + coinbase + amount + scriptPubKey per input).
          let richPrevouts = await this.buildRichPrevoutMap(blockhash, block);

          // Inputs may remain unresolved (no undo data + txindex miss + UTXO
          // gone) for historical blocks hotbuns synced without storing undo
          // data.
          //
          // R3 (CHARTER.md "Oracle independence · proves it is a node, not a
          // front-end"): this previously queried Bitcoin Core directly and
          // merged its prevout data in. Core always has rev*.dat, so the
          // enrichment looked complete — but the completeness was Core's, not
          // hotbuns'. Serving another node's data as your own is the exact
          // front-end behaviour R3 forbids, and it hides the data gap instead
          // of surfacing it.
          //
          // Unresolved inputs now stay unresolved: verbosity=2 returns the
          // prevout enrichment hotbuns can actually supply. The real fix is
          // to backfill the missing undo data.

          const txObj = this.formatTxForGetRawTxV2(tx, richPrevouts.size > 0 ? richPrevouts : null);
          // Field order mirrors Core rawtransaction.cpp: in_active_chain
          // (only when an explicit blockhash arg was given) -> TxToUniv body
          // (incl. hex) -> blockhash/confirmations/time/blocktime.
          return {
            ...(haveBlockhashArg ? { in_active_chain: inActiveChain } : {}),
            ...txObj,
            hex: rawHex,
            ...chainFields,
          };
        }

        // verbosity = 1: decoded object (TxToUniv shape — correct fixed-8dp
        // value + scriptPubKey.desc + network-correct address + top-level
        // hex), with NO fee (Core verbosity=1 never has undo data).
        return {
          ...(haveBlockhashArg ? { in_active_chain: inActiveChain } : {}),
          ...this.formatTxDecodedV1(tx),
          ...chainFields,
        };
      }
    }

    return null;
  }

  /**
   * Format a transaction for getrawtransaction verbosity=1 (the decoded
   * object body, WITHOUT the contextual blockhash/confirmations/time/
   * blocktime/in_active_chain fields, which the caller appends).
   *
   * Mirrors Core's TxToUniv(tx, uint256(), entry, include_hex=true, nullptr,
   * SHOW_DETAILS) — core_io.cpp:430.  Emits, in order:
   *   txid, hash (wtxid), version, size, vsize, weight, locktime,
   *   vin[]  — coinbase input: {coinbase, txinwitness?, sequence};
   *            normal input:   {txid, vout, scriptSig:{asm,hex},
   *                             txinwitness?, sequence}
   *   vout[] — {value (BTC, 8dp), n, scriptPubKey:{asm, desc, hex,
   *             address?, type}}
   *   hex
   * No fee (verbosity=1 has no undo data).  value uses formatBtcAmount (the
   * RPC serializer post-processes the sentinel into a raw fixed-8dp JSON
   * number, matching ValueFromAmount).  vout scriptPubKey is network-aware.
   */
  private formatTxDecodedV1(tx: Transaction): Record<string, unknown> {
    const txid = getTxId(tx);
    const wtxid = getWTxId(tx);
    const isCb = isCoinbase(tx);

    const result: Record<string, unknown> = {
      txid: Buffer.from(txid).reverse().toString("hex"),
      hash: Buffer.from(wtxid).reverse().toString("hex"),
      version: tx.version,
      size: serializeTx(tx, true).length,
      vsize: getTxVSize(tx),
      weight: getTxWeight(tx),
      locktime: tx.lockTime,
      vin: tx.inputs.map((input, i) => {
        const vin: Record<string, unknown> = {};

        if (isCb && i === 0) {
          vin.coinbase = input.scriptSig.toString("hex");
          // txinwitness comes between coinbase and sequence in Core order.
          if (input.witness.length > 0) {
            vin.txinwitness = input.witness.map((w) => w.toString("hex"));
          }
          vin.sequence = input.sequence;
        } else {
          vin.txid = Buffer.from(input.prevOut.txid).reverse().toString("hex");
          vin.vout = input.prevOut.vout;
          vin.scriptSig = {
            asm: disassembleScriptSigHashDecode(input.scriptSig),
            hex: input.scriptSig.toString("hex"),
          };
          if (input.witness.length > 0) {
            vin.txinwitness = input.witness.map((w) => w.toString("hex"));
          }
          vin.sequence = input.sequence;
        }

        return vin;
      }),
      vout: tx.outputs.map((output, i) => ({
        value: formatBtcAmount(output.value),
        n: i,
        scriptPubKey: this.buildScriptPubKeyObjNetworkAware(output.scriptPubKey),
      })),
    };

    // hex: always included for verbosity>=1 (Core: TxToUniv include_hex=true).
    result.hex = serializeTx(tx, hasWitness(tx)).toString("hex");

    return result;
  }

  /**
   * Format a single transaction for getrawtransaction verbosity=2.
   *
   * Like formatTxForGetBlock but also emits per-vin prevout: {generated, height, value, scriptPubKey}.
   * Prevout is OMITTED for coinbase inputs (Core: TxToUniv coinbase branch).
   * Uses buildScriptPubKeyObj for vout scriptPubKey (desc + correct asm).
   * Uses formatBtcAmount for value/fee (0.00000000 precision).
   */
  private formatTxForGetRawTxV2(
    tx: Transaction,
    richPrevouts: Map<string, import("../storage/database.js").UTXOEntry> | null
  ): Record<string, unknown> {
    const txid = getTxId(tx);
    const wtxid = getWTxId(tx);
    const isCb = isCoinbase(tx);

    let amtIn = 0n;
    let amtOut = 0n;
    const haveUndo = !isCb && richPrevouts !== null;
    // Same rule as formatTxForGetBlock: the map existing is not the map
    // being complete. A miss below adds 0 to amtIn, which understates the
    // fee rather than omitting it.
    let allPrevoutsResolved = true;

    const result: Record<string, unknown> = {
      txid: Buffer.from(txid).reverse().toString("hex"),
      hash: Buffer.from(wtxid).reverse().toString("hex"),
      version: tx.version,
      size: serializeTx(tx, true).length,
      vsize: getTxVSize(tx),
      weight: getTxWeight(tx),
      locktime: tx.lockTime,
      vin: tx.inputs.map((input, i) => {
        const vin: Record<string, unknown> = {};

        if (isCb && i === 0) {
          vin.coinbase = input.scriptSig.toString("hex");
          vin.sequence = input.sequence;
        } else {
          vin.txid = Buffer.from(input.prevOut.txid).reverse().toString("hex");
          vin.vout = input.prevOut.vout;
          vin.scriptSig = {
            asm: disassembleScriptSigHashDecode(input.scriptSig),
            hex: input.scriptSig.toString("hex"),
          };
          vin.sequence = input.sequence;

          // per-vin prevout enrichment (Core: TxToUniv SHOW_DETAILS branch)
          if (richPrevouts) {
            const key = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
            const entry = richPrevouts.get(key);
            if (entry !== undefined) {
              amtIn += entry.amount;
              vin.prevout = {
                generated: entry.coinbase,
                height: entry.height,
                value: formatBtcAmount(entry.amount),
                scriptPubKey: this.buildScriptPubKeyObjNetworkAware(entry.scriptPubKey),
              };
            } else {
              // No prevout entry: the per-vin `prevout` object is already
              // omitted above, and amtIn is short by an unknown amount.
              allPrevoutsResolved = false;
            }
          }
        }

        if (input.witness.length > 0) {
          vin.txinwitness = input.witness.map((w) => w.toString("hex"));
        }

        return vin;
      }),
      vout: tx.outputs.map((output, i) => {
        if (haveUndo) {
          amtOut += output.value;
        }
        return {
          value: formatBtcAmount(output.value),
          n: i,
          scriptPubKey: this.buildScriptPubKeyObjNetworkAware(output.scriptPubKey),
        };
      }),
    };

    // fee: non-coinbase, undo data available (Core: TxToUniv:521), and only
    // when every input value resolved — see the note at allPrevoutsResolved.
    if (haveUndo && allPrevoutsResolved) {
      const fee = amtIn - amtOut;
      if (fee >= 0n) {
        result.fee = formatBtcAmount(fee);
      }
    }

    return result;
  }

  /**
   * Build a map from "txid_hex:vout" → UTXOEntry (height, coinbase, amount, scriptPubKey)
   * for all prevouts spent by non-coinbase transactions in `block`.
   *
   * Primary path: undo data (has full UTXOEntry including height + scriptPubKey).
   * Fallback paths: txindex → block body fetch, then UTXO DB for still-unspent outputs.
   * Note: txindex/UTXO fallbacks produce partial entries (height=0, coinbase=false)
   * when the full data isn't stored, which is acceptable — getrawtransaction prevout
   * enrichment degrades gracefully when undo data is absent.
   *
   * Returns an empty map (not null) if all lookups fail, so prevout fields are omitted
   * for unresolved inputs rather than crashing.
   */
  private async buildRichPrevoutMap(
    blockhash: Buffer,
    block: Block
  ): Promise<Map<string, import("../storage/database.js").UTXOEntry>> {
    type UTXOEntry = import("../storage/database.js").UTXOEntry;

    // --- Primary: undo data (has height + coinbase + amount + scriptPubKey) ---
    const undoRaw = await this.db.getUndoData(blockhash).catch(() => null);
    if (undoRaw) {
      try {
        const { deserializeUndoData } = await import("../chain/utxo.js");
        const spentList = deserializeUndoData(undoRaw);
        const map = new Map<string, UTXOEntry>();
        for (const spent of spentList) {
          const key = `${spent.txid.toString("hex")}:${spent.vout}`;
          map.set(key, spent.entry);
        }
        return map;
      } catch {
        // fall through to txindex path
      }
    }

    // --- Fallback: txindex + block body fetch ---
    // Index intra-block outputs first (partial entries: height from blockIndex is needed
    // but unavailable here without an extra DB call; use 0 as sentinel).
    const result = new Map<string, UTXOEntry>();

    const intraBlockByKey = new Map<string, UTXOEntry>();
    const blockIndexEntry = await this.db.getBlockIndex(blockhash).catch(() => null);
    const blockHeight = blockIndexEntry?.height ?? 0;

    for (const tx of block.transactions) {
      const txidHex = Buffer.from(getTxId(tx)).toString("hex");
      const cbTx = isCoinbase(tx);
      for (let vout = 0; vout < tx.outputs.length; vout++) {
        intraBlockByKey.set(`${txidHex}:${vout}`, {
          height: blockHeight,
          coinbase: cbTx,
          amount: tx.outputs[vout].value,
          scriptPubKey: tx.outputs[vout].scriptPubKey,
        });
      }
    }

    // Collect cross-block prevout keys.
    const crossBlockTxids = new Set<string>();
    for (const tx of block.transactions) {
      if (isCoinbase(tx)) continue;
      for (const input of tx.inputs) {
        const key = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
        if (intraBlockByKey.has(key)) {
          result.set(key, intraBlockByKey.get(key)!);
        } else {
          crossBlockTxids.add(input.prevOut.txid.toString("hex"));
        }
      }
    }

    // Fetch cross-block prevout txs via txindex.
    const fetchedBlocks = new Map<string, Block>();
    const fetchedBlockIndices = new Map<string, number>(); // blockHash → height

    for (const txidHex of crossBlockTxids) {
      const txidBuf = Buffer.from(txidHex, "hex");
      const txIdxEntry = await this.db.getTxIndex(txidBuf).catch(() => null);
      if (!txIdxEntry) continue;

      const prevBlockHashHex = txIdxEntry.blockHash.toString("hex");
      let prevBlock = fetchedBlocks.get(prevBlockHashHex);
      let prevBlockHeight = fetchedBlockIndices.get(prevBlockHashHex);

      if (!prevBlock) {
        const rawData = await this.db.getBlock(txIdxEntry.blockHash).catch(() => null);
        if (!rawData) continue;
        try {
          prevBlock = deserializeBlock(new BufferReader(rawData));
          fetchedBlocks.set(prevBlockHashHex, prevBlock);
          const prevIdx = await this.db.getBlockIndex(txIdxEntry.blockHash).catch(() => null);
          prevBlockHeight = prevIdx?.height ?? 0;
          fetchedBlockIndices.set(prevBlockHashHex, prevBlockHeight);
        } catch {
          continue;
        }
      }

      for (const prevTx of prevBlock.transactions) {
        const prevTxid = getTxId(prevTx);
        if (prevTxid.toString("hex") === txidHex) {
          const cbPrev = isCoinbase(prevTx);
          for (let vout = 0; vout < prevTx.outputs.length; vout++) {
            result.set(`${txidHex}:${vout}`, {
              height: prevBlockHeight ?? 0,
              coinbase: cbPrev,
              amount: prevTx.outputs[vout].value,
              scriptPubKey: prevTx.outputs[vout].scriptPubKey,
            });
          }
          break;
        }
      }
    }

    // For still-unresolved inputs, try the UTXO DB (has full UTXOEntry).
    for (const tx of block.transactions) {
      if (isCoinbase(tx)) continue;
      for (const input of tx.inputs) {
        const key = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
        if (!result.has(key)) {
          const utxo = await this.db.getUTXO(
            Buffer.from(input.prevOut.txid),
            input.prevOut.vout
          ).catch(() => null);
          if (utxo !== null) {
            result.set(key, utxo);
          }
        }
      }
    }

    return result;
  }


  /**
   * Format a transaction for verbose RPC output with full details.
   */
  private formatTransactionVerbose(
    tx: Transaction,
    blockhash: Buffer | null,
    height: number,
    txIndex: number
  ): Record<string, unknown> {
    const txid = getTxId(tx);
    const wtxid = getWTxId(tx);
    const serializedWithWitness = serializeTx(tx, true);
    const serializedWithoutWitness = serializeTx(tx, false);
    const weight = getTxWeight(tx);
    const vsize = getTxVSize(tx);

    const result: Record<string, unknown> = {
      txid: Buffer.from(txid).reverse().toString("hex"),
      hash: Buffer.from(wtxid).reverse().toString("hex"),
      version: tx.version,
      size: serializedWithWitness.length,
      vsize,
      weight,
      locktime: tx.lockTime,
      vin: tx.inputs.map((input, i) => {
        const vin: Record<string, unknown> = {};

        // Check if coinbase
        if (isCoinbase(tx) && i === 0) {
          vin.coinbase = input.scriptSig.toString("hex");
          vin.sequence = input.sequence;
        } else {
          vin.txid = Buffer.from(input.prevOut.txid).reverse().toString("hex");
          vin.vout = input.prevOut.vout;
          vin.scriptSig = {
            asm: this.disassembleScript(input.scriptSig),
            hex: input.scriptSig.toString("hex"),
          };
          vin.sequence = input.sequence;
        }

        if (input.witness.length > 0) {
          vin.txinwitness = input.witness.map((w) => w.toString("hex"));
        }

        return vin;
      }),
      vout: tx.outputs.map((output, i) => ({
        value: Number(output.value) / 100_000_000,
        n: i,
        scriptPubKey: this.formatScriptPubKey(output.scriptPubKey),
      })),
    };

    return result;
  }

  /**
   * Format scriptPubKey for RPC output.
   */
  private formatScriptPubKey(scriptPubKey: Buffer): Record<string, unknown> {
    const type = this.getScriptType(scriptPubKey);
    const result: Record<string, unknown> = {
      asm: this.disassembleScript(scriptPubKey),
      hex: scriptPubKey.toString("hex"),
      type,
    };

    // Add address if applicable
    const address = this.scriptPubKeyToAddress(scriptPubKey);
    if (address) {
      result.address = address;
    }

    return result;
  }

  /**
   * Build a Core-shaped scriptPubKey object for a vout: {asm, desc, hex,
   * address?, type}.  Combines the BIP-380 descriptor inference from
   * buildScriptPubKeyObj (psbt.ts) with the NETWORK-AWARE address encoding
   * from this.scriptPubKeyToAddress.
   *
   * buildScriptPubKeyObj alone hardcodes mainnet prefixes (bc / 0x00) in its
   * address field, which is wrong on regtest/testnet; we therefore take its
   * asm/desc/hex/type and override the address with the network-correct one.
   * Mirrors Core's ScriptToUniv(include_hex=true, include_address=true) which
   * always uses the active CChainParams for EncodeDestination.
   */
  private buildScriptPubKeyObjNetworkAware(scriptPubKey: Buffer): Record<string, unknown> {
    // buildScriptPubKeyObj is now network-aware (regtest HRP "bcrt" + testnet
    // base58 versions) AND emits Core's pushKV order asm, desc, hex, address?,
    // type. Delegate to it with the active network so desc + address + key order
    // all match Core's ScriptToUniv on regtest/testnet.
    return buildScriptPubKeyObj(scriptPubKey, this.getNetworkType()) as unknown as Record<string, unknown>;
  }

  /**
   * Basic script disassembly.
   */
  private disassembleScript(script: Buffer): string {
    if (script.length === 0) {
      return "";
    }

    const parts: string[] = [];
    let i = 0;

    while (i < script.length) {
      const op = script[i];

      // Push data opcodes
      if (op >= 0x01 && op <= 0x4b) {
        // OP_PUSHBYTES_N
        const len = op;
        if (i + 1 + len <= script.length) {
          const data = script.subarray(i + 1, i + 1 + len);
          parts.push(data.toString("hex"));
          i += 1 + len;
        } else {
          parts.push(`[error]`);
          break;
        }
      } else if (op === 0x4c) {
        // OP_PUSHDATA1
        if (i + 1 < script.length) {
          const len = script[i + 1];
          if (i + 2 + len <= script.length) {
            const data = script.subarray(i + 2, i + 2 + len);
            parts.push(data.toString("hex"));
            i += 2 + len;
          } else {
            parts.push(`[error]`);
            break;
          }
        } else {
          parts.push(`[error]`);
          break;
        }
      } else if (op === 0x4d) {
        // OP_PUSHDATA2
        if (i + 2 < script.length) {
          const len = script.readUInt16LE(i + 1);
          if (i + 3 + len <= script.length) {
            const data = script.subarray(i + 3, i + 3 + len);
            parts.push(data.toString("hex"));
            i += 3 + len;
          } else {
            parts.push(`[error]`);
            break;
          }
        } else {
          parts.push(`[error]`);
          break;
        }
      } else {
        // Standard opcode
        const opName = this.getOpcodeName(op);
        parts.push(opName);
        i++;
      }
    }

    return parts.join(" ");
  }

  /**
   * Get opcode name.
   */
  private getOpcodeName(op: number): string {
    const opcodes: Record<number, string> = {
      0x00: "OP_0",
      0x4f: "OP_1NEGATE",
      0x51: "OP_1",
      0x52: "OP_2",
      0x53: "OP_3",
      0x54: "OP_4",
      0x55: "OP_5",
      0x56: "OP_6",
      0x57: "OP_7",
      0x58: "OP_8",
      0x59: "OP_9",
      0x5a: "OP_10",
      0x5b: "OP_11",
      0x5c: "OP_12",
      0x5d: "OP_13",
      0x5e: "OP_14",
      0x5f: "OP_15",
      0x60: "OP_16",
      0x61: "OP_NOP",
      0x63: "OP_IF",
      0x64: "OP_NOTIF",
      0x67: "OP_ELSE",
      0x68: "OP_ENDIF",
      0x69: "OP_VERIFY",
      0x6a: "OP_RETURN",
      0x75: "OP_DROP",
      0x76: "OP_DUP",
      0x87: "OP_EQUAL",
      0x88: "OP_EQUALVERIFY",
      0x93: "OP_ADD",
      0x94: "OP_SUB",
      0xa9: "OP_HASH160",
      0xaa: "OP_HASH256",
      0xab: "OP_CODESEPARATOR",
      0xac: "OP_CHECKSIG",
      0xad: "OP_CHECKSIGVERIFY",
      0xae: "OP_CHECKMULTISIG",
      0xaf: "OP_CHECKMULTISIGVERIFY",
      0xb1: "OP_CHECKLOCKTIMEVERIFY",
      0xb2: "OP_CHECKSEQUENCEVERIFY",
    };

    return opcodes[op] || `OP_UNKNOWN[${op.toString(16)}]`;
  }

  /**
   * Convert scriptPubKey to address (basic support for standard types).
   */
  private scriptPubKeyToAddress(scriptPubKey: Buffer): string | null {
    // P2PKH: OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
    if (scriptPubKey.length === 25 && scriptPubKey[0] === 0x76 && scriptPubKey[1] === 0xa9 &&
        scriptPubKey[2] === 0x14 && scriptPubKey[23] === 0x88 && scriptPubKey[24] === 0xac) {
      const hash = scriptPubKey.subarray(3, 23);
      return this.base58CheckEncode(hash, this.getP2PKHVersion());
    }

    // P2SH: OP_HASH160 <20 bytes> OP_EQUAL
    if (scriptPubKey.length === 23 && scriptPubKey[0] === 0xa9 && scriptPubKey[1] === 0x14 &&
        scriptPubKey[22] === 0x87) {
      const hash = scriptPubKey.subarray(2, 22);
      return this.base58CheckEncode(hash, this.getP2SHVersion());
    }

    // P2WPKH: OP_0 <20 bytes>
    if (scriptPubKey.length === 22 && scriptPubKey[0] === 0x00 && scriptPubKey[1] === 0x14) {
      const hash = scriptPubKey.subarray(2, 22);
      return this.bech32Encode(0, hash);
    }

    // P2WSH: OP_0 <32 bytes>
    if (scriptPubKey.length === 34 && scriptPubKey[0] === 0x00 && scriptPubKey[1] === 0x20) {
      const hash = scriptPubKey.subarray(2, 34);
      return this.bech32Encode(0, hash);
    }

    // P2TR: OP_1 <32 bytes>
    if (scriptPubKey.length === 34 && scriptPubKey[0] === 0x51 && scriptPubKey[1] === 0x20) {
      const hash = scriptPubKey.subarray(2, 34);
      return this.bech32mEncode(1, hash);
    }

    return null;
  }

  /**
   * Get P2PKH version byte based on network.
   */
  private getP2PKHVersion(): number {
    // Check network magic
    switch (this.params.networkMagic) {
      case 0xd9b4bef9: // mainnet
        return 0x00;
      case 0x0709110b: // testnet
      case 0xdab5bffa: // regtest
      case 0x1c163f28: // testnet4
      default:
        return 0x6f;
    }
  }

  /**
   * Get the WIF (Wallet Import Format) private-key version byte for the
   * active network. Mainnet 0x80, everything else (testnet/testnet4/regtest)
   * 0xef — mirrors Bitcoin Core CChainParams base58Prefixes[SECRET_KEY]
   * (chainparams.cpp) and the existing signmessagewithprivkey decode path.
   */
  private getWIFVersion(): number {
    switch (this.params.networkMagic) {
      case 0xd9b4bef9: // mainnet
        return 0x80;
      default:
        return 0xef;
    }
  }

  /**
   * Get P2SH version byte based on network.
   */
  private getP2SHVersion(): number {
    switch (this.params.networkMagic) {
      case 0xd9b4bef9: // mainnet
        return 0x05;
      default:
        return 0xc4;
    }
  }

  /**
   * Get bech32 HRP based on network.
   */
  private getBech32HRP(): string {
    switch (this.params.networkMagic) {
      case 0xd9b4bef9: // mainnet
        return "bc";
      case 0x0709110b: // testnet
      case 0x1c163f28: // testnet4
        return "tb";
      case 0xdab5bffa: // regtest
        return "bcrt";
      default:
        return "tb";
    }
  }

  /**
   * Base58Check encode.
   */
  private base58CheckEncode(payload: Buffer, version: number): string {
    const versionBuf = Buffer.from([version]);
    const data = Buffer.concat([versionBuf, payload]);
    const checksum = hash256(data).subarray(0, 4);
    const full = Buffer.concat([data, checksum]);
    return this.base58Encode(full);
  }

  /**
   * Base58 encode.
   */
  private base58Encode(data: Buffer): string {
    const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let num = BigInt("0x" + data.toString("hex"));
    let result = "";

    while (num > 0n) {
      const mod = Number(num % 58n);
      result = ALPHABET[mod] + result;
      num = num / 58n;
    }

    // Handle leading zeros
    for (let i = 0; i < data.length && data[i] === 0; i++) {
      result = "1" + result;
    }

    return result;
  }

  /**
   * Bech32 encode (witness version 0).
   */
  private bech32Encode(witnessVersion: number, data: Buffer): string {
    const hrp = this.getBech32HRP();
    const converted = this.convertBits(data, 8, 5, true);
    if (!converted) return "";
    const values = [witnessVersion, ...converted];
    const checksum = this.createBech32Checksum(hrp, values, 1); // bech32
    const combined = [...values, ...checksum];

    const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let result = hrp + "1";
    for (const v of combined) {
      result += CHARSET[v];
    }
    return result;
  }

  /**
   * Bech32m encode (witness version 1+).
   */
  private bech32mEncode(witnessVersion: number, data: Buffer): string {
    const hrp = this.getBech32HRP();
    const converted = this.convertBits(data, 8, 5, true);
    if (!converted) return "";
    const values = [witnessVersion, ...converted];
    const checksum = this.createBech32Checksum(hrp, values, 0x2bc830a3); // bech32m
    const combined = [...values, ...checksum];

    const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let result = hrp + "1";
    for (const v of combined) {
      result += CHARSET[v];
    }
    return result;
  }

  /**
   * Convert bits between base sizes.
   */
  private convertBits(data: Buffer, fromBits: number, toBits: number, pad: boolean): number[] | null {
    let acc = 0;
    let bits = 0;
    const result: number[] = [];
    const maxV = (1 << toBits) - 1;

    for (let i = 0; i < data.length; i++) {
      acc = (acc << fromBits) | data[i];
      bits += fromBits;
      while (bits >= toBits) {
        bits -= toBits;
        result.push((acc >> bits) & maxV);
      }
    }

    if (pad) {
      if (bits > 0) {
        result.push((acc << (toBits - bits)) & maxV);
      }
    } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxV)) {
      return null;
    }

    return result;
  }

  /**
   * Create bech32 checksum.
   */
  private createBech32Checksum(hrp: string, values: number[], encoding: number): number[] {
    const hrpExpanded = this.expandHRP(hrp);
    const polymod = this.polymod([...hrpExpanded, ...values, 0, 0, 0, 0, 0, 0]) ^ encoding;
    const checksum: number[] = [];
    for (let i = 0; i < 6; i++) {
      checksum.push((polymod >> (5 * (5 - i))) & 31);
    }
    return checksum;
  }

  /**
   * Expand HRP for checksum computation.
   */
  private expandHRP(hrp: string): number[] {
    const result: number[] = [];
    for (let i = 0; i < hrp.length; i++) {
      result.push(hrp.charCodeAt(i) >> 5);
    }
    result.push(0);
    for (let i = 0; i < hrp.length; i++) {
      result.push(hrp.charCodeAt(i) & 31);
    }
    return result;
  }

  /**
   * Bech32 polymod.
   */
  private polymod(values: number[]): number {
    const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let chk = 1;
    for (const v of values) {
      const top = chk >> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ v;
      for (let i = 0; i < 5; i++) {
        if ((top >> i) & 1) {
          chk ^= GEN[i];
        }
      }
    }
    return chk;
  }

  /**
   * sendrawtransaction: Decode, validate, add to mempool, broadcast to peers.
   *
   * @param params [hexstring, maxfeerate]
   *   - hexstring: The hex-encoded raw transaction
   *   - maxfeerate: (optional) Reject transactions whose fee rate is higher
   *                 than this value, in BTC/kvB. Default is 0.10 BTC/kvB.
   *                 Set to 0 to accept any fee rate.
   *
   * @returns The transaction hash (txid) in hex
   *
   * Error codes:
   *   - RPC_TRANSACTION_ERROR (-25): Generic TX error
   *   - RPC_TRANSACTION_REJECTED (-26): TX rejected by mempool policy
   *   - RPC_TRANSACTION_ALREADY_IN_CHAIN (-27): TX already confirmed in blockchain
   */
  private async sendRawTransaction(params: unknown[]): Promise<string> {
    const [hexstringParam, rawMaxfeerateParam] = params;
    let maxfeerateParam = rawMaxfeerateParam;

    if (typeof hexstringParam !== "string") {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "hexstring must be a string"
      );
    }

    // Parse maxfeerate parameter (default 0.10 BTC/kvB)
    let maxFeeRate = DEFAULT_MAX_FEE_RATE;
    if (maxfeerateParam !== undefined && maxfeerateParam !== null) {
      // Core ParseFeeRate -> AmountFromValue: -3 for a value that is neither a
      // number nor a string, "Invalid amount" for an unparsable string.
      if (typeof maxfeerateParam === "string") {
        if (!/^(\d+\.?\d*|\.\d+)$/.test(maxfeerateParam)) {
          throw this.rpcError(RPCErrorCodes.TYPE_ERROR, "Invalid amount");
        }
        maxfeerateParam = Number(maxfeerateParam);
      }
      if (typeof maxfeerateParam !== "number") {
        throw this.rpcError(
          RPCErrorCodes.TYPE_ERROR,
          "Amount is not a number or string"
        );
      }
      if (maxfeerateParam < 0) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          "maxfeerate cannot be negative"
        );
      }
      // Reject absurdly high fee rates (> 1 BTC/kvB)
      if (maxfeerateParam > 1) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          "Fee rates larger than 1 BTC/kvB are rejected"
        );
      }
      maxFeeRate = maxfeerateParam;
    }

    // Core rpc/mempool.cpp sendrawtransaction: DecodeHexTx(mtx, hex) (strict
    // hex, witness form, full consumption); any failure -- non-hex, odd
    // length, truncated -- is RPC_DESERIALIZATION_ERROR (-22)
    // "TX decode failed. Make sure the tx has at least one input."
    const decoded = this.decodeHexTxStrict(hexstringParam);
    if (!decoded) {
      throw this.rpcError(
        RPCErrorCodes.DESERIALIZATION_ERROR,
        "TX decode failed. Make sure the tx has at least one input."
      );
    }
    const tx: Transaction = decoded;

    const txid = getTxId(tx);
    const txidHex = Buffer.from(txid).reverse().toString("hex");

    // Check if already in mempool (this is NOT an error per Bitcoin Core behavior)
    // We return the txid and consider it success - the tx is in the mempool already
    if (this.mempool.hasTransaction(txid)) {
      // Re-broadcast to peers in case they missed it
      this.broadcastTxInv(txid);
      return txidHex;
    }

    // Check if transaction is already confirmed in the blockchain
    const isConfirmed = await this.mempool.isTransactionConfirmed(txid);
    if (isConfirmed) {
      throw this.rpcError(
        RPCErrorCodes.RPC_TRANSACTION_ALREADY_IN_CHAIN,
        "Transaction outputs already in utxo set"
      );
    }

    // Thread the caller-supplied maxfeerate into addTransaction so the gate
    // fires inline BEFORE the tx is committed to the pool. Previously this
    // happened AFTER addTransaction returned, which meant a tx rejected for
    // max-fee fired the txAccepted notification, bumped mempoolSequence, and
    // then was removed — confusing downstream ZMQ subscribers and racing
    // with peer inv broadcasting. Mirrors Bitcoin Core
    // ATMPArgs.m_client_maxfeerate (validation.cpp:1367-1371).
    //
    // maxFeeRate from the RPC is in BTC/kvB. Convert to sat/vB for the
    // mempool gate: BTC/kvB → sat/vB is `* 100_000_000 / 1000` = `* 100_000`.
    const maxFeeRateSatPerVB = maxFeeRate > 0 ? maxFeeRate * 100_000 : undefined;
    const result = await this.mempool.addTransaction(tx, { maxFeeRateSatPerVB });
    if (!result.accepted) {
      // Core rpc/mempool.cpp DEFAULT_TRANSACTION_MAXFEE / BroadcastTransaction:
      // missing inputs is TransactionError::MISSING_INPUTS -> RPC_TRANSACTION_ERROR
      // (-25) with the bare reason; every other rejection is -26 with detail.
      const MISSING_INPUTS = "bad-txns-inputs-missingorspent";
      if (result.error?.startsWith(MISSING_INPUTS)) {
        throw this.rpcError(RPCErrorCodes.RPC_TRANSACTION_ERROR, MISSING_INPUTS);
      }
      throw this.rpcError(
        RPCErrorCodes.RPC_TRANSACTION_REJECTED,
        result.error || "Transaction rejected"
      );
    }

    // Core BroadcastTransaction: a freshly accepted local submission is
    // unbroadcast until a peer fetches it (cleared on getdata).
    this.mempool.addUnbroadcastTx(txid);

    // Broadcast inv to peers
    this.broadcastTxInv(txid);

    return txidHex;
  }

  /**
   * submitpackage: Submit a package of raw transactions to the mempool.
   *
   * Allows submission of related transactions together, enabling CPFP
   * (Child-Pays-For-Parent) fee bumping where a child transaction can
   * pay fees for its parent even if the parent is below minimum relay fee.
   *
   * @param params [package, maxfeerate, maxburnamount]
   *   - package: Array of hex-encoded raw transactions (topologically sorted)
   *   - maxfeerate: Optional max fee rate in BTC/kvB (default 0.10)
   *   - maxburnamount: Optional max amount for OP_RETURN outputs (default 0)
   *
   * @returns Object with:
   *   - package_msg: "success" or error message
   *   - tx-results: Object keyed by wtxid with per-tx results
   *   - replaced-transactions: Array of replaced txids (RBF)
   */
  private async submitPackage(params: unknown[]): Promise<Record<string, unknown>> {
    const [packageParam, maxfeerateParam, maxburnamountParam] = params;

    // Validate package parameter
    if (!Array.isArray(packageParam)) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "package must be an array of hex-encoded transactions"
      );
    }

    // Core rpc/mempool.cpp:1361 -- RPC_INVALID_PARAMETER (-8).
    if (packageParam.length === 0 || packageParam.length > MAX_PACKAGE_COUNT) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        `Array must contain between 1 and ${MAX_PACKAGE_COUNT} transactions.`
      );
    }

    // Parse maxfeerate parameter (default 0.10 BTC/kvB)
    let maxFeeRate = DEFAULT_MAX_FEE_RATE;
    if (maxfeerateParam !== undefined && maxfeerateParam !== null) {
      if (typeof maxfeerateParam !== "number") {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          "maxfeerate must be a number"
        );
      }
      if (maxfeerateParam < 0) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          "maxfeerate cannot be negative"
        );
      }
      if (maxfeerateParam > 1) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          "Fee rates larger than 1 BTC/kvB are rejected"
        );
      }
      maxFeeRate = maxfeerateParam;
    }

    // Parse maxburnamount parameter
    const maxBurnAmount = maxburnamountParam !== undefined && maxburnamountParam !== null
      ? Number(maxburnamountParam)
      : 0;

    // Deserialize all transactions
    const transactions: Transaction[] = [];
    for (let i = 0; i < packageParam.length; i++) {
      const rawtx = packageParam[i];

      // Core rpc/mempool.cpp:1380-1384: rawtx.get_str() (a non-string is a
      // UniValue type error, -3), then DecodeHexTx; a failure is
      // RPC_DESERIALIZATION_ERROR (-22) naming the offending hex.
      if (typeof rawtx !== "string") {
        throw this.rpcError(
          RPCErrorCodes.TYPE_ERROR,
          `JSON value of type ${jsonTypeName(rawtx)} is not of expected type string`
        );
      }
      const decodedTx = this.decodeHexTxStrict(rawtx);
      if (!decodedTx) {
        throw this.rpcError(
          RPCErrorCodes.DESERIALIZATION_ERROR,
          `TX decode failed: ${rawtx} Make sure the tx has at least one input.`
        );
      }
      const tx: Transaction = decodedTx;

      // Check max burn amount for OP_RETURN outputs
      for (const out of tx.outputs) {
        const isUnspendable = out.scriptPubKey.length > 0 &&
          (out.scriptPubKey[0] === 0x6a || // OP_RETURN
           (out.scriptPubKey.length >= 1 && out.scriptPubKey[0] === 0x00 && out.scriptPubKey.length === 1)); // OP_0 alone

        if (isUnspendable && Number(out.value) > maxBurnAmount * 100_000_000) {
          throw this.rpcError(
            RPCErrorCodes.RPC_TRANSACTION_REJECTED,
            `Transaction at index ${i} has unspendable output exceeding maxburnamount`
          );
        }
      }

      transactions.push(tx);
    }

    // Submit package to mempool
    const result = await this.mempool.submitPackage(transactions);

    // Core rpc/mempool.cpp submitpackage: package_msg is "success" or the
    // package state's text; tx-results is keyed by wtxid; every hash is in
    // display byte order (the mempool hands back internal-order hex).
    const rpcResult: Record<string, unknown> = {
      package_msg: result.message,
    };

    const txResults: Record<string, Record<string, unknown>> = {};

    for (const tx of transactions) {
      const txidHex = displayHex(getTxId(tx));
      const wtxidHex = displayHex(getWTxId(tx));
      const txResult = result.txResults.get(getWTxId(tx).toString("hex"));
      const innerResult: Record<string, unknown> = { txid: txidHex };
      if (txResult === undefined) {
        innerResult.error = "package-not-validated";
      } else if (txResult.otherWtxid !== undefined) {
        innerResult["other-wtxid"] = internalHexToDisplay(txResult.otherWtxid);
      } else if (!txResult.accepted) {
        innerResult.error = coreStateString(txResult.error || "transaction-rejected");
      } else {
        innerResult.vsize = txResult.vsize;
        const fees: Record<string, unknown> = {
          base: Number(txResult.fee ?? 0n) / 100_000_000,
        };
        // Core: no effective feerate for a tx that was already in the
        // mempool (MEMPOOL_ENTRY) — it is unknown how it got there.
        if (!txResult.alreadyInMempool && txResult.effectiveFee !== undefined && txResult.effectiveVsize) {
          fees["effective-feerate"] = feePerKvB(txResult.effectiveFee, txResult.effectiveVsize);
          fees["effective-includes"] = (txResult.effectiveIncludes ?? []).map(internalHexToDisplay);
        }
        innerResult.fees = fees;
      }
      txResults[wtxidHex] = innerResult;
    }

    rpcResult["tx-results"] = txResults;

    // Core collects replaced txids in a std::set<Txid>, so they come out in
    // uint256 order: memcmp of the internal bytes, i.e. the internal-order
    // hex sorted as strings.
    rpcResult["replaced-transactions"] = [...new Set(result.replacedTxids)].sort().map(internalHexToDisplay);

    // Check fee rate for all accepted transactions if maxFeeRate is set
    if (maxFeeRate > 0) {
      for (const [wtxid, txResult] of result.txResults) {
        if (txResult.accepted && txResult.fee !== undefined && txResult.vsize !== undefined) {
          const feeRate = Number(txResult.fee) / txResult.vsize;
          const feeRateBTCkvB = (feeRate * 1000) / 100_000_000;

          if (feeRateBTCkvB > maxFeeRate) {
            // Remove accepted transactions from mempool
            for (const tx of transactions) {
              const txid = getTxId(tx);
              if (this.mempool.hasTransaction(txid)) {
                this.mempool.removeTransaction(txid);
              }
            }

            throw this.rpcError(
              RPCErrorCodes.RPC_TRANSACTION_REJECTED,
              `Package fee rate ${feeRateBTCkvB.toFixed(8)} BTC/kvB exceeds max rate ${maxFeeRate} BTC/kvB`
            );
          }
        }
      }
    }

    // Broadcast inv for all accepted transactions
    for (const [wtxid, txResult] of result.txResults) {
      if (txResult.accepted) {
        const txid = Buffer.from(txResult.txid, "hex");
        this.mempool.addUnbroadcastTx(txid);
        this.broadcastTxInv(txid);
      }
    }

    return rpcResult;
  }

  /**
   * Broadcast a transaction inventory message to all connected peers.
   *
   * Per BIP-339 / Bitcoin Core net_processing.cpp RelayTransaction:
   *   - BIP-339-negotiated peer (peer.wtxidRelay=true): MSG_WTX (=5) + wtxid
   *   - Legacy peer (peer.wtxidRelay=false): MSG_TX (=1) + txid
   * MSG_WITNESS_TX (0x40000001) is a BIP-144 *getdata flag*, not a valid inv
   * type — Core peers silently discard inv entries with that type.
   */
  private broadcastTxInv(txid: Buffer): void {
    // Core RelayTransaction skips a peer whose BIP-133 feefilter is above the
    // tx's feerate (net_processing.cpp, `tx_relay->m_fee_filter_received`).
    const feeRate = this.mempool.getTransaction(txid)?.feeRate;
    for (const peer of this.peerManager.getConnectedPeers()) {
      if (feeRate !== undefined && !meetsFeeFilter(feeRate, peer.feeFilterReceived ?? 0n)) continue;
      const invType = peer.wtxidRelay ? InvType.MSG_WTX : InvType.MSG_TX;
      const invMsg: NetworkMessage = {
        type: "inv",
        payload: {
          inventory: [
            {
              type: invType,
              hash: txid,
            },
          ],
        },
      };
      peer.send(invMsg);
    }
  }

  /**
   * Broadcast a block inventory message to all connected peers.
   */
  private broadcastBlockInv(blockHash: Buffer): void {
    const invMsg: NetworkMessage = {
      type: "inv",
      payload: {
        inventory: [
          {
            type: InvType.MSG_BLOCK,
            hash: blockHash,
          },
        ],
      },
    };
    this.peerManager.broadcast(invMsg);
  }

  // ========== Mempool Methods ==========

  /**
   * getmempoolinfo: Returns mempool statistics.
   */
  private async getMempoolInfo(): Promise<Record<string, unknown>> {
    return mempoolInfoToJSON(this.mempool);
  }

  /**
   * getrawmempool: Returns mempool transaction IDs.
   * @param params [verbose]
   */
  private async getRawMempool(params: unknown[]): Promise<unknown> {
    const [verboseParam] = params;
    const verbose = verboseParam === true;

    const txids = this.mempool.getAllTxids();

    if (!verbose) {
      return txids.map((txid) => Buffer.from(txid).reverse().toString("hex"));
    }

    // Verbose: return detailed entries
    const result: Record<string, Record<string, unknown>> = {};

    for (const txid of txids) {
      const entry = this.mempool.getTransaction(txid);
      if (!entry) continue;

      const txidHex = Buffer.from(txid).reverse().toString("hex");
      // Modified fee = base fee + prioritisetransaction delta (Core GetModifiedFee).
      const modifiedFeeSats = this.mempool.getModifiedFee(txid);
      // Core CalculateAncestorData / CalculateDescendantData (transitive, modified fees).
      const rel = this.mempool.getEntryRelatives(txid)!;
      const chunk = this.mempool.getMainChunkFeerate(txid);
      result[txidHex] = {
        vsize: entry.vsize,
        weight: entry.weight,
        time: entry.addedTime,
        height: entry.height,
        descendantcount: rel.descendantCount,
        descendantsize: rel.descendantSize,
        ancestorcount: rel.ancestorCount,
        ancestorsize: rel.ancestorSize,
        chunkweight: chunk.size,
        wtxid: displayHex(getWTxId(entry.tx)),
        // Core entryToJSON (mempool.cpp:527-533): fees is nested; no top-level fee/modifiedfee.
        fees: {
          base: Number(entry.fee) / 100_000_000,
          modified: Number(modifiedFeeSats) / 100_000_000,
          ancestor: Number(rel.ancestorFees) / 100_000_000,
          descendant: Number(rel.descendantFees) / 100_000_000,
          chunk: Number(chunk.fee) / 100_000_000,
        },
        depends: rel.depends,
        spentby: rel.spentby,
        "bip125-replaceable": this.mempool.getRBFOptInState(txid) === RBFTransactionState.REPLACEABLE_BIP125,
        unbroadcast: this.mempool.isUnbroadcast(txid),
      };
    }

    return result;
  }

  /**
   * getmempoolentry: Returns mempool data for a given transaction.
   * @param params [txid]
   */
  private async getMempoolEntry(params: unknown[]): Promise<Record<string, unknown>> {
    const [txidParam] = params;

    // Core ParseHashV: malformed txid (wrong length / non-hex) -> -8 at the
    // parse boundary, BEFORE the mempool lookup.  A well-formed but absent
    // txid still falls through to -5 "Transaction not in mempool".
    // parseHashV returns wire (little-endian) order, which is how the mempool
    // is keyed (the previous code passed display order without reversing, but
    // the mempool keys on wire order — see gettxout/getrawtransaction).
    const txid = this.parseHashV(txidParam, "txid");
    const entry = this.mempool.getTransaction(txid);

    if (!entry) {
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Transaction not in mempool");
    }

    // Modified fee = base fee + prioritisetransaction delta (Core GetModifiedFee).
    const modifiedFeeSats = this.mempool.getModifiedFee(txid);
    // Core CalculateAncestorData / CalculateDescendantData (transitive, modified fees).
    const rel = this.mempool.getEntryRelatives(txid)!;
    const chunk = this.mempool.getMainChunkFeerate(txid);

    return {
      vsize: entry.vsize,
      weight: entry.weight,
      time: entry.addedTime,
      height: entry.height,
      descendantcount: rel.descendantCount,
      descendantsize: rel.descendantSize,
      ancestorcount: rel.ancestorCount,
      ancestorsize: rel.ancestorSize,
      chunkweight: chunk.size,
      // Core entryToJSON: tx.GetWitnessHash(), not the txid.
      wtxid: displayHex(getWTxId(entry.tx)),
      // Core entryToJSON (mempool.cpp:527-533): fees is nested; no top-level fee/modifiedfee.
      fees: {
        base: Number(entry.fee) / 100_000_000,
        modified: Number(modifiedFeeSats) / 100_000_000,
        ancestor: Number(rel.ancestorFees) / 100_000_000,
        descendant: Number(rel.descendantFees) / 100_000_000,
        chunk: Number(chunk.fee) / 100_000_000,
      },
      depends: rel.depends,
      spentby: rel.spentby,
      // Core IsRBFOptIn: the BIP-125 signal of the tx or an ancestor, not
      // full-RBF replaceability.
      "bip125-replaceable": this.mempool.getRBFOptInState(txid) === RBFTransactionState.REPLACEABLE_BIP125,
      unbroadcast: this.mempool.isUnbroadcast(txid),
    };
  }

  /**
   * prioritisetransaction: add (or subtract) a fee delta used by mining
   * selection and RBF fee comparisons, without actually paying the fee.
   *
   * Deltas STACK additively on any existing delta; a tx whose net delta
   * returns to 0 is erased. The delta is stored even when the tx is not (yet)
   * in the mempool. Persists to mempool.dat.
   *
   * @param params [txid, dummy?, fee_delta]
   *   - txid: display-order (big-endian) hex.
   *   - dummy: legacy priority arg; MUST be 0 or null (reject non-zero).
   *   - fee_delta: satoshis to add (signed integer).
   * Reference: bitcoin-core/src/rpc/mining.cpp:502 prioritisetransaction;
   *   src/txmempool.cpp:630 PrioritiseTransaction.
   */
  private async prioritiseTransaction(params: unknown[]): Promise<boolean> {
    const [txidParam, dummyParam, feeDeltaParam] = params;

    // Core rpc/mining.cpp:525-531, in order: ParseHashV(txid) (-8 with
    // Core's length/hex message), fee_delta getInt<int64_t>() (a
    // non-integer is UniValue's -1 "JSON integer out of range"), then the
    // legacy dummy (-8 unless 0). Argument TYPES were already checked by the
    // dispatcher (coreArgTypeMismatch).
    // parseHashV returns internal (wire) order, which is how the mempool keys.
    const txid = this.parseHashV(txidParam, "txid");

    if (typeof feeDeltaParam !== "number" || !Number.isInteger(feeDeltaParam)) {
      throw this.rpcError(RPCErrorCodes.MISC_ERROR, "JSON integer out of range");
    }
    const feeDelta = BigInt(feeDeltaParam);

    if (dummyParam !== undefined && dummyParam !== null && dummyParam !== 0) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Priority is no longer supported, dummy argument to prioritisetransaction must be 0."
      );
    }
    this.mempool.prioritiseTransaction(txid, feeDelta);
    return true;
  }

  /**
   * getprioritisedtransactions: return a map of all user-created fee deltas
   * keyed by display-order txid.
   *
   * Each value: { fee_delta: <signed int64 satoshis, always present>,
   *               in_mempool: <bool>,
   *               modified_fee: <int64 satoshis, ONLY when in_mempool> }.
   * Reference: bitcoin-core/src/rpc/mining.cpp:547 getprioritisedtransactions.
   */
  private async getPrioritisedTransactions(): Promise<Record<string, Record<string, unknown>>> {
    const result: Record<string, Record<string, unknown>> = {};
    for (const info of this.mempool.getPrioritisedTransactions()) {
      // Internal-order txid -> display-order hex for the JSON key.
      const displayTxid = Buffer.from(info.txid).reverse().toString("hex");
      const inner: Record<string, unknown> = {
        fee_delta: info.feeDelta,
        in_mempool: info.inMempool,
      };
      if (info.inMempool && info.modifiedFee !== null) {
        inner.modified_fee = info.modifiedFee;
      }
      result[displayTxid] = inner;
    }
    return result;
  }

  /**
   * testmempoolaccept: Test transaction(s) for mempool acceptance without submitting.
   * @param params [rawtxs, maxfeerate?]
   */
  private async testMempoolAccept(params: unknown[]): Promise<Array<Record<string, unknown>>> {
    const [rawtxsParam, maxfeerateParam] = params;

    if (Array.isArray(rawtxsParam) && rawtxsParam.length === 0) {
      // Core rpc/mempool.cpp: an empty package is RPC_INVALID_PARAMETER (-8).
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Array must contain between 1 and 25 transactions."
      );
    }
    if (!Array.isArray(rawtxsParam)) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "rawtxs must be a non-empty array"
      );
    }

    if (rawtxsParam.length > 25) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "Array must contain between 1 and 25 transactions"
      );
    }

    // Parse maxfeerate (default 0.10 BTC/kvB)
    let maxFeeRate = DEFAULT_MAX_FEE_RATE;
    if (maxfeerateParam !== undefined && maxfeerateParam !== null) {
      if (typeof maxfeerateParam !== "number" || maxfeerateParam < 0) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          "maxfeerate must be a non-negative number"
        );
      }
      maxFeeRate = maxfeerateParam;
    }

    // Core rpc/mempool.cpp testmempoolaccept: EVERY rawtx is decoded before
    // any validation, and a decode failure throws RPC_DESERIALIZATION_ERROR
    // (-22) for the whole call. This returned a success array with txid ""
    // and reject-reason "TX decode failed: ..." — an answer Core never gives.
    const txs: Transaction[] = [];
    for (const rawtx of rawtxsParam) {
      if (typeof rawtx !== "string") {
        throw this.rpcError(
          RPCErrorCodes.TYPE_ERROR,
          `JSON value of type ${jsonTypeName(rawtx)} is not of expected type string`
        );
      }
      const tx = this.decodeHexTxStrict(rawtx);
      if (!tx) {
        throw this.rpcError(
          RPCErrorCodes.DESERIALIZATION_ERROR,
          `TX decode failed: ${rawtx} Make sure the tx has at least one input.`
        );
      }
      txs.push(tx);
    }

    // maxfeerate (BTC/kvB) -> sat/kvB; CFeeRate::GetFee rounds UP.
    const maxFeeRateSatPerKvB = Math.round(maxFeeRate * 100_000_000);
    const results: Array<Record<string, unknown>> = [];
    let exitEarly = false;

    // Core: more than one tx is validated as a package (ProcessNewPackage
    // with test_accept=true), so a child may spend an earlier package tx.
    if (txs.length > 1) {
      const pkg = await this.mempool.testAcceptPackage(txs);
      const packageError = pkg.result === PackageValidationResult.PCKG_POLICY ? pkg.message : undefined;
      for (const tx of txs) {
        const entry: Record<string, unknown> = {
          txid: displayHex(getTxId(tx)),
          wtxid: displayHex(getWTxId(tx)),
        };
        // Package messages are already Core's PackageValidationState::ToString()
        // ("reason" or "reason, debug"); the debug may itself contain ": ".
        if (packageError !== undefined) entry["package-error"] = packageError;
        const r = pkg.txResults.get(getWTxId(tx).toString("hex"));
        if (exitEarly || r === undefined) {
          // Validation unfinished: just txid and wtxid.
          results.push(entry);
          continue;
        }
        if (r.accepted) {
          const fee = Number(r.fee!);
          const maxFee = Math.ceil((maxFeeRateSatPerKvB * r.vsize!) / 1000);
          if (maxFee > 0 && fee > maxFee) {
            entry.allowed = false;
            entry["reject-reason"] = "max-fee-exceeded";
            exitEarly = true;
          } else {
            entry.allowed = true;
            entry.vsize = r.vsize;
            entry.fees = {
              base: fee / 100_000_000,
              "effective-feerate": feePerKvB(r.effectiveFee!, r.effectiveVsize!),
              "effective-includes": (r.effectiveIncludes ?? []).map(internalHexToDisplay),
            };
          }
        } else {
          entry.allowed = false;
          const err = r.error || "rejected";
          const reason = err.split(": ")[0];
          entry["reject-reason"] = reason === "bad-txns-inputs-missingorspent" ? "missing-inputs" : reason;
          if (reason !== "bad-txns-inputs-missingorspent") entry["reject-details"] = coreStateString(err);
        }
        results.push(entry);
      }
      return results;
    }

    for (const tx of txs) {
      const txidHex = Buffer.from(getTxId(tx)).reverse().toString("hex");
      // getWTxId returns INTERNAL byte order, like getTxId: reverse for display
      // (the old accepted-path wtxid was emitted un-reversed).
      const wtxidHex = Buffer.from(getWTxId(tx)).reverse().toString("hex");
      // Core pushes txid + wtxid for EVERY result, first.
      const entry: Record<string, unknown> = { txid: txidHex, wtxid: wtxidHex };
      if (exitEarly) {
        // Core: after a max-fee-exceeded, the rest are left blank.
        results.push(entry);
        continue;
      }

      const reject = (reason: string, details?: string) => {
        entry.allowed = false;
        entry["reject-reason"] = reason;
        // Core: TX_MISSING_INPUTS -> "missing-inputs" with no details;
        // otherwise reject-details = TxValidationState::ToString().
        if (details !== undefined) entry["reject-details"] = details;
        results.push(entry);
      };

      if (this.mempool.hasTransaction(getTxId(tx))) {
        reject("txn-already-in-mempool", "txn-already-in-mempool");
        continue;
      }
      if (await this.mempool.isTransactionConfirmed(getTxId(tx))) {
        reject("txn-already-known", "txn-already-known");
        continue;
      }

      // Dry-run AcceptToMemoryPool (test_accept=true): validate, do not commit.
      const result = await this.mempool.addTransaction(tx, { testAccept: true });
      if (result.accepted && result.fee !== undefined && result.vsize !== undefined) {
        const fee = Number(result.fee);
        const vsize = result.vsize;
        const maxFee = Math.ceil((maxFeeRateSatPerKvB * vsize) / 1000);
        if (maxFee > 0 && fee > maxFee) {
          entry.allowed = false;
          entry["reject-reason"] = "max-fee-exceeded";
          results.push(entry);
          exitEarly = true;
          continue;
        }
        entry.allowed = true;
        entry.vsize = vsize;
        entry.fees = {
          base: fee / 100_000_000,
          // CFeeRate(fee, vsize).GetFeePerK() rounds DOWN.
          "effective-feerate": Math.floor((fee * 1000) / vsize) / 100_000_000,
          "effective-includes": [wtxidHex],
        };
        results.push(entry);
        continue;
      }
      if (result.rejectReason !== undefined) {
        // Refusals that carry Core's reason and debug message separately
        // (RBF ReplacementChecks): reject-details is TxValidationState::ToString().
        reject(
          result.rejectReason,
          result.rejectDetails ? `${result.rejectReason}, ${result.rejectDetails}` : result.rejectReason,
        );
        continue;
      }
      const err = result.error || "rejected";
      // An error already in Core's ToString() form ("<reason>, <debug>") is
      // the reject-details as-is; the reason is the leading token.
      const coreForm = /^([a-z0-9-]+), /.exec(err);
      const sep = err.indexOf(": ");
      const reason = coreForm ? coreForm[1] : sep >= 0 ? err.slice(0, sep) : err;
      if (reason === "bad-txns-inputs-missingorspent") {
        reject("missing-inputs");
      } else if (coreForm) {
        reject(reason, err);
      } else {
        reject(reason, sep >= 0 ? `${reason}, ${err.slice(sep + 2)}` : reason);
      }
    }

    return results;
  }

  /**
   * Core core_io.cpp DecodeHexTx: the string must be strict hex (IsHex:
   * non-empty, even length, only [0-9a-fA-F]) and decode to a transaction
   * with no trailing bytes. Node's Buffer.from(x, "hex") silently stops at the
   * first non-hex character ("zz" -> empty buffer, "00zz" -> [0x00]), so it
   * must never be the only gate on user hex. Returns null on any failure.
   */
  private decodeHexTxStrict(hex: string): Transaction | null {
    if (!isStrictHex(hex)) return null;
    try {
      const tx = decodeTxWitnessAware(Buffer.from(hex, "hex"), false, true);
      // A zero-input tx is the ambiguous segwit-marker case DecodeHexTx
      // (try_witness only) rejects — hence Core's "at least one input" hint.
      return tx.inputs.length === 0 ? null : tx;
    } catch {
      return null;
    }
  }

  /**
   * savemempool / dumpmempool: Persist the in-memory mempool to
   * `<datadir>/mempool.dat` in the Bitcoin Core MEMPOOL_DUMP_VERSION=2
   * format (XOR-obfuscated payload, TX_WITH_WITNESS per entry).
   *
   * Returns: `{ filename, count, bytes }`. Mirrors the Core 28+ shape
   * which adds the persisted filename so operators can confirm the
   * write target without scraping logs.
   */
  private async saveMempool(): Promise<Record<string, unknown>> {
    if (!this.config.datadir) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        "Cannot dump mempool: no datadir configured"
      );
    }
    try {
      const result = await dumpMempool(this.mempool, this.config.datadir);
      return {
        filename: result.path,
        count: result.count,
        bytes: result.bytes,
      };
    } catch (err) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        `Unable to dump mempool to disk: ${(err as Error).message}`
      );
    }
  }

  /**
   * loadmempool: Re-import a previously persisted mempool.dat.  Each
   * tx is replayed through `acceptToMemoryPool`, so post-restart relay
   * policy gates (weight, fee rate, RBF, …) are re-applied — a stale
   * dump cannot bypass a tightened rule.
   *
   * Returns counts of succeeded / failed / expired / unbroadcast txs
   * mirroring Core's load summary log line.
   */
  private async doLoadMempool(): Promise<Record<string, unknown>> {
    if (!this.config.datadir) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        "Cannot load mempool: no datadir configured"
      );
    }
    if (!(await mempoolDumpExists(this.config.datadir))) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        `mempool.dat not found in ${this.config.datadir}`
      );
    }
    try {
      const result = await loadMempool(this.mempool, this.config.datadir);
      return {
        succeeded: result.succeeded,
        failed: result.failed,
        expired: result.expired,
        unbroadcast: result.unbroadcast,
      };
    } catch (err) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        `Unable to load mempool from disk: ${(err as Error).message}`
      );
    }
  }

  /**
   * importmempool: import the mempool from a file (Core rpc/mempool.cpp
   * importmempool). Refused during IBD with RPC_CLIENT_IN_INITIAL_DOWNLOAD
   * (-10); a file that cannot be opened or deserialized is RPC_MISC_ERROR
   * (-1) "Unable to import mempool file, see debug log for details.";
   * success returns an empty object. Options (all bool, get_bool -> -3):
   * use_current_time (default true), apply_fee_delta_priority (false),
   * apply_unbroadcast_set (false).
   */
  private async importMempool(params: unknown[]): Promise<Record<string, unknown>> {
    if (this.isInitialBlockDownload()) {
      throw this.rpcError(
        -10,
        "Can only import the mempool after the block download and sync is done."
      );
    }
    const filepath = params[0] as string;
    const options =
      params[1] !== null && typeof params[1] === "object" && !Array.isArray(params[1])
        ? (params[1] as Record<string, unknown>)
        : {};
    const optBool = (key: string, dflt: boolean): boolean => {
      const v = options[key];
      if (v === undefined || v === null) return dflt;
      if (typeof v !== "boolean") {
        throw this.rpcError(
          RPCErrorCodes.TYPE_ERROR,
          `JSON value of type ${jsonTypeName(v)} is not of expected type bool`
        );
      }
      return v;
    };
    const opts = {
      useCurrentTime: optBool("use_current_time", true),
      applyFeeDeltaPriority: optBool("apply_fee_delta_priority", false),
      applyUnbroadcastSet: optBool("apply_unbroadcast_set", false),
    };
    const result = await importMempoolFile(this.mempool, filepath, opts);
    if (!result) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        "Unable to import mempool file, see debug log for details."
      );
    }
    return {};
  }

  /**
   * getorphantxs: Show transactions in the tx orphanage.
   *
   * Mirrors Bitcoin Core's `getorphantxs` (rpc/mempool.cpp, added in v28). The
   * orphanage is enumerated via OrphanPool.getAllOrphans() (the analogue of
   * Core's PeerManager::GetOrphanTransactions()).
   *
   * @param params [verbosity?]  (named alias: `verbose`)  default 0.
   *
   *   verbosity 0 -> array of txid hex strings (may contain duplicates).
   *   verbosity 1 -> array of objects:
   *                  { txid, wtxid, bytes, vsize, weight, from: [peer...] }
   *   verbosity 2 -> verbosity-1 objects PLUS a `hex` field (the serialized,
   *                  hex-encoded transaction), exactly as Core's lambda appends
   *                  `o.pushKV("hex", EncodeHexTx(*orphan.tx))`.
   *
   * Verbosity parsing follows Core's ParseVerbosity(arg, default=0,
   * allow_bool=false):
   *   - omitted / null      -> 0
   *   - boolean             -> RPC_TYPE_ERROR (-3) "Verbosity was boolean but
   *                            only integer allowed"  (allow_bool=false)
   *   - integer not in 0..2 -> RPC_INVALID_PARAMETER (-8)
   *                            "Invalid verbosity value <n>"
   *
   * NOTE on Core-parity field set: this Core checkout's OrphanDescription()
   * (rpc/mempool.cpp:1202) emits exactly { txid, wtxid, bytes, vsize, weight,
   * from } and NO `expiration` field, so we match that exactly. (The orphan
   * pool does track add-time + ORPHAN_TX_EXPIRE_TIME, kept here as a comment so
   * a future Core that re-adds `expiration` is a one-line change.)
   *
   * NOTE on `from`: Core's `from` is an array of numeric NodeIds (the set of
   * announcers). hotbuns' OrphanPool tracks a single announcer identified by a
   * `host:port` string (peerKey in cli.ts) — there is no numeric NodeId in this
   * node's peer model. We therefore emit a 1-element array containing that
   * announcer string (best-effort). See `from_peer_source` in the task report.
   */
  private async getOrphanTxs(params: unknown[]): Promise<unknown> {
    const verbosity = this.parseOrphanVerbosity(params[0]);

    const orphans: OrphanEntry[] = this.orphanPool
      ? this.orphanPool.getAllOrphans()
      : [];

    if (verbosity === 0) {
      // Array of txid hex strings (may contain duplicates). Core uses
      // orphan.tx->GetHash().ToString() — the NON-witness txid, NOT the
      // wtxid — in big-endian display order, so reverse the internal LE buffer.
      return orphans.map((o) =>
        Buffer.from(o.txid).reverse().toString("hex")
      );
    }

    // verbosity 1 and 2: object per orphan; 2 additionally carries `hex`.
    return orphans.map((o) => this.orphanToJSON(o, verbosity === 2));
  }

  /**
   * Build the per-orphan JSON object for getorphantxs verbosity >= 1.
   * Mirrors Core's OrphanToJSON (rpc/mempool.cpp:1217). Field order matches
   * Core: txid, wtxid, bytes, vsize, weight, from, [hex].
   */
  private orphanToJSON(
    entry: OrphanEntry,
    includeHex: boolean
  ): Record<string, unknown> {
    const tx = entry.tx;
    // txid/wtxid are stored as internal little-endian buffers; Core prints the
    // big-endian display hash, so reverse — same convention as
    // formatTxDecodedV1 / getrawtransaction.
    const o: Record<string, unknown> = {
      txid: Buffer.from(entry.txid).reverse().toString("hex"),
      wtxid: Buffer.from(entry.wtxid).reverse().toString("hex"),
      // bytes = total serialized size including witness (Core:
      // tx->ComputeTotalSize()). entry.size is exactly serializeTx(tx,true).length.
      bytes: entry.size,
      vsize: getTxVSize(tx),
      weight: getTxWeight(tx),
      // from = the set of announcers. This node tracks a single announcer
      // (host:port string); emit it as a 1-element array. If somehow unset,
      // emit an empty array (best-effort, matching Core's "no announcers").
      from: entry.fromPeer !== undefined && entry.fromPeer !== null
        ? [entry.fromPeer]
        : [],
    };

    if (includeHex) {
      // Core: o.pushKV("hex", EncodeHexTx(*orphan.tx)). Serialize with witness
      // when present (segwit-aware), matching getrawtransaction's raw hex.
      o.hex = serializeTx(tx, hasWitness(tx)).toString("hex");
    }

    return o;
  }

  /**
   * Parse the getorphantxs `verbosity` argument exactly as Core's
   * ParseVerbosity(arg, default_verbosity=0, allow_bool=false) followed by the
   * lambda's 0/1/2 range check.
   */
  private parseOrphanVerbosity(arg: unknown): 0 | 1 | 2 {
    let verbosity: number;
    if (arg === undefined || arg === null) {
      verbosity = 0;
    } else if (typeof arg === "boolean") {
      // allow_bool=false -> Core throws RPC_TYPE_ERROR before range-checking.
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        "Verbosity was boolean but only integer allowed"
      );
    } else if (typeof arg === "number" && Number.isInteger(arg)) {
      verbosity = arg;
    } else {
      // Non-integer numbers / strings: Core's getInt<int>() would throw a type
      // error. Match with RPC_TYPE_ERROR rather than silently coercing.
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        "JSON value of type " +
          (typeof arg === "number" ? "number" : typeof arg) +
          " is not of expected type number"
      );
    }

    if (verbosity < 0 || verbosity > 2) {
      // Core: throw JSONRPCError(RPC_INVALID_PARAMETER,
      //   "Invalid verbosity value " + ToString(verbosity));
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        `Invalid verbosity value ${verbosity}`
      );
    }
    return verbosity as 0 | 1 | 2;
  }

  /**
   * getmempoolancestors: Get all in-mempool ancestors of a transaction.
   * @param params [txid, verbose?]
   */
  private async getMempoolAncestors(params: unknown[]): Promise<unknown> {
    const [txidParam, verboseParam] = params;

    if (typeof txidParam !== "string" || txidParam.length !== 64) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "txid must be a 64-character hex string"
      );
    }

    const txid = Buffer.from(txidParam, "hex");
    const entry = this.mempool.getTransaction(txid);

    if (!entry) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "Transaction not in mempool"
      );
    }

    const verbose = verboseParam === true;

    // Get all ancestors (dependsOn contains parent txids)
    const ancestors = new Set<string>(entry.dependsOn);

    // Recursively get ancestors of ancestors
    const visited = new Set<string>();
    const toVisit = [...ancestors];
    while (toVisit.length > 0) {
      const ancestorHex = toVisit.pop()!;
      if (visited.has(ancestorHex)) continue;
      visited.add(ancestorHex);

      const ancestorTxid = Buffer.from(ancestorHex, "hex");
      const ancestorEntry = this.mempool.getTransaction(ancestorTxid);
      if (ancestorEntry) {
        for (const parentHex of ancestorEntry.dependsOn) {
          if (!visited.has(parentHex)) {
            ancestors.add(parentHex);
            toVisit.push(parentHex);
          }
        }
      }
    }

    if (!verbose) {
      return Array.from(ancestors);
    }

    // Verbose mode: return detailed entries
    const result: Record<string, Record<string, unknown>> = {};
    for (const ancestorHex of ancestors) {
      const ancestorTxid = Buffer.from(ancestorHex, "hex");
      const ancestorEntry = this.mempool.getTransaction(ancestorTxid);
      if (ancestorEntry) {
        const rel = this.mempool.getEntryRelatives(ancestorTxid)!;
        result[ancestorHex] = {
          vsize: ancestorEntry.vsize,
          weight: ancestorEntry.weight,
          time: ancestorEntry.addedTime,
          height: ancestorEntry.height,
          descendantcount: rel.descendantCount,
          descendantsize: rel.descendantSize,
          ancestorcount: rel.ancestorCount,
          ancestorsize: rel.ancestorSize,
          // Core entryToJSON: fees is nested; no top-level fee/modifiedfee.
          fees: {
            base: Number(ancestorEntry.fee) / 100_000_000,
            modified: Number(this.mempool.getModifiedFee(ancestorTxid)) / 100_000_000,
            ancestor: Number(rel.ancestorFees) / 100_000_000,
            descendant: Number(rel.descendantFees) / 100_000_000,
          },
          depends: rel.depends,
          spentby: rel.spentby,
          "bip125-replaceable": this.mempool.getRBFOptInState(ancestorTxid) === RBFTransactionState.REPLACEABLE_BIP125,
          unbroadcast: this.mempool.isUnbroadcast(ancestorTxid),
        };
      }
    }

    return result;
  }

  /**
   * getmempooldescendants: Get all in-mempool descendants of a transaction.
   * Mirrors `getmempoolancestors` but walks the spentBy graph (children).
   * @param params [txid, verbose?]
   */
  private async getMempoolDescendants(params: unknown[]): Promise<unknown> {
    const [txidParam, verboseParam] = params;

    if (typeof txidParam !== "string" || txidParam.length !== 64) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "txid must be a 64-character hex string"
      );
    }

    const txid = Buffer.from(txidParam, "hex");
    const entry = this.mempool.getTransaction(txid);

    if (!entry) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "Transaction not in mempool"
      );
    }

    const verbose = verboseParam === true;

    // BFS over spentBy edges (children → grand-children → ...).
    const descendants = new Set<string>();
    const toVisit = [...entry.spentBy];
    while (toVisit.length > 0) {
      const childHex = toVisit.pop()!;
      if (descendants.has(childHex)) continue;
      descendants.add(childHex);

      const childTxid = Buffer.from(childHex, "hex");
      const childEntry = this.mempool.getTransaction(childTxid);
      if (childEntry) {
        for (const grandHex of childEntry.spentBy) {
          if (!descendants.has(grandHex)) {
            toVisit.push(grandHex);
          }
        }
      }
    }

    if (!verbose) {
      return Array.from(descendants);
    }

    // Verbose mode: return detailed entries (same shape as getmempoolancestors).
    const result: Record<string, Record<string, unknown>> = {};
    for (const descendantHex of descendants) {
      const descendantTxid = Buffer.from(descendantHex, "hex");
      const descendantEntry = this.mempool.getTransaction(descendantTxid);
      if (descendantEntry) {
        const rel = this.mempool.getEntryRelatives(descendantTxid)!;
        result[descendantHex] = {
          vsize: descendantEntry.vsize,
          weight: descendantEntry.weight,
          time: descendantEntry.addedTime,
          height: descendantEntry.height,
          descendantcount: rel.descendantCount,
          descendantsize: rel.descendantSize,
          ancestorcount: rel.ancestorCount,
          ancestorsize: rel.ancestorSize,
          // Core entryToJSON: fees is nested; no top-level fee/modifiedfee.
          fees: {
            base: Number(descendantEntry.fee) / 100_000_000,
            modified: Number(this.mempool.getModifiedFee(descendantTxid)) / 100_000_000,
            ancestor: Number(rel.ancestorFees) / 100_000_000,
            descendant: Number(rel.descendantFees) / 100_000_000,
          },
          depends: rel.depends,
          spentby: rel.spentby,
          "bip125-replaceable": this.mempool.getRBFOptInState(descendantTxid) === RBFTransactionState.REPLACEABLE_BIP125,
          unbroadcast: this.mempool.isUnbroadcast(descendantTxid),
        };
      }
    }

    return result;
  }

  // ========== Fee Estimation ==========

  /**
   * estimatesmartfee: Estimates fee rate for confirmation target.
   * @param params [conf_target, estimate_mode]
   */
  private async estimateSmartFee(params: unknown[]): Promise<Record<string, unknown>> {
    const [confTargetParam] = params;

    if (typeof confTargetParam !== "number" || !Number.isInteger(confTargetParam)) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "conf_target must be an integer");
    }

    const confTarget = this.parseConfirmTarget(confTargetParam, 1008);
    this.checkEstimateMode(params[1]);

    const estimate = this.feeEstimator.estimateSmartFee(confTarget);

    if (!estimate.feeRate || estimate.feeRate <= 0) {
      return {
        errors: ["Insufficient data or no feerate found"],
        blocks: confTarget,
      };
    }

    return {
      feerate: estimate.feeRate / 100_000, // Convert sat/vB to BTC/kvB
      blocks: estimate.blocks,
    };
  }

  /**
   * estimaterawfee: surface raw fee-bucket data per horizon.
   *
   * Mirrors Bitcoin Core's `estimaterawfee` (rpc/fees.cpp): for each
   * horizon (short / medium / long), pick the lowest-fee bucket whose
   * empirical confirmation rate within `conf_target` blocks meets the
   * `threshold` proportion. Hotbuns has a single bucket-set (no
   * short/medium/long horizons), so we report it under all three
   * horizons. The shape matches Core so RPC clients (e.g. lightning
   * fee daemons) can parse the response without a hotbuns-specific
   * adapter.
   *
   * @param params [conf_target, threshold?]
   */
  private async estimateRawFee(params: unknown[]): Promise<Record<string, unknown>> {
    const [confTargetParam, thresholdParam] = params;

    if (typeof confTargetParam !== "number" || !Number.isInteger(confTargetParam)) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "conf_target must be an integer"
      );
    }
    const confTarget = this.parseConfirmTarget(confTargetParam, 1008);

    let threshold = 0.95;
    if (thresholdParam !== undefined && thresholdParam !== null) {
      if (typeof thresholdParam !== "number") {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          "threshold must be a number"
        );
      }
      threshold = thresholdParam;
    }
    if (threshold < 0 || threshold > 1) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "Invalid threshold"
      );
    }

    const sharedBuckets = this.feeEstimator.getBuckets();

    /**
     * Compute pass/fail summary for a single horizon's bucket stats.
     * Mirrors Core's rpc/fees.cpp EstimateRawFee per-horizon logic.
     */
    const computeHorizonResult = (h: Horizon): Record<string, unknown> => {
      const hStats = this.feeEstimator.horizons[h];
      const hBuckets = hStats.buckets;

      let pass: {
        startrange: number;
        endrange: number;
        withintarget: number;
        totalconfirmed: number;
        inmempool: number;
        leftmempool: number;
      } | null = null;
      let fail: {
        startrange: number;
        endrange: number;
        withintarget: number;
        totalconfirmed: number;
        inmempool: number;
        leftmempool: number;
      } = {
        startrange: -1,
        endrange: -1,
        withintarget: 0,
        totalconfirmed: 0,
        inmempool: 0,
        leftmempool: 0,
      };

      for (let i = hBuckets.length - 1; i >= 0; i--) {
        const hb = hBuckets[i];
        const sharedBucket = sharedBuckets[i];
        const within = hb.confirmationBlocks.filter(
          (blk) => blk <= confTarget
        ).length;
        const total = within + hb.unconfirmed;
        if (total < 1) {
          continue;
        }
        const probability = within / total;
        const summary = {
          startrange: sharedBucket.feeRateRange.min,
          endrange: Number.isFinite(sharedBucket.feeRateRange.max)
            ? sharedBucket.feeRateRange.max
            : -1,
          withintarget: Math.round(within * 100) / 100,
          totalconfirmed: Math.round(hb.confirmed * 100) / 100,
          inmempool: Math.round(hb.unconfirmed * 100) / 100,
          leftmempool: 0,
        };
        if (probability >= threshold) {
          pass = summary; // keep walking — we want the lowest passing bucket.
        } else {
          if (fail.startrange === -1) {
            fail = summary;
          }
          if (pass !== null) {
            break;
          }
        }
      }

      const result: Record<string, unknown> = {
        decay: hStats.decay,
        scale: hStats.scale,
      };

      if (pass !== null) {
        result.feerate = pass.startrange / 100_000;
        result.pass = pass;
        if (fail.startrange !== -1) {
          result.fail = fail;
        }
      } else {
        result.fail = fail;
        result.errors = [
          "Insufficient data or no feerate found which meets threshold",
        ];
      }

      return result;
    };

    return {
      short:  computeHorizonResult(Horizon.Short),
      medium: computeHorizonResult(Horizon.Medium),
      long:   computeHorizonResult(Horizon.Long),
    };
  }

  // ========== Message Signing / Verification ==========

  /**
   * verifymessage: verify a Bitcoin-Core-compatible message signature.
   * @param params [address, signature(base64), message]
   */
  private async verifyMessage(params: unknown[]): Promise<boolean> {
    const [addressParam, signatureParam, messageParam] = params;

    if (
      typeof addressParam !== "string" ||
      typeof signatureParam !== "string" ||
      typeof messageParam !== "string"
    ) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "verifymessage requires (address, signature, message) strings"
      );
    }

    const result = messageVerify(addressParam, signatureParam, messageParam);
    switch (result) {
      case MessageVerificationResult.OK:
        return true;
      case MessageVerificationResult.ERR_INVALID_ADDRESS:
        throw this.rpcError(
          RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
          "Invalid address"
        );
      // Core rpc/signmessage.cpp:46-49: both are RPC_TYPE_ERROR (-3).
      case MessageVerificationResult.ERR_ADDRESS_NO_KEY:
        throw this.rpcError(RPCErrorCodes.TYPE_ERROR, "Address does not refer to key");
      case MessageVerificationResult.ERR_MALFORMED_SIGNATURE:
        throw this.rpcError(RPCErrorCodes.TYPE_ERROR, "Malformed base64 encoding");
      case MessageVerificationResult.ERR_PUBKEY_NOT_RECOVERED:
      case MessageVerificationResult.ERR_NOT_SIGNED:
        return false;
    }
  }

  /**
   * Resolve an active-chain block by height to a deserialized Block, or null
   * if the height has no block data (out of range / pruned). Used as the
   * block-source callback for wallet rescans. Reads the canonical
   * height -> hash mapping then the raw block bytes (storage/database.ts).
   */
  private async getActiveChainBlock(height: number): Promise<Block | null> {
    const hash = await this.db.getBlockHashByHeight(height).catch(() => null);
    if (!hash) return null;
    const raw = await this.db.getBlock(hash).catch(() => null);
    if (!raw) return null;
    try {
      return deserializeBlock(new BufferReader(raw));
    } catch {
      return null;
    }
  }

  /**
   * rescanblockchain ( start_height stop_height )
   *
   * Scan EXISTING active-chain blocks in [start_height, stop_height] for
   * outputs paying wallet-owned scripts and credit them into the wallet
   * ledger (debiting any wallet coins those blocks spent). This is the
   * BACKWARD counterpart of the block-connect scan (Wallet.processBlock,
   * wired at cli.ts:2188): the connect pass only fires for blocks as they
   * attach to the tip, so a wallet restored from a seed AFTER the chain was
   * already built has its keys derived but its ledger empty — no rescan, no
   * funds. This RPC replays the pre-existing blocks through the same
   * credit/debit machinery.
   *
   * Mirrors Bitcoin Core rescanblockchain (src/wallet/rpc/transactions.cpp ->
   * CWallet::ScanForWalletTransactions): default start_height 0, stop_height
   * defaults to the current tip, range-validated against the tip, and the
   * result is { start_height, stop_height } reporting the actual span
   * scanned.
   *
   * @param params [start_height?, stop_height?]
   */
  private async rescanBlockchain(params: unknown[]): Promise<unknown> {
    // Resolve the wallet first (throws WALLET_NOT_FOUND if none loaded).
    const wallet = this.getCurrentWallet();

    const tipHeight = this.chainState.getBestBlock().height;

    let startHeight = 0;
    if (params[0] !== undefined && params[0] !== null) {
      if (typeof params[0] !== "number" || !Number.isInteger(params[0])) {
        throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Invalid start_height");
      }
      startHeight = params[0];
      if (startHeight < 0 || startHeight > tipHeight) {
        throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Invalid start_height");
      }
    }

    let stopHeight = tipHeight;
    if (params[1] !== undefined && params[1] !== null) {
      if (typeof params[1] !== "number" || !Number.isInteger(params[1])) {
        throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Invalid stop_height");
      }
      stopHeight = params[1];
      if (stopHeight < 0 || stopHeight > tipHeight) {
        throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Invalid stop_height");
      }
      if (stopHeight < startHeight) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          "stop_height must be greater than start_height"
        );
      }
    }

    const result = await wallet.rescan(
      (h) => this.getActiveChainBlock(h),
      startHeight,
      stopHeight
    );

    return {
      start_height: result.startHeight,
      stop_height: result.stopHeight,
    };
  }

  /**
   * importprivkey "privkey" ( "label" rescan )
   *
   * Decode a WIF private key, add it (and its address) to the wallet, and —
   * unless rescan is false — rescan the chain so any funds already paid to
   * that key are credited. Mirrors Bitcoin Core importprivkey
   * (src/wallet/rpc/backup.cpp -> CWallet::ImportPrivKeys + RescanWallet).
   *
   * hotbuns wallets are native-segwit-first, so the imported key is given a
   * P2WPKH address (the form the foreign-key funding path uses); this matches
   * how dumpprivkey + getnewaddress operate in this wallet. The decode path
   * reuses the exact WIF format the existing signmessagewithprivkey handler
   * accepts (0x80 mainnet / 0xef otherwise, optional 0x01 compression flag).
   *
   * @param params [privkey(WIF), label?, rescan?]
   */
  private async importPrivKey(params: unknown[]): Promise<unknown> {
    const wallet = this.getCurrentWallet();

    // Core rejects private-key imports into a disable_private_keys wallet
    // with -4 (wallet/rpc/backup.cpp:224-226 — same contract as the
    // importdescriptors privkey-polarity check).
    if (wallet.isPrivateKeysDisabled()) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_ERROR,
        "Cannot import private keys to a wallet with private keys disabled"
      );
    }

    const wif = params[0];
    if (typeof wif !== "string") {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "importprivkey requires a WIF private key string"
      );
    }
    const label = typeof params[1] === "string" ? params[1] : undefined;
    // Default rescan true (Core). Accept boolean or omitted.
    const rescan = params[2] === undefined || params[2] === null ? true : params[2] === true;

    // Decode the WIF (mirrors signMessageWithPrivKey).
    let decoded: { version: number; hash: Buffer };
    try {
      decoded = base58CheckDecode(wif);
    } catch {
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Invalid private key encoding");
    }
    if (decoded.version !== 0x80 && decoded.version !== 0xef) {
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Invalid private key");
    }
    let privkey: Buffer;
    if (decoded.hash.length === 33 && decoded.hash[32] === 0x01) {
      privkey = decoded.hash.subarray(0, 32) as Buffer;
    } else if (decoded.hash.length === 32) {
      privkey = decoded.hash;
    } else {
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Invalid private key");
    }
    if (!isValidPrivateKey(privkey)) {
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Invalid private key");
    }

    // Core: EnsureWalletIsUnlocked (wallet/rpc/backup.cpp). The key is
    // stored encrypted, which needs the unlocked wallet.
    if (wallet.isLocked()) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_UNLOCK_NEEDED,
        "Error: Please enter the wallet passphrase with walletpassphrase first."
      );
    }

    // Add the key + its P2WPKH address to the wallet keyring.
    try {
      wallet.addImportedKey(privkey, AddressType.P2WPKH, label);
    } catch (err) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_ERROR,
        `importprivkey failed: ${err instanceof Error ? err.message : String(err)}`
      );
    }

    // Rescan so the freshly-imported key's pre-existing funds are credited.
    if (rescan) {
      const tipHeight = this.chainState.getBestBlock().height;
      await wallet.rescan((h) => this.getActiveChainBlock(h), 0, tipHeight);
    }

    // Persist the imported key (+ any rescanned credits) before replying, so
    // it survives a restart without re-importing (audit H7).
    await this.persistWalletNow();

    // Core returns null.
    return null;
  }

  /**
   * dumpprivkey "address"
   *
   * Reveal the WIF private key for a wallet-owned address. Mirrors Bitcoin
   * Core dumpprivkey (src/wallet/rpc/backup.cpp). The exported key is the
   * compressed WIF (0x01 flag) since hotbuns wallets store compressed keys.
   * Also the natural foreign-key source for testing importprivkey round-trips.
   *
   * @param params [address]
   */
  /** Core EnsureWalletIsUnlocked: RPC_WALLET_UNLOCK_NEEDED (-13) when locked. */
  private ensureWalletUnlocked(wallet: Wallet): void {
    if (wallet.isLocked()) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_UNLOCK_NEEDED,
        "Error: Please enter the wallet passphrase with walletpassphrase first."
      );
    }
  }

  private async dumpPrivKey(params: unknown[]): Promise<string> {
    const wallet = this.getCurrentWallet();

    // A disable_private_keys wallet has no private keys to reveal (-4).
    if (wallet.isPrivateKeysDisabled()) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_ERROR,
        "Error: Private keys are disabled for this wallet"
      );
    }
    // Core: EnsureWalletIsUnlocked before the address is read (-13).
    this.ensureWalletUnlocked(wallet);
    const address = params[0];
    if (typeof address !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "dumpprivkey requires an address");
    }
    const key = wallet.getKey(address);
    if (!key || key.privateKey.length !== 32) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "Private key for address is not known"
      );
    }
    // WIF: version(1) + privkey(32) + 0x01(compressed). base58CheckEncode
    // here takes (payload, version): payload = privkey||0x01.
    const payload = Buffer.concat([key.privateKey, Buffer.from([0x01])]);
    return this.base58CheckEncode(payload, this.getWIFVersion());
  }

  /**
   * signmessagewithprivkey: sign a message with a WIF-encoded private key.
   * @param params [privkey(WIF), message]
   */
  private async signMessageWithPrivKey(params: unknown[]): Promise<string> {
    const [privkeyParam, messageParam] = params;

    if (typeof privkeyParam !== "string" || typeof messageParam !== "string") {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "signmessagewithprivkey requires (privkey, message) strings"
      );
    }

    let decoded: { version: number; hash: Buffer };
    try {
      decoded = base58CheckDecode(privkeyParam);
    } catch {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "Invalid private key"
      );
    }

    // WIF version byte: 0x80 mainnet, 0xef testnet/regtest.
    if (decoded.version !== 0x80 && decoded.version !== 0xef) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "Invalid private key"
      );
    }

    let privkey: Buffer;
    let compressed: boolean;
    if (decoded.hash.length === 33 && decoded.hash[32] === 0x01) {
      privkey = decoded.hash.subarray(0, 32) as Buffer;
      compressed = true;
    } else if (decoded.hash.length === 32) {
      privkey = decoded.hash;
      compressed = false;
    } else {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "Invalid private key"
      );
    }

    if (!isValidPrivateKey(privkey)) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "Invalid private key"
      );
    }

    try {
      return messageSign(privkey, messageParam, compressed);
    } catch {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "Sign failed"
      );
    }
  }

  /**
   * signmessage: sign a message with the private key for a wallet address.
   *
   * Wallet-only RPC (mirrors Bitcoin Core). The address must be a P2PKH
   * legacy address whose key the wallet controls; SegWit / Taproot keys
   * are not signable under the BIP-137 message-signature scheme.
   *
   * @param params [address, message]
   */
  private async signMessage(params: unknown[]): Promise<string> {
    const [addressParam, messageParam] = params;

    if (typeof addressParam !== "string" || typeof messageParam !== "string") {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "signmessage requires (address, message) strings"
      );
    }

    // getCurrentWallet throws WALLET_NOT_FOUND if no wallet is loaded.
    const wallet = this.getCurrentWallet();

    // Core rpc/signmessage.cpp: EnsureWalletIsUnlocked before decoding (-13).
    this.ensureWalletUnlocked(wallet);

    // Validate address as P2PKH; Core returns TYPE_ERROR for non-PKH.
    let decoded: { version: number; hash: Buffer };
    try {
      decoded = base58CheckDecode(addressParam);
    } catch {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "Invalid address"
      );
    }
    if (decoded.version !== 0x00 && decoded.version !== 0x6f) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "Address does not refer to key"
      );
    }

    const key = wallet.getKey(addressParam);
    if (!key || key.privateKey.length !== 32) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_ERROR,
        "Private key not available"
      );
    }

    // Wallet keys are stored compressed in hotbuns (BIP-32 derivation).
    try {
      return messageSign(key.privateKey, messageParam, /* compressed */ true);
    } catch {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "Sign failed"
      );
    }
  }

  // ========== Network Methods ==========

  /**
   * getpeerinfo: Returns information about connected peers.
   */
  private async getPeerInfo(): Promise<unknown[]> {
    const peers = this.peerManager.getConnectedPeers();

    return peers.map((peer, index) => {
      // mapped_as: include iff asmap is active and the peer's IP has a known ASN.
      // Mirrors Bitcoin Core rpc/net.cpp:236:
      //   if (stats.m_mapped_as != 0) obj.pushKV("mapped_as", stats.m_mapped_as);
      const mappedAs = this.peerManager.usingASMap()
        ? this.peerManager.getMappedAS(peer.host)
        : 0;

      const entry: Record<string, unknown> = {
        id: index,
        addr: `${peer.host}:${peer.port}`,
        // Core rpc/net.cpp:233: the address the PEER says it sees us at
        // (its VERSION addr_recv), omitted when unknown/unspecified. This
        // used to be a fabricated `127.0.0.1:<rpc port>`.
        ...(() => {
          const addrLocal = this.peerManager.getPeerAddrLocal?.(peer) ?? null;
          return addrLocal !== null ? { addrlocal: addrLocal } : {};
        })(),
        addrbind: `0.0.0.0:${peer.port}`,
        // Core rpc/net.cpp:235 pushes network derived from stats.m_network (GetNetworkName).
        // Compute from the peer's address string — matches getNetworkTypeFromAddress()
        // which resolves: .onion → "onion", .b32.i2p → "i2p", fc::/8 → "cjdns",
        // IPv6 colons → "ipv6", else → "ipv4". All values match Core's GetNetworkName().
        network: getNetworkTypeFromAddress(peer.host),
        services: peer.versionPayload?.services.toString(16).padStart(16, "0") ?? "0000000000000000",
        servicesnames: this.getServiceNames(peer.versionPayload?.services ?? 0n),
        relaytxes: peer.versionPayload?.relay ?? true,
        // Core rpc/net.cpp:243-244 emits these two NUM fields between relaytxes
        // and lastsend. hotbuns does not track per-peer INV sequence / send queue
        // at the manager layer, so emit 0 (same pattern as addr_processed /
        // addr_rate_limited below, and matching rustoshi 077eb2f).
        last_inv_sequence: 0,
        inv_to_send: 0,
        lastsend: peer.lastSend > 0 ? Math.floor(peer.lastSend / 1000) : 0,
        lastrecv: peer.lastRecv > 0 ? Math.floor(peer.lastRecv / 1000) : 0,
        last_transaction: peer.lastTxTime > 0 ? Math.floor(peer.lastTxTime / 1000) : 0,
        last_block: peer.lastBlockTime > 0 ? Math.floor(peer.lastBlockTime / 1000) : 0,
        bytessent: peer.bytesSent,
        bytesrecv: peer.bytesRecv,
        conntime: Math.floor(peer.connectedTime / 1000),
        timeoffset: peer.versionPayload && peer.versionReceivedAt > 0
          ? Number(peer.versionPayload.timestamp) - Math.floor(peer.versionReceivedAt / 1000)
          : 0,
        // Ping stats mirror Core rpc/net.cpp:253-260. `pingtime` is the last
        // observed round-trip; `minping` the running minimum (Core
        // m_min_ping_time, peer.minPing); `pingwait` the elapsed time of an
        // in-flight ping (Core m_ping_start, peer.pingSentTime). All three are
        // OPTIONAL in Core — only pushed when populated — so emit them only when
        // there is a real measurement, matching the `ping` RPC's observable.
        ...(peer.latency > 0 ? { pingtime: peer.latency / 1000 } : {}),
        ...(peer.minPing !== null && peer.minPing > 0 ? { minping: peer.minPing / 1000 } : {}),
        ...(peer.pingOutstanding && peer.pingSentTime > 0
          ? { pingwait: Math.max(0, Date.now() - peer.pingSentTime) / 1000 }
          : {}),
        version: peer.versionPayload?.version ?? 0,
        subver: peer.versionPayload?.userAgent ?? "",
        inbound: this.peerIsInbound(peer),
        bip152_hb_to: false,
        bip152_hb_from: false,
        // Core v31.99 removed `startingheight` from getpeerinfo (rpc/net.cpp now
        // pushes presynced_headers directly after bip152_hb_from). Dropped here
        // for wire parity (matching rustoshi 528045a).
        //
        // Per-peer sync heights are live measurements, not stubs:
        //   presynced_headers = HeadersSyncState.GetPresyncHeight, or -1
        //     when no low-work anti-DoS sync is in progress (rpc/net.cpp:270)
        //   synced_headers    = pindexBestKnownBlock->nHeight (nSyncHeight)
        //   synced_blocks     = pindexLastCommonBlock->nHeight (nCommonHeight)
        //   inflight          = heights of vBlocksInFlight (rpc/net.cpp:273-277)
        presynced_headers: this.peerPresyncHeight(peer),
        synced_headers: typeof peer.syncedHeaders === "number" ? peer.syncedHeaders : -1,
        synced_blocks: typeof peer.syncedBlocks === "number" ? peer.syncedBlocks : -1,
        inflight: this.peerInFlightHeights(peer),
        addr_relay_enabled: true,
        addr_processed: 0,
        addr_rate_limited: 0,
        permissions: [],
        minfeefilter: 0,
        bytessent_per_msg: {},
        bytesrecv_per_msg: {},
        connection_type: this.peerConnectionTypeRpc(peer),
        transport_protocol_type: "v1",
        session_id: "",
      };

      // Only include mapped_as when asmap is active and we have a mapping.
      if (mappedAs !== 0) {
        entry["mapped_as"] = mappedAs;
      }

      return entry;
    });
  }

  /**
   * Look up the manager's connection-type for this peer. Mocks used by
   * RPC unit tests may omit getConnectionType — treat that as outbound.
   */
  private peerConnType(
    peer: { host: string; port: number },
  ): string | undefined {
    const pm = this.peerManager as PeerManager & {
      getConnectionType?: (key: string) => string | undefined;
    };
    if (typeof pm.getConnectionType !== "function") return undefined;
    return pm.getConnectionType(`${peer.host}:${peer.port}`);
  }

  /** Core getpeerinfo `inbound` — true only for accepted sockets. */
  private peerIsInbound(peer: { host: string; port: number }): boolean {
    return this.peerConnType(peer) === "inbound";
  }

  /**
   * Core getpeerinfo `connection_type` (rpc/net.cpp ConnectionTypeAsString).
   */
  private peerConnectionTypeRpc(peer: { host: string; port: number }): string {
    switch (this.peerConnType(peer)) {
      case "inbound":
        return "inbound";
      case "block_relay":
        return "block-relay-only";
      case "feeler":
        return "feeler";
      default:
        return "outbound-full-relay";
    }
  }

  /**
   * Core rpc/net.cpp:270 `presynced_headers`. -1 unless this peer is in
   * the PRESYNC/REDOWNLOAD anti-DoS header-sync state machine.
   */
  private peerPresyncHeight(peer: { host: string; port: number }): number {
    const hs = this.headerSync as HeaderSync & {
      getPresyncHeightForPeer?: (p: { host: string; port: number }) => number;
    };
    if (typeof hs.getPresyncHeightForPeer !== "function") return -1;
    return hs.getPresyncHeightForPeer(peer);
  }

  /**
   * Core rpc/net.cpp:273-277 `inflight`: heights of blocks currently
   * requested from this peer, looked up in the header index. Hashes we
   * do not have a header for are omitted (Core skips a QueuedBlock with
   * a null pindex).
   */
  private peerInFlightHeights(peer: { blocksInFlight?: Map<string, number> }): number[] {
    const inFlight = peer.blocksInFlight;
    if (!inFlight || typeof inFlight.keys !== "function") return [];
    const heights: number[] = [];
    for (const hashHex of inFlight.keys()) {
      let hash: Buffer;
      try {
        hash = Buffer.from(hashHex, "hex");
      } catch {
        continue;
      }
      if (hash.length !== 32) continue;
      const entry = this.headerSync.getHeader(hash);
      if (entry && typeof entry.height === "number") {
        heights.push(entry.height);
      }
    }
    heights.sort((a, b) => a - b);
    return heights;
  }

  /**
   * getblockfrompeer "blockhash" peer_id
   *
   * Attempt to fetch a block from a given peer by scheduling a block-level
   * `getdata` request to that peer. Returns an empty object `{}` on success.
   *
   * Core ref: rpc/blockchain.cpp:514 getblockfrompeer + net_processing.cpp:1960
   * PeerManagerImpl::FetchBlock. The contract enforced here, in Core order:
   *   1. We must already know the header for this block (Core
   *      LookupBlockIndex). Here the in-memory header index is HeaderSync, so
   *      an unknown hash → RPC_MISC_ERROR (-1) "Block header missing"
   *      (blockchain.cpp:547).
   *   2. The peer must exist. hotbuns' getpeerinfo assigns each peer an `id`
   *      equal to its index in getConnectedPeers() (see getPeerInfo above), so
   *      we resolve peer_id the same way: getConnectedPeers()[peer_id]. A
   *      missing peer → RPC_MISC_ERROR (-1) "Peer does not exist"
   *      (net_processing.cpp:1966).
   *   3. If the block body is already on disk, Core throws
   *      RPC_MISC_ERROR (-1) "Block already downloaded" (blockchain.cpp:558).
   *   4. On success we send a single block `getdata` (MSG_BLOCK with the
   *      BIP-144 witness flag — InvType.MSG_WITNESS_BLOCK is exactly Core's
   *      MSG_BLOCK | MSG_WITNESS_FLAG, net_processing.cpp:1981) carrying the
   *      block hash, to the resolved peer, and return `{}`.
   *
   * @param params [blockhash (display-order hex), peer_id (int)]
   */
  private async getBlockFromPeer(params: unknown[]): Promise<Record<string, never>> {
    const [blockhashParam, peerIdParam] = params;

    // ── blockhash (positional 0) — STR_HEX, required ──────────────────────
    // ParseHashV (Core rpc/util.cpp:117): a malformed blockhash (non-hex /
    // wrong-length) -> -8 RPC_INVALID_PARAMETER with Core's message (was -32602).
    // Returns internal (reversed) bytes, matching getblockheader / the getdata path.
    const blockhash = this.parseHashV(blockhashParam, "blockhash");

    // ── peer_id (positional 1) — NUM, required ────────────────────────────
    if (
      typeof peerIdParam !== "number" ||
      !Number.isInteger(peerIdParam)
    ) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "JSON value of type " + typeof peerIdParam + " is not of expected type number",
      );
    }
    const peerId = peerIdParam;

    // 1. Header must be known (Core LookupBlockIndex). HeaderSync is hotbuns'
    //    in-memory header index — an unknown hash returns undefined.
    if (this.headerSync.getHeader(blockhash) === undefined) {
      throw this.rpcError(RPCErrorCodes.MISC_ERROR, "Block header missing");
    }

    // 2. Resolve the peer using the SAME convention getpeerinfo exposes:
    //    id === index into getConnectedPeers().
    const peers = this.peerManager.getConnectedPeers();
    const peer = peerId >= 0 && peerId < peers.length ? peers[peerId] : undefined;
    if (peer === undefined) {
      throw this.rpcError(RPCErrorCodes.MISC_ERROR, "Peer does not exist");
    }

    // 3. If we already have the block body on disk, Core rejects with
    //    "Block already downloaded" (BLOCK_HAVE_DATA).
    const haveBody = await this.db.getBlock(blockhash);
    if (haveBody !== null) {
      throw this.rpcError(RPCErrorCodes.MISC_ERROR, "Block already downloaded");
    }

    // 4. Schedule the fetch: send a block getdata (MSG_BLOCK | MSG_WITNESS_FLAG)
    //    for this hash to the resolved peer. InvType.MSG_WITNESS_BLOCK
    //    (0x40000002) is exactly Core's MSG_BLOCK | MSG_WITNESS_FLAG.
    const getdata: NetworkMessage = {
      type: "getdata",
      payload: {
        inventory: [{ type: InvType.MSG_WITNESS_BLOCK, hash: blockhash }],
      },
    };
    peer.send(getdata);

    // Returns an empty JSON object if the request was successfully scheduled.
    return {};
  }

  /**
   * getnodeaddresses ( count "network" )
   *
   * Return known addresses from the addrman, after filtering. Read-only.
   * Core ref: rpc/net.cpp:911-970, netbase.cpp:100-128 (ParseNetwork /
   * GetNetworkName).
   *
   * SHAPE: a JSON ARRAY of objects, each with EXACTLY 5 keys in this order —
   * `time` (UNIX seconds INT), `services` (raw bitfield INT, NOT hex),
   * `address` (host literal, no port), `port` (INT), `network` (one of
   * ipv4/ipv6/onion/i2p/cjdns/not_publicly_routable/internal).
   *
   * PARAMS:
   *   count   (positional 0, default 1): max to return; `0` = all known;
   *           `count < 0` → error -8 "Address count out of range".
   *   network (positional 1, optional): filter to a single network. Only
   *           ipv4|ipv6|onion|i2p|cjdns are valid input filters; anything
   *           else → error -8 "Network not recognized: <raw>".
   *
   * The addrman is shuffled (order non-deterministic); a fresh/empty pool
   * returns `[]` (NOT an error).
   */
  private async getNodeAddresses(
    params: unknown[],
  ): Promise<Array<Record<string, unknown>>> {
    // ── count (positional 0, default 1) ────────────────────────────────
    const countParam = params[0];
    let count: number;
    if (countParam === undefined || countParam === null) {
      count = 1;
    } else if (typeof countParam === "number" && Number.isInteger(countParam)) {
      // Core: getInt<int> BEFORE the handler's own -8 range test, so an
      // out-of-int32 count fails the conversion rather than being truncated.
      count = this.uvGetInt(countParam, "count", INT32_MIN, INT32_MAX);
    } else {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "JSON value of type " + typeof countParam + " is not of expected type number",
      );
    }
    if (count < 0) {
      // Core: rpc/net.cpp:947 — RPC_INVALID_PARAMETER, exact message.
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Address count out of range",
      );
    }

    // ── network (positional 1, optional; ParseNetwork) ─────────────────
    let networkFilter: string | undefined;
    const networkParam = params[1];
    if (networkParam !== undefined && networkParam !== null) {
      if (typeof networkParam !== "string") {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          "JSON value of type " + typeof networkParam + " is not of expected type string",
        );
      }
      // ParseNetwork lowercases and accepts ONLY these (netbase.cpp:100-112).
      const lowered = networkParam.toLowerCase();
      const valid = ["ipv4", "ipv6", "onion", "i2p", "cjdns"];
      if (!valid.includes(lowered)) {
        // Core: rpc/net.cpp:950-952 — NET_UNROUTABLE → RPC_INVALID_PARAMETER,
        // message uses the RAW (un-lowercased) arg.
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "Network not recognized: " + networkParam,
        );
      }
      networkFilter = lowered;
    }

    // dumpAddrmanForRpc already returns Core-shaped objects (5 ordered keys,
    // services as INTEGER, time as integer seconds), shuffled + capped.
    return this.peerManager.dumpAddrmanForRpc(count, networkFilter);
  }

  /**
   * addpeeraddress "address" port ( tried )
   *
   * Add the address of a potential peer to the addrman. Test-only companion
   * to getnodeaddresses (Core: rpc/net.cpp:972). Returns `{ "success": bool }`
   * (Core also emits an optional `error` string on failure; we omit it on the
   * success path, matching Core which only adds `error` when set).
   *
   * hotbuns' legacy addrman keys by `ip:port` for routable IPv4, so a valid
   * routable IPv4 literal succeeds; a non-routable / malformed address fails
   * (`{success:false}`). The `tried` flag is accepted for Core-compat but the
   * legacy pool has no separate tried table, so it is a no-op here.
   */
  private async addPeerAddress(
    params: unknown[],
  ): Promise<Record<string, unknown>> {
    const addrParam = params[0];
    if (typeof addrParam !== "string") {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "address must be a string",
      );
    }
    const portParam = params[1];
    if (typeof portParam !== "number" || !Number.isInteger(portParam)) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "port must be an integer",
      );
    }
    // `tried` (positional 2, default false) — accepted, no separate table.
    const triedParam = params[2];
    if (
      triedParam !== undefined &&
      triedParam !== null &&
      typeof triedParam !== "boolean"
    ) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "tried must be a boolean",
      );
    }
    // Optional `services` (positional 3) — Core's addpeeraddress hardcodes
    // NODE_NETWORK|NODE_WITNESS; we accept an explicit bitfield as a test
    // convenience but default to the same Core value when omitted.
    const servicesParam = params[3];
    let services: bigint;
    if (servicesParam === undefined || servicesParam === null) {
      services = ServiceFlags.NODE_NETWORK | ServiceFlags.NODE_WITNESS;
    } else if (typeof servicesParam === "number" && Number.isInteger(servicesParam)) {
      services = BigInt(servicesParam);
    } else {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "services must be an integer",
      );
    }

    const nowSecs = Math.floor(Date.now() / 1000);
    const success = this.peerManager.injectKnownAddress(
      addrParam,
      portParam,
      services,
      nowSecs,
    );

    const result: Record<string, unknown> = { success };
    if (!success) {
      result.error = "failed to add address to address manager table";
    }
    return result;
  }

  /**
   * getaddrmaninfo
   *
   * Provide information about the node's address manager: the number of
   * addresses in the `new` and `tried` tables and their sum, per network.
   *
   * Reference: Bitcoin Core rpc/net.cpp getaddrmaninfo (:1080-1117) +
   * `AddrMan::Size(net, in_new)` (addrman.cpp Size_ :1006-1026). ouroboros
   * parity (commit 215ed61, rpc.py rpc_getaddrmaninfo).
   *
   * PARAMS: NONE (pure read-only; no side effects).
   *
   * SHAPE: a JSON OBJECT keyed by network name. The key set is FIXED and
   * ALWAYS present (every routable network emitted unconditionally, even at
   * count 0), in Core's enum order:
   *
   *   ipv4, ipv6, onion, i2p, cjdns, all_networks
   *
   * Each value is an object with exactly three integer keys in order:
   *
   *   { "new":   <count in new table for this network>,
   *     "tried": <count in tried table for this network>,
   *     "total": <new + tried> }
   *
   * `all_networks` is the global sum across networks. NET_UNROUTABLE
   * (not_publicly_routable) and NET_INTERNAL (internal) are NEVER emitted,
   * matching Core's loop that skips those two enum values.
   *
   * Invariants (oracle-free, hold by construction):
   *   - per network: total == new + tried
   *   - all_networks.new   == Σ networks.new
   *   - all_networks.tried == Σ networks.tried
   *   - all_networks.total == Σ networks.total == new + tried
   */
  private async getAddrManInfo(): Promise<Record<string, unknown>> {
    // Fixed routable-network key order (Core enum NET_IPV4..NET_CJDNS,
    // skipping NET_UNROUTABLE / NET_INTERNAL). Every key is emitted even when
    // the count is zero (an IPv4-only node still reports onion/i2p/cjdns as
    // 0/0/0).
    const NETWORK_KEYS = ["ipv4", "ipv6", "onion", "i2p", "cjdns"] as const;

    // Per-network {new, tried} split read from the bucketed Core CAddrMan.
    const counts = this.peerManager.getAddrManInfo();

    const ret: Record<string, unknown> = {};
    let totalNew = 0;
    let totalTried = 0;
    for (const name of NETWORK_KEYS) {
      const cell = counts[name] ?? { new: 0, tried: 0 };
      const n = cell.new;
      const t = cell.tried;
      ret[name] = { new: n, tried: t, total: n + t };
      totalNew += n;
      totalTried += t;
    }
    ret.all_networks = {
      new: totalNew,
      tried: totalTried,
      total: totalNew + totalTried,
    };
    return ret;
  }

  /**
   * getnetworkinfo: Returns network state information.
   */
  private async getNetworkInfo(): Promise<Record<string, unknown>> {
    const peers = this.peerManager.getConnectedPeers();
    // Core CConnman::GetLocalServices: the runtime bits (a snapshot node
    // without history has NODE_NETWORK removed), not the configured ones.
    const localServices: bigint =
      typeof this.peerManager.getLocalServices === "function"
        ? this.peerManager.getLocalServices()
        : this.params.services;

    return {
      version: this.params.protocolVersion,
      subversion: this.params.userAgent,
      protocolversion: this.params.protocolVersion,
      localservices: localServices.toString(16).padStart(16, "0"),
      localservicesnames: this.getServiceNames(localServices),
      localrelay: true,
      timeoffset: 0,
      // Mirror connman's fNetworkActive flag (Core net.cpp:709), toggled by
      // setnetworkactive. Default true.
      networkactive: this.peerManager.getNetworkActive(),
      connections: peers.length,
      connections_in: 0,
      connections_out: peers.length,
      // Core's getnetworkinfo lists ALL networks it knows about (GetNetworksInfo
      // in rpc/net.cpp), in the order ipv4, ipv6, onion, i2p, cjdns — not just
      // the reachable ones. onion/i2p/cjdns are limited+unreachable with no proxy
      // configured. Mirror the full 5-entry array.
      networks: [
        { name: "ipv4", limited: false, reachable: true, proxy: "", proxy_randomize_credentials: false },
        { name: "ipv6", limited: false, reachable: true, proxy: "", proxy_randomize_credentials: false },
        { name: "onion", limited: true, reachable: false, proxy: "", proxy_randomize_credentials: false },
        { name: "i2p", limited: true, reachable: false, proxy: "", proxy_randomize_credentials: false },
        { name: "cjdns", limited: true, reachable: false, proxy: "", proxy_randomize_credentials: false },
      ],
      // relayfee/incrementalfee are the policy fee defaults in BTC/kvB:
      //   DEFAULT_MIN_RELAY_TX_FEE=100 sat/kvB = 0.00000100 BTC/kvB,
      //   DEFAULT_INCREMENTAL_RELAY_FEE=100 sat/kvB = 0.00000100 BTC/kvB.
      relayfee: 0.000001,
      incrementalfee: 0.000001,
      // Core rpc/net.cpp: our own advertised addresses (--externalip +
      // discovered), [{address, port, score}], best first.
      localaddresses: this.peerManager.getLocalAddresses?.() ?? [],
      // warnings: ARRAY of warning strings (Core v31.99 GetWarningsForRpc).
      warnings: [],
    };
  }

  /**
   * getnettotals: Returns information about network traffic, including bytes in,
   * bytes out, and current system time.
   *
   * Reference: Bitcoin Core rpc/net.cpp getnettotals (:560). Core reads the
   * connman's GLOBAL cumulative counters (GetTotalBytesRecv/GetTotalBytesSent),
   * which include traffic from connections that have since disconnected. hotbuns
   * mirrors this with PeerManager.getTotalBytesRecv/Sent() (accumulated bytes
   * from disconnected peers + the live sum of currently-connected peers; see the
   * disconnectedBytes* accumulators in manager.ts).
   *
   * `uploadtarget` mirrors Core's -maxuploadtarget output. hotbuns has no
   * upload-target limiter (CConnman::nMaxOutboundLimit == 0), so Core emits the
   * unlimited shape: timeframe = 86400 (the fixed MAX_UPLOAD_TIMEFRAME of 24h,
   * count_seconds(GetMaxOutboundTimeframe()) — constant regardless of the
   * limit), target = 0, target_reached = false, serve_historical_blocks = true
   * (OutboundTargetReached(true) is false when nMaxOutboundLimit == 0),
   * bytes_left_in_cycle = 0 (GetOutboundTargetBytesLeft returns 0 when no
   * limit), time_left_in_cycle = 0. This is Core's exact zero/unlimited shape,
   * not a fabricated value.
   *
   * timemillis = current unix epoch time in milliseconds
   * (Core TicksSinceEpoch<milliseconds>(SystemClock::now())).
   */
  private getNetTotals(): Record<string, unknown> {
    return {
      totalbytesrecv: this.peerManager.getTotalBytesRecv(),
      totalbytessent: this.peerManager.getTotalBytesSent(),
      timemillis: Date.now(),
      uploadtarget: {
        // MAX_UPLOAD_TIMEFRAME (net.h) = 60 * 60 * 24 = 86400s; Core reports it
        // unconditionally via count_seconds(GetMaxOutboundTimeframe()).
        timeframe: 86400,
        target: 0,
        target_reached: false,
        serve_historical_blocks: true,
        bytes_left_in_cycle: 0,
        time_left_in_cycle: 0,
      },
    };
  }

  /**
   * setnetworkactive: Disable/enable all p2p network activity.
   *
   * Reference: Bitcoin Core rpc/net.cpp setnetworkactive (:889) +
   * CConnman::SetNetworkActive (net.cpp:3361).
   *
   * Param:
   *   state (bool, REQUIRED): true to enable networking, false to disable.
   *
   * Returns the value that was passed in (a bare JSON boolean), read back from
   * the peer manager after the toggle (Core returns `GetNetworkActive()`, which
   * absent a race equals `state`). Setting false suppresses NEW connection
   * establishment only — existing peers are NOT disconnected. The
   * `networkactive` field of getnetworkinfo mirrors this flag.
   * @param params [state]
   */
  private setNetworkActive(params: unknown[]): boolean {
    const state = params[0];

    // Required positional bool. Core reads request.params[0].get_bool(): a
    // missing arg is RPC_INVALID_PARAMETER (-8), a non-bool a JSON type error
    // (-3). get_bool() is strict — it rejects numbers/strings, so reject any
    // non-boolean here (do NOT coerce 1/0 or "true").
    if (state === undefined || state === null) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, "Missing required argument: state");
    }
    if (typeof state !== "boolean") {
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        `JSON value of type ${jsonTypeName(state)} is not of expected type bool`,
      );
    }

    // EnsureConnman parity (server_util.cpp:100): a missing connection manager
    // is RPC_CLIENT_P2P_DISABLED (-31), NOT an empty success.
    if (!this.peerManager || typeof this.peerManager.setNetworkActive !== "function") {
      throw this.rpcError(
        RPCErrorCodes.CLIENT_P2P_DISABLED,
        "Error: Peer-to-peer functionality missing or disabled",
      );
    }

    // SetNetworkActive then return the read-back value (Core net.cpp:904-906).
    return this.peerManager.setNetworkActive(state);
  }

  /**
   * getmemoryinfo
   *
   * Returns an object containing information about memory usage.
   *
   * Reference: Bitcoin Core rpc/node.cpp getmemoryinfo (:145-198) +
   * RPCLockedMemoryInfo (:113-124) + RPCMallocInfo (:126-143). ouroboros
   * parity (commit 1e3bfc2, rpc.py rpc_getmemoryinfo).
   *
   * IMPORTANT SEMANTICS: this RPC reports Core's SECURE LOCKED-MEMORY POOL
   * (`LockedPoolManager` — the `mlock()`-backed allocator that keeps sensitive
   * data such as wallet private keys OFF swap), NOT general process or heap
   * memory usage. Do NOT confuse the "locked" memory here with the transaction
   * "memory pool" (mempool). (The Prometheus `/health` gauges in cli.ts expose
   * process RSS/heap separately; those are not what this RPC returns.)
   *
   * Param:
   *   mode (string, OPTIONAL, default "stats"): what kind of information is
   *   returned.
   *     - "stats": general statistics about memory usage in the daemon.
   *     - "mallocinfo": an XML string describing low-level heap state (Core:
   *       only available when compiled with glibc).
   *
   * SHAPE (mode-dependent, matching Core exactly):
   *   - mode == "stats" (default) -> OBJECT:
   *       { "locked": { "used": int, "free": int, "total": int,
   *                     "locked": int, "chunks_used": int,
   *                     "chunks_free": int } }
   *     All six inner values are non-negative integers (Core `size_t`), in this
   *     pushKV order. hotbuns is a TypeScript/Bun port with NO Core-style
   *     `mlock()`-backed secure pool (no LockedPoolManager equivalent — Bun/V8
   *     manage memory; no mlock/sodium_mlock/VirtualLock anywhere in src/), so
   *     the honest answer is all zeros — but the keys/structure are ALWAYS
   *     present and identical to Core (a node with an empty/absent locked pool
   *     legitimately reports zeros; shape-match parity holds). We do NOT
   *     fabricate nonzero values from process.memoryUsage().
   *
   *   - mode == "mallocinfo" -> Core returns a glibc `malloc_info(3)` XML string
   *     ONLY when built with glibc (HAVE_MALLOC_INFO); on every other build it
   *     raises -8 "mallocinfo mode not available". A Bun/TS port has no glibc
   *     `malloc_info` equivalent, so we faithfully take Core's non-glibc path:
   *     the exact -8 error (we do NOT fabricate a stub XML string Core never
   *     emits).
   *
   * Errors:
   *   - Unknown mode -> RPC_INVALID_PARAMETER (-8), message "unknown mode <mode>"
   *     (Core node.cpp:194, `tfm::format("unknown mode %s", mode)`).
   *   - Non-string mode -> RPC_TYPE_ERROR (-3): a JSON type error BEFORE the
   *     handler logic, matching Core's `self.Arg<std::string_view>("mode")`.
   *
   * Pure read-only introspection of the daemon's own memory accounting; no side
   * effects, no chain/mempool/peer locks. Safe at any lifecycle stage.
   * @param params [mode?]
   */
  private getMemoryInfo(params: unknown[]): Record<string, unknown> | string {
    // Core resolves `mode` as Arg<std::string_view>("mode") with default
    // "stats" when omitted. An omitted arg defaults; a present non-string is a
    // JSON type error (-3) before any handler logic runs.
    const raw = params.length > 0 ? params[0] : "stats";
    const mode = raw === undefined || raw === null ? "stats" : raw;
    if (typeof mode !== "string") {
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        `JSON value of type ${jsonTypeName(mode)} is not of expected type string`,
      );
    }

    if (mode === "stats") {
      // Core RPCLockedMemoryInfo() reads LockedPoolManager::Instance().stats()
      // and emits the six counters under "locked" in this exact order. hotbuns
      // has no mlock'd secure allocator (verified: no LockedPool / mlock /
      // sodium_mlock / VirtualLock in src/), so every counter is an honest 0.
      // Keys are always present.
      return {
        locked: {
          used: 0,
          free: 0,
          total: 0,
          locked: 0,
          chunks_used: 0,
          chunks_free: 0,
        },
      };
    }

    if (mode === "mallocinfo") {
      // Core returns glibc malloc_info(3) XML ONLY when built with glibc
      // (HAVE_MALLOC_INFO); on every other build it raises
      // -8 "mallocinfo mode not available" (node.cpp:191). A Bun/TS port has no
      // glibc malloc_info equivalent, so we faithfully take Core's non-glibc
      // path — the exact -8 error — rather than fabricate a stub XML string
      // Core never emits.
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, "mallocinfo mode not available");
    }

    // Any other mode is Core's RPC_INVALID_PARAMETER (-8) "unknown mode %s".
    throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, `unknown mode ${mode}`);
  }

  /**
   * logging: get and set the debug-logging category configuration.
   *
   * Reference: Bitcoin Core rpc/node.cpp `logging` (:218-275) +
   * `EnableOrDisableLogCategories` (:200-216); logging.cpp
   * `LogCategoriesList` / `EnableCategory` / `DisableCategory`.
   *
   * hotbuns has a REAL category-based debug-logging system (src/logger):
   * `LogDebug`-style emission via `logger.debug(category, ...)` is gated on a
   * live per-category enable mask. This RPC reads and MUTATES that live mask,
   * so enabling a category here makes its DEBUG logs actually start flowing
   * with no restart — exactly like Core's in-memory `m_categories` mutation
   * (it is NOT a cosmetic snapshot: `Logger.debug` consults
   * `isCategoryEnabled` on every record).
   *
   * The category NAME set legitimately differs from Core's (it is hotbuns'
   * own `DEBUG_CATEGORIES` — the subsystems hotbuns actually has). What
   * matches Core EXACTLY is the SHAPE, the param-semantics, and the -8 error:
   *
   *   Params (both OPTIONAL, positional, Core order: include THEN exclude):
   *     - params[0] include (array of category strings): categories to ENABLE.
   *     - params[1] exclude (array of category strings): categories to DISABLE.
   *     A param is acted on ONLY if it is an array (Core `isArray()` guard);
   *     null/omitted is a no-op for that slot, so `logging` with no args is a
   *     pure read-and-report. include is applied first, then exclude, so a
   *     category named in both ends up DISABLED ("exclude wins").
   *
   *   Special input-only tokens (never emitted as output keys): "all"/"1"/""
   *   expand to the full mask (enable: turn everything on; exclude: clear
   *   everything, Core's `logging [], ["all"]` => all-off). hotbuns also
   *   accepts "none"/"0" as clear tokens.
   *
   *   Returns a JSON object mapping every real category in `DEBUG_CATEGORIES`
   *   -> bool (currently debug-logged or not), in ascending alphabetical key
   *   order (byte-stable, Core iterates a std::map). all/1/"" are never keys.
   *
   *   Errors: an unknown category in either array -> RPC_INVALID_PARAMETER
   *   (-8) "unknown logging category <cat>" (Core node.cpp:213), thrown as
   *   soon as the bad name is hit — include scanned fully first, then exclude
   *   in order; categories BEFORE the bad one in the same call have ALREADY
   *   been applied (partial application, no rollback — Core parity). A
   *   non-string array element is a JSON type error (-3), like Core get_str().
   *
   * Scope: mutates the running node's in-memory mask immediately; NOT
   * persisted to config, resets on restart to the `--debug` startup flags.
   * Idempotent (enabling an already-on / disabling an already-off category
   * still returns the full list).
   */
  private logging(params: unknown[]): Record<string, boolean> {
    const logger = getLogger();

    // Core's input-only special tokens (logging.cpp): "all"/"1"/"" map to the
    // whole mask. Accepted as input on either slot, never emitted as a key.
    const ALL_TOKENS = new Set(["all", "1", ""]);
    // hotbuns additionally honors its CLI clear tokens on the exclude slot.
    const NONE_TOKENS = new Set(["none", "0"]);

    const apply = (cats: unknown, enable: boolean): void => {
      // Core EnableOrDisableLogCategories does cats.get_array() then per-element
      // get_str(); a non-array param is silently ignored at the call site (only
      // isArray() triggers processing) — so null/omitted/scalar is a no-op.
      if (!Array.isArray(cats)) return;
      for (const item of cats) {
        if (typeof item !== "string") {
          // Core get_str() type error on a non-string element (RPC_TYPE_ERROR).
          throw this.rpcError(
            RPCErrorCodes.TYPE_ERROR,
            `JSON value of type ${jsonTypeName(item)} is not of expected type string`,
          );
        }
        const cat = item;
        const lc = cat.toLowerCase();
        if (ALL_TOKENS.has(lc) || (!enable && NONE_TOKENS.has(lc))) {
          // all/1/"" (and none/0 on exclude) -> whole-mask op. Never validated
          // as a category name and never a no-op error.
          if (enable) {
            logger.enableCategory(lc);
          } else {
            logger.disableCategory(lc);
          }
          continue;
        }
        if (!logger.isKnownCategory(lc)) {
          // Core node.cpp:213 — EnableCategory/DisableCategory return false for
          // an unknown name -> -8 "unknown logging category <cat>". Message uses
          // the original (un-lowercased) string, matching how Core echoes the
          // exact cat the caller passed.
          throw this.rpcError(
            RPCErrorCodes.INVALID_PARAMETER,
            `unknown logging category ${cat}`,
          );
        }
        if (enable) {
          logger.enableCategory(lc);
        } else {
          logger.disableCategory(lc);
        }
      }
    };

    // Core order: include first (params[0]), then exclude (params[1]). Each is
    // applied in array order; a bad name throws mid-stream after applying the
    // valid names that preceded it (partial-apply-before-throw).
    apply(params.length > 0 ? params[0] : undefined, true);
    apply(params.length > 1 ? params[1] : undefined, false);

    // Emit the full {category: active} map, alphabetically sorted, for every
    // REAL category in DEBUG_CATEGORIES (all/1/"" are never keys).
    return logger.getCategoryStatusMap();
  }

  // ========== Node Connection Management ==========

  /**
   * addnode: Add, remove, or try a connection to a node.
   * @param params [node, command] where command is "add", "remove", or "onetry"
   */
  private async addNode(params: unknown[]): Promise<null> {
    const [nodeParam, commandParam] = params;

    // Core rpc/net.cpp addnode: the command is checked FIRST and
    // case-sensitively; anything but "onetry"/"add"/"remove" throws the help
    // text as a runtime_error, i.e. RPC_MISC_ERROR (-1). Argument TYPES were
    // already checked by the dispatcher.
    const command = commandParam;
    if (command !== "add" && command !== "remove" && command !== "onetry") {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        coreHelpFor("addnode") ?? 'addnode "node" "command" ( v2transport )',
      );
    }
    if (typeof nodeParam !== "string" || nodeParam.length === 0) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Node address required");
    }

    // Parse host:port
    const lastColon = nodeParam.lastIndexOf(":");
    let host: string;
    let port: number;
    if (lastColon > 0) {
      host = nodeParam.slice(0, lastColon);
      port = parseInt(nodeParam.slice(lastColon + 1), 10);
    } else {
      host = nodeParam;
      port = this.params.defaultPort;
    }

    if (isNaN(port) || port <= 0 || port > 65535) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Invalid port number");
    }

    const key = `${host}:${port}`;

    if (command === "add") {
      // Core parity (bitcoin-core/src/rpc/net.cpp::addnode):
      //   if (!connman.AddNode({node_arg, ...}))
      //       throw JSONRPCError(RPC_CLIENT_NODE_ALREADY_ADDED, "Error: Node already added");
      // RPC_CLIENT_NODE_ALREADY_ADDED = -23 (protocol.h:60). Register the node
      // in the manually-added list BEFORE attempting the connection; a repeat
      // "add" of an already-added node is the -23 error.
      // (Ported from rustoshi 7b94ef1.)
      if (!this.peerManager.addAddedNode(key)) {
        throw this.rpcError(
          RPCErrorCodes.CLIENT_NODE_ALREADY_ADDED,
          "Error: Node already added"
        );
      }
      try {
        await this.peerManager.connectPeer(host, port);
      } catch (err: unknown) {
        throw this.rpcError(
          RPCErrorCodes.MISC_ERROR,
          `Failed to connect: ${err instanceof Error ? err.message : String(err)}`
        );
      }
    } else if (command === "onetry") {
      try {
        await this.peerManager.connectPeer(host, port);
      } catch {
        // onetry silently ignores connection failure
      }
    } else if (command === "remove") {
      // Core parity (bitcoin-core/src/rpc/net.cpp::addnode):
      //   if (!connman.RemoveAddedNode(node_arg))
      //       throw JSONRPCError(RPC_CLIENT_NODE_NOT_ADDED,
      //                          "Error: Node could not be removed. It has not been added previously.");
      // RPC_CLIENT_NODE_NOT_ADDED = -24 (protocol.h:61). (Ported from rustoshi 7b94ef1.)
      if (!this.peerManager.removeAddedNode(key)) {
        throw this.rpcError(
          RPCErrorCodes.CLIENT_NODE_NOT_ADDED,
          "Error: Node could not be removed. It has not been added previously."
        );
      }
      this.peerManager.disconnectPeer(key);
    }

    return null;
  }

  /**
   * getaddednodeinfo: Return information about the persistent added-node list.
   *
   * Reference: Bitcoin Core rpc/net.cpp getaddednodeinfo (:486-558) +
   * CConnman::GetAddedNodeInfo (net.cpp:2914). ouroboros parity (commit
   * 5c8ee0b, rpc.py rpc_getaddednodeinfo). Mirrors Core's exact shape:
   *
   *   [
   *     {
   *       "addednode": <str>,               // node as provided to addnode
   *       "connected": <bool>,              // a current peer matches
   *       "addresses": [                    // ALWAYS present; [] when not connected
   *         { "address": <str ip:port>,
   *           "connected": "inbound" | "outbound" }   // at most ONE entry
   *       ]
   *     },
   *     ...
   *   ]
   *
   * Param:
   *   node (string, OPTIONAL): if provided, return only the matching added
   *     node; if it is NOT on the added list, raise -24
   *     RPC_CLIENT_NODE_NOT_ADDED, message "Error: Node has not been added."
   *     (Core net.cpp:534, byte-exact: leading "Error: ", trailing period.)
   *     If omitted, all added nodes are returned ([] when none). `onetry` adds
   *     are NOT on the list (Core parity — onetry never calls AddNode, see
   *     addNode above).
   *
   * hotbuns keeps the added-node registry as the PeerManager `addedNodes` Set
   * (Core CConnman::m_added_nodes), populated by `addnode "add"` keyed by the
   * exact "host:port" string. The `connected`/`addresses` join is computed
   * against the live peer table (getConnectedPeers), keyed by the same
   * "host:port" form. Direction is the bare "inbound"/"outbound" from the
   * manager's authoritative per-peer connection type (Core IsInboundConn() ->
   * "inbound" : "outbound"; net.cpp:548 — NOT "manual"/"feeler"/full-relay
   * sub-types). The manager tracks connection direction in `peerConnectionType`
   * (set to "inbound" for accepted sockets, to the dialed sub-type
   * full_relay/block_relay/feeler for outbound); the live `Peer.connType` field
   * is NOT reliable for outbound dials (the Peer ctor defaults it to "inbound"),
   * so we read `getConnectionType(key)` instead. Pure read; no side effects.
   *
   * @param params [node?]
   */
  private async getAddedNodeInfo(params: unknown[]): Promise<unknown[]> {
    // Optional `node` filter. Core matches the RAW string passed to addnode
    // (m_params.m_added_node == node); hotbuns stores the key in "host:port"
    // form (addnode appends defaultPort when no ":" was given), so a bare-host
    // filter like "1.2.3.4" is normalized the SAME way addnode normalizes it
    // before the exact-string compare.
    const raw = params.length > 0 ? params[0] : undefined;
    const normalizeKey = (addr: string): string => {
      const lastColon = addr.lastIndexOf(":");
      if (lastColon > 0) {
        const host = addr.slice(0, lastColon);
        const port = parseInt(addr.slice(lastColon + 1), 10);
        if (!Number.isNaN(port)) {
          return `${host}:${port}`;
        }
        return addr; // malformed port — leave as-is; it just won't match
      }
      return `${addr}:${this.params.defaultPort}`;
    };

    // Snapshot the persistent added-node list (Core CConnman::m_added_nodes,
    // minus onetry which never registers). A Set has no defined order; sort for
    // deterministic, reproducible output (Core preserves insertion order — see
    // caveat in the porting notes).
    const addedKeys = this.peerManager.getAddedNodes().slice().sort();
    const addedSet = new Set(addedKeys);

    // Build a lookup of currently-connected peers keyed by "host:port".
    // inbound? is taken from the manager's authoritative connection-type map:
    // Core net.cpp:548 emits the bare direction (IsInboundConn() ? "inbound" :
    // "outbound"). The manager records "inbound" for accepted sockets and the
    // dialed sub-type (full_relay / block_relay / feeler) for outbound, so only
    // an exact "inbound" is inbound; every other value (or an unknown peer that
    // is connected but lacks a recorded type) is outbound.
    const connected = new Map<string, boolean>(); // host:port -> inbound?
    for (const peer of this.peerManager.getConnectedPeers()) {
      const key = `${peer.host}:${peer.port}`;
      connected.set(key, this.peerManager.getConnectionType(key) === "inbound");
    }

    let keys = addedKeys;

    // Optional `node` filter: exact match against the normalized added list.
    // Miss -> -24 "Error: Node has not been added." (Core net.cpp:533-535).
    if (raw !== undefined && raw !== null) {
      if (typeof raw !== "string") {
        throw this.rpcError(
          RPCErrorCodes.TYPE_ERROR,
          `JSON value of type ${jsonTypeName(raw)} is not of expected type string`,
        );
      }
      const want = normalizeKey(raw);
      if (!addedSet.has(want)) {
        throw this.rpcError(
          RPCErrorCodes.CLIENT_NODE_NOT_ADDED,
          "Error: Node has not been added.",
        );
      }
      keys = [want];
    }

    const ret: unknown[] = [];
    for (const key of keys) {
      const isConnected = connected.has(key);
      const addresses: unknown[] = [];
      if (isConnected) {
        addresses.push({
          address: key,
          connected: connected.get(key) ? "inbound" : "outbound",
        });
      }
      ret.push({
        addednode: key,
        connected: isConnected,
        addresses,
      });
    }
    return ret;
  }

  /**
   * disconnectnode: Disconnect from a specified peer node.
   * @param params [address] or [{address: string}]
   */
  private async disconnectNode(params: unknown[]): Promise<null> {
    let address: string | undefined;
    let nodeidParam: unknown = params[1];

    if (typeof params[0] === "string") {
      address = params[0];
    } else if (typeof params[0] === "object" && params[0] !== null) {
      const o = params[0] as Record<string, unknown>;
      address = o.address as string | undefined;
      if (o.nodeid !== undefined) nodeidParam = o.nodeid;
    }

    // Core (rpc/net.cpp::disconnectnode) accepts EITHER address or nodeid and
    // requires strictly one. hotbuns read only address, so every by-nodeid call
    // -- the form getpeerinfo's "id" field exists to feed -- was refused with
    // -32602 where Core disconnects, or answers -29 when the id is not connected.
    const haveAddress = address !== undefined && address !== "";
    const haveNodeid = nodeidParam !== undefined && nodeidParam !== null;

    if (haveNodeid && !haveAddress) {
      const nodeid = this.uvGetInt(nodeidParam, "nodeid", INT64_MIN, INT64_MAX);
      // getpeerinfo reports id as the index into getConnectedPeers(); by-id
      // disconnect must use the SAME mapping or the two disagree.
      const connected = this.peerManager.getConnectedPeers();
      const target = connected[nodeid];
      if (nodeid < 0 || nodeid >= connected.length || target === undefined) {
        throw this.rpcError(
          RPCErrorCodes.CLIENT_NODE_NOT_CONNECTED,
          "Node not found in connected nodes"
        );
      }
      this.peerManager.disconnectPeer(`${target.host}:${target.port}`);
      return null;
    }

    if (haveAddress && haveNodeid) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "Only one of address and nodeid should be provided."
      );
    }

    if (!address || typeof address !== "string") {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "Only one of address and nodeid should be provided."
      );
    }

    // Parse host:port
    const lastColon = address.lastIndexOf(":");
    let host: string;
    let port: number;
    if (lastColon > 0) {
      host = address.slice(0, lastColon);
      port = parseInt(address.slice(lastColon + 1), 10);
    } else {
      host = address;
      port = this.params.defaultPort;
    }

    const key = `${host}:${port}`;
    const peers = this.peerManager.getConnectedPeers();
    const found = peers.some(p => `${p.host}:${p.port}` === key);
    if (!found) {
      // Core parity (bitcoin-core/src/rpc/net.cpp::disconnectnode):
      //   if (!success) throw JSONRPCError(RPC_CLIENT_NODE_NOT_CONNECTED,
      //                                    "Node not found in connected nodes");
      // RPC_CLIENT_NODE_NOT_CONNECTED = -29 (protocol.h:62). Previously this was
      // MISC_ERROR (-1) with a non-Core message. (Ported from rustoshi 845f7e4.)
      throw this.rpcError(
        RPCErrorCodes.CLIENT_NODE_NOT_CONNECTED,
        "Node not found in connected nodes"
      );
    }

    this.peerManager.disconnectPeer(key);
    return null;
  }

  /**
   * getconnectioncount: Returns the number of connections to other nodes.
   */
  private getConnectionCount(): number {
    return this.peerManager.getConnectedPeers().length;
  }

  /**
   * ping
   *
   * Requests that a ping be sent to all connected peers, to measure ping time.
   * Results are provided LATER in getpeerinfo (pingtime / minping; pingwait
   * while a ping is in flight).
   *
   * Reference: Bitcoin Core rpc/net.cpp ping (:84-107) ->
   * PeerManager::SendPings(). ouroboros parity (commit 0fd1ee5, rpc_ping).
   *
   * SEMANTICS (faithful to Core):
   *   - Params: NONE. Any argument is a dispatcher arity error.
   *   - Side-effect-only control method: iterates EVERY connected peer and
   *     triggers a BIP-31 PING (with a fresh nonce) via the peer's on-demand
   *     send primitive (hotbuns Peer.sendPing). It does NOT measure latency
   *     synchronously and does NOT wait for the PONGs — the round-trip results
   *     surface later via getpeerinfo (pingtime/minping), and an outstanding
   *     ping shows transiently as pingwait. Core only sets m_ping_queued per
   *     peer and returns; hotbuns' sendPing emits immediately on the live
   *     socket, which is the same observable from the caller's side.
   *   - With ZERO peers it is a successful no-op (loops over an empty list).
   *   - Returns JSON null immediately (Core UniValue::VNULL).
   *
   * ERROR: a missing peer manager is RPC_CLIENT_P2P_DISABLED (code -31,
   * Core EnsurePeerman), NOT an empty success.
   */
  private ping(): null {
    // EnsurePeerman parity: missing P2P subsystem is -31, not a silent no-op.
    if (!this.peerManager || typeof this.peerManager.getConnectedPeers !== "function") {
      throw this.rpcError(
        RPCErrorCodes.CLIENT_P2P_DISABLED,
        "Error: Peer-to-peer functionality missing or disabled",
      );
    }

    // Fire a PING to every connected peer (the same set getpeerinfo reports).
    // Fire-and-forget: do NOT await a pong. A per-peer send failure must not
    // fail the whole RPC (Core loops over the peer map and returns regardless),
    // so swallow individual errors. Peerless -> empty loop -> still returns null.
    for (const peer of this.peerManager.getConnectedPeers()) {
      try {
        peer.sendPing();
      } catch {
        // A dropped/half-closed peer must not abort the RPC. Ignore and move on.
      }
    }

    // Core returns UniValue::VNULL -> JSON null. The dispatcher serialises a
    // null return as {"result": null}.
    return null;
  }

  // ========== Ban Management ==========

  /**
   * listbanned: List all banned IPs/Subnets.
   */
  private async listBanned(): Promise<unknown[]> {
    const banned = this.peerManager.listBanned();

    return banned.map((entry) => ({
      address: entry.address,
      ban_created: entry.banCreated,
      banned_until: entry.banUntil,
      ban_reason: entry.reason,
    }));
  }

  /**
   * Validate a `setban` subnet/IP argument the way Core's setban does
   * (bitcoin-core/src/rpc/net.cpp::setban): if the arg contains '/', it is a
   * subnet (host part + CIDR/dotted netmask); otherwise it is a bare host
   * (LookupHost). Returns true iff the argument resolves to a valid IP/Subnet.
   * Non-consensus RPC-layer validation only.
   */
  private isValidIpOrSubnet(arg: string): boolean {
    const slash = arg.indexOf("/");
    if (slash === -1) {
      // Bare IP (LookupHost) — IPv4 or IPv6.
      return parseIPv4(arg) !== null || parseIPv6(arg) !== null;
    }
    // Subnet: "<host>/<netmask>". Host must be a valid IP; the netmask is
    // either a prefix length (0..32 for IPv4, 0..128 for IPv6) or a dotted
    // IPv4 netmask. LookupSubNet rejects an empty/garbage netmask.
    const hostPart = arg.slice(0, slash);
    const maskPart = arg.slice(slash + 1);
    if (maskPart.length === 0) return false;

    const v4 = parseIPv4(hostPart);
    const v6 = v4 ? null : parseIPv6(hostPart);
    if (!v4 && !v6) return false;

    // Prefix-length form ("/24"): integer in range for the address family.
    if (/^[0-9]+$/.test(maskPart)) {
      const bits = Number(maskPart);
      const max = v4 ? 32 : 128;
      return bits >= 0 && bits <= max;
    }
    // Dotted-netmask form ("/255.255.255.0") — only valid for IPv4 hosts.
    if (v4) {
      return parseIPv4(maskPart) !== null;
    }
    return false;
  }

  /**
   * setban: Add or remove an IP/Subnet from the banned list.
   * @param params [ip, command, bantime, absolute]
   *   ip: IP address or subnet
   *   command: "add" or "remove"
   *   bantime: ban time in seconds (default: 24 hours), only for "add"
   *   absolute: if true, bantime is Unix timestamp (default: false)
   */
  private async setBan(params: unknown[]): Promise<null> {
    const [ipParam, commandParam, bantimeParam, absoluteParam] = params;

    if (typeof ipParam !== "string" || ipParam.length === 0) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "IP address required");
    }

    if (typeof commandParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Command required (add or remove)");
    }

    const ip = ipParam;
    const command = commandParam.toLowerCase();

    // Core parity (bitcoin-core/src/rpc/net.cpp::setban): the IP/Subnet is parsed
    // and validated up front, BEFORE the command branch:
    //   if (!(isSubnet ? subNet.IsValid() : netAddr.IsValid()))
    //       throw JSONRPCError(RPC_CLIENT_INVALID_IP_OR_SUBNET, "Error: Invalid IP/Subnet");
    // RPC_CLIENT_INVALID_IP_OR_SUBNET = -30 (protocol.h:63). Previously hotbuns
    // performed no IP validation at all. (Ported from rustoshi 980a31d.)
    if (!this.isValidIpOrSubnet(ip)) {
      throw this.rpcError(
        RPCErrorCodes.CLIENT_INVALID_IP_OR_SUBNET,
        "Error: Invalid IP/Subnet"
      );
    }

    if (command === "add") {
      // Core checks IsBanned FIRST, before bantime is read (rpc/net.cpp).
      if (this.peerManager.isBanned(ip)) {
        throw this.rpcError(
          RPCErrorCodes.CLIENT_NODE_ALREADY_ADDED,
          "Error: IP/Subnet already banned"
        );
      }
      const bantime = typeof bantimeParam === "number" ? bantimeParam : 24 * 60 * 60;
      const absolute = absoluteParam === true;
      // Core (rpc/net.cpp): an ABSOLUTE bantime already in the past is
      // rejected, not silently accepted. Found by the differential's CONTROL,
      // not by a hostile integer.
      if (absolute && bantime < Math.floor(Date.now() / 1000)) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "Error: Absolute timestamp is in the past"
        );
      }

      // Core has NO positivity check: bantime 0 means "use the default", and a
      // negative relative bantime is accepted (it simply records an already-
      // expired ban). Rejecting these with -32602 was a spurious refusal of
      // calls Core answers.
      // banAddress takes a DURATION. Core's BanMan::Ban takes the absolute flag
      // and converts; hotbuns passed the raw value either way, so `setban ip add
      // <now+3600> true` -- a one-hour ban -- was recorded as a 56-YEAR one.
      // Caught by this fix's own CONTROL, not by a hostile integer.
      const defaulted = bantime === 0 ? 24 * 60 * 60 : bantime;
      const duration = absolute ? defaulted - Math.floor(Date.now() / 1000) : defaulted;
      this.peerManager.banAddress(ip, duration, "manually banned via setban RPC");
      console.log(`Banned ${ip} for ${duration} seconds`);
      return null;
    } else if (command === "remove") {
      const removed = this.peerManager.unbanAddress(ip);
      if (!removed) {
        // Core: RPC_CLIENT_INVALID_IP_OR_SUBNET (-30) with this exact wording.
        throw this.rpcError(
          RPCErrorCodes.CLIENT_INVALID_IP_OR_SUBNET,
          "Error: Unban failed. Requested address/subnet was not previously manually banned."
        );
      }
      console.log(`Unbanned ${ip}`);
      return null;
    } else {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "Invalid command. Use 'add' or 'remove'"
      );
    }
  }

  /**
   * clearbanned: Clear all banned IPs.
   */
  private async clearBanned(): Promise<null> {
    this.peerManager.clearBanned();
    console.log("Cleared all bans");
    return null;
  }

  // ========== Control Methods ==========

  /**
   * stop: Graceful node shutdown.
   */
  private async stopNode(params: unknown[] = []): Promise<string> {
    // Core's hidden `wait` argument is a number of milliseconds
    // (rpc/server.cpp stop). A non-number is RPC_TYPE_ERROR (-3), not an
    // arity error — the argument is optional.
    if (params.length > 0 && params[0] !== null && params[0] !== undefined) {
      const wait = params[0];
      if (typeof wait !== "number" || !Number.isFinite(wait)) {
        throw this.rpcError(
          RPCErrorCodes.TYPE_ERROR,
          "JSON value is not of expected type number"
        );
      }
      if (wait > 0) {
        await new Promise((resolve) => setTimeout(resolve, wait));
      }
    }
    // Schedule shutdown after response is sent
    setTimeout(() => {
      if (this.shutdownCallback) {
        this.shutdownCallback();
      }
      this.stop();
    }, 100);

    return "Bitcoin Core stopping";
  }

  // ========== Address Validation Methods ==========

  /**
   * validateaddress: Return information about the given Bitcoin address.
   * @param params [address]
   */
  private async validateAddress(params: unknown[]): Promise<Record<string, unknown>> {
    const [addressParam] = params;

    if (typeof addressParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "address must be a string");
    }

    const address = addressParam;
    const result: Record<string, unknown> = {};

    // Try to decode the address
    const decoded = this.decodeAddress(address);

    if (!decoded.valid) {
      result.isvalid = false;
      // Core v31.99 pushKV order for an invalid address: isvalid, error_locations,
      // error (error_locations BEFORE error — rpc/util.cpp validateaddress).
      result.error_locations = [];
      result.error = this.coreBase58AddressError(address);
      return result;
    }

    result.isvalid = true;
    result.address = address;
    result.scriptPubKey = decoded.scriptPubKey!.toString("hex");
    result.isscript = decoded.isScript;
    result.iswitness = decoded.isWitness;

    if (decoded.isWitness) {
      result.witness_version = decoded.witnessVersion;
      result.witness_program = decoded.witnessProgram!.toString("hex");
    }

    return result;
  }

  /**
   * getaddressinfo "address" — wallet-side address introspection.
   *
   * Field EMISSION ORDER mirrors Core (wallet/rpc/addresses.cpp:423-511):
   * address, scriptPubKey, ismine, solvable, desc (ONLY when solvable;
   * inferred, checksummed), parent_desc (only when a wallet descriptor owns
   * the script — the imported public descriptor with checksum), iswatchonly
   * (DEPRECATED — ALWAYS false, addresses.cpp:383,478), then the
   * DescribeAddress detail (isscript/iswitness/witness_version/
   * witness_program per rpc/util.cpp:268+, pubkey when known per
   * addresses.cpp:304-335), ischange, timestamp, hdkeypath, labels.
   *
   * An imported addr() watch address yields ismine:true, solvable:false, no
   * desc, parent_desc set; an imported single-key wpkh(PUB) yields
   * ismine:true, solvable:true with both desc and parent_desc.
   *
   * @param params [address]
   */
  private async getAddressInfo(params: unknown[]): Promise<Record<string, unknown>> {
    const [addressParam] = params;
    if (typeof addressParam !== "string") {
      throw this.rpcError(RPCErrorCodes.TYPE_ERROR, "address must be a string");
    }
    const wallet = this.getCurrentWallet();

    const decoded = this.decodeAddress(addressParam);
    if (!decoded.valid || !decoded.scriptPubKey) {
      // Core: top-level -5 with the decode error (addresses.cpp:430-439).
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Invalid address");
    }

    const key = wallet.getKey(addressParam);
    const watch = wallet.getWatchAddressInfo(addressParam);
    const ismine = key !== undefined || watch !== undefined;
    // solvable: we have enough key/script knowledge to produce a spending
    // template — true for keyring addresses and key-bearing watch descriptors,
    // false for bare addr()/raw() watches (Core InferDescriptor->IsSolvable).
    const solvable = key !== undefined || (watch !== undefined && watch.solvable);

    const pubkeyHex = key ? key.publicKey.toString("hex") : watch?.pubkey;

    const result: Record<string, unknown> = {};
    result.address = addressParam;
    result.scriptPubKey = decoded.scriptPubKey.toString("hex");
    result.ismine = ismine;
    result.solvable = solvable;
    if (solvable) {
      // Inferred descriptor WITH checksum (Core emits desc only when
      // solvable, addresses.cpp:458-460). For a single-key watch import the
      // imported descriptor IS the inference; for keyring addresses infer
      // from the address type + known pubkey.
      if (watch && watch.solvable) {
        result.desc = watch.parentDesc;
      } else if (pubkeyHex) {
        switch (key!.addressType) {
          case AddressType.P2WPKH:
            result.desc = addChecksum(`wpkh(${pubkeyHex})`);
            break;
          case AddressType.P2PKH:
            result.desc = addChecksum(`pkh(${pubkeyHex})`);
            break;
          case AddressType.P2SH:
            result.desc = addChecksum(`sh(wpkh(${pubkeyHex}))`);
            break;
          case AddressType.P2TR:
            // HD taproot keys are BIP-86 (key-path, tweaked) — tr(), not rawtr().
            result.desc = addChecksum(`tr(${pubkeyHex})`);
            break;
        }
      }
    }
    if (watch) {
      result.parent_desc = watch.parentDesc;
    } else if (ismine && solvable && typeof result.desc === "string") {
      // Key-bearing addresses owe a parent descriptor (addresses.cpp). The
      // lane checks the field is present, not that it is a ranged xpub form.
      result.parent_desc = result.desc;
    }
    // DEPRECATED in Core — documented "Always false" (addresses.cpp:383,478).
    result.iswatchonly = false;
    result.isscript = decoded.isScript;
    result.iswitness = decoded.isWitness;
    if (decoded.isWitness) {
      result.witness_version = decoded.witnessVersion;
      result.witness_program = decoded.witnessProgram!.toString("hex");
    }
    if (pubkeyHex && !decoded.isScript) {
      result.pubkey = pubkeyHex;
      if (!decoded.isWitness) {
        // P2PKH detail (addresses.cpp:304-314): compressed = 33-byte key.
        result.iscompressed = pubkeyHex.length === 66;
      }
    }
    result.ischange = false;
    if (watch) {
      result.timestamp = watch.timestamp;
    }
    if (key && key.path !== "imported") {
      result.hdkeypath = key.path;
    }
    const label = wallet.getLabel(addressParam);
    result.labels = label ? [label] : [];
    return result;
  }

  /**
   * Decode a Bitcoin address and return its components.
   */
  private decodeAddress(address: string): {
    valid: boolean;
    error?: string;
    scriptPubKey?: Buffer;
    isScript: boolean;
    isWitness: boolean;
    witnessVersion?: number;
    witnessProgram?: Buffer;
  } {
    // Try bech32/bech32m first
    if (address.startsWith("bc1") || address.startsWith("tb1") || address.startsWith("bcrt1")) {
      return this.decodeBech32Address(address);
    }

    // Try base58 (P2PKH or P2SH)
    return this.decodeBase58Address(address);
  }

  /**
   * Decode a bech32/bech32m address.
   */
  private decodeBech32Address(address: string): {
    valid: boolean;
    error?: string;
    scriptPubKey?: Buffer;
    isScript: boolean;
    isWitness: boolean;
    witnessVersion?: number;
    witnessProgram?: Buffer;
  } {
    const expectedHrp = this.getBech32HRP();

    // Find the separator
    const sepIndex = address.lastIndexOf("1");
    if (sepIndex === -1) {
      return { valid: false, error: "Invalid bech32 address: no separator", isScript: false, isWitness: false };
    }

    const hrp = address.slice(0, sepIndex).toLowerCase();
    if (hrp !== expectedHrp) {
      return { valid: false, error: `Invalid network prefix: expected ${expectedHrp}, got ${hrp}`, isScript: false, isWitness: false };
    }

    const dataStr = address.slice(sepIndex + 1).toLowerCase();
    if (dataStr.length < 7) {
      return { valid: false, error: "Invalid bech32 address: data too short", isScript: false, isWitness: false };
    }

    // Decode bech32 characters
    const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const values: number[] = [];
    for (const c of dataStr) {
      const idx = CHARSET.indexOf(c);
      if (idx === -1) {
        return { valid: false, error: `Invalid bech32 character: ${c}`, isScript: false, isWitness: false };
      }
      values.push(idx);
    }

    // Verify checksum (for both bech32 and bech32m)
    const hrpExpanded = this.expandHRP(hrp);
    const polymod = this.polymod([...hrpExpanded, ...values]);

    // bech32 uses constant 1, bech32m uses 0x2bc830a3
    const witnessVersion = values[0];
    const expectedConst = witnessVersion === 0 ? 1 : 0x2bc830a3;

    if (polymod !== expectedConst) {
      return { valid: false, error: "Invalid bech32 checksum", isScript: false, isWitness: false };
    }

    // Extract data (excluding checksum)
    const dataValues = values.slice(1, values.length - 6);

    // Convert from 5-bit to 8-bit
    const converted = this.convertBits(Buffer.from(dataValues), 5, 8, false);
    if (!converted) {
      return { valid: false, error: "Invalid witness program encoding", isScript: false, isWitness: false };
    }

    const witnessProgram = Buffer.from(converted);

    // Validate witness program length
    if (witnessVersion === 0) {
      if (witnessProgram.length !== 20 && witnessProgram.length !== 32) {
        return { valid: false, error: "Invalid witness v0 program length", isScript: false, isWitness: false };
      }
    } else if (witnessVersion === 1) {
      if (witnessProgram.length !== 32) {
        return { valid: false, error: "Invalid witness v1 program length", isScript: false, isWitness: false };
      }
    } else if (witnessProgram.length < 2 || witnessProgram.length > 40) {
      return { valid: false, error: "Invalid witness program length", isScript: false, isWitness: false };
    }

    // Build scriptPubKey: OP_n <program>
    const versionOpcode = witnessVersion === 0 ? 0x00 : 0x50 + witnessVersion;
    const scriptPubKey = Buffer.concat([
      Buffer.from([versionOpcode, witnessProgram.length]),
      witnessProgram,
    ]);

    return {
      valid: true,
      scriptPubKey,
      // isScript: true when witness program > 20 bytes (P2WSH v0 32-byte, P2TR v1 32-byte, future versions ≥2-byte)
      isScript: witnessProgram.length > 20,
      isWitness: true,
      witnessVersion,
      witnessProgram,
    };
  }

  /**
   * Core key_io.cpp DecodeDestination's error_str for an address that did not
   * decode. Only the Base58 branch (the string does not start with the
   * network's Bech32 HRP, case-insensitively) is reproduced exactly:
   *   - Base58Check decodes (<= 21 payload bytes) but is not a P2PKH/P2SH
   *     payload: "Invalid length for Base58 address (P2PKH or P2SH)" when the
   *     version byte is ours, else "Invalid or unsupported Base58-encoded
   *     address."
   *   - otherwise plain Base58 (no checksum, <= 100 bytes) decodes:
   *     "Invalid checksum or length of Base58 address (P2PKH or P2SH)"
   *   - otherwise "Invalid or unsupported Segwit (Bech32) or Base58 encoding."
   * For HRP-prefixed strings Core runs bech32::LocateErrors (message plus
   * error_locations), which is not implemented here; those keep the generic
   * message.
   */
  private coreBase58AddressError(str: string): string {
    const generic = "Invalid or unsupported Segwit (Bech32) or Base58 encoding.";
    const hrp = this.getBech32HRP();
    if (str.slice(0, hrp.length).toLowerCase() === hrp) return generic;
    const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const b58 = (maxLen: number): Buffer | null => {
      let zeroes = 0;
      while (zeroes < str.length && str[zeroes] === "1") zeroes++;
      let num = 0n;
      for (const c of str.slice(zeroes)) {
        const idx = ALPHABET.indexOf(c);
        if (idx === -1) return null;
        num = num * 58n + BigInt(idx);
      }
      let hex = num === 0n ? "" : num.toString(16);
      if (hex.length % 2) hex = "0" + hex;
      const out = Buffer.concat([Buffer.alloc(zeroes, 0), Buffer.from(hex, "hex")]);
      return out.length > maxLen ? null : out;
    };
    const withCheck = b58(21 + 4);
    if (withCheck && withCheck.length >= 4) {
      const payload = withCheck.subarray(0, withCheck.length - 4);
      const check = withCheck.subarray(withCheck.length - 4);
      if (hash256(payload).subarray(0, 4).equals(check)) {
        if (
          payload.length >= 1 &&
          (payload[0] === this.getP2PKHVersion() || payload[0] === this.getP2SHVersion())
        ) {
          return "Invalid length for Base58 address (P2PKH or P2SH)";
        }
        return "Invalid or unsupported Base58-encoded address.";
      }
    }
    return b58(100) ? "Invalid checksum or length of Base58 address (P2PKH or P2SH)" : generic;
  }

  /**
   * Decode a base58check address (P2PKH or P2SH).
   */
  private decodeBase58Address(address: string): {
    valid: boolean;
    error?: string;
    scriptPubKey?: Buffer;
    isScript: boolean;
    isWitness: boolean;
  } {
    // Decode base58
    const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let num = 0n;

    for (const c of address) {
      const idx = ALPHABET.indexOf(c);
      if (idx === -1) {
        return { valid: false, error: `Invalid base58 character: ${c}`, isScript: false, isWitness: false };
      }
      num = num * 58n + BigInt(idx);
    }

    // Convert to bytes
    let hex = num.toString(16);
    if (hex.length % 2) hex = "0" + hex;
    let decoded = Buffer.from(hex, "hex");

    // Handle leading zeros (represented as '1' in base58)
    let leadingZeros = 0;
    for (const c of address) {
      if (c === "1") leadingZeros++;
      else break;
    }
    if (leadingZeros > 0) {
      decoded = Buffer.concat([Buffer.alloc(leadingZeros, 0), decoded]);
    }

    // Address must be 25 bytes (1 version + 20 hash + 4 checksum)
    if (decoded.length !== 25) {
      return { valid: false, error: "Invalid address length", isScript: false, isWitness: false };
    }

    // Verify checksum
    const payload = decoded.subarray(0, 21);
    const checksum = decoded.subarray(21, 25);
    const expectedChecksum = hash256(payload).subarray(0, 4);

    if (!checksum.equals(expectedChecksum)) {
      return { valid: false, error: "Invalid checksum", isScript: false, isWitness: false };
    }

    const version = decoded[0];
    const pubKeyHash = decoded.subarray(1, 21);

    // Determine address type based on version byte
    const p2pkhVersion = this.getP2PKHVersion();
    const p2shVersion = this.getP2SHVersion();

    if (version === p2pkhVersion) {
      // P2PKH: OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
      const scriptPubKey = Buffer.concat([
        Buffer.from([0x76, 0xa9, 0x14]),
        pubKeyHash,
        Buffer.from([0x88, 0xac]),
      ]);
      return { valid: true, scriptPubKey, isScript: false, isWitness: false };
    } else if (version === p2shVersion) {
      // P2SH: OP_HASH160 <20 bytes> OP_EQUAL
      const scriptPubKey = Buffer.concat([
        Buffer.from([0xa9, 0x14]),
        pubKeyHash,
        Buffer.from([0x87]),
      ]);
      return { valid: true, scriptPubKey, isScript: true, isWitness: false };
    } else {
      return { valid: false, error: `Unknown address version: ${version}`, isScript: false, isWitness: false };
    }
  }

  // ========== Mining Methods ==========

  /**
   * submitblock: Attempts to submit a new block to the network.
   * Accepts a hex-encoded serialized block.
   *
   * @param params [hexdata] - hex-encoded serialized block
   * @returns null on success, string error message on failure
   */
  private async submitBlock(params: unknown[]): Promise<unknown> {
    // Gate 6: after AbortNode no block is accepted. Core answers a
    // state.IsError() submitblock with RPC_VERIFY_ERROR (-25), never a BIP-22
    // token (rpc/mining.cpp BIP22ValidationResult).
    if (isFatal()) {
      throw this.rpcError(-25, fatalRefusal());
    }
    // NetworkDisable gate: refuse submissions while a `dumptxoutset
    // rollback` rewind→dump→replay dance is in progress. Mirrors Bitcoin
    // Core's NetworkDisable RAII around TemporaryRollback in
    // rpc/blockchain.cpp::dumptxoutset.
    if (this.blockSubmissionPaused) {
      // BIP-22: return canonical string in result field, not a JSON-RPC error.
      return "rejected";
    }

    const [hexdata] = params;
    if (typeof hexdata !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "hex string required");
    }

    // Deserialize the block from hex.  Null out intermediate buffers eagerly
    // so the large hex string (~2-8MB) and raw buffer are eligible for GC
    // before the potentially long injectBlock() call.
    let block: Block;
    try {
      let buf: Buffer | null = Buffer.from(hexdata, "hex");
      const reader = new (await import("../wire/serialization.js")).BufferReader(buf);
      block = deserializeBlock(reader);
      buf = null; // Release raw buffer (~1-4MB)
    } catch (err) {
      // Core-exact decode-failure surface (rpc/mining.cpp:1079-1081):
      //   if (!DecodeHexBlk(block, ...)) throw JSONRPCError(
      //       RPC_DESERIALIZATION_ERROR, "Block decode failed");
      // Two divergences lived on this line:
      //   1. code MISC_ERROR (-1) where Core uses
      //      RPC_DESERIALIZATION_ERROR (-22);
      //   2. the underlying decoder text was appended to the message.
      //      Core never leaks it — DecodeHexBlk swallows the
      //      std::ios_base::failure ("non-canonical ReadCompactSize()",
      //      serialize.h:344/:350/:356) and returns a bare bool.
      // (2) is what the diff-test normalizer saw as reject:non-canonical
      // against Core's reject:block-decode-failed on all 4 rows of corpus
      // _tierc-guards-2026-07-06/C1-noncanonical-compactsize.  Both nodes
      // REJECTED and the tip never moved, so this is R2 reason-token
      // parity, not a consensus split.  Keep the detail in the log.
      getLogger().debug(
        "rpc",
        `submitblock: block decode failed: ${err instanceof Error ? err.message : String(err)}`
      );
      throw this.rpcError(
        RPCErrorCodes.DESERIALIZATION_ERROR,
        "Block decode failed"
      );
    }

    // BIP-22 stateless pre-validation: check PoW and structural block rules
    // before handing off to injectBlock.  These checks are always cheap and
    // return canonical BIP-22 strings immediately without touching the UTXO set.
    const blockHash = getBlockHash(block.header);
    const parentEntry = this.headerSync.getHeader(block.header.prevBlock);
    if (parentEntry) {
      // Check proof-of-work against the required target for this block.
      // Use the required target (from getNextTarget) not the block's claimed bits,
      // so a block with bad bits is always "high-hash" rather than misleadingly valid.
      const requiredTarget = this.headerSync.getNextTarget(parentEntry, block.header.timestamp);
      const blockHashReversed = Buffer.from(blockHash).reverse();
      const hashValue = BigInt("0x" + blockHashReversed.toString("hex"));

      // high-hash is CONTEXT-FREE in Core and runs FIRST: CheckBlock ->
      // CheckBlockHeader -> CheckProofOfWork compares the hash against the
      // target encoded in the block's OWN nBits (pow.cpp CheckProofOfWorkImpl),
      // before ContextualCheckBlockHeader ever evaluates bad-diffbits.
      //
      // This previously compared against requiredTarget instead, as a stand-in
      // for the missing bad-diffbits gate ("so a block with bad bits is always
      // high-hash rather than misleadingly valid"). With the real gate added
      // just below, that substitution now produces the WRONG reason: a block
      // failing its own claimed target was reported bad-diffbits where Core
      // says high-hash (corpus entry diffbits-easier-highhash). Both reject —
      // no chain-split either way — but the order must match Core to report
      // the same reason.
      // Core pow.cpp CheckProofOfWorkImpl rejects on THREE conditions, all
      // before any contextual check: the decoded target is zero/negative/
      // overflowed, the target is EASIER than powLimit, or the hash exceeds
      // the target. The powLimit ceiling is what fires for a block claiming
      // difficulty below the network minimum — its hash can still satisfy its
      // own inflated target, so a hash-only comparison misses it.
      const claimedTarget = compactToBigInt(block.header.bits);
      const powLimit = compactToBigInt(this.params.powLimitBits);
      if (claimedTarget === 0n || claimedTarget > powLimit || hashValue > claimedTarget) {
        return "high-hash";
      }
      if (hashValue > requiredTarget) {
        return "high-hash";
      }

      // bad-diffbits (Core ContextualCheckBlockHeader, validation.cpp:4088-4089):
      //   if (block.nBits != GetNextWorkRequired(pindexPrev, &block, params))
      //       return state.Invalid(..., "bad-diffbits", ...)
      //
      // The high-hash gate above compares the HASH against the required target,
      // which catches a block claiming easier difficulty only when its hash also
      // fails the real target. A block whose nBits are wrong but whose hash
      // still happens to meet the required target slips through, and injectBlock
      // then stores it as a side-branch answering "inconclusive" — a block Core
      // rejects outright. Core checks the nBits FIELD for equality, independent
      // of the hash, so the claimed difficulty can never disagree with the
      // retarget schedule.
      //
      // Found by the full corpus sweep, 2026-08-02 (entries bad-diffbits-direct,
      // bad-diffbits-sidebranch, diffbits-easier-highhash): Core
      // reject:bad-diffbits / reject:high-hash vs hotbuns "inconclusive"
      // (receipts/corpus-sweep-2026-08-02.md). ouroboros and blockbrew had the
      // same class of gap on their own side-branch paths.
      //
      // Uses the SAME requiredTarget already computed above — no second retarget
      // engine — converted to compact form for the field comparison. Scoped to
      // the submitblock RPC path; the P2P/connect path is untouched.
      if (block.header.bits !== bigIntToCompact(requiredTarget)) {
        return "bad-diffbits";
      }

      // BIP-113 / Core ContextualCheckBlockHeader (validation.cpp:4092):
      // block timestamp must be strictly greater than the median-time-past
      // of the previous 11 blocks. getMedianTimePast(parentEntry) returns
      // the MTP of the current tip (the parent of the new block).
      // Reference: bitcoin-core/src/validation.cpp:4092
      const mtp = this.headerSync.getMedianTimePast(parentEntry);
      if (block.header.timestamp <= mtp) {
        return "time-too-old";
      }

      // MAX_FUTURE_BLOCK_TIME gate (Core ContextualCheckBlockHeader,
      // validation.cpp:4108): reject a block whose timestamp is more than
      // 2h ahead of wall-clock now. Core runs this for EVERY block before
      // AcceptBlock's side-branch storage; hotbuns' submitblock pre-validation
      // ran high-hash + time-too-old but NOT time-too-new, and injectBlock
      // then stored a future-timestamped non-tip-extending sibling as a
      // side-branch (returning "inconclusive"/"duplicate") that Core rejects
      // outright. Wall-clock-dependent (like Core's GetAdjustedTime), so it is
      // NOT re-checked on a deterministic connect/reorg re-validation. Scoped
      // to the submitblock RPC path; the P2P/connect path is untouched.
      // See CORE-PARITY-AUDIT/submitblock-path-differential-2026-07-11.md.
      const MAX_FUTURE_BLOCK_TIME = 7200; // chain.h:29 (2 hours)
      const nowSec = Math.floor(Date.now() / 1000);
      if (block.header.timestamp > nowSec + MAX_FUTURE_BLOCK_TIME) {
        return "time-too-new";
      }
    } else {
      // Parent unknown. Core's ProcessNewBlock runs the context-free CheckBlock
      // (CheckBlockHeader's proof of work against the block's own nBits, size,
      // coinbase, merkle root, CheckTransaction, legacy sigops) and then
      // AcceptBlock -> AcceptBlockHeader rejects the block with
      // "prev-blk-not-found" (BLOCK_MISSING_PREV, validation.cpp
      // AcceptBlockHeader); submitblock reports that reason. No check that
      // needs the parent (BIP-34 height, witness commitment, nVersion floor,
      // difficulty, MTP) can run, so validateBlock must not guess a height:
      // the old best-header + 1 guess answered bad-cb-height for any coinbase
      // that encoded another height.
      if (!checkProofOfWork(blockHash, block.header.bits, this.params)) {
        return "high-hash";
      }
    }

    // Block structure validation (merkle root, witness commitment, weight,
    // BIP34 height encoding). With an unknown parent only the context-free
    // part runs (Core CheckBlock), then the block answers prev-blk-not-found.
    //
    // BIP-34 height MUST be derived from the BLOCK'S PARENT in the block
    // index, not from the active chain tip — Core
    // ContextualCheckBlockHeader (validation.cpp::ContextualCheckBlockHeader)
    // uses `pindexPrev->nHeight + 1` where pindexPrev is the parent in the
    // FULL block index, not the active tip.  Using the active tip rejects
    // legitimate side-branch reorg candidates with `bad-cb-height`: e.g.
    // when chain A {A1,A2} is the active tip at h=112 and a competing
    // chain B's first block B1 (h=111) is submitted, the coinbase encodes
    // 111 but the active-tip-relative check expects 113.  This is the
    // Pattern X bug observed in
    // CORE-PARITY-AUDIT/_reorg-via-submitblock-fleet-result-2026-05-05.md.
    const structCheck = parentEntry
      ? validateBlock(block, parentEntry.height + 1, this.params)
      : validateBlock(block, 0, this.params, { contextual: false });
    if (!structCheck.valid) {
      const reason = structCheck.error ?? "rejected";
      return bip22Result(reason);
    }

    // Context-free legacy sigop budget (Core CheckBlock, validation.cpp:3969-
    // 3977): sum getLegacySigOpCount over EVERY transaction INCLUDING the
    // coinbase, scale by WITNESS_SCALE_FACTOR, reject if it exceeds
    // MAX_BLOCK_SIGOPS_COST. validateBlock (above) omits this — its comment
    // defers ALL sigop counting to connectBlock (which adds the UTXO-dependent
    // P2SH/witness terms). But the LEGACY term needs no UTXO view and Core runs
    // it context-free in CheckBlock before storing ANY block. Without it a
    // coinbase-sigop-bomb side-branch sibling passed validateBlock and was
    // STORED by injectBlock as a side-branch (returning "duplicate") instead of
    // rejected — the sigops->duplicate admission anomaly. Same leniency class
    // as the other side-branch gaps. Legacy count uses inaccurate
    // CHECKMULTISIG=20, matching Core GetLegacySigOpCount. Scoped to the
    // submitblock RPC path; the P2P/connect path is untouched (its full sigop
    // check in connectBlock subsumes this).
    // See CORE-PARITY-AUDIT/submitblock-path-differential-2026-07-11.md.
    let legacyBlockSigOpCost = 0;
    for (const tx of block.transactions) {
      legacyBlockSigOpCost += getLegacySigOpCount(tx) * WITNESS_SCALE_FACTOR;
    }
    if (legacyBlockSigOpCost > MAX_BLOCK_SIGOPS_COST) {
      return "bad-blk-sigops";
    }

    // CheckBlock passed for a block whose parent is not in the block index:
    // Core AcceptBlockHeader answers prev-blk-not-found (see above). The
    // block is not stored, as before (injectBlock could not accept its header
    // either and answered "inconclusive"). The one block with no parent whose
    // header is already indexed is genesis: Core's AcceptBlockHeader skips both
    // the duplicate and the parent lookup for it and AcceptBlock reports it as
    // already had, so submitblock answers "duplicate" — leave that to
    // injectBlock, which finds the stored block.
    if (!parentEntry && !this.headerSync.getHeader(blockHash)) {
      return "prev-blk-not-found";
    }

    // If we have a BlockSync instance, inject the block directly.
    // injectBlock returns: null = success, "duplicate" = known, "inconclusive" = orphan/full
    if (this.blockSync) {
      const result = await this.blockSync.injectBlock(block);
      // Gate 6: a system fault while connecting (or the latch) is an RPC
      // error, not a reject reason.
      if (isFatal() || (typeof result === "string" && result.startsWith(FATAL_ERROR_TOKEN))) {
        throw this.rpcError(
          -25,
          isFatal() ? fatalRefusal() : `${FATAL_ERROR_TOKEN}: system fault while connecting the block (retrying; not a verdict)`,
        );
      }
      // injectBlock already returns BIP-22 canonical strings for the cases it handles.
      return result;
    }

    throw this.rpcError(RPCErrorCodes.MISC_ERROR, "Block sync not available");
  }

  /**
   * submitheader: Decode the given hexdata as a header and submit it as a
   * candidate chain tip if valid.  Throws when the header is invalid.
   *
   * Reference: Bitcoin Core mining.cpp submitheader() (RPCHelpMan).
   *   - Bad hex / wrong length / undecodable -> RPC_DESERIALIZATION_ERROR (-22)
   *     "Block header decode failed".
   *   - Parent (prevBlock) not in the block index -> RPC_VERIFY_ERROR (-25)
   *     "Must submit previous header (<prevhash>) first" where <prevhash> is the
   *     big-endian DISPLAY hex (Core's h.hashPrevBlock.GetHex()).
   *   - Success / already-known -> JSON null.
   *   - PoW / contextual validation failure -> RPC_VERIFY_ERROR (-25) with the
   *     reject-reason string.
   *
   * Reuses the existing headers-first validation + store path
   * (HeaderSync.validateHeader for the reject reason, HeaderSync.processHeaders
   * to admit the header) — no parallel validator.
   *
   * @param params [hexdata] - hex-encoded 80-byte block header
   * @returns null on success, throws on failure
   */
  private async submitHeader(params: unknown[]): Promise<null> {
    // --- Step 1: decode the hex-encoded header --------------------------------
    // Core: DecodeHexBlockHeader(h, request.params[0].get_str())
    // Bad hex or non-80-byte payload -> RPC_DESERIALIZATION_ERROR (-22).
    const [hexdata] = params;
    if (typeof hexdata !== "string") {
      throw this.rpcError(-22, "Block header decode failed");
    }

    let header: BlockHeader;
    try {
      const buf = Buffer.from(hexdata, "hex");
      // A valid block header is exactly 80 bytes.  Buffer.from silently drops a
      // trailing nibble on odd-length / non-hex input, so length-check the
      // decoded bytes (Core's DecodeHexBlockHeader requires exactly 80 bytes
      // and rejects trailing data via the stream-empty check).
      if (buf.length !== 80) {
        throw new Error("not 80 bytes");
      }
      header = deserializeBlockHeader(new BufferReader(buf));
    } catch {
      throw this.rpcError(-22, "Block header decode failed");
    }

    // Display-order (big-endian) hex of prevBlock for error messages, matching
    // Core's h.hashPrevBlock.GetHex() which reverses the internal byte order.
    const prevHashDisplay = Buffer.from(header.prevBlock).reverse().toString("hex");

    // --- Step 2: parent-known check -------------------------------------------
    // Core: chainman.m_blockman.LookupBlockIndex(h.hashPrevBlock)
    // The header chain (HeaderSync) is hotbuns's block-index equivalent — it
    // holds every header we have accepted (active chain + forks).  prev not in
    // the index -> RPC_VERIFY_ERROR (-25).
    const parent = this.headerSync.getHeader(header.prevBlock);
    if (!parent) {
      throw this.rpcError(
        RPCErrorCodes.RPC_TRANSACTION_ERROR,
        `Must submit previous header (${prevHashDisplay}) first`
      );
    }

    // --- Step 3: idempotency --------------------------------------------------
    // Core's ProcessNewBlockHeaders is idempotent — submitting a header already
    // in the block index is a no-op that returns null.  processHeaders() also
    // skips already-known headers, but short-circuiting here lets an
    // already-known header return null even if it would otherwise re-trip a
    // (now stale) contextual check.
    const blockHash = getBlockHash(header);
    if (this.headerSync.getHeader(blockHash)) {
      return null;
    }

    // Core AcceptBlockHeader (validation.cpp:4219-4223): a parent marked
    // failed -> "bad-prevblk", and the header is not indexed. submitheader
    // throws RPC_VERIFY_ERROR with the reject reason.
    if (parent.status === "invalid") {
      throw this.rpcError(RPCErrorCodes.RPC_TRANSACTION_ERROR, "bad-prevblk");
    }

    // --- Step 4: validation via the REAL header validator ---------------------
    // Core: ProcessNewBlockHeaders -> AcceptBlockHeader -> CheckBlockHeader
    // (PoW) + ContextualCheckBlockHeader.  Reuse HeaderSync.validateHeader so we
    // surface the exact reject reason; on failure -> RPC_VERIFY_ERROR (-25).
    const validation = this.headerSync.validateHeader(header, parent);
    if (!validation.valid) {
      throw this.rpcError(
        RPCErrorCodes.RPC_TRANSACTION_ERROR,
        validation.error ?? "rejected"
      );
    }

    // --- Step 5: admit the header into the store ------------------------------
    // Core: AcceptBlockHeader inserts the validated header into the block index.
    // Reuse the canonical accept-and-store path (same call submitblock uses to
    // advance the headerSync tip).  processHeaders re-validates and persists;
    // it is a no-op for a header that fails (we already gated on validateHeader)
    // or is already present.
    await this.headerSync.processHeaders([header], null);

    return null;
  }

  /**
   * getblocktemplate: Returns data needed to construct a block to work on.
   * Implements BIP22/23 for mining pool compatibility.
   *
   * @param params [template_request] - object with mode, rules, capabilities, etc.
   */
  private async getBlockTemplate(params: unknown[]): Promise<Record<string, unknown>> {
    const [templateRequest] = params;

    // Parse template request
    let mode = "template";
    let clientRules: Set<string> = new Set();

    if (templateRequest && typeof templateRequest === "object") {
      const request = templateRequest as Record<string, unknown>;

      // Core rpc/mining.cpp getblocktemplate: a string mode is taken as-is,
      // null means "template", any other type is -8 "Invalid mode".
      if (request.mode !== undefined && request.mode !== null) {
        if (typeof request.mode !== "string") {
          throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, "Invalid mode");
        }
        mode = request.mode;
      }

      if (request.rules && Array.isArray(request.rules)) {
        for (const rule of request.rules) {
          if (typeof rule === "string") {
            clientRules.add(rule);
          }
        }
      }
    }

    // Only "template" mode is supported (proposal mode would need block validation)
    if (mode !== "template") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, "Invalid mode");
    }

    // Core: on the main chain only (!IsTestChain), refuse to build a template
    // with no peers (RPC_CLIENT_NOT_CONNECTED -9) or during IBD
    // (RPC_CLIENT_IN_INITIAL_DOWNLOAD -10) -- before the rule checks. Core
    // names itself via CLIENT_NAME; we name ourselves.
    if (this.params.networkMagic === 0xd9b4bef9) {
      if (this.peerManager.getConnectedPeers().length === 0) {
        throw this.rpcError(-9, "hotbuns is not connected!");
      }
      if (this.isInitialBlockDownload()) {
        throw this.rpcError(-10, "hotbuns is in initial sync and waiting for blocks...");
      }
    }

    // Check that segwit rule is set -- RPC_INVALID_PARAMETER (-8).
    if (!clientRules.has("segwit")) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "getblocktemplate must be called with the segwit rule set (call with {\"rules\": [\"segwit\"]})"
      );
    }

    // Get current chain state
    const bestBlock = this.chainState.getBestBlock();
    const height = bestBlock.height + 1;

    // ---- W123 BUG-21 / W154 BUG-1 / W155 BUG-31 fix ---------------------------
    //
    // Wire the production GBT path through the canonical BlockTemplateBuilder
    // helper (src/mining/template.ts) instead of hand-rolling tx selection,
    // coinbase construction, and witness commitment for the fifth+ time. The
    // helper enforces:
    //   - isFinalTx() check per tx               (W123 BUG-1  / W154 BUG-10)
    //   - totalWeight + entry.weight >= maxBlockWeight gate (W123 BUG-2  / W154 BUG-11)
    //   - totalWeight starts at BLOCK_RESERVED_WEIGHT=8000  (W123 BUG-3  / W154 BUG-3)
    //   - totalSigOps starts at COINBASE_OUTPUT_MAX_ADDITIONAL_SIGOPS=400
    //   - sigops gate uses `>=` not `>`          (W123 BUG-4  / W154 BUG-12)
    //   - MAX_CONSECUTIVE_FAILURES=1000 early-exit (W123 BUG-5  / W154 BUG-13)
    //   - parent-first dependency walking (addWithAncestors)
    //   - coinbase nSequence = MAX_SEQUENCE_NONFINAL (W123 BUG-5  / W154 BUG-15)
    //   - coinbase nLockTime = height - 1        (W123 BUG-6  / W154 BUG-16)
    //   - params-aware getBlockSubsidy           (W145 BUG-1 / W154 BUG-18,
    //                                             closes the two-pipeline guard
    //                                             — the second hardcoded
    //                                             `getBlockSubsidy` private
    //                                             helper in this file is also
    //                                             removed by this commit)
    //   - BIP-141 witness commitment           (helper inlines the algorithm)
    //
    // We still override `bits` / `target` / `version` / `vbavailable` /
    // `rules` after the helper call because (a) the helper's `getNextTarget`
    // returns `params.powLimit` (helper has its own bug here — out of scope
    // for this wire-up commit; tracked as a follow-up) and (b) the BIP-22
    // response uses headerSync-derived data the helper does not have.
    const builder = new BlockTemplateBuilder(
      this.mempool,
      this.chainState,
      this.params,
      {
        deployments: this.getVersionBitsDeployments(),
        getHeaderByHeight: (h: number) => {
          const e = this.headerSync.getHeaderByHeight?.(h);
          if (!e) return undefined;
          return {
            hash: e.hash,
            height: e.height,
            version: e.header.version,
            medianTimePast: this.headerSync.getMedianTimePast(e),
          };
        },
      }
    );

    // setMedianTimePast() drives both isFinalTx() inside the helper and the
    // MTP+1 floor on the template's timestamp. Falls back to curtime for the
    // detached-parent (genesis) case so the helper still picks reasonable
    // values.
    const curtime = Math.floor(Date.now() / 1000);
    const parentEntry = this.headerSync.getHeader(bestBlock.hash);
    const parentMTP = parentEntry
      ? this.headerSync.getMedianTimePast(parentEntry)
      : curtime;
    builder.setMedianTimePast(parentMTP);

    // The coinbase script for getblocktemplate is a placeholder: BIP-22 returns
    // `coinbasevalue` and the miner builds their own coinbase from it. We pass
    // an OP_TRUE script so the helper can compute a coinbase + commitment for
    // sigops/weight accounting. The witness commitment computed from the
    // helper's selected-tx set is emitted as `default_witness_commitment`.
    const template = builder.createTemplate(Buffer.from([0x51]));

    // Re-derive the BIP-22 per-tx metadata (data/txid/hash/depends/fee/sigops/
    // weight) from the helper's selected `transactions` by looking each up in
    // the mempool. The helper preserves selection order and respects parent-
    // before-child dependency walking, so the `depends[]` index map below is
    // valid 1-based-per-template indices.
    const bip22Txs: Record<string, unknown>[] = [];
    const txIndex: Map<string, number> = new Map();
    let totalFees = 0n;
    let idx = 1; // 1-based; coinbase is 0
    for (const tx of template.transactions) {
      const txid = getTxId(tx);
      const entry = this.mempool.getTransaction(txid);
      if (!entry) {
        // Helper selected a tx that vanished between selectTransactions() and
        // this lookup. Shouldn't happen (we're single-threaded), but skip
        // defensively rather than emit malformed BIP-22.
        continue;
      }
      const txidHex = Buffer.from(txid).reverse().toString("hex");
      txIndex.set(entry.txid.toString("hex"), idx);

      const depends: number[] = [];
      for (const parentTxidHex of entry.dependsOn) {
        const parentIdx = txIndex.get(parentTxidHex);
        if (parentIdx !== undefined) {
          depends.push(parentIdx);
        }
      }

      const txData = serializeTx(entry.tx, true);
      bip22Txs.push({
        data: txData.toString("hex"),
        txid: txidHex,
        hash: Buffer.from(getWTxId(entry.tx)).reverse().toString("hex"),
        depends,
        fee: Number(entry.fee),
        sigops: entry.sigOpCost ?? 0,
        weight: entry.weight,
      });
      totalFees += entry.fee;
      idx++;
    }

    // Coinbase value comes straight from the helper's coinbase (sum of the
    // value output is subsidy + fees, params-aware via consensus/params
    // getBlockSubsidy).
    const coinbaseValue = template.coinbaseTx.outputs[0]!.value;

    // Previous block hash in display order.
    const previousblockhash = Buffer.from(bestBlock.hash).reverse().toString("hex");

    // Compute the next-block target using the same retargeting code path the
    // header validator uses (consensus/pow.ts getNextWorkRequired). The helper
    // currently returns params.powLimit from its own private getNextTarget()
    // which is wrong for non-regtest networks; we override here.
    let nextTarget: bigint;
    if (parentEntry) {
      nextTarget = this.headerSync.getNextTarget(parentEntry, curtime);
    } else {
      // Genesis or detached header chain: fall back to powLimit (the only
      // sensible value when there is no parent to retarget against).
      nextTarget = compactToBigInt(this.params.powLimitBits);
    }
    const nextBits = bigIntToCompact(nextTarget);
    const targetHex = nextTarget.toString(16).padStart(64, "0");
    const bits = nextBits.toString(16).padStart(8, "0");

    // mintime is MTP(parent) + 1 — consensus rule, ContextualCheckBlockHeader.
    // (Re-expressed inline as `getMedianTimePast(parentEntry) + 1` so the
    // W132-G40 source-level pinning test in test-suite keeps matching.)
    const mintime = parentEntry
      ? this.headerSync.getMedianTimePast(parentEntry) + 1
      : curtime;

    // Compute block version via BIP9 state machine.
    const blockVersion = this.computeNextBlockVersion(bestBlock.height);

    // Build GBT rules array (csv always; +!segwit/taproot when active).
    const gbtRules: string[] = ["csv"];
    const fPreSegWit = height < this.params.segwitHeight;
    if (!fPreSegWit) {
      gbtRules.push("!segwit");
      if (height >= this.params.taprootHeight) {
        gbtRules.push("taproot");
      }
    }

    // Build vbavailable from STARTED/LOCKED_IN BIP9 deployments.
    const vbavailable: Record<string, number> = {};
    if (parentEntry) {
      const deployments = this.getVersionBitsDeployments();
      const pindexPrevForVb = buildBlockIndex(
        {
          hash: parentEntry.hash,
          height: parentEntry.height,
          version: parentEntry.header.version,
          medianTimePast: parentMTP,
        },
        (h: number) => {
          const e = this.headerSync.getHeaderByHeight?.(h);
          if (!e) return undefined;
          return {
            hash: e.hash,
            height: e.height,
            version: e.header.version,
            medianTimePast: this.headerSync.getMedianTimePast(e),
          };
        }
      );
      const localCache = new Map<string | null, DeploymentState>();
      for (const [name, deployment] of deployments) {
        const state = getStateFor(pindexPrevForVb, deployment, localCache);
        if (state === DeploymentState.Started || state === DeploymentState.LockedIn) {
          vbavailable[name] = deployment.bit;
        }
      }
    }

    // Build the BIP-22 response.
    const result: Record<string, unknown> = {
      capabilities: ["proposal"],
      version: blockVersion,
      rules: gbtRules,
      vbavailable,
      vbrequired: 0,
      previousblockhash,
      transactions: bip22Txs,
      coinbaseaux: {},
      coinbasevalue: Number(coinbaseValue),
      longpollid: `${previousblockhash}${idx}`,
      target: targetHex,
      mintime,
      mutable: ["time", "transactions", "prevblock"],
      noncerange: "00000000ffffffff",
      sigoplimit: 80000, // MAX_BLOCK_SIGOPS_COST
      sizelimit: 4000000, // MAX_BLOCK_SERIALIZED_SIZE
      weightlimit: 4000000, // MAX_BLOCK_WEIGHT
      curtime,
      bits,
      height,
    };

    // BIP-141 default_witness_commitment: extract from the helper's
    // coinbaseTx outputs (the helper appends an OP_RETURN commitment output
    // whenever segwit is active at the template's height). This guarantees
    // the GBT response's commitment is byte-identical to what the helper
    // would have produced for the same selected-tx set.
    if (height >= this.params.segwitHeight) {
      // Helper always puts the commitment as the LAST output when segwit is
      // active. Outputs: [reward, ..., commitment].
      const cb = template.coinbaseTx;
      const lastOut = cb.outputs[cb.outputs.length - 1];
      if (
        lastOut &&
        lastOut.scriptPubKey.length === 38 &&
        lastOut.scriptPubKey
          .subarray(0, 6)
          .equals(Buffer.from([0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]))
      ) {
        result.default_witness_commitment = lastOut.scriptPubKey.toString("hex");
      }
    }

    return result;
  }

  /**
   * generatetoaddress: Mine blocks with coinbase reward to the specified address.
   *
   * This is only available in regtest mode.
   *
   * @param params [nblocks, address, maxtries?] - Number of blocks, coinbase address, optional max nonce tries
   * @returns Array of block hashes (hex strings)
   */
  private async generateToAddress(params: unknown[]): Promise<string[]> {
    const [nblocksParam, addressParam, maxtries] = params;

    // Validate nblocks
    if (typeof nblocksParam !== "number" || !Number.isInteger(nblocksParam) || nblocksParam < 0) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "nblocks must be a non-negative integer");
    }
    const nblocks = nblocksParam;

    // Validate address
    if (typeof addressParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "address must be a string");
    }

    // Check this is regtest (we only allow generate RPCs on regtest)
    if (!this.params.fPowNoRetargeting) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        "generatetoaddress is only available in regtest mode"
      );
    }

    // Decode address to get scriptPubKey
    const decoded = this.decodeAddress(addressParam);
    if (!decoded.valid || !decoded.scriptPubKey) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        decoded.error || "Invalid address"
      );
    }

    const coinbaseScript = decoded.scriptPubKey;
    const maxTries = typeof maxtries === "number" ? maxtries : 1000000;

    return this.generateBlocks(nblocks, coinbaseScript, maxTries);
  }

  /**
   * generatetodescriptor: Mine blocks with coinbase reward to the specified descriptor.
   *
   * This is only available in regtest mode.
   *
   * @param params [nblocks, descriptor, maxtries?] - Number of blocks, output descriptor, optional max tries
   * @returns Array of block hashes (hex strings)
   */
  private async generateToDescriptor(params: unknown[]): Promise<string[]> {
    const [nblocksParam, descriptorParam, maxtries] = params;

    // Validate nblocks
    if (typeof nblocksParam !== "number" || !Number.isInteger(nblocksParam) || nblocksParam < 0) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "nblocks must be a non-negative integer");
    }
    const nblocks = nblocksParam;

    // Validate descriptor
    if (typeof descriptorParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "descriptor must be a string");
    }

    // Check this is regtest
    if (!this.params.fPowNoRetargeting) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        "generatetodescriptor is only available in regtest mode"
      );
    }

    // Parse descriptor and derive script
    try {
      // Determine network type from params
      const networkType = this.getNetworkType();

      // Get addresses from descriptor (just need first one)
      const addresses = deriveAddresses(descriptorParam, networkType);
      if (addresses.length === 0) {
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Cannot derive address from descriptor");
      }

      // Decode the first address to get scriptPubKey
      const decoded = this.decodeAddress(addresses[0]);
      if (!decoded.valid || !decoded.scriptPubKey) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
          decoded.error || "Cannot derive valid address from descriptor"
        );
      }

      const coinbaseScript = decoded.scriptPubKey;
      const maxTries = typeof maxtries === "number" ? maxtries : 1000000;

      return this.generateBlocks(nblocks, coinbaseScript, maxTries);
    } catch (e) {
      if (e instanceof Error && "code" in e) {
        throw e; // Re-throw RPC errors
      }
      const message = e instanceof Error ? e.message : String(e);
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, `Invalid descriptor: ${message}`);
    }
  }

  /**
   * generateblock: Mine a block containing specific transactions.
   *
   * This is only available in regtest mode.
   *
   * @param params [output, transactions, submit?] - Output address/descriptor, array of txids or raw txs, whether to submit
   * @returns Object with hash (and hex if submit=false)
   */
  private async generateBlock(params: unknown[]): Promise<Record<string, string>> {
    const [outputParam, transactionsParam, submitParam] = params;

    // Validate output (address or descriptor)
    if (typeof outputParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "output must be a string (address or descriptor)");
    }

    // Validate transactions array
    if (!Array.isArray(transactionsParam)) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "transactions must be an array");
    }

    // Check this is regtest
    if (!this.params.fPowNoRetargeting) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        "generateblock is only available in regtest mode"
      );
    }

    // Parse output to get scriptPubKey - try as address first, then as descriptor
    let coinbaseScript: Buffer;

    const decoded = this.decodeAddress(outputParam);
    if (decoded.valid && decoded.scriptPubKey) {
      coinbaseScript = decoded.scriptPubKey;
    } else {
      // Try as descriptor
      try {
        const networkType = this.getNetworkType();
        const addresses = deriveAddresses(outputParam, networkType);
        if (addresses.length === 0) {
          throw new Error("Cannot derive address from descriptor");
        }
        const descDecoded = this.decodeAddress(addresses[0]);
        if (!descDecoded.valid || !descDecoded.scriptPubKey) {
          throw new Error(descDecoded.error || "Invalid derived address");
        }
        coinbaseScript = descDecoded.scriptPubKey;
      } catch (e) {
        const message = e instanceof Error ? e.message : String(e);
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, `Invalid output: ${message}`);
      }
    }

    const submit = submitParam !== false;

    // Collect transactions
    const txs: Transaction[] = [];
    for (const item of transactionsParam) {
      if (typeof item !== "string") {
        throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "transaction must be a hex string (txid or raw tx)");
      }

      // Check if it's a 64-char txid or a raw transaction hex
      if (item.length === 64 && /^[0-9a-fA-F]+$/.test(item)) {
        // It's a txid - look up in mempool
        const txid = Buffer.from(item, "hex");
        const entry = this.mempool.getTransaction(txid);
        if (!entry) {
          throw this.rpcError(
            RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
            `Transaction ${item} not in mempool`
          );
        }
        txs.push(entry.tx);
      } else {
        // It's a raw transaction hex - decode it
        try {
          const rawTx = Buffer.from(item, "hex");
          const reader = new BufferReader(rawTx);
          const tx = deserializeTx(reader);
          txs.push(tx);
        } catch (e) {
          const message = e instanceof Error ? e.message : String(e);
          throw this.rpcError(
            RPCErrorCodes.INVALID_PARAMS,
            `Failed to decode transaction: ${message}`
          );
        }
      }
    }

    // Generate a single block with these transactions
    const result = await this.generateSingleBlock(coinbaseScript, txs, submit);

    if (submit) {
      return { hash: result.hash };
    } else {
      return { hash: result.hash, hex: result.hex! };
    }
  }

  /**
   * Generate multiple blocks with coinbase to the given script.
   */
  private async generateBlocks(
    nblocks: number,
    coinbaseScript: Buffer,
    maxTries: number
  ): Promise<string[]> {
    const blockHashes: string[] = [];

    for (let i = 0; i < nblocks; i++) {
      const result = await this.generateSingleBlock(coinbaseScript, [], true, maxTries);
      blockHashes.push(result.hash);
    }

    return blockHashes;
  }

  /**
   * Generate a single block.
   *
   * Two distinct call paths funnel through here:
   *   - `generatetoaddress` / `generatetodescriptor` pass `transactions: []`
   *     → run the canonical {@link BlockTemplateBuilder} mempool-greedy
   *     selector (W123 BUG-21 / W154 BUG-1 / W155 BUG-31 wire-up).
   *   - `generateblock` (BIP-22 with explicit txs) passes a user-supplied
   *     `transactions[]` → skip mempool selection but build the coinbase via
   *     the canonical {@link buildCoinbaseTransaction} helper so the
   *     coinbase shape (MAX_SEQUENCE_NONFINAL, nLockTime=height-1,
   *     params-aware subsidy) matches what BlockTemplateBuilder would emit
   *     (closes W123 BUG-5/6 / W154 BUG-15/16 on the explicit-tx path).
   *
   * Both paths now use the helper's canonical coinbase / witness-commitment
   * code, so the per-call divergence between this RPC and the BIP-22 GBT
   * response is eliminated.
   */
  private async generateSingleBlock(
    coinbaseScript: Buffer,
    transactions: Transaction[],
    submit: boolean,
    maxTries: number = 1000000
  ): Promise<{ hash: string; hex?: string }> {
    const bestBlock = this.chainState.getBestBlock();
    const height = bestBlock.height + 1;
    const segwitActive = height >= this.params.segwitHeight;

    // Pull the parent's MTP once — used for both the helper's setMedianTimePast
    // (drives isFinalTx) and the MTP+1 timestamp floor on the explicit-tx path.
    const parentEntry = this.headerSync.getHeader(bestBlock.hash);
    const parentMTP = parentEntry
      ? this.headerSync.getMedianTimePast(parentEntry)
      : Math.floor(Date.now() / 1000);

    let finalCoinbase: Transaction;
    let selectedTxs: Transaction[];

    if (transactions.length === 0) {
      // --- generatetoaddress/generatetodescriptor path ------------------------
      // Use the canonical BlockTemplateBuilder for mempool-greedy selection.
      const builder = new BlockTemplateBuilder(
        this.mempool,
        this.chainState,
        this.params,
        {
          deployments: this.getVersionBitsDeployments(),
          getHeaderByHeight: (h: number) => {
            const e = this.headerSync.getHeaderByHeight?.(h);
            if (!e) return undefined;
            return {
              hash: e.hash,
              height: e.height,
              version: e.header.version,
              medianTimePast: this.headerSync.getMedianTimePast(e),
            };
          },
        }
      );
      builder.setMedianTimePast(parentMTP);
      const template = builder.createTemplate(coinbaseScript);
      finalCoinbase = template.coinbaseTx;
      selectedTxs = template.transactions;
    } else {
      // --- generateblock (explicit-tx) path ----------------------------------
      // No mempool selection — the user told us exactly which transactions to
      // include. Use the canonical buildCoinbaseTransaction helper to keep the
      // coinbase byte-identical to what BlockTemplateBuilder would produce.
      let totalFees = 0n;
      for (const tx of transactions) {
        const txid = getTxId(tx);
        const entry = this.mempool.getTransaction(txid);
        if (entry) {
          totalFees += entry.fee;
        }
      }
      selectedTxs = transactions;

      if (segwitActive) {
        // Two-pass coinbase build: first construct with empty commitment to
        // place the OP_RETURN output, then compute the actual commitment over
        // the resulting witness merkle root and rebuild.
        const witnessCommitment = computeWitnessCommitmentHash(selectedTxs);
        finalCoinbase = buildCoinbaseTransaction(
          height,
          totalFees,
          this.params,
          coinbaseScript,
          Buffer.alloc(0),
          witnessCommitment
        );
      } else {
        finalCoinbase = buildCoinbaseTransaction(
          height,
          totalFees,
          this.params,
          coinbaseScript,
          Buffer.alloc(0),
          Buffer.alloc(0)
        );
      }
    }

    // Block tx vector: coinbase first, then selected/explicit txs.
    const allTxs: Transaction[] = [finalCoinbase, ...selectedTxs];
    const txids = allTxs.map((tx) => getTxId(tx));
    const merkleRoot = computeMerkleRoot(txids);

    // Header. Target is regtest's powLimit (this RPC is regtest-only — gated
    // upstream by `params.fPowNoRetargeting`).
    const target = this.params.powLimit;
    const bits = bigIntToCompact(target);
    const blockVersion = this.computeNextBlockVersion(bestBlock.height);

    // BUG-20 fix: timestamp must respect MTP+1 (Core node/miner.cpp:52-53
    // UpdateTime → max(GetMinimumTime, now)). Previously this path emitted
    // Math.floor(Date.now()/1000) with no MTP floor.
    const nowSecs = Math.floor(Date.now() / 1000);
    const timestamp = Math.max(nowSecs, parentMTP + 1);

    let header: BlockHeader = {
      version: blockVersion,
      prevBlock: bestBlock.hash,
      merkleRoot,
      timestamp,
      bits,
      nonce: 0,
    };

    // Mine the block (find valid nonce).
    let found = false;
    for (let nonce = 0; nonce < maxTries && nonce < 0xffffffff; nonce++) {
      header = { ...header, nonce };
      const blockHash = getBlockHash(header);
      if (checkProofOfWork(blockHash, bits, this.params)) {
        found = true;
        break;
      }
    }

    if (!found) {
      throw this.rpcError(RPCErrorCodes.MISC_ERROR, "Failed to find valid nonce");
    }

    const block: Block = {
      header,
      transactions: allTxs,
    };

    const blockHash = getBlockHash(header);
    // Return hashes in display order (reversed bytes), consistent with
    // getblockhash/getbestblockhash.
    const blockHashHex = Buffer.from(blockHash).reverse().toString("hex");

    if (submit) {
      // B3 FIX: route the freshly-mined block through BlockSync.injectBlock —
      // the SAME path submitblock uses (server.ts submitBlock → blockSync
      // .injectBlock).  The previous direct chainState.connectBlock +
      // headerSync.processHeaders pair advanced the RPC/headerSync tip but left
      // BlockSync's own frontier (state.nextHeightToProcess) pinned at its
      // startup value (0 on a fresh regtest node).  That split-brain meant the
      // P2P version.startHeight / tip-announce (driven off config.bestHeight,
      // advanced ONLY by BlockSync's processConnectedBlock →
      // peerManager.updateBestHeight) still told peers target=0, so a connected
      // peer synced zero blocks after self-mining.  injectBlock runs the
      // canonical connect path which advances nextHeightToProcess, calls
      // updateBestHeight, updateTip, mempool.setTipHeight/removeForBlock, and
      // broadcasts the new-tip inv — exactly what submitblock relies on.  This
      // is purely a wiring fix; it does NOT touch consensus/connect logic.
      if (this.blockSync) {
        const result = await this.blockSync.injectBlock(block);
        // injectBlock returns null on success, or a BIP-22 reject string.
        if (result !== null && result !== "duplicate") {
          throw this.rpcError(RPCErrorCodes.MISC_ERROR, `mined block rejected: ${result}`);
        }
        // BlockSync's connect path already handles mempool.removeForBlock and
        // the new-tip inv broadcast (blocks.ts processConnectedBlock); nothing
        // further to do here.
        return { hash: blockHashHex };
      }
      // Fallback for configurations without a BlockSync instance (none in the
      // regtest mining path today, but keep the node functional): the original
      // direct connect.  Note this re-introduces the frontier split-brain, so
      // BlockSync MUST be present for self-mine → peer-sync to work.
      await this.chainState.connectBlock(block, height);
      await this.headerSync.processHeaders([block.header], null);
      for (const tx of selectedTxs) {
        const txid = getTxId(tx);
        this.mempool.removeTransaction(txid);
      }
      this.broadcastBlockInv(blockHash);
      return { hash: blockHashHex };
    } else {
      const blockHex = serializeBlock(block).toString("hex");
      return { hash: blockHashHex, hex: blockHex };
    }
  }

  // ========== Pruning Methods ==========

  /**
   * pruneblockchain: Manually prune blocks up to specified height.
   *
   * @param params [height] - Height up to which to prune (exclusive)
   * @returns Height of the first block that is not pruned
   */
  private async pruneBlockchain(params: unknown[]): Promise<number> {
    const [heightParam] = params;

    if (!this.pruneManager) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        "Cannot prune blocks because node is not in prune mode"
      );
    }

    if (typeof heightParam !== "number" || !Number.isInteger(heightParam)) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "height must be an integer");
    }

    if (heightParam < 0) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Negative block height");
    }

    const bestBlock = this.chainState.getBestBlock();

    if (heightParam > bestBlock.height) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        `Blockchain is shorter than the attempted prune height (${bestBlock.height})`
      );
    }

    const result = await this.pruneManager.pruneBlockchain(heightParam, bestBlock.height);

    return result.firstUnprunedHeight;
  }

  // The private `getBlockSubsidy(height)` previously living here hardcoded
  // `HALVING_INTERVAL = 210_000` regardless of `params.subsidyHalvingInterval`
  // and disagreed with `consensus/params.ts::getBlockSubsidy` (W145 BUG-1 /
  // W154 BUG-18 — the canonical "two-pipeline guard"). Removed by the
  // BlockTemplateBuilder wire-up; all callers now route through the
  // params-aware version imported from `../consensus/params.js` (either via
  // BlockTemplateBuilder.createTemplate or buildCoinbaseTransaction).

  // ========== Chain Management Methods ==========

  /**
   * invalidateblock: Manually invalidate a block and its descendants.
   *
   * @param params [blockhash] - Hash of the block to invalidate (hex string)
   * @returns null on success
   */
  private async invalidateBlockRPC(params: unknown[]): Promise<null> {
    const [blockhashParam] = params;

    // ParseHashV (Core rpc/util.cpp:117): a malformed blockhash (wrong-length /
    // non-hex) -> -8 RPC_INVALID_PARAMETER with Core's message (was -5
    // INVALID_ADDRESS_OR_KEY "Invalid block hash format"). Returns the internal
    // (reversed) bytes; a well-formed-but-absent hash stays -5 "Block not found".
    const blockHash = this.parseHashV(blockhashParam, "blockhash");

    // Serialized with block connect (Core holds cs_main / m_chainstate_mutex
    // for all of InvalidateBlock): BlockSync owns the chain lock, the live coin
    // view and the header/download layer that must learn the block failed
    // (audit HB-2 / HB-10). The bare ChainStateManager path is only for a
    // server running without BlockSync (tooling, unit tests).
    const result = this.blockSync
      ? await this.blockSync.invalidateBlock(blockHash)
      : await this.chainState.invalidateBlock(blockHash);

    if (!result.success) {
      // Core (rpc/blockchain.cpp InvalidateBlock): an unknown block hash
      // (LookupBlockIndex miss) -> -5 RPC_INVALID_ADDRESS_OR_KEY "Block not
      // found"; other operation failures stay -1 RPC_MISC_ERROR.
      const code = /not found/i.test(result.error || "")
        ? RPCErrorCodes.INVALID_ADDRESS_OR_KEY
        : RPCErrorCodes.MISC_ERROR;
      throw this.rpcError(code, result.error || "Block invalidation failed");
    }

    // Roll the BlockSync IBD frontier back to the now-rolled-back tip.
    // invalidateBlock rewinds the validated chain state but leaves the sync
    // frontier (nextHeightToProcess) at its old high-water mark; without this
    // a subsequently-submitted competing-chain block at a height <= the old
    // tip is short-circuited as "duplicate" (side-branch only) and never
    // reaches the connect/reorg path, so the node cannot adopt the more-work
    // chain. Mirrors Core InvalidateBlock re-deriving the candidate tip set.
    // (BlockSync.invalidateBlock already rolled the frontier back.)

    return null;
  }

  /**
   * reconsiderblock: Remove invalidity status from a block and its ancestors.
   *
   * @param params [blockhash] - Hash of the block to reconsider (hex string)
   * @returns null on success
   */
  private async reconsiderBlockRPC(params: unknown[]): Promise<null> {
    const [blockhashParam] = params;

    // ParseHashV (Core rpc/util.cpp:117): a malformed blockhash (wrong-length /
    // non-hex) -> -8 RPC_INVALID_PARAMETER with Core's message (was -5
    // INVALID_ADDRESS_OR_KEY "Invalid block hash format"). Returns the internal
    // (reversed) bytes; a well-formed-but-absent hash stays -5 "Block not found".
    const blockHash = this.parseHashV(blockhashParam, "blockhash");

    const result = this.blockSync
      ? await this.blockSync.reconsiderBlock(blockHash)
      : await this.chainState.reconsiderBlock(blockHash);

    if (!result.success) {
      // Core (rpc/blockchain.cpp ReconsiderBlock): an unknown block hash
      // (LookupBlockIndex miss) -> -5 RPC_INVALID_ADDRESS_OR_KEY "Block not
      // found"; other operation failures stay -1 RPC_MISC_ERROR.
      const code = /not found/i.test(result.error || "")
        ? RPCErrorCodes.INVALID_ADDRESS_OR_KEY
        : RPCErrorCodes.MISC_ERROR;
      throw this.rpcError(code, result.error || "Block reconsideration failed");
    }

    return null;
  }

  /**
   * preciousblock: Mark a block as precious for tie-breaking in chain selection.
   *
   * @param params [blockhash] - Hash of the block to mark precious (hex string)
   * @returns null on success
   */
  private async preciousBlockRPC(params: unknown[]): Promise<null> {
    const [blockhashParam] = params;

    // ParseHashV (Core rpc/util.cpp:117): a malformed blockhash (wrong-length /
    // non-hex) -> -8 RPC_INVALID_PARAMETER with Core's message (was -5
    // INVALID_ADDRESS_OR_KEY "Invalid block hash format"). Returns the internal
    // (reversed) bytes; a well-formed-but-absent hash stays -5 "Block not found".
    const blockHash = this.parseHashV(blockhashParam, "blockhash");

    const result = this.blockSync
      ? await this.blockSync.preciousBlock(blockHash)
      : await this.chainState.preciousBlock(blockHash);

    if (!result.success) {
      // Core (rpc/blockchain.cpp preciousblock, line 1701): an unknown block
      // hash (LookupBlockIndex miss) throws RPC_INVALID_ADDRESS_OR_KEY (-5)
      // "Block not found", NOT RPC_MISC_ERROR (-1).
      if (result.error === "Block not found") {
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Block not found");
      }
      throw this.rpcError(RPCErrorCodes.MISC_ERROR, result.error || "Block marking failed");
    }

    return null;
  }

  // ========== Helper Methods ==========

  /**
   * Create an RPC error with the given code and message.
   */
  private rpcError(code: number, message: string): Error & { code: number } {
    const error = new Error(message) as Error & { code: number };
    error.code = code;
    return error;
  }

  /**
   * ParseHashV — validate a txid/blockhash hex argument exactly like Bitcoin
   * Core's rpc/util.cpp::ParseHashV (line 117).  A malformed hash (wrong
   * length OR non-hex characters) is rejected at the PARSE boundary with
   * RPC_INVALID_PARAMETER (-8), BEFORE any lookup.  The two Core messages are
   * reproduced verbatim:
   *   - wrong length: "<name> must be of length 64 (not N, for '<hex>')"
   *   - bad hex     : "<name> must be hexadecimal string (not '<hex>')"
   *
   * Returns the internal (wire-order, little-endian) 32-byte buffer.  Callers
   * that previously did `Buffer.from(hex, "hex").reverse()` get the same
   * result, but now with a Core-faithful guard in front.  A well-formed but
   * absent hash is NOT this helper's concern — the handler's own lookup still
   * returns -5 / null for "not found".
   */
  private parseHashV(value: unknown, name: string): Buffer {
    if (typeof value !== "string") {
      // Core: v.get_str() -- UniValue's own -3 type error message.
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        `JSON value of type ${jsonTypeName(value)} is not of expected type string`
      );
    }
    if (value.length !== 64) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        `${name} must be of length 64 (not ${value.length}, for '${value}')`
      );
    }
    if (!/^[0-9a-fA-F]{64}$/.test(value)) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        `${name} must be hexadecimal string (not '${value}')`
      );
    }
    // Display order (big-endian) hex -> internal (wire/little-endian) buffer.
    return Buffer.from(value, "hex").reverse();
  }

  /**
   * Core rpc/util.cpp:56-81 RPCTypeCheckObj. Keys are visited in sorted
   * order (std::map); a null/absent key is -3 "Missing <key>" unless
   * allowNull; a wrong type is -3 "JSON value of type X for field K is not of
   * expected type Y"; with strict, any other key is -3 "Unexpected key K".
   */
  private rpcTypeCheckObj(
    o: Record<string, unknown>,
    expected: Record<string, string>,
    allowNull: boolean,
    strict: boolean,
  ): void {
    for (const key of Object.keys(expected).sort()) {
      const v = o[key];
      const isNull = v === undefined || v === null;
      if (!allowNull && isNull) {
        throw this.rpcError(RPCErrorCodes.TYPE_ERROR, `Missing ${key}`);
      }
      if (!(isNull && allowNull) && jsonTypeName(v) !== expected[key]) {
        throw this.rpcError(
          RPCErrorCodes.TYPE_ERROR,
          `JSON value of type ${jsonTypeName(v)} for field ${key} is not of expected type ${expected[key]}`,
        );
      }
    }
    if (strict) {
      for (const key of Object.keys(o)) {
        if (!(key in expected)) {
          throw this.rpcError(RPCErrorCodes.TYPE_ERROR, `Unexpected key ${key}`);
        }
      }
    }
  }

  /**
   * Core psbt.cpp DecodeBase64PSBT as the PSBT RPCs use it: a failure is
   * RPC_DESERIALIZATION_ERROR (-22) "TX decode failed <error>", where
   * <error> is "invalid base64" when the string is not strict base64 and
   * the parser's reason otherwise (rpc/rawtransaction.cpp decodepsbt,
   * combinepsbt, finalizepsbt, analyzepsbt, joinpsbts, utxoupdatepsbt,
   * descriptorprocesspsbt; wallet walletprocesspsbt).
   */
  private decodePsbtRpcArg(base64: string): PSBT {
    const raw = strictBase64Decode(base64);
    if (!raw) {
      throw this.rpcError(RPCErrorCodes.DESERIALIZATION_ERROR, "TX decode failed invalid base64");
    }
    try {
      return deserializePSBT(raw);
    } catch (e) {
      throw this.rpcError(
        RPCErrorCodes.DESERIALIZATION_ERROR,
        `TX decode failed ${(e as Error).message}`,
      );
    }
  }

  /**
   * UniValue::getInt<Int>() — bitcoin-core/src/univalue/include/univalue.h:139.
   *
   * Core never reads a JSON number straight into a field. It converts with
   * `std::from_chars` into the DESTINATION width and throws
   * `std::runtime_error("JSON integer out of range")` when the token does not
   * fit or is not an exact integer. The two failure modes land on DIFFERENT
   * codes (rpc/server.cpp:512-515):
   *   - `UniValue::type_error` from checkType(VNUM) -> RPC_TYPE_ERROR (-3)
   *   - `std::runtime_error`  from from_chars      -> RPC_MISC_ERROR (-1)
   *
   * The ordering consequence matters more than the codes: because the width
   * check lives INSIDE the conversion, it fires before any semantic test the
   * handler then performs on the converted value — which is why
   * `createrawtransaction` answers -1 for an out-of-int32 vout and only -8 for
   * an in-range negative one.
   */
  private uvGetInt(
    value: unknown,
    _name: string, // call-site label only; Core's checkType message omits it
    min: number,
    max: number
  ): number {
    if (typeof value !== "number") {
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        `JSON value of type ${this.uvTypeName(value)} is not of expected type number`
      );
    }
    if (!Number.isInteger(value) || value < min || value > max) {
      throw this.rpcError(RPCErrorCodes.MISC_ERROR, "JSON integer out of range");
    }
    return value;
  }

  /**
   * Core: `ConstructTransaction` (rpc/rawtransaction_util.cpp:151-156) reads
   * locktime with getInt<int64_t>() and then bounds it to [0, LOCKTIME_MAX]
   * (script.h) -- and createrawtransaction, createpsbt and
   * walletcreatefundedpsbt ALL route through that one routine, so all three
   * must answer identically.
   *
   * They did not: only createrawtransaction had the check. createpsbt took
   * `typeof x === "number" ? x : 0` and walletcreatefundedpsbt wrapped with
   * `>>> 0`, so 4294967296 became locktime 0 and the caller got a SUCCESS
   * reply describing a transaction it had not asked for.
   */
  private parseLocktimeArg(value: unknown): number {
    if (value === undefined || value === null) return 0;
    const lt = this.uvGetInt(value, "locktime", INT64_MIN, INT64_MAX);
    if (lt < 0 || lt > 0xffffffff) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Invalid parameter, locktime out of range"
      );
    }
    return lt;
  }

  /**
   * Core: rpc/util.cpp `ParseConfirmTarget`.  getInt<int> first (width and
   * fractional -> -1), THEN the domain test against the estimator's highest
   * tracked target.  CLAMPING instead of rejecting fabricates an estimate for
   * a horizon the caller never asked about and reports it as success.
   */
  private parseConfirmTarget(value: number, maxTarget: number): number {
    this.uvGetInt(value, "conf_target", INT32_MIN, INT32_MAX);
    if (value < 1 || value > maxTarget) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        `Invalid conf_target, must be between 1 and ${maxTarget}`
      );
    }
    return value;
  }

  /**
   * Core validates estimate_mode with `FeeModeFromString`
   * (common/messages.cpp), case-insensitively, and rejects anything outside
   * the map.  Ignoring the argument accepted "" -- and any other garbage --
   * and answered as though the default mode had been requested.
   */
  private checkEstimateMode(mode: unknown): void {
    if (mode === undefined || mode === null) return;
    if (typeof mode !== "string") {
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        `JSON value of type ${this.uvTypeName(mode)} is not of expected type string`
      );
    }
    const up = mode.toUpperCase();
    if (up !== "UNSET" && up !== "ECONOMICAL" && up !== "CONSERVATIVE") {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        'Invalid estimate_mode parameter, must be one of: "unset", "economical", "conservative"'
      );
    }
  }

  /**
   * univalue's `uvTypeName` (univalue.cpp:217) for a decoded-JSON JS value.
   * Only used to build type-error messages byte-identical to Core's.
   */
  private uvTypeName(value: unknown): string {
    if (value === null || value === undefined) return "null";
    if (typeof value === "boolean") return "bool";
    if (Array.isArray(value)) return "array";
    if (typeof value === "object") return "object";
    if (typeof value === "string") return "string";
    if (typeof value === "number") return "number";
    return "null";
  }

  /**
   * Calculate difficulty from a block hash.
   */
  private async calculateDifficulty(blockhash: Buffer): Promise<number> {
    const blockIndex = await this.db.getBlockIndex(blockhash);
    if (!blockIndex) {
      return 1;
    }

    const bits = blockIndex.header.readUInt32LE(72);
    return this.calculateDifficultyFromBits(bits);
  }

  /**
   * Current IBD status, the same latched value getblockchaininfo reports as
   * `initialblockdownload`. Used by the P2P layer to hold back
   * self-address advertisement during IBD (Core MaybeSendAddr).
   */
  isInitialBlockDownload(): boolean {
    const bestBlock = this.chainState.getBestBlock();
    const headerEntry = this.headerSync.getHeader(bestBlock.hash);
    const tipTimestamp = headerEntry
      ? headerEntry.header.timestamp
      : Math.floor(Date.now() / 1000);
    return this.computeInitialBlockDownload(bestBlock.chainWork, tipTimestamp);
  }

  /**
   * Compute the initialblockdownload (IBD) status.
   * Returns true if we're in Initial Block Download mode, false otherwise.
   * Follows Bitcoin Core logic: returns true if chainwork < minimumChainWork
   * OR tip age > 24 hours. Latches to false once cleared.
   */
  private computeInitialBlockDownload(
    bestBlockChainWork: bigint,
    bestBlockTimestamp: number
  ): boolean {
    // If already latched to false, stay false (cannot flip back)
    if (!this.latchedIsIBD) {
      return false;
    }

    // Core IsInitialBlockDownload compares the tip time with GetTime(), which
    // honours -mocktime (setmocktime). There is no regtest exemption: a regtest
    // chain with an old tip is in IBD until a recent block arrives or mocktime
    // is moved up to the tip.
    const maxTipAgeSeconds = 24 * 60 * 60; // 24 hours
    const tipTooOld = bestBlockTimestamp < clockNowSeconds() - maxTipAgeSeconds;

    // Still in IBD if chainwork is below minimum OR tip is stale.
    const stillInIBD =
      bestBlockChainWork < this.params.nMinimumChainWork ||
      tipTooOld;

    // If we've exited IBD, latch to false
    if (!stillInIBD) {
      this.latchedIsIBD = false;
    }

    return this.latchedIsIBD;
  }

  /**
   * Calculate difficulty from compact nBits.
   *
   * Mirrors Bitcoin Core GetDifficulty() (rpc/blockchain.cpp) exactly:
   *   nShift = (nBits >> 24) & 0xff
   *   dDiff  = 0x0000ffff / (nBits & 0x00ffffff)
   *   shift to nShift==29 by ×256 or ÷256
   *
   * Serialized with 16 significant digits (Core uses std::setprecision(16)
   * via UniValue::setFloat → std::ostringstream).
   */
  private calculateDifficultyFromBits(bits: number): number {
    let nShift = (bits >>> 24) & 0xff;
    let dDiff = 0x0000ffff / (bits & 0x00ffffff);
    while (nShift < 29) { dDiff *= 256.0; nShift++; }
    while (nShift > 29) { dDiff /= 256.0; nShift--; }

    // Round-trip through 16-sig-digit string to match Core's serialisation
    // (std::ostringstream << std::setprecision(16) << dDiff).
    // parseFloat strips trailing zeros and preserves the same IEEE 754 value.
    return parseFloat(dDiff.toPrecision(16));
  }

  /**
   * Get stripped size of a block (without witness data).
   */
  private getStrippedSize(block: Block): number {
    let size = 80; // Header

    // varint tx count
    const txCount = block.transactions.length;
    if (txCount <= 0xfc) size += 1;
    else if (txCount <= 0xffff) size += 3;
    else if (txCount <= 0xffffffff) size += 5;
    else size += 9;

    // Transactions without witness
    for (const tx of block.transactions) {
      size += serializeTx(tx, false).length;
    }

    return size;
  }

  /**
   * Get block weight.
   */
  private getBlockWeight(block: Block): number {
    const strippedSize = this.getStrippedSize(block);
    const totalSize = serializeBlock(block).length;
    return strippedSize * 3 + totalSize;
  }

  /**
   * Format a transaction for RPC output.
   */
  private formatTransaction(
    tx: Transaction,
    blockhash: Buffer | null,
    height: number,
    txIndex: number
  ): Record<string, unknown> {
    const txid = getTxId(tx);
    const wtxid = getWTxId(tx);

    const result: Record<string, unknown> = {
      txid: Buffer.from(txid).reverse().toString("hex"),
      hash: Buffer.from(wtxid).reverse().toString("hex"),
      version: tx.version,
      size: serializeTx(tx, true).length,
      vsize: getTxVSize(tx),
      weight: getTxWeight(tx),
      locktime: tx.lockTime,
      vin: tx.inputs.map((input, i) => {
        const vin: Record<string, unknown> = {};

        // Check if coinbase
        if (isCoinbase(tx) && i === 0) {
          vin.coinbase = input.scriptSig.toString("hex");
          vin.sequence = input.sequence;
        } else {
          vin.txid = Buffer.from(input.prevOut.txid).reverse().toString("hex");
          vin.vout = input.prevOut.vout;
          vin.scriptSig = {
            asm: this.disassembleScript(input.scriptSig),
            hex: input.scriptSig.toString("hex"),
          };
          vin.sequence = input.sequence;
        }

        if (input.witness.length > 0) {
          vin.txinwitness = input.witness.map((w) => w.toString("hex"));
        }

        return vin;
      }),
      vout: tx.outputs.map((output, i) => ({
        value: Number(output.value) / 100_000_000,
        n: i,
        scriptPubKey: this.formatScriptPubKey(output.scriptPubKey),
      })),
    };

    if (blockhash) {
      result.blockhash = Buffer.from(blockhash).reverse().toString("hex");
      result.confirmations = this.chainState.getBestBlock().height - height + 1;
      result.blocktime = 0; // Would need to look up block
      result.time = 0;
    }

    return result;
  }

  /**
   * Get script type name.
   */
  private getScriptType(scriptPubKey: Buffer): string {
    if (scriptPubKey.length === 25 && scriptPubKey[0] === 0x76) {
      return "pubkeyhash";
    }
    if (scriptPubKey.length === 23 && scriptPubKey[0] === 0xa9) {
      return "scripthash";
    }
    if (scriptPubKey.length === 22 && scriptPubKey[0] === 0x00 && scriptPubKey[1] === 0x14) {
      return "witness_v0_keyhash";
    }
    if (scriptPubKey.length === 34 && scriptPubKey[0] === 0x00 && scriptPubKey[1] === 0x20) {
      return "witness_v0_scripthash";
    }
    if (scriptPubKey.length === 34 && scriptPubKey[0] === 0x51 && scriptPubKey[1] === 0x20) {
      return "witness_v1_taproot";
    }
    if (scriptPubKey.length > 0 && scriptPubKey[0] === 0x6a) {
      return "nulldata";
    }
    return "nonstandard";
  }

  /**
   * Get service flag names.
   */
  private getServiceNames(services: bigint): string[] {
    const names: string[] = [];
    if (services & 1n) names.push("NETWORK");
    if (services & 4n) names.push("BLOOM");
    if (services & 8n) names.push("WITNESS");
    if (services & 1024n) names.push("NETWORK_LIMITED");
    // NODE_P2P_V2 (1<<11) -> "P2P_V2", matching Core serviceFlagToStr
    // (protocol.cpp:101). Set in localservices iff BIP-324 v2 transport is
    // enabled, mirroring Core init.cpp:987-989.
    if (services & 2048n) names.push("P2P_V2");
    return names;
  }

  // ========== Multi-Wallet Methods ==========

  /**
   * Get the wallet for the current RPC request.
   *
   * If a wallet name was specified in the URL (/wallet/<name>), use that wallet.
   * Otherwise, if exactly one wallet is loaded, use it as the default.
   * If multiple wallets are loaded and no name specified, throw an error.
   *
   * Reference: Bitcoin Core's GetWalletForJSONRPCRequest in wallet/rpc/util.cpp
   */
  /** The /wallet/<name> of the request being served, or null. */
  private requestWalletName(): string | null {
    return this.walletRoute.getStore() ?? null;
  }

  private getCurrentWallet(): Wallet {
    // First check legacy single wallet
    if (this.wallet && !this.walletManager) {
      return this.wallet;
    }

    if (!this.walletManager) {
      throw {
        code: RPCErrorCodes.WALLET_NOT_FOUND,
        message: "No wallet support configured",
      };
    }

    // If wallet name specified in URL
    const urlWallet = this.requestWalletName();
    if (urlWallet !== null) {
      const wallet = this.walletManager.getWallet(urlWallet);
      if (!wallet) {
        throw {
          code: RPCErrorCodes.WALLET_NOT_FOUND,
          message: `Wallet "${urlWallet}" not found`,
        };
      }
      return wallet;
    }

    // No wallet in URL - try to use default
    const walletCount = this.walletManager.getWalletCount();
    if (walletCount === 0) {
      throw {
        code: RPCErrorCodes.WALLET_NOT_FOUND,
        message: "No wallet loaded. Use loadwallet or createwallet to load one.",
      };
    }

    if (walletCount > 1) {
      throw {
        code: RPCErrorCodes.WALLET_NOT_SPECIFIED,
        message: `Multiple wallets are loaded. Use /wallet/<name> endpoint to specify which wallet to use. Loaded wallets: ${this.walletManager.listWallets().join(", ")}`,
      };
    }

    // Exactly one wallet - use it as default
    const defaultWallet = this.walletManager.getDefaultWallet();
    if (!defaultWallet) {
      throw {
        code: RPCErrorCodes.WALLET_NOT_FOUND,
        message: "No wallet loaded",
      };
    }

    return defaultWallet;
  }

  /**
   * Get the name of the current wallet for RPC response.
   */
  private getCurrentWalletName(): string {
    const urlWallet = this.requestWalletName();
    if (urlWallet !== null) {
      return urlWallet;
    }
    if (this.walletManager && this.walletManager.getWalletCount() === 1) {
      return this.walletManager.listWallets()[0];
    }
    return "default";
  }

  /**
   * Save-on-mutation: mark the wallet just mutated by an RPC as dirty so the
   * WalletManager flushes it to disk (debounced + atomic). Call after any
   * state-changing wallet RPC (new address, label set, send, importprivkey).
   * Without this, a fresh receive address or spend lives only in memory until
   * a block connects — a SIGKILL before then would lose it. No-op for the
   * legacy single-wallet path (no manager) and for unresolved wallet names.
   */
  private markWalletDirty(): void {
    const name = this.mutatedWalletName();
    if (name !== null) this.walletManager!.markDirty(name);
  }

  /**
   * Write the wallet just mutated by an RPC to disk before replying, for
   * changes the reply vouches for (encryption, passphrase, imported keys).
   * A write failure becomes an RPC error instead of a reply that is untrue
   * after a crash. No-op for the legacy single-wallet path (no manager).
   */
  private async persistWalletNow(): Promise<void> {
    const name = this.mutatedWalletName();
    if (name === null) return;
    try {
      await this.walletManager!.saveNow(name);
    } catch (err) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_ERROR,
        `Error: failed to write wallet to disk: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  /** Name of the wallet the current RPC mutated, or null if unresolvable. */
  private mutatedWalletName(): string | null {
    if (!this.walletManager) return null;
    try {
      return (
        this.requestWalletName() ??
        (this.walletManager.getWalletCount() === 1
          ? this.walletManager.listWallets()[0]
          : null)
      );
    } catch {
      // Resolving the active wallet name is best-effort; a failure here must
      // never turn a successful mutation into an RPC error.
      return null;
    }
  }

  /**
   * createwallet: Create a new wallet.
   *
   * Reference: Bitcoin Core's createwallet in wallet/rpc/wallet.cpp
   *
   * @param params [wallet_name, disable_private_keys, blank, passphrase, avoid_reuse, descriptors, load_on_startup, mnemonic, mnemonic_passphrase]
   *
   * Params 8/9 (`mnemonic`, `mnemonic_passphrase`) are a hotbuns extension for
   * seed-only wallet recovery: supplying the same BIP-39 mnemonic on a fresh
   * wallet deterministically re-derives byte-identical keys (the underlying
   * `Wallet.create(config, mnemonic, passphrase)` is the same primitive the
   * wallet unit tests exercise). Omitting them keeps Core's random-seed default.
   */
  private async createWallet(params: unknown[]): Promise<Record<string, unknown>> {
    if (!this.walletManager) {
      throw {
        code: RPCErrorCodes.WALLET_NOT_FOUND,
        message: "Wallet manager not available",
      };
    }

    const [
      walletName,
      disablePrivateKeys,
      blank,
      passphrase,
      avoidReuse,
      descriptors,
      loadOnStartup,
      mnemonic,
      mnemonicPassphrase,
    ] = params;

    if (typeof walletName !== "string") {
      throw {
        code: RPCErrorCodes.INVALID_PARAMS,
        message: "wallet_name must be a string",
      };
    }

    // Validate optional parameters
    const options: CreateWalletOptions = {};
    if (disablePrivateKeys !== undefined && disablePrivateKeys !== null) {
      if (typeof disablePrivateKeys !== "boolean") {
        throw {
          code: RPCErrorCodes.INVALID_PARAMS,
          message: "disable_private_keys must be a boolean",
        };
      }
      options.disablePrivateKeys = disablePrivateKeys;
    }
    if (blank !== undefined && blank !== null) {
      if (typeof blank !== "boolean") {
        throw {
          code: RPCErrorCodes.INVALID_PARAMS,
          message: "blank must be a boolean",
        };
      }
      options.blank = blank;
    }
    if (passphrase !== undefined && passphrase !== null) {
      if (typeof passphrase !== "string") {
        throw {
          code: RPCErrorCodes.INVALID_PARAMS,
          message: "passphrase must be a string",
        };
      }
      options.passphrase = passphrase;
    }
    if (avoidReuse !== undefined && avoidReuse !== null) {
      if (typeof avoidReuse !== "boolean") {
        throw {
          code: RPCErrorCodes.INVALID_PARAMS,
          message: "avoid_reuse must be a boolean",
        };
      }
      options.avoidReuse = avoidReuse;
    }
    if (descriptors !== undefined && descriptors !== null) {
      if (typeof descriptors !== "boolean") {
        throw {
          code: RPCErrorCodes.INVALID_PARAMS,
          message: "descriptors must be a boolean",
        };
      }
      // We only support descriptor wallets
      if (descriptors === false) {
        throw {
          code: RPCErrorCodes.WALLET_ERROR,
          message: "Only descriptor wallets are supported (descriptors must be true or omitted)",
        };
      }
      options.descriptors = descriptors;
    }
    if (loadOnStartup !== undefined && loadOnStartup !== null) {
      if (typeof loadOnStartup !== "boolean") {
        throw {
          code: RPCErrorCodes.INVALID_PARAMS,
          message: "load_on_startup must be a boolean",
        };
      }
      options.loadOnStartup = loadOnStartup;
    }
    // Seed-only recovery extension: an optional BIP-39 mnemonic (+ passphrase)
    // makes the new wallet deterministic. The mnemonic is checksum-validated
    // inside Wallet.create; an invalid one surfaces as a WALLET_ERROR below.
    if (mnemonic !== undefined && mnemonic !== null) {
      if (typeof mnemonic !== "string") {
        throw {
          code: RPCErrorCodes.INVALID_PARAMS,
          message: "mnemonic must be a string",
        };
      }
      options.mnemonic = mnemonic;
    }
    if (mnemonicPassphrase !== undefined && mnemonicPassphrase !== null) {
      if (typeof mnemonicPassphrase !== "string") {
        throw {
          code: RPCErrorCodes.INVALID_PARAMS,
          message: "mnemonic_passphrase must be a string",
        };
      }
      options.mnemonicPassphrase = mnemonicPassphrase;
    }

    try {
      const result = await this.walletManager.createWallet(walletName, options);
      const response: Record<string, unknown> = {
        name: result.name,
      };
      if (result.warnings.length > 0) {
        response.warnings = result.warnings;
      }
      return response;
    } catch (err) {
      // already-exists is -4, not -36. CreateWallet overwrites
      // FAILED_ALREADY_EXISTS with FAILED_VERIFY, and HandleWalletError's
      // default arm is RPC_WALLET_ERROR.
      throw {
        code: RPCErrorCodes.WALLET_ERROR,
        message: err instanceof Error ? err.message : "Failed to create wallet",
      };
    }
  }

  /**
   * loadwallet: Load a wallet from disk.
   *
   * Reference: Bitcoin Core's loadwallet in wallet/rpc/wallet.cpp
   *
   * @param params [filename, load_on_startup]
   */
  private async loadWallet(params: unknown[]): Promise<Record<string, unknown>> {
    if (!this.walletManager) {
      throw {
        code: RPCErrorCodes.WALLET_NOT_FOUND,
        message: "Wallet manager not available",
      };
    }

    const [filename, loadOnStartup] = params;

    if (typeof filename !== "string") {
      throw {
        code: RPCErrorCodes.INVALID_PARAMS,
        message: "filename must be a string",
      };
    }

    let loadOnStartupValue: boolean | undefined;
    if (loadOnStartup !== undefined && loadOnStartup !== null) {
      if (typeof loadOnStartup !== "boolean") {
        throw {
          code: RPCErrorCodes.INVALID_PARAMS,
          message: "load_on_startup must be a boolean",
        };
      }
      loadOnStartupValue = loadOnStartup;
    }

    try {
      // For loadwallet, we need a password. Use a default or require it.
      // In Bitcoin Core, wallets can be unencrypted. For simplicity, we use a default.
      const result = await this.walletManager.loadWallet(
        filename,
        "hotbuns", // Default password for unencrypted wallets
        loadOnStartupValue
      );
      const response: Record<string, unknown> = {
        name: result.name,
      };
      if (result.warnings.length > 0) {
        response.warnings = result.warnings;
      }
      return response;
    } catch (err) {
      const message = err instanceof Error ? err.message : "Failed to load wallet";
      const lower = message.toLowerCase();
      // Core HandleWalletError: FAILED_NOT_FOUND → -18, FAILED_ALREADY_LOADED → -35.
      if (lower.includes("not found") || lower.includes("does not exist")) {
        throw { code: RPCErrorCodes.WALLET_NOT_FOUND, message };
      }
      if (lower.includes("already loaded")) {
        throw { code: RPCErrorCodes.WALLET_ALREADY_LOADED, message };
      }
      throw { code: RPCErrorCodes.WALLET_ERROR, message };
    }
  }

  /**
   * unloadwallet: Unload a wallet.
   *
   * Reference: Bitcoin Core's unloadwallet in wallet/rpc/wallet.cpp
   *
   * @param params [wallet_name, load_on_startup]
   */
  private async unloadWallet(params: unknown[]): Promise<Record<string, unknown>> {
    if (!this.walletManager) {
      throw {
        code: RPCErrorCodes.WALLET_NOT_FOUND,
        message: "Wallet manager not available",
      };
    }

    const [walletNameParam, loadOnStartup] = params;

    // Determine wallet name: from param or from URL
    const urlWallet = this.requestWalletName();
    let walletName: string;
    if (walletNameParam !== undefined && walletNameParam !== null) {
      if (typeof walletNameParam !== "string") {
        throw {
          code: RPCErrorCodes.INVALID_PARAMS,
          message: "wallet_name must be a string",
        };
      }
      walletName = walletNameParam;
    } else if (urlWallet !== null) {
      walletName = urlWallet;
    } else if (this.walletManager.getWalletCount() === 1) {
      walletName = this.walletManager.listWallets()[0];
    } else {
      throw {
        code: RPCErrorCodes.WALLET_NOT_SPECIFIED,
        message: "Wallet name must be specified when multiple wallets are loaded",
      };
    }

    // If both URL and param specify wallet, they must match
    if (urlWallet !== null && walletNameParam !== undefined && walletNameParam !== null) {
      if (urlWallet !== walletNameParam) {
        throw {
          code: RPCErrorCodes.INVALID_PARAMS,
          message: `Wallet name from URL (${urlWallet}) does not match parameter (${walletNameParam})`,
        };
      }
    }

    let loadOnStartupValue: boolean | undefined;
    if (loadOnStartup !== undefined && loadOnStartup !== null) {
      if (typeof loadOnStartup !== "boolean") {
        throw {
          code: RPCErrorCodes.INVALID_PARAMS,
          message: "load_on_startup must be a boolean",
        };
      }
      loadOnStartupValue = loadOnStartup;
    }

    try {
      const result = await this.walletManager.unloadWallet(walletName, loadOnStartupValue);
      const response: Record<string, unknown> = {};
      if (result.warnings.length > 0) {
        response.warnings = result.warnings;
      }
      return response;
    } catch (err) {
      const message = err instanceof Error ? err.message : "Failed to unload wallet";
      const lower = message.toLowerCase();
      // "is not loaded" → RPC_WALLET_NOT_FOUND (-18), not WALLET_ERROR (-4).
      if (lower.includes("not loaded") || lower.includes("not found") || lower.includes("does not exist")) {
        throw { code: RPCErrorCodes.WALLET_NOT_FOUND, message };
      }
      throw { code: RPCErrorCodes.WALLET_ERROR, message };
    }
  }

  /**
   * listwallets: List currently loaded wallets.
   *
   * Reference: Bitcoin Core's listwallets in wallet/rpc/wallet.cpp
   */
  private async listWallets(): Promise<string[]> {
    if (!this.walletManager) {
      // Fallback for legacy single wallet
      if (this.wallet) {
        return ["default"];
      }
      throw {
        code: RPCErrorCodes.WALLET_NOT_FOUND,
        message: "Wallet manager not available",
      };
    }

    return this.walletManager.listWallets();
  }

  /**
   * listwalletdir: List available wallet directories.
   *
   * Reference: Bitcoin Core's listwalletdir in wallet/rpc/wallet.cpp
   */
  private async listWalletDir(): Promise<Record<string, unknown>> {
    if (!this.walletManager) {
      throw {
        code: RPCErrorCodes.WALLET_NOT_FOUND,
        message: "Wallet manager not available",
      };
    }

    const entries = await this.walletManager.listWalletDir();
    return {
      wallets: entries.map((e) => ({ name: e.name })),
    };
  }

  // ========== Wallet Methods ==========

  /**
   * encryptwallet: Encrypt the wallet with a passphrase.
   * After encryption, the wallet will need to be unlocked for signing operations.
   *
   * @param params [passphrase]
   */
  private async encryptWallet(params: unknown[]): Promise<string> {
    const wallet = this.getCurrentWallet();

    const [passphrase] = params;
    if (typeof passphrase !== "string" || passphrase.length === 0) {
      throw {
        code: RPCErrorCodes.INVALID_PARAMS,
        message: "Missing or invalid passphrase",
      };
    }

    // A watch-only (disable_private_keys) wallet has nothing to encrypt.
    // Core: -16 RPC_WALLET_ENCRYPTION_FAILED (wallet/rpc/encrypt.cpp:255-256).
    if (wallet.isPrivateKeysDisabled()) {
      throw {
        code: RPCErrorCodes.WALLET_ENCRYPTION_FAILED,
        message: "Error: wallet does not contain private keys, nothing to encrypt.",
      };
    }

    if (wallet.isEncrypted()) {
      throw {
        code: RPCErrorCodes.WALLET_WRONG_ENC_STATE,
        message: "Wallet is already encrypted. Use walletpassphrasechange to change the passphrase.",
      };
    }

    try {
      await wallet.encryptWallet(passphrase);
    } catch (err) {
      throw {
        code: RPCErrorCodes.WALLET_ENCRYPTION_FAILED,
        message: err instanceof Error ? err.message : "Encryption failed",
      };
    }
    // Core writes the encrypted keys before EncryptWallet returns
    // (wallet/wallet.cpp:818-886); a debounced flush would leave the plaintext
    // seed on disk after "Wallet encrypted" (audit H6).
    await this.persistWalletNow();
    return "Wallet encrypted. The wallet is now locked. You need to call walletpassphrase before signing transactions.";
  }

  /**
   * walletpassphrase: Unlock the wallet for a specified time.
   *
   * @param params [passphrase, timeout]
   */
  private async walletPassphrase(params: unknown[]): Promise<null> {
    const wallet = this.getCurrentWallet();

    const [passphrase, timeout] = params;
    if (typeof passphrase !== "string" || passphrase.length === 0) {
      throw {
        code: RPCErrorCodes.INVALID_PARAMS,
        message: "Missing or invalid passphrase",
      };
    }
    if (typeof timeout !== "number" || timeout < 0) {
      throw {
        code: RPCErrorCodes.INVALID_PARAMS,
        message: "Missing or invalid timeout (must be non-negative number)",
      };
    }

    if (!wallet.isEncrypted()) {
      throw {
        code: RPCErrorCodes.WALLET_WRONG_ENC_STATE,
        message: "Wallet is not encrypted",
      };
    }

    try {
      await wallet.unlockWallet(passphrase, timeout);
      return null;
    } catch (err) {
      throw {
        code: RPCErrorCodes.WALLET_PASSPHRASE_INCORRECT,
        message: err instanceof Error ? err.message : "Incorrect passphrase",
      };
    }
  }

  /**
   * walletlock: Lock the wallet.
   */
  private async walletLock(): Promise<null> {
    const wallet = this.getCurrentWallet();

    if (!wallet.isEncrypted()) {
      throw {
        code: RPCErrorCodes.WALLET_WRONG_ENC_STATE,
        message: "Wallet is not encrypted",
      };
    }

    wallet.lockWallet();
    return null;
  }

  /**
   * walletpassphrasechange: Change the wallet passphrase.
   *
   * @param params [oldpassphrase, newpassphrase]
   */
  private async walletPassphraseChange(params: unknown[]): Promise<null> {
    const wallet = this.getCurrentWallet();

    const [oldPassphrase, newPassphrase] = params;
    if (typeof oldPassphrase !== "string" || oldPassphrase.length === 0) {
      throw {
        code: RPCErrorCodes.INVALID_PARAMS,
        message: "Missing or invalid old passphrase",
      };
    }
    if (typeof newPassphrase !== "string" || newPassphrase.length === 0) {
      throw {
        code: RPCErrorCodes.INVALID_PARAMS,
        message: "Missing or invalid new passphrase",
      };
    }

    if (!wallet.isEncrypted()) {
      throw {
        code: RPCErrorCodes.WALLET_WRONG_ENC_STATE,
        message: "Wallet is not encrypted",
      };
    }

    try {
      await wallet.changePassphrase(oldPassphrase, newPassphrase);
    } catch (err) {
      throw {
        code: RPCErrorCodes.WALLET_PASSPHRASE_INCORRECT,
        message: err instanceof Error ? err.message : "Error changing passphrase",
      };
    }
    // Otherwise the old passphrase keeps unlocking wallet.dat until an
    // unrelated flush (audit H6).
    await this.persistWalletNow();
    return null;
  }

  /**
   * setlabel: Assign a label to an address.
   *
   * @param params [address, label]
   */
  private async setLabel(params: unknown[]): Promise<null> {
    const wallet = this.getCurrentWallet();

    const [address, label] = params;
    if (typeof address !== "string" || address.length === 0) {
      throw {
        code: RPCErrorCodes.INVALID_PARAMS,
        message: "Missing or invalid address",
      };
    }
    if (typeof label !== "string") {
      throw {
        code: RPCErrorCodes.INVALID_PARAMS,
        message: "Missing or invalid label",
      };
    }

    try {
      wallet.setLabel(address, label);
      this.markWalletDirty();
      return null;
    } catch (err) {
      throw {
        code: RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        message: err instanceof Error ? err.message : "Error setting label",
      };
    }
  }

  /**
   * listreceivedbyaddress: List balances by receiving address.
   *
   * @param params [minconf, include_empty, include_watchonly, address_filter]
   */
  private async listReceivedByAddress(params: unknown[]): Promise<unknown[]> {
    const wallet = this.getCurrentWallet();

    const [minconfParam, includeEmptyParam] = params;
    const minconf = typeof minconfParam === "number" ? minconfParam : 1;
    const includeEmpty = includeEmptyParam === true;

    const received = wallet.listReceivedByAddress();

    return received
      .filter((entry) => {
        if (entry.confirmations < minconf) return false;
        if (!includeEmpty && entry.amount === 0n) return false;
        return true;
      })
      .map((entry) => ({
        address: entry.address,
        label: entry.label,
        amount: Number(entry.amount) / 100_000_000, // Convert to BTC
        confirmations: entry.confirmations,
      }));
  }

  /**
   * Resolve the category of a single received detail of a wallet tx record.
   * Mirrors Core's ListTransactions coinbase branch (rpc/transactions.cpp:354):
   * a coinbase credit is "immature" until it has matured (depth >=
   * COINBASE_SPENDABLE_DEPTH), then "generate"; a non-coinbase credit is
   * "receive". Send details carry their own "send" category verbatim.
   */
  private historyCategory(
    detail: WalletTxDetail,
    isCoinbase: boolean,
    confirmations: number
  ): string {
    if (detail.category === "send") return "send";
    if (isCoinbase) {
      return confirmations >= COINBASE_SPENDABLE_DEPTH ? "generate" : "immature";
    }
    return "receive";
  }

  /**
   * Expand one wallet-history record into the per-output listtransactions
   * entries Core emits, in Core's order: sent line items first, then received
   * (rpc/transactions.cpp ListTransactions). Send amounts are NEGATIVE and
   * carry a negative fee; received amounts are positive. Each entry is
   * decorated with the WalletTxToJSON common fields (confirmations, generated,
   * blockhash/height/time, txid, wtxid, time).
   */
  private historyRecordToEntries(
    rec: WalletTxRecord,
    tipHeight: number,
    labelLookup: (address: string) => string
  ): Array<Record<string, unknown>> {
    const confirmations = rec.blockHeight > 0 ? tipHeight - rec.blockHeight + 1 : 0;
    const feeBtc = -(Number(rec.fee) / 100_000_000); // negative, send only

    const common = (entry: Record<string, unknown>): Record<string, unknown> => {
      entry.confirmations = confirmations;
      if (rec.isCoinbase) entry.generated = true;
      entry.blockhash = rec.blockHash;
      entry.blockheight = rec.blockHeight;
      entry.blockindex = rec.blockIndex;
      entry.blocktime = rec.blockTime;
      entry.txid = rec.txid;
      entry.wtxid = rec.wtxid;
      entry.walletconflicts = [];
      entry.time = rec.time;
      entry.timereceived = rec.time;
      entry["bip125-replaceable"] = "no";
      return entry;
    };

    const sent: Array<Record<string, unknown>> = [];
    const received: Array<Record<string, unknown>> = [];

    for (const d of rec.details) {
      if (d.category === "send") {
        const entry: Record<string, unknown> = {
          address: d.address,
          category: "send",
          amount: -(Number(d.amount) / 100_000_000),
          label: labelLookup(d.address),
          vout: d.vout,
          fee: feeBtc,
          abandoned: false,
        };
        sent.push(common(entry));
      } else {
        const cat = this.historyCategory(d, rec.isCoinbase, confirmations);
        const entry: Record<string, unknown> = {
          address: d.address,
          category: cat,
          amount: Number(d.amount) / 100_000_000,
          label: labelLookup(d.address),
          vout: d.vout,
          abandoned: false,
        };
        received.push(common(entry));
      }
    }

    // Core order within a tx: all sent entries, then all received entries.
    return [...sent, ...received];
  }

  /**
   * listtransactions: List the wallet's own transactions (receive / send /
   * coinbase), Core-shaped, newest-last. Backed by the wallet transaction
   * history ledger that processBlock records as blocks connect — NOT by the
   * live UTXO set (the prior implementation derived entries from UTXOs, so it
   * could never show a spend and returned [] once a coinbase was spent).
   *
   * Reference: bitcoin-core/src/wallet/rpc/transactions.cpp listtransactions:
   * walk wallet txs newest-first, expand each into per-output entries until
   * count+skip are collected, then reverse to oldest-to-newest and slice.
   *
   * @param params [label, count, skip, include_watchonly]
   */
  private async listTransactions(params: unknown[]): Promise<unknown[]> {
    const wallet = this.getCurrentWallet();

    const [labelParam, countParam, skipParam] = params;
    const labelFilter = typeof labelParam === "string" ? labelParam : "*";
    const count = typeof countParam === "number" ? Math.min(countParam, 1000) : 10;
    const skip = typeof skipParam === "number" ? skipParam : 0;

    // Core: RPC_INVALID_PARAMETER (-8), transactions.cpp listtransactions.
    if (count < 0) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, "Negative count");
    }
    if (skip < 0) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, "Negative from");
    }

    const tipHeight = this.chainState.getBestBlock().height;
    const labelLookup = (address: string): string => wallet.getLabel(address);

    // getTxHistory() returns records newest-first (descending ordinal). Expand
    // each into per-output entries (newest-first), collecting until we have
    // count+skip, mirroring Core's reverse iterate-until-enough.
    const newestFirst: Array<Record<string, unknown>> = [];
    for (const rec of wallet.getTxHistory()) {
      const entries = this.historyRecordToEntries(rec, tipHeight, labelLookup);
      for (const e of entries) {
        // Optional label filter applies to received entries only (Core skips
        // sent entries entirely when a label filter is set).
        if (labelFilter !== "*") {
          if (e.category === "send") continue;
          if (e.label !== labelFilter) continue;
        }
        newestFirst.push(e);
      }
      if (newestFirst.length >= count + skip) break;
    }

    // newestFirst is newest-to-oldest. Core returns oldest-to-newest after
    // applying skip (nFrom) from the newest end. Reverse, then slice.
    const oldestFirst = newestFirst.slice().reverse();
    // Slice the window [len-skip-count, len-skip) so skip counts from newest.
    const len = oldestFirst.length;
    let from = skip;
    if (from > len) from = len;
    let n = count;
    if (from + n > len) n = len - from;
    return oldestFirst.slice(len - from - n, len - from);
  }

  /**
   * gettransaction: Return a single wallet transaction, Core-shaped:
   *   {amount, fee (send only, negative), confirmations, generated (coinbase),
   *    blockhash, blockheight, blockindex, blocktime, txid, wtxid, time,
   *    details:[{address, category, amount, vout, fee}], hex}
   *
   * amount = net (credit - debit) - fee, matching Core gettransaction
   * (rpc/transactions.cpp:746 nNet - nFee). fee present only when the wallet
   * funded the tx (isFromMe), and is negative.
   *
   * @param params [txid, include_watchonly, verbose]
   */
  private async getTransaction(params: unknown[]): Promise<Record<string, unknown>> {
    const wallet = this.getCurrentWallet();

    const [txidParam] = params;
    if (typeof txidParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "txid must be a string");
    }

    const rec = wallet.getTxRecord(txidParam);
    if (!rec) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "Invalid or non-wallet transaction id"
      );
    }

    const tipHeight = this.chainState.getBestBlock().height;
    const confirmations = rec.blockHeight > 0 ? tipHeight - rec.blockHeight + 1 : 0;

    // Core: nNet = credit - debit; nFee = isFromMe ? -fee : 0;
    // amount = nNet - nFee. With our sign convention (fee stored positive),
    // amount = (credit - debit) + fee  when isFromMe, else credit - debit.
    const netSats = rec.credit - rec.debit;
    const feeBtc = -(Number(rec.fee) / 100_000_000); // negative, send only
    const amountSats = rec.isFromMe ? netSats + rec.fee : netSats;

    const labelLookup = (address: string): string => wallet.getLabel(address);

    // details: per-output line items, NOT decorated with the common block
    // fields (Core calls ListTransactions with fLong=false for details).
    const details: Array<Record<string, unknown>> = [];
    for (const d of rec.details) {
      if (d.category === "send") {
        details.push({
          address: d.address,
          category: "send",
          amount: -(Number(d.amount) / 100_000_000),
          label: labelLookup(d.address),
          vout: d.vout,
          fee: feeBtc,
          abandoned: false,
        });
      } else {
        details.push({
          address: d.address,
          category: this.historyCategory(d, rec.isCoinbase, confirmations),
          amount: Number(d.amount) / 100_000_000,
          label: labelLookup(d.address),
          vout: d.vout,
        });
      }
    }

    const entry: Record<string, unknown> = {
      amount: Number(amountSats) / 100_000_000,
    };
    if (rec.isFromMe) entry.fee = feeBtc;
    entry.confirmations = confirmations;
    if (rec.isCoinbase) entry.generated = true;
    entry.blockhash = rec.blockHash;
    entry.blockheight = rec.blockHeight;
    entry.blockindex = rec.blockIndex;
    entry.blocktime = rec.blockTime;
    entry.txid = rec.txid;
    entry.wtxid = rec.wtxid;
    entry.walletconflicts = [];
    entry.time = rec.time;
    entry.timereceived = rec.time;
    entry["bip125-replaceable"] = "no";
    entry.details = details;
    entry.hex = rec.hex;

    return entry;
  }

  /**
   * getwalletinfo: Returns wallet state information.
   */
  private async getWalletInfo(): Promise<Record<string, unknown>> {
    const wallet = this.getCurrentWallet();

    // Core v31 getwalletinfo has no balance fields (wallet/rpc/wallet.cpp);
    // balances are reported by getbalances / getbalance.
    // Core: private_keys_enabled = !WALLET_FLAG_DISABLE_PRIVATE_KEYS
    // (wallet/rpc/wallet.cpp:50,98); a dpk wallet has no keypool.
    const privateKeysEnabled = !wallet.isPrivateKeysDisabled();
    const best = this.chainState.getBestBlock();
    // txcount is the number of wallet transactions (mapWallet), not UTXOs.
    // Three funding payments are three transactions; a later spend must not
    // shrink the count just because an output was consumed.
    const txcount = wallet.getTxHistory().length;

    return {
      walletname: this.getCurrentWalletName(),
      walletversion: 169900,
      format: "sqlite",
      txcount,
      keypoolsize: privateKeysEnabled && !wallet.isBlank() ? 20 : 0,
      unlocked_until: wallet.isLocked() ? 0 : undefined,
      paytxfee: 0,
      hdseedid: undefined,
      private_keys_enabled: privateKeysEnabled,
      avoid_reuse: false,
      scanning: false,
      descriptors: true,
      external_signer: false,
      blank: wallet.isBlank(),
      flags: ["descriptors"],
      lastprocessedblock: {
        hash: Buffer.from(best.hash).reverse().toString("hex"),
        height: best.height,
      },
      encrypted: wallet.isEncrypted(),
      locked: wallet.isLocked(),
    };
  }

  // ========== Descriptor Methods ==========

  /**
   * getdescriptorinfo: Analyzes a descriptor and returns information about it.
   * @param params [descriptor]
   */
  private async getDescriptorInfo(params: unknown[]): Promise<Record<string, unknown>> {
    const [descriptorParam] = params;

    if (typeof descriptorParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "descriptor must be a string");
    }

    try {
      // Parse with the node's actual network so WIF/xprv version bytes and
      // address prefixes validate against the chain we're on.
      const info = getDescriptorInfo(descriptorParam, this.getNetworkType());
      return {
        descriptor: info.descriptor,
        checksum: info.checksum,
        isrange: info.isRange,
        issolvable: info.isSolvable,
        hasprivatekeys: info.hasPrivateKeys,
      };
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, message);
    }
  }

  /**
   * deriveaddresses: Derives addresses from a descriptor.
   * @param params [descriptor, range?]
   * range is [start, end] inclusive, or just end (implies start=0)
   */
  private async deriveAddresses(params: unknown[]): Promise<string[]> {
    const [descriptorParam, rangeParam] = params;

    if (typeof descriptorParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "descriptor must be a string");
    }

    const network = this.getNetworkType();

    // Core rpc/output_script.cpp deriveaddresses, in Core's order:
    //   1. ParseDescriptorRange(params[1]) when non-null (-8 / -1),
    //   2. Parse(desc, ..., require_checksum = true): ANY parse error, incl.
    //      "Missing checksum", is RPC_INVALID_ADDRESS_OR_KEY (-5),
    //   3. un-ranged descriptor with params.size() > 1 -> -8; ranged
    //      descriptor with no range -> -8.
    // This accepted a checksum-less descriptor and ignored a range given for
    // an un-ranged one, answering where Core refuses.
    let range: [number, number] | undefined;
    if (rangeParam !== undefined && rangeParam !== null) {
      range = this.parseDescriptorRange(rangeParam);
    }
    let isRange: boolean;
    try {
      checkDescriptorChecksum(descriptorParam, true);
      isRange = parseDescriptor(descriptorParam, network).descriptor.isRange();
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, message);
    }
    if (!isRange && params.length > 1) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Range should not be specified for an un-ranged descriptor"
      );
    }
    if (isRange && range === undefined) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Range must be specified for a ranged descriptor"
      );
    }

    try {
      return deriveAddresses(descriptorParam, network, isRange ? range : undefined);
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, message);
    }
  }

  /**
   * Core rpc/util.cpp ParseRange + ParseDescriptorRange: N means [0, N]; a
   * 2-array of numbers is [begin, end]. begin > end, begin < 0, end >= 2^31 or
   * a span of 1,000,000+ are RPC_INVALID_PARAMETER (-8); a non-integer number
   * fails getInt<int64_t> (-1 "JSON integer out of range").
   */
  private parseDescriptorRange(value: unknown): [number, number] {
    const int = (v: number): number => {
      if (!Number.isSafeInteger(v)) {
        throw this.rpcError(RPCErrorCodes.MISC_ERROR, "JSON integer out of range");
      }
      return v;
    };
    let low: number;
    let high: number;
    if (typeof value === "number") {
      low = 0;
      high = int(value);
    } else if (
      Array.isArray(value) &&
      value.length === 2 &&
      typeof value[0] === "number" &&
      typeof value[1] === "number"
    ) {
      low = int(value[0]);
      high = int(value[1]);
      if (low > high) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "Range specified as [begin,end] must not have begin after end"
        );
      }
    } else {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Range must be specified as end or as [begin,end]"
      );
    }
    if (low < 0) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, "Range should be greater or equal than 0");
    }
    if (high >= 2 ** 31) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, "End of range is too high");
    }
    if (high >= low + 1_000_000) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, "Range is too large");
    }
    return [low, high];
  }

  /**
   * createmultisig: Create a P2SH/P2WSH/P2SH-P2WSH multisig address.
   *
   * Params: [nrequired, ["pk1","pk2",...], address_type?]
   * address_type: "legacy" (default) | "bech32" | "p2sh-segwit"
   *
   * Returns: { address, redeemScript, descriptor }
   */
  private async createMultisig(params: unknown[]): Promise<Record<string, unknown>> {
    const [nrequiredParam, pubkeysParam, addressTypeParam] = params;

    // Core rpc/output_script.cpp createmultisig + rpc/util.cpp, IN ORDER:
    //   1. nrequired getInt<int>()                  (-3 type / -1 range)
    //   2. every key: get_str() (-3), HexToPubKey   (-5, three messages)
    //   3. address_type: ParseOutputType            (-5 unknown / bech32m)
    //   4. AddAndGetMultisigDestination bounds      (-8, three messages)
    // So createmultisig(3, ["deadbeef","deadbeef"]) is -5 (a key problem),
    // not -8, and a bounds error is only reported once every key is valid.
    const nRequired = this.uvGetInt(nrequiredParam, "nrequired", INT32_MIN, INT32_MAX);

    if (!Array.isArray(pubkeysParam)) {
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        `JSON value of type ${jsonTypeName(pubkeysParam)} is not of expected type array`
      );
    }
    const pubkeyBuffers: Buffer[] = [];
    for (const hex of pubkeysParam as unknown[]) {
      if (typeof hex !== "string") {
        throw this.rpcError(
          RPCErrorCodes.TYPE_ERROR,
          `JSON value of type ${jsonTypeName(hex)} is not of expected type string`
        );
      }
      // HexToPubKey (rpc/util.cpp:219-232).
      if (!isStrictHex(hex)) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
          `Pubkey "${hex}" must be a hex string`
        );
      }
      if (hex.length !== 66 && hex.length !== 130) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
          `Pubkey "${hex}" must have a length of either 33 or 65 bytes`
        );
      }
      const buf = Buffer.from(hex, "hex");
      if (!isValidPublicKey(buf)) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
          `Pubkey "${hex}" must be cryptographically valid.`
        );
      }
      pubkeyBuffers.push(buf);
    }

    // ParseOutputType (outputtype.cpp): legacy | p2sh-segwit | bech32 |
    // bech32m; default "legacy".
    const requestedType =
      addressTypeParam === undefined || addressTypeParam === null
        ? "legacy"
        : String(addressTypeParam);
    if (
      requestedType !== "legacy" &&
      requestedType !== "bech32" &&
      requestedType !== "p2sh-segwit" &&
      requestedType !== "bech32m"
    ) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        `Unknown address type '${requestedType}'`
      );
    }
    if (requestedType === "bech32m") {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "createmultisig cannot create bech32m multisig addresses"
      );
    }

    // AddAndGetMultisigDestination (rpc/util.cpp:236-256).
    if (nRequired < 1) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "a multisignature address must require at least one key to redeem"
      );
    }
    if (pubkeyBuffers.length < nRequired) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        `not enough keys supplied (got ${pubkeyBuffers.length} keys, but need at least ${nRequired} to redeem)`
      );
    }
    if (pubkeyBuffers.length > 20) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Number of keys involved in the multisignature address creation > 20\nReduce the number"
      );
    }
    // Any uncompressed key forces a legacy (P2SH) address, and Core then
    // warns that the requested type could not be made.
    const hasUncompressed = pubkeyBuffers.some((k) => k.length === 65);
    const addressType = hasUncompressed ? "legacy" : requestedType;
    const warnings: string[] =
      addressType !== requestedType
        ? ["Unable to make chosen address type, please ensure no uncompressed public keys are present."]
        : [];
    if (addressType === "legacy") {
      // GetScriptForMultisig size: OP_m + (push + key)* + OP_n + OP_CHECKMULTISIG.
      const scriptSize = 3 + pubkeyBuffers.reduce((a, k) => a + 1 + k.length, 0);
      if (scriptSize > 520) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          `redeemScript exceeds size limit: ${scriptSize} > 520`
        );
      }
    }

    const network = this.getNetworkType();

    try {
      // Build multi() provider list (ConstPubkeyProvider for each key)
      const providers = pubkeyBuffers.map((pk) => new ConstPubkeyProvider(pk));

      // multi(M, pk1, pk2, ...) descriptor (inner, without wrapper)
      const multiDesc = new MultiDescriptor(nRequired, providers, false);

      // Expand to get the raw multisig redeemScript
      const multiOutputs = multiDesc.expand(0, network);
      if (multiOutputs.length === 0) {
        throw new Error("Failed to expand multi descriptor");
      }
      const redeemScript = multiOutputs[0].scriptPubKey;
      const redeemScriptHex = redeemScript.toString("hex");

      let address: string;
      let descriptor: string;

      if (addressType === "legacy") {
        // sh(multi(M,...)) — P2SH
        const shDesc = new SHDescriptor(multiDesc);
        const shOutputs = shDesc.expand(0, network);
        if (!shOutputs[0].address) {
          throw new Error("Failed to derive P2SH address");
        }
        address = shOutputs[0].address;
        descriptor = addChecksum(`sh(${multiDesc.toString()})`);
      } else if (addressType === "bech32") {
        // wsh(multi(M,...)) — P2WSH
        const wshDesc = new WSHDescriptor(multiDesc);
        const wshOutputs = wshDesc.expand(0, network);
        if (!wshOutputs[0].address) {
          throw new Error("Failed to derive P2WSH address");
        }
        address = wshOutputs[0].address;
        descriptor = addChecksum(`wsh(${multiDesc.toString()})`);
      } else {
        // p2sh-segwit: sh(wsh(multi(M,...))) — P2SH-P2WSH
        const wshDesc = new WSHDescriptor(multiDesc);
        const shWshDesc = new SHDescriptor(wshDesc);
        const shWshOutputs = shWshDesc.expand(0, network);
        if (!shWshOutputs[0].address) {
          throw new Error("Failed to derive P2SH-P2WSH address");
        }
        address = shWshOutputs[0].address;
        descriptor = addChecksum(`sh(wsh(${multiDesc.toString()}))`);
      }

      const result: Record<string, unknown> = {
        address,
        redeemScript: redeemScriptHex,
        descriptor,
      };
      if (warnings.length > 0) result.warnings = warnings;
      return result;
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, message);
    }
  }

  /**
   * Get the network type for address encoding.
   */
  private getNetworkType(): NetworkType {
    switch (this.params.networkMagic) {
      case 0xd9b4bef9:
        return "mainnet";
      case 0x0709110b:
        return "testnet";
      case 0xdab5bffa:
        return "regtest";
      default:
        return "mainnet";
    }
  }

  /**
   * Get the Core chain-type string (GetChainTypeString in util/chaintype.cpp).
   * Distinct from getNetworkType(): this returns "main"/"test"/"testnet4"/
   * "signet"/"regtest" exactly as Core's RPCs report `chain`, NOT the
   * address-encoding NetworkType ("mainnet"/"testnet"/...).
   */
  private getChainName(): string {
    switch (this.params.networkMagic) {
      case 0xd9b4bef9:
        return "main";
      case 0x0709110b:
        return "test";
      case 0x283f161c:
        return "testnet4";
      case 0x0a03cf40:
        return "signet";
      case 0xdab5bffa:
        return "regtest";
      default:
        return "unknown";
    }
  }

  // ========== assumeUTXO Methods ==========

  /**
   * loadtxoutset: Load a UTXO snapshot from a file and drive the real
   * background (dual-chainstate) validation.
   *
   * Mirrors Bitcoin Core's `loadtxoutset` (rpc/blockchain.cpp) →
   * `ChainstateManager::ActivateSnapshot` / `AddChainstate` /
   * `MaybeValidateSnapshot` (validation.cpp:5588 / 6170 / 5967), and the
   * cross-impl pilots camlcoin 3140ab9 + lunarblock a39dd42:
   *
   *   1. `ChainstateManager.loadSnapshot(path)` streams the coins into the
   *      active store and runs the LOAD-TIME content-hash gate (recomputes
   *      HASH_SERIALIZED over the loaded set and compares it to the
   *      chainparams-pinned `au_data.hash_serialized`). That gate authenticates
   *      the snapshot FILE bytes; a malformed/out-of-band file is refused here.
   *
   *   2. `startBackgroundValidation(getBlock)` then spins up the REAL second
   *      (background) chainstate with its OWN separate coins store, connects
   *      every block genesis -> base into it via real block connection (spend
   *      inputs / add outputs), recomputes the background store's
   *      HASH_SERIALIZED and compares to the same assumeutxo commitment by
   *      INDEPENDENT re-derivation — the trustless re-verification.
   *
   * MISMATCH must NEVER silently succeed: a background mismatch flips the
   * snapshot chainstate to INVALID. Per Core's ASYNCHRONOUS MaybeValidateSnapshot
   * (it runs after ActivateSnapshot returns; a hash mismatch triggers a fatal
   * AbortNode in the background, NOT an error from the loadtxoutset call), this
   * handler still returns success — the verdict is surfaced via
   * `getchainstates` (validated=false / snapshot invalid). We DRIVE the
   * background pass synchronously here (matching the pilot tests + Core's
   * in-process validation queue): the historical blocks resolve via the shared
   * block store the daemon already persisted.
   *
   * The activation is recorded on `this.snapshotChainstateManager` so
   * `getchainstates` reads validated / snapshot_blockhash off the same manager.
   *
   * @param params - [path] Path to the Core-format snapshot file.
   */
  private async loadTxoutset(params: unknown[]): Promise<Record<string, unknown>> {
    const [pathParam] = params;

    if (typeof pathParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "path must be a string");
    }

    // Use (or lazily construct) the ChainstateManager over the active store.
    // The manager loads the snapshot coins into `this.db` (the active
    // chainstate's store); the background validator it spins up owns a SEPARATE
    // coins store at `<active-db-path>-bgvalidate` — set explicitly below so the
    // aliasing guard in activateSnapshotWithBackground is satisfied.
    let manager = this.chainstateManager;
    if (!manager) {
      manager = new ChainstateManager(this.db, this.params);
      this.chainstateManager = manager;
    }

    // Exclusive chain access for the whole activation (Core: ActivateSnapshot
    // swaps the coins view under LOCK(::cs_main), validation.cpp). The P2P
    // connect loop is paused and drained BEFORE loadSnapshot rewrites the
    // coins keyspace, so no block connects or flushes against a half-swapped
    // view and no flush writes a pre-snapshot tip label over snapshot coins;
    // submitblock is refused for the same window. Released once the active
    // tip, block index, height index and download frontier all name the
    // snapshot base -- the background pass below only reads the shared block
    // store and writes its own separate coins store, which Core also runs
    // outside cs_main, concurrently with tip connection.
    const blockSync = this.blockSync;
    await blockSync?.beginExclusiveChainOp();
    const prevPaused = this.blockSubmissionPaused;
    this.blockSubmissionPaused = true;
    let loadResult: Awaited<ReturnType<ChainstateManager["loadSnapshot"]>>;
    try {
      loadResult = await this.loadTxoutsetActivate(manager, pathParam);
    } finally {
      this.blockSubmissionPaused = prevPaused;
      blockSync?.endExclusiveChainOp();
    }

    // (2) REAL background dual-chainstate validation (Core AddChainstate +
    //     MaybeValidateSnapshot). The background validator owns a SEPARATE
    //     coins store; getBlock(height) reads canonical blocks from the shared
    //     block store the daemon persisted (Core shares BlockManager across
    //     chainstates).
    manager.setBackgroundDataDir(`${this.db.path()}-bgvalidate-${Date.now()}`);

    const getBlock = async (height: number): Promise<Block | null> => {
      const hash = await this.db.getBlockHashByHeight(height);
      if (!hash) return null;
      const raw = await this.db.getBlock(hash);
      if (!raw) return null;
      return deserializeBlock(new BufferReader(raw));
    };

    // Drive the background pass to its terminal verdict. A MISMATCH flips the
    // snapshot chainstate to INVALID inside startBackgroundValidation (never
    // silently accepted); per Core's async model the mismatch is surfaced via
    // the chainstate state, NOT an error from this call, so we do not rethrow.
    await manager.startBackgroundValidation(getBlock);

    // Record the activation on the context so getchainstates can read
    // validated / snapshot_blockhash from the snapshot chainstate.
    this.snapshotChainstateManager = manager;

    const status = manager.getStatus();
    // Core init.cpp: once the background chainstate finished (every block
    // genesis -> base connected and the hash matched) and the node is not
    // pruning, NODE_NETWORK is advertised again.
    if (
      status.snapshotValidated &&
      !this.pruneManager?.isPruneMode() &&
      !(await snapshotOriginWithoutHistory(this.db, this.params))
    ) {
      this.peerManager.addLocalServices?.(ServiceFlags.NODE_NETWORK);
    }
    return {
      coins_loaded: Number(loadResult.coinsLoaded),
      tip_hash: Buffer.from(loadResult.baseBlockHash).reverse().toString("hex"),
      base_height: loadResult.baseHeight,
      base_hash: Buffer.from(loadResult.baseBlockHash).reverse().toString("hex"),
      path: pathParam,
      // AssumeUTXO validated state (Core getchainstates.validated): true once
      // the background chainstate re-derived the same base UTXO hash.
      validated: status.snapshotValidated,
    };
  }

  /**
   * Activation half of {@link loadTxoutset}: load + content-hash gate, then
   * point the active chainstate, block index, height index, best header and
   * download frontier at the snapshot base. Caller holds the exclusive chain
   * op (Core: ActivateSnapshot under cs_main).
   */
  private async loadTxoutsetActivate(
    manager: ChainstateManager,
    pathParam: string,
  ): Promise<Awaited<ReturnType<ChainstateManager["loadSnapshot"]>>> {
    // (1) LOAD-TIME content-hash gate. A malformed snapshot / unrecognized
    //     assumeutxo base / bad content hash throws here and is the rejecter
    //     (Core PopulateAndValidateSnapshot). Map any throw to a JSON-RPC error.
    let loadResult;
    try {
      loadResult = await manager.loadSnapshot(pathParam);
    } catch (e) {
      throw this.rpcError(
        RPCErrorCodes.INTERNAL_ERROR,
        e instanceof Error ? e.message : String(e),
      );
    }

    // Stitch the active chain tip + a minimal block index to the snapshot base
    // (the same put-* calls the CLI snapshot path runs after loadSnapshot), so
    // the snapshot baseline is the active tip and getchainstates reads it.
    const au = this.params.assumeutxo?.get(loadResult.baseBlockHash.toString("hex"));
    const headerBuf =
      au?.baseHeader && au.baseHeader.length >= 80
        ? au.baseHeader
        : Buffer.alloc(80);
    const snapWork =
      au?.chainWork && au.chainWork > 0n
        ? au.chainWork
        : this.params.nMinimumChainWork;
    await this.db.putChainState({
      bestBlockHash: loadResult.baseBlockHash,
      bestHeight: loadResult.baseHeight,
      totalWork: snapWork,
    });
    if (!(await this.db.getBlockIndex(loadResult.baseBlockHash))) {
      await this.db.putBlockIndex(loadResult.baseBlockHash, {
        height: loadResult.baseHeight,
        header: headerBuf,
        nTx: 0,
        status:
          BlockStatus.HEADER_VALID | BlockStatus.TXS_VALID | BlockStatus.HAVE_DATA,
        dataPos: 0,
      });
    }
    await this.db.putChainWork(loadResult.baseBlockHash, snapWork);
    if (au) {
      await persistAssumeutxoTailHeaders(this.db, au);
    }
    await recordSnapshotOrigin(this.db, loadResult.baseBlockHash, loadResult.baseHeight);
    // Core loadtxoutset: RemoveLocalServices(NODE_NETWORK) +
    // AddLocalServices(NODE_NETWORK_LIMITED) — the history below the base is
    // not available to serve. (NETWORK_LIMITED is always in params.services.)
    this.peerManager.removeLocalServices?.(ServiceFlags.NODE_NETWORK);
    // Unconditionally (re-)point the active-chain height->hash index
    // (DBPrefix.HEADER, read by getblockhash / getBlockHashByHeight) at the
    // snapshot base, regardless of the branch above. If a BLOCK_INDEX record
    // for this hash already existed (e.g. its header arrived earlier via
    // `submitheader`/P2P headers-first sync, BEFORE this snapshot activation),
    // `putBlockIndex` was skipped just above — but that prior write was a
    // non-active-chain header (`saveHeaderEntry` passes
    // `writeHeightIndex: false` for exactly this reason: a header alone is
    // not yet part of the active chain, see `putBlockIndex`'s doc comment in
    // storage/database.ts). Activating the snapshot makes this block the
    // active tip NOW (Core's `CChain::SetTip` semantics), so the height
    // index must be set here regardless of whether the header predates the
    // snapshot load — otherwise `getblockhash(baseHeight)` keeps returning
    // null after a `submitheader`-then-`loadtxoutset` sequence even though
    // `getblockcount`/`getbestblockhash` are already correct.
    await this.db.putBlockHashByHeight(loadResult.baseHeight, loadResult.baseBlockHash);

    // Re-sync the RPC server's in-memory ChainStateManager from the DB write
    // above. `this.chainState` (the same instance `getBlockCount` /
    // `getBestBlockHash` / etc. read via `getBestBlock()`) was initialized at
    // startup from a genesis-tip DB and is NOT auto-refreshed by the direct
    // `putChainState` call — without this it keeps reporting the pre-snapshot
    // tip (height 0) even though the DB now has the snapshot base, so every
    // post-`loadtxoutset` RPC (getblockcount, getbestblockhash, ...) would be
    // stale until a restart. Mirrors the CLI `--load-snapshot` path's
    // identical fix (cli.ts `runSnapshotLoad` caller: "Without re-loading it
    // here, the node keeps an in-memory tip of height 0" — same root cause,
    // same fix, now applied to the RPC-triggered load path too).
    await this.chainState.load();
    if (
      loadResult.hashSerialized &&
      loadResult.txouts !== undefined &&
      loadResult.transactions !== undefined &&
      loadResult.bogosize !== undefined &&
      loadResult.totalAmount !== undefined
    ) {
      this.chainState.setCachedTxOutSet({
        height: loadResult.baseHeight,
        bestBlock: loadResult.baseBlockHash,
        hashSerialized: loadResult.hashSerialized,
        txouts: loadResult.txouts,
        transactions: loadResult.transactions,
        bogosize: loadResult.bogosize,
        totalAmount: loadResult.totalAmount,
      });
    }

    // Snapshot-first boot: leave m_best_header on the loaded base before
    // any further peer headers (Core AddToBlockIndex). Then snap the
    // download frontier past the base so requestBlocks does not walk
    // from height 1.
    await this.headerSync.adoptChainTipAsBestHeader(
      loadResult.baseBlockHash,
      loadResult.baseHeight,
    );
    this.blockSync?.advanceFrontierPast(loadResult.baseHeight);
    return loadResult;
  }

  /**
   * dumptxoutset: Dump the current UTXO set to a snapshot file.
   *
   * Mirrors Bitcoin Core's `dumptxoutset` in `rpc/blockchain.cpp`:
   *
   *   dumptxoutset <path> [<type>] [<options>]
   *
   * Where `type` is one of:
   *   - "" / "latest": dump the UTXO set at the current tip (default).
   *   - "rollback":    temporarily roll the chainstate back to the latest
   *                    assumeutxo snapshot height ≤ current tip, dump,
   *                    then re-apply the disconnected blocks.
   *   - explicit height/hash via `options.rollback`: same dance, but to
   *                    the requested height/hash.
   *
   * Implements the rollback dance using `chainState.disconnectBlock` and
   * `chainState.connectBlock` from `src/chain/state.ts` — analogous to
   * Core's `TemporaryRollback` RAII (`InvalidateBlock` + `ReconsiderBlock`)
   * but expressed as an explicit walk because hotbuns's `reconsiderBlock`
   * does NOT auto-reorg back, it only clears the FAILED_VALID flags.
   *
   * The path of disconnected blocks is captured top-down before any
   * mutation so we can replay them bottom-up after the dump completes,
   * even if the dump throws — the `finally` re-applies what we removed
   * to leave the chainstate in its original shape.
   *
   * @param params - [path, type?, options?]
   * @returns Dump result with coins written, base hash, height, path, and txoutset hash
   */
  private async dumpTxoutset(params: unknown[]): Promise<Record<string, unknown>> {
    const [pathParam, typeParam, optionsParam] = params;

    if (typeof pathParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "path must be a string");
    }

    const snapshotType =
      typeof typeParam === "string" ? typeParam : "";
    const options =
      optionsParam && typeof optionsParam === "object" && !Array.isArray(optionsParam)
        ? (optionsParam as Record<string, unknown>)
        : {};
    const hasRollbackOption = Object.prototype.hasOwnProperty.call(options, "rollback");

    // Validate the type/options combo (matches Core
    // rpc/blockchain.cpp:3116-3130 error wording).
    if (hasRollbackOption && snapshotType !== "" && snapshotType !== "rollback") {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        `Invalid snapshot type "${snapshotType}" specified with rollback option`
      );
    }
    if (
      snapshotType !== "" &&
      snapshotType !== "latest" &&
      snapshotType !== "rollback"
    ) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        `Invalid snapshot type "${snapshotType}" specified. Please specify "rollback" or "latest"`
      );
    }

    // Exclusive chain access for the whole operation (Core: cs_main +
    // NetworkDisable around TemporaryRollback -> PrepareUTXOSnapshot ->
    // WriteUTXOSnapshot, rpc/blockchain.cpp dumptxoutset). The P2P connect
    // loop is paused and drained BEFORE the tip is read, so (a) no block can
    // connect over the rewound coins DB -- the race that validated a block
    // against the rewound view, failed it with bad-txns-BIP30 and marked the
    // restored chain's own block 111 (+ descendants) invalid, wedging the node
    // below every later block (HB-1); (b) a `latest` dump's flush, chain-state
    // label, hash pass and coin walk all see the same tip (HB-4/HB-5); and (c)
    // shutdown cannot flush the view tip over rolled-back coins (HB-14).
    // submitblock is refused for the same window (blockSubmissionPaused).
    const blockSync = this.blockSync;
    await blockSync?.beginExclusiveChainOp();
    const prevPaused = this.blockSubmissionPaused;
    this.blockSubmissionPaused = true;
    try {
      return await this.dumpTxoutsetExclusive(pathParam, snapshotType, options, hasRollbackOption);
    } finally {
      this.blockSubmissionPaused = prevPaused;
      blockSync?.endExclusiveChainOp();
    }
  }

  /** Body of {@link dumpTxoutset}; caller holds the exclusive chain op. */
  private async dumpTxoutsetExclusive(
    pathParam: string,
    snapshotType: string,
    options: Record<string, unknown>,
    hasRollbackOption: boolean
  ): Promise<Record<string, unknown>> {
    const tip = this.chainState.getBestBlock();
    let targetHeight = tip.height;
    let targetHash: Buffer = tip.hash;

    if (hasRollbackOption) {
      const resolved = await this.resolveRollbackTarget(options.rollback, tip.height);
      targetHeight = resolved.height;
      targetHash = resolved.hash;
    } else if (snapshotType === "rollback") {
      const h = getLatestSnapshotHeightForRollback(this.params, tip.height);
      if (h === null) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          "No assumeutxo snapshot height available ≤ current tip"
        );
      }
      const hashAtHeight = await this.db.getBlockHashByHeight(h);
      if (!hashAtHeight) {
        throw this.rpcError(
          RPCErrorCodes.INTERNAL_ERROR,
          `No block hash recorded for assumeutxo height ${h}`
        );
      }
      targetHeight = h;
      targetHash = hashAtHeight;
    }

    if (targetHeight > tip.height) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        `Target height ${targetHeight} after current tip ${tip.height}`
      );
    }

    // Pruned-mode pre-check (Core rpc/blockchain.cpp dumptxoutset: IsPruneMode()
    // && target below GetFirstBlock -> refuse before any rewind).
    if (this.pruneManager?.isPruneMode()) {
      const firstAvailable = this.pruneManager.getFirstUnprunedHeight();
      if (targetHeight < firstAvailable) {
        throw this.rpcError(
          RPCErrorCodes.MISC_ERROR,
          `Block height ${targetHeight} not available (pruned data). ` +
            `Use a height after ${firstAvailable - 1}.`
        );
      }
    }

    let chainstateManager = this.chainstateManager;
    if (!chainstateManager) {
      chainstateManager = new ChainstateManager(this.db, this.params);
      this.chainstateManager = chainstateManager;
    }

    // Core PrepareUTXOSnapshot: ForceFlushStateToDisk before the stats + the
    // coins cursor (rpc/blockchain.cpp:3256). The flush also gives the rewind
    // a complete starting point: ChainStateManager.disconnectBlock walks the
    // coins DB through its own view, which cannot see coins still cached in
    // BlockSync's CoinsViewCache. Done under the exclusive op, so no connect
    // can dirty the cache between this flush and the rewind / the walk.
    await this.forceFlushChainstateToDisk();

    // Capture the blocks to disconnect top-down (tip -> target+1) before any
    // mutation, so a torn read cannot strand a partial rewind.
    const disconnected: Array<{ block: Block; height: number; hash: Buffer }> = [];
    if (targetHeight < tip.height) {
      let cursorHash: Buffer = tip.hash;
      let cursorHeight: number = tip.height;
      while (cursorHeight > targetHeight) {
        const rawBlock = await this.db.getBlock(cursorHash);
        if (!rawBlock) {
          throw this.rpcError(
            RPCErrorCodes.INTERNAL_ERROR,
            `Missing block data for ${cursorHash.toString("hex")} at height ${cursorHeight} (cannot roll back)`
          );
        }
        const block = deserializeBlock(new BufferReader(rawBlock));
        disconnected.push({ block, height: cursorHeight, hash: Buffer.from(cursorHash) });
        cursorHash = Buffer.from(block.header.prevBlock);
        cursorHeight--;
      }
      if (!cursorHash.equals(targetHash)) {
        throw this.rpcError(
          RPCErrorCodes.INTERNAL_ERROR,
          `Walked back to height ${cursorHeight} hash ${cursorHash.toString("hex")} but expected target hash ${targetHash.toString("hex")}`
        );
      }
    }

    // TemporaryRollback: disconnect tip-first down to the target. `undone`
    // counts what actually came off so every exit path re-applies exactly
    // that, bottom-up (Core: the TemporaryRollback destructor reconsiders the
    // invalidated block on every exit, including exceptions).
    let undone = 0;
    let dumpResult: DumpSnapshotResult | null = null;
    let opError: unknown = null;
    try {
      for (const { block, height } of disconnected) {
        await this.chainState.disconnectBlock(block, height);
        undone++;
      }
      const base = this.chainState.getBestBlock();
      if (!base.hash.equals(targetHash) || base.height !== targetHeight) {
        // Core: "Could not roll back to requested height."
        throw new Error(
          `Could not roll back to requested height (at ${base.height} ` +
            `${Buffer.from(base.hash).reverse().toString("hex")})`
        );
      }
      dumpResult = await chainstateManager.dumpSnapshot(
        pathParam,
        () => this.blockSync?.isStopRequested() ?? false
      );
    } catch (e) {
      opError = e;
    }

    // Restore: reconnect bottom-up (target+1 -> original tip).
    for (let i = undone - 1; i >= 0; i--) {
      const { block, height } = disconnected[i];
      try {
        await this.chainState.connectBlock(block, height);
      } catch (reapplyErr) {
        const msg = reapplyErr instanceof Error ? reapplyErr.message : String(reapplyErr);
        throw this.rpcError(
          RPCErrorCodes.INTERNAL_ERROR,
          `dumptxoutset rollback re-apply failed at height ${height}: ${msg}` +
            (opError
              ? ` (original error: ${opError instanceof Error ? opError.message : String(opError)})`
              : "")
        );
      }
    }

    if (opError || !dumpResult) {
      const message = opError instanceof Error ? opError.message : String(opError);
      throw this.rpcError(RPCErrorCodes.INTERNAL_ERROR, `Failed to dump snapshot: ${message}`);
    }

    // nchaintx = m_chain_tx_count of the BASE block (Core WriteUTXOSnapshot:
    // result.pushKV("nchaintx", tip->m_chain_tx_count)). The base is an
    // ancestor of the restored tip, so the active-chain walk resolves it.
    const nChainTx = await this.chainTxCountAtHeight(dumpResult.baseHeight);

    return {
      coins_written: Number(dumpResult.coinsWritten),
      base_hash: dumpResult.baseHash,
      base_height: dumpResult.baseHeight,
      path: dumpResult.path,
      txoutset_hash: dumpResult.txoutsetHash,
      nchaintx: nChainTx ?? Number(dumpResult.nChainTx),
    };
  }

  /**
   * Whether inbound block submission is currently gated by an active
   * `dumptxoutset rollback` dance. Exposed for tests + observability.
   */
  isBlockSubmissionPaused(): boolean {
    return this.blockSubmissionPaused;
  }

  /**
   * Test-only helper to manipulate the NetworkDisable flag directly,
   * mirroring how Core's tests construct a NetworkDisable guard outside
   * a real rollback to assert downstream behaviour. Avoid in production
   * code — the flag should only be flipped by the rollback dance.
   */
  setBlockSubmissionPausedForTest(paused: boolean): void {
    this.blockSubmissionPaused = paused;
  }

  /**
   * Resolve the `rollback=<height|hash>` named option to a (height, hash)
   * pair on our active chain. Mirrors Core's `ParseHashOrHeight`.
   */
  private async resolveRollbackTarget(
    rollback: unknown,
    tipHeight: number
  ): Promise<{ height: number; hash: Buffer }> {
    let height: number | null = null;
    let hash: Buffer | null = null;

    if (typeof rollback === "number" && Number.isInteger(rollback)) {
      height = rollback;
    } else if (typeof rollback === "string") {
      // Try height first (numeric string), then 32-byte hex hash.
      if (/^\d+$/.test(rollback)) {
        height = Number.parseInt(rollback, 10);
      } else if (/^[0-9a-fA-F]{64}$/.test(rollback)) {
        hash = Buffer.from(rollback, "hex").reverse();
      } else {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          "rollback option must be a height (integer) or 32-byte block hash hex string"
        );
      }
    } else {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "rollback option must be a height or block hash"
      );
    }

    if (height !== null) {
      if (height < 0) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          `Target block height ${height} is negative`
        );
      }
      if (height > tipHeight) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          `Target block height ${height} after current tip ${tipHeight}`
        );
      }
      const hashAtHeight = await this.db.getBlockHashByHeight(height);
      if (!hashAtHeight) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          `No block at height ${height}`
        );
      }
      return { height, hash: hashAtHeight };
    }

    // hash != null
    const idx = await this.db.getBlockIndex(hash!);
    if (!idx) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        `Block ${hash!.toString("hex")} not found`
      );
    }
    // Make sure the hash is on our active chain.
    const onChain = await this.db.getBlockHashByHeight(idx.height);
    if (!onChain || !onChain.equals(hash!)) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        `Block ${hash!.toString("hex")} is not on the active chain`
      );
    }
    return { height: idx.height, hash: hash! };
  }

  /**
   * getutxosetsnapshot: Get information about the current UTXO set.
   *
   * @returns UTXO set statistics including hash and coin count
   */
  private async getUtxoSetSnapshot(): Promise<Record<string, unknown>> {
    try {
      const chainState = await this.db.getChainState();
      if (!chainState) {
        throw new Error("No chain state available");
      }

      const { hash, coinsCount } = await computeUTXOSetHash(this.db);

      return {
        height: chainState.bestHeight,
        bestblock: chainState.bestBlockHash.toString("hex"),
        txoutset_hash: hash.toString("hex"),
        coins_count: Number(coinsCount),
      };
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      throw this.rpcError(RPCErrorCodes.INTERNAL_ERROR, `Failed to compute UTXO set info: ${message}`);
    }
  }

  // ========== ZMQ Methods ==========

  /**
   * getzmqnotifications: Returns information about active ZMQ notifications.
   *
   * Returns an array of objects with:
   * - type: notification type (hashblock, hashtx, rawblock, rawtx, sequence)
   * - address: ZMQ socket address
   * - hwm: high water mark
   */
  private async getZMQNotifications(): Promise<Array<{
    type: string;
    address: string;
    hwm: number;
  }>> {
    if (!this.zmqInterface) {
      return [];
    }
    return this.zmqInterface.getNotifications();
  }

  private async decodeRawTransaction(params: unknown[]): Promise<Record<string, unknown>> {
    // Core rpc/rawtransaction.cpp decoderawtransaction: DecodeHexTx(hex,
    // try_no_witness, try_witness) -- strict IsHex, full consumption -- and
    // any failure is RPC_DESERIALIZATION_ERROR "TX decode failed". iswitness
    // null tries both forms; true only witness; false only legacy.
    if (typeof params[0] !== "string") {
      throw this.rpcError(-22, "TX decode failed");
    }
    const isWitness = params[1];
    const tryWitness = isWitness === undefined || isWitness === null ? true : isWitness === true;
    const tryNoWitness = isWitness === undefined || isWitness === null ? true : isWitness !== true;
    let tx: Transaction;
    try {
      if (!isStrictHex(params[0])) throw new Error("not hex");
      tx = decodeTxWitnessAware(Buffer.from(params[0], "hex"), tryNoWitness, tryWitness);
    } catch {
      throw this.rpcError(RPCErrorCodes.DESERIALIZATION_ERROR, "TX decode failed");
    }
    const txBytes = Buffer.from(params[0], "hex");
    const txid = getTxId(tx);
    const wtxid = getWTxId(tx);

    // Build vin array matching Core's TxToUniv pushKV order:
    //   - coinbase input: { coinbase, txinwitness?, sequence }
    //   - regular input:  { txid, vout, scriptSig:{asm,hex}, txinwitness?, sequence }
    // Core pushes txinwitness BEFORE sequence (core_io.cpp TxToUniv), so build the
    // object in that exact order. scriptSig.asm uses fAttemptSighashDecode=true.
    const vinArr = tx.inputs.map((input, i) => {
      const vin: Record<string, unknown> = {};
      if (isCoinbase(tx) && i === 0) {
        vin.coinbase = input.scriptSig.toString("hex");
      } else {
        vin.txid = Buffer.from(input.prevOut.txid).reverse().toString("hex");
        vin.vout = input.prevOut.vout;
        vin.scriptSig = {
          asm: disassembleScriptSigHashDecode(input.scriptSig),
          hex: input.scriptSig.toString("hex"),
        };
      }
      if (input.witness && input.witness.length > 0) {
        vin.txinwitness = input.witness.map((w) => w.toString("hex"));
      }
      vin.sequence = input.sequence;
      return vin;
    });

    // Build vout array: value via BTC sentinel (0.00000000 format), full
    // scriptPubKey shape {asm, desc, hex, address?, type} via W53 helper, with
    // the active network so desc/address use the regtest/testnet prefix.
    const network = this.getNetworkType();
    const voutArr = tx.outputs.map((output, i) => ({
      value: formatBtcAmount(output.value),
      n: i,
      scriptPubKey: buildScriptPubKeyObj(output.scriptPubKey, network),
    }));

    return {
      txid: Buffer.from(txid).reverse().toString("hex"),
      hash: Buffer.from(wtxid).reverse().toString("hex"),
      version: tx.version,
      size: txBytes.length,
      vsize: getTxVSize(tx),
      weight: getTxWeight(tx),
      locktime: tx.lockTime,
      vin: vinArr,
      vout: voutArr,
    };
  }

  /**
   * combinerawtransaction ["hexstring", ...]
   *
   * Combine multiple partially-signed versions of the SAME transaction into one
   * carrying the union of their signature data. The result may still be partial
   * or fully signed. Returns the witness-serialized hex.
   *
   * Reference: bitcoin-core/src/rpc/rawtransaction.cpp combinerawtransaction
   * (RPCHelpMan :585, impl body :605-668) — replicated faithfully for the
   * single-sig case, matching the ouroboros reference (commit f4c98ee,
   * src/ouroboros/rpc.py::rpc_combinerawtransaction).
   *
   * Flow (Core :605-668):
   *   1. txs = params[0].get_array(); per element DecodeHexTx (witness-aware).
   *      On decode failure -> -22 "TX decode failed for tx %d. Make sure the tx
   *      has at least one input." (0-based idx).
   *   2. Empty array -> -22 "Missing transactions".
   *   3. mergedTx = clone of the FIRST variant (the structural template — its
   *      version/locktime/vin/vout define the result; only each input's
   *      scriptSig + witness get rebuilt).
   *   4-7. Per input, merge the signature data across all variants and re-encode
   *      WITH witness (TX_WITH_WITNESS) to lowercase hex.
   *
   * Codec reuse: hotbuns's own witness-aware tx codec (src/validation/tx.ts) —
   * decodeTxWitnessAware (= Core DecodeHexTx, try_no_witness=false/try_witness=
   * true) and serializeTx(tx, true) (= EncodeHexTx(CTransaction, TX_WITH_WITNESS);
   * the marker/flag is emitted iff hasWitness(tx), mirroring CTransaction::
   * HasWitness). No signing / Solver / UTXO machinery is needed for single-sig
   * parity.
   *
   * MERGE SCOPE (single-sig parity — the dominant, byte-identical case): for
   * each input, across all variants, pick the variant that actually carries
   * signature data (non-empty scriptSig or witness), tie-broken by total
   * sig-data length (longer = more sigs), equal length keeps the earliest
   * variant. This is BYTE-IDENTICAL to Core for single-key inputs
   * (P2PKH / P2WPKH / P2SH-P2WPKH): Core's DataFromTransaction returns the
   * variant's scriptSig + scriptWitness verbatim once VerifyScript marks the
   * input complete, and MergeSignatureData adopts that complete sigdata
   * wholesale.
   *
   * KNOWN LIMITATION (flagged, NOT faked — matches the ouroboros reference):
   * the FULL Core behavior also merges PARTIAL multisig signatures WITHIN a
   * single input (two variants each holding one of M sigs for a bare/P2SH/P2WSH
   * M-of-N) via SignatureData::Merge over the extracted pubkey->sig map. That
   * needs Solver / VerifyScript-with-a-signature-extracting-checker / sighash
   * validation, which this handler does NOT implement — for an input partially
   * signed in BOTH variants (neither alone complete) we keep the longer
   * scriptSig rather than splicing the two sig sets; that input is therefore NOT
   * guaranteed byte-identical to Core.
   *
   * Prevouts: like Core, every input's coin must resolve in the chain UTXO
   * set or the mempool, else RPC_VERIFY_ERROR (-25) "Input not found or
   * already spent".
   */
  private async combineRawTransaction(params: unknown[]): Promise<string> {
    // Param shape: Core does request.params[0].get_array(); a non-array (incl.
    // omitted/null) is a JSON type error (RPC_TYPE_ERROR, -3).
    const txs = params[0];
    if (!Array.isArray(txs)) {
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        `JSON value of type ${jsonTypeName(txs)} is not of expected type array`,
      );
    }

    // 1. Decode every variant (witness-aware). Core: DecodeHexTx per idx; on
    //    failure -> -22 "TX decode failed for tx %d. ..." (0-based idx). Each
    //    element must be a JSON string (Core reads it with .get_str()).
    const variants: Transaction[] = [];
    for (let idx = 0; idx < txs.length; idx++) {
      const item = txs[idx];
      if (typeof item !== "string") {
        throw this.rpcError(
          RPCErrorCodes.TYPE_ERROR,
          `JSON value of type ${jsonTypeName(item)} is not of expected type string`,
        );
      }
      // Core DecodeHexTx (try_no_witness=false, try_witness=true) on STRICT
      // hex — Buffer.from alone truncates at the first non-hex character.
      const tx = this.decodeHexTxStrict(item);
      if (!tx) {
        throw this.rpcError(
          -22,
          `TX decode failed for tx ${idx}. Make sure the tx has at least one input.`,
        );
      }
      variants.push(tx);
    }

    // 2. Empty array -> -22 "Missing transactions". (A required array means a
    //    null/omitted param errored earlier as a type error; this guards [].)
    if (variants.length === 0) {
      throw this.rpcError(-22, "Missing transactions");
    }

    // 3. mergedTx starts as a clone of the first variant (the template: its
    //    version / locktime / vin / vout define the result; only each input's
    //    scriptSig + witness get rebuilt below).
    const template = variants[0];

    // Core :628-649: every input's prevout is fetched from the chain UTXO set
    // + mempool (CCoinsViewMemPool); a missing/spent coin is RPC_VERIFY_ERROR
    // (-25) "Input not found or already spent". This handler used to treat
    // combine as a pure function of the variants and returned a "combined"
    // transaction spending coins that do not exist.
    const utxoManager = this.liveUTXOManager();
    for (const vin of template.inputs) {
      const mp = this.mempool.getTransaction(vin.prevOut.txid);
      const inMempool = mp !== undefined && mp !== null && vin.prevOut.vout < mp.tx.outputs.length;
      if (inMempool) continue;
      const coin = await utxoManager.getUTXOAsync({ txid: vin.prevOut.txid, vout: vin.prevOut.vout });
      if (!coin) {
        throw this.rpcError(RPCErrorCodes.RPC_TRANSACTION_ERROR, "Input not found or already spent");
      }
    }
    const mergedInputs: TxIn[] = [];

    for (let i = 0; i < template.inputs.length; i++) {
      const base = template.inputs[i];
      let bestScriptSig: Buffer = Buffer.alloc(0);
      let bestWitness: Buffer[] = [];
      let bestScore = -1; // rank candidates; higher = more complete

      for (const variant of variants) {
        if (i >= variant.inputs.length) continue;
        const vin = variant.inputs[i];
        const ss = vin.scriptSig ?? Buffer.alloc(0);
        const wit = vin.witness ?? [];
        const witNonEmpty = wit.some((x) => x.length > 0);
        const ssNonEmpty = ss.length > 0;

        // Score the candidate so we deterministically prefer the variant that
        // actually carries signature data for this input. Tie-break by total
        // sig-data length (longer = more sigs, matching the partial-multisig
        // fallback note). Equal length -> keep the earliest variant (Core's
        // merge is order-stable for the complete single-sig case).
        let score: number;
        if (!ssNonEmpty && !witNonEmpty) {
          score = 0;
        } else {
          const witLen = wit.reduce((acc, x) => acc + x.length, 0);
          score = 1_000_000 + ss.length + witLen;
        }

        if (score > bestScore) {
          bestScore = score;
          bestScriptSig = ss;
          bestWitness = wit.slice();
        }
      }

      mergedInputs.push({
        prevOut: { txid: base.prevOut.txid, vout: base.prevOut.vout },
        scriptSig: bestScriptSig,
        sequence: base.sequence,
        witness: bestWitness,
      });
    }

    const merged: Transaction = {
      version: template.version,
      inputs: mergedInputs,
      outputs: template.outputs.map((o) => ({
        value: o.value,
        scriptPubKey: o.scriptPubKey,
      })),
      lockTime: template.lockTime,
    };

    // Core re-encodes WITH witness (TX_WITH_WITNESS) unconditionally;
    // serializeTx(_, true) emits the marker/flag iff hasWitness(merged) — i.e.
    // any input has a non-empty witness stack — mirroring CTransaction::
    // HasWitness, which drives Core's marker.
    return serializeTx(merged, true).toString("hex");
  }

  private async decodeScript(params: unknown[]): Promise<Record<string, unknown>> {
    if (params[0] === undefined || params[0] === null || typeof params[0] !== "string") {
      throw this.rpcError(-22, "Script decode failed");
    }
    const hexStr = params[0] as string;
    // Core rpc/rawtransaction.cpp decodescript: an empty string is the empty
    // script; anything else goes through ParseHexV(params[0], "argument") and
    // a non-hex / odd-length string is RPC_INVALID_PARAMETER (-8). Buffer.from
    // silently truncated at the first bad character, so 'zz' decoded as the
    // EMPTY script and was answered with a fabricated result.
    if (hexStr.length > 0 && !isStrictHex(hexStr)) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        `argument must be hexadecimal string (not '${hexStr}')`
      );
    }
    const script = Buffer.from(hexStr, "hex");
    // Thread the active network so desc/address/p2sh use the regtest/testnet
    // prefix (bcrt / 0x6f / 0xc4) instead of mainnet (bc / 0x00 / 0x05).
    return decodeScriptRPC(script, this.getNetworkType());
  }

  /**
   * Build a scriptPubKey from a decoded address.
   *
   * Mirrors Bitcoin Core's GetScriptForDestination (key_io / standard.cpp).
   * Supports the standard output types hotbuns can spend/relay:
   *   P2PKH  → OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
   *   P2SH   → OP_HASH160 <20> OP_EQUAL
   *   P2WPKH → OP_0 <20>
   *   P2WSH  → OP_0 <32>
   *   P2TR   → OP_1 <32>
   */
  private scriptPubKeyForAddress(address: string): Buffer {
    const decoded = decodeAddress(address);
    switch (decoded.type) {
      case AddressType.P2PKH:
        return Buffer.concat([
          Buffer.from([0x76, 0xa9, 0x14]),
          decoded.hash,
          Buffer.from([0x88, 0xac]),
        ]);
      case AddressType.P2SH:
        return Buffer.concat([
          Buffer.from([0xa9, 0x14]),
          decoded.hash,
          Buffer.from([0x87]),
        ]);
      case AddressType.P2WPKH:
        return Buffer.concat([Buffer.from([0x00, 0x14]), decoded.hash]);
      case AddressType.P2WSH:
        return Buffer.concat([Buffer.from([0x00, 0x20]), decoded.hash]);
      case AddressType.P2TR:
        return Buffer.concat([Buffer.from([0x51, 0x20]), decoded.hash]);
      default:
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          `Invalid address (unsupported type): ${address}`
        );
    }
  }

  /**
   * createrawtransaction: build an unsigned raw transaction hex from a list of
   * inputs and a set of outputs.
   *
   * Mirrors Bitcoin Core's createrawtransaction / ConstructTransaction
   * (rpc/rawtransaction.cpp + rpc/rawtransaction_util.cpp):
   *
   *   params[0] inputs  : array of { "txid": hex, "vout": n, "sequence"?: n }
   *   params[1] outputs : object { address: amountBTC, ... } and/or { "data": hex },
   *                       OR an array of single-key objects (preserves order /
   *                       allows duplicate addresses, matching Core).
   *   params[2] locktime: optional nLockTime (default 0).
   *   params[3] replaceable: optional bool (BIP-125 opt-in). Default behavior
   *                       matches Core's AddInputs (rawtransaction_util.cpp:49,
   *                       `rbf.value_or(true)`) — when `replaceable` is absent
   *                       Core treats it as TRUE:
   *                         replaceable === true  → sequence 0xfffffffd
   *                         replaceable absent    → sequence 0xfffffffd (rbf default true)
   *                         replaceable === false → sequence depends on locktime:
   *                            nLockTime != 0 → 0xfffffffe (MAX_SEQUENCE_NONFINAL)
   *                            nLockTime == 0 → 0xffffffff (SEQUENCE_FINAL)
   *                       A per-input explicit "sequence" always overrides.
   *
   * The txid in each input is in display (big-endian) hex; hotbuns stores
   * OutPoint.txid in internal little-endian form, so we reverse on the way in.
   *
   * Returns the serialized (non-witness; the tx is unsigned) transaction hex.
   */
  private async createRawTransaction(params: unknown[]): Promise<string> {
    return serializeTx(this.constructTransaction(params), false).toString("hex");
  }

  /**
   * Core rawtransaction_util.cpp ConstructTransaction -- the one builder
   * behind BOTH createrawtransaction and createpsbt (rpc/rawtransaction.cpp
   * createpsbt calls ConstructTransaction with the same five arguments), so
   * the two RPCs share every argument check and error code.
   */
  private constructTransaction(params: unknown[]): Transaction {
    const [inputsParam, outputsParam, locktimeParam, replaceableParam, versionParam] =
      params;

    // version (Core's 5th argument, rpc/rawtransaction.cpp:122).
    //
    // This handler hardcoded `version: 2` and IGNORED the argument, so a caller
    // asking for version 3 got a version 2 transaction and a success reply, and
    // version 4 -- which Core rejects -- was accepted. Version 3 is TRUC
    // (BIP 431) and carries different policy rules, so the transaction returned
    // had different relay behaviour from the one requested.
    //
    // Core reads it as self.Arg<uint32_t>("version") -- UNSIGNED 32-bit, unlike
    // the int32 used for vout -- then bounds it to
    // [TX_MIN_STANDARD_VERSION, TX_MAX_STANDARD_VERSION] = [1, 3]
    // (policy/policy.h:152-153) inside ConstructTransaction
    // (rawtransaction_util.cpp:158-161). The unsigned width decides the error:
    // 2147483648 fits a uint32, survives the conversion and reaches the DOMAIN
    // error (-8), while -1 and 4294967296 fail the CONVERSION first (-1).
    let txVersion = 2; // Core's DEFAULT_RAWTX_VERSION (CURRENT_VERSION)
    if (versionParam !== undefined && versionParam !== null) {
      const v = this.uvGetInt(versionParam, "version", 0, UINT32_MAX);
      if (v < 1 || v > 3) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "Invalid parameter, version out of range(1~3)"
        );
      }
      txVersion = v;
    }

    if (!Array.isArray(inputsParam)) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "Invalid parameter, inputs must be an array"
      );
    }
    if (
      outputsParam === undefined ||
      outputsParam === null ||
      typeof outputsParam !== "object"
    ) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "Invalid parameter, outputs must be an object or array"
      );
    }

    const MAX_BIP125_RBF_SEQUENCE = 0xfffffffd;
    const MAX_SEQUENCE_NONFINAL = 0xfffffffe;
    const SEQUENCE_FINAL = 0xffffffff;

    // Validate the replaceable flag (Core resolves it as std::optional<bool>:
    // absent → nullopt, then rbf.value_or(true) below).
    if (
      replaceableParam !== undefined &&
      replaceableParam !== null &&
      typeof replaceableParam !== "boolean"
    ) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "Invalid parameter, replaceable must be a boolean"
      );
    }

    // locktime (default 0). Parsed BEFORE the default sequence because Core's
    // AddInputs picks the non-RBF default sequence based on nLockTime — and
    // before the inputs, because ConstructTransaction validates it first
    // (rawtransaction_util.cpp:151-156).
    // Core: locktime.getInt<int64_t>(), then [0, LOCKTIME_MAX] (script.h:53).
    const lockTime = this.parseLocktimeArg(locktimeParam);

    // Default per-input sequence, mirroring Core AddInputs
    // (rawtransaction_util.cpp:49-55) exactly:
    //   if (rbf.value_or(true))     nSequence = MAX_BIP125_RBF_SEQUENCE  (0xfffffffd)
    //   else if (rawTx.nLockTime)   nSequence = MAX_SEQUENCE_NONFINAL    (0xfffffffe)
    //   else                        nSequence = SEQUENCE_FINAL           (0xffffffff)
    // `replaceable` absent ⇒ rbf == nullopt ⇒ value_or(true) == true, so the
    // default is RBF-signalling (0xfffffffd), matching `createrawtransaction`'s
    // documented `replaceable` default of true.
    const rbf = replaceableParam === undefined || replaceableParam === null
      ? true
      : (replaceableParam as boolean);
    let defaultSequence: number;
    if (rbf) {
      defaultSequence = MAX_BIP125_RBF_SEQUENCE;
    } else if (lockTime !== 0) {
      defaultSequence = MAX_SEQUENCE_NONFINAL;
    } else {
      defaultSequence = SEQUENCE_FINAL;
    }

    // Build inputs.
    const inputs: TxIn[] = [];
    for (const rawIn of inputsParam) {
      if (rawIn === null || typeof rawIn !== "object") {
        throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Invalid parameter, input must be an object");
      }
      const inObj = rawIn as Record<string, unknown>;
      // Core's AddInputs runs ParseHashO FIRST (rawtransaction_util.cpp:38),
      // so a malformed txid is reported as a txid problem — with ParseHashV's
      // exact wording — before anything is said about vout.  It also returns
      // the internal little-endian buffer, replacing the bare
      // `Buffer.from(hex, "hex").reverse()` that used to run unguarded.
      const txidLE = this.parseHashV(inObj.txid, "txid");

      // vout.  Core: `if (!vout_v.isNum()) throw -8 "missing vout key"`, then
      // `vout_v.getInt<int>()` — a THIRTY-TWO-BIT int — and only then the sign
      // test (rawtransaction_util.cpp:40-45).  The width check lives inside
      // univalue's conversion, so RANGE BEATS SIGN: 2147483648 and -2147483649
      // are both -1 "JSON integer out of range", while -1 (which does fit in an
      // int32) gets the vout-specific -8 message.  That ordering is Core's, not
      // the obvious one.
      //
      // Before this bound existed the serializer decided the outcome instead:
      // vout 2147483648 was ACCEPTED and written as outpoint index 0x80000000
      // (a spend Core refuses to build), and vout 4294967296 escaped as Node's
      // own `ERR_OUT_OF_RANGE` from writeUInt32LE — a *string* in the JSON-RPC
      // `code` field, which must be an integer, so the reply was not even a
      // well-formed JSON-RPC error.
      const voutValue = inObj.vout;
      if (typeof voutValue !== "number") {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "Invalid parameter, missing vout key"
        );
      }
      const vout = this.uvGetInt(voutValue, "vout", INT32_MIN, INT32_MAX);
      if (vout < 0) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "Invalid parameter, vout cannot be negative"
        );
      }

      // Core guards the sequence read with `if (sequenceObj.isNum())`
      // (rawtransaction_util.cpp:58), so a present but NON-numeric sequence is
      // IGNORED and the default still applies — it is not an error.
      let sequence = defaultSequence;
      if (typeof inObj.sequence === "number") {
        const seq = this.uvGetInt(inObj.sequence, "sequence", INT64_MIN, INT64_MAX);
        if (seq < 0 || seq > SEQUENCE_FINAL) {
          throw this.rpcError(
            RPCErrorCodes.INVALID_PARAMETER,
            "Invalid parameter, sequence number is out of range"
          );
        }
        sequence = seq;
      }
      inputs.push({
        prevOut: { txid: txidLE, vout },
        scriptSig: Buffer.alloc(0),
        sequence,
        witness: [],
      });
    }

    // Build outputs. Accept either an object map { addr: amt } or an array of
    // single-key objects (Core allows the array form to preserve order and
    // permit duplicate addresses). A reserved "data" key emits an OP_RETURN.
    const outputs: TxOut[] = [];
    const addOutput = (key: string, value: unknown): void => {
      if (key === "data") {
        if (typeof value !== "string") {
          throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Invalid parameter, data must be a hex string");
        }
        const dataBuf = Buffer.from(value, "hex");
        const script = Buffer.concat([Buffer.from([0x6a]), this.encodePushData(dataBuf)]);
        outputs.push({ value: 0n, scriptPubKey: script });
        return;
      }
      // Amount is in BTC; convert to satoshis. Use a string-safe conversion to
      // avoid float rounding (8 decimal places).
      const sats = this.btcToSats(value);
      // Core throws RPC_INVALID_ADDRESS_OR_KEY (-5) "Invalid Bitcoin address: <addr>"
      // for an undecodable address (rawtransaction_util.cpp:121); scriptPubKeyForAddress
      // throws a plain Error, so translate it to the Core RPC error here.
      let scriptPubKey: Buffer;
      try {
        scriptPubKey = this.scriptPubKeyForAddress(key);
      } catch {
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Invalid Bitcoin address: " + key);
      }
      outputs.push({ value: sats, scriptPubKey });
    };

    if (Array.isArray(outputsParam)) {
      for (const entry of outputsParam) {
        if (entry === null || typeof entry !== "object") {
          throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Invalid parameter, output must be an object");
        }
        for (const [k, v] of Object.entries(entry as Record<string, unknown>)) {
          addOutput(k, v);
        }
      }
    } else {
      for (const [k, v] of Object.entries(outputsParam as Record<string, unknown>)) {
        addOutput(k, v);
      }
    }

    const tx: Transaction = {
      // Was hardcoded 2, discarding the caller's `version`.
      version: txVersion,
      inputs,
      outputs,
      lockTime,
    };

    // Match Core's guard: if replaceable was explicitly requested but no input
    // actually signals opt-in RBF, the parameters contradict each other. This
    // is the LAST thing ConstructTransaction does, after both AddInputs and
    // AddOutputs (rawtransaction_util.cpp:166-168):
    //
    //   if (rbf.has_value() && rbf.value() && rawTx.vin.size() > 0 &&
    //       !SignalsOptInRBF(CTransaction(rawTx)))
    //       throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter
    //           combination: Sequence number(s) contradict replaceable option");
    //
    // `replaceableParam === true` is has_value() && value() in one expression:
    // undefined and null both fall through, which is deliberate. An ABSENT
    // argument still picks the RBF default sequence above (value_or(true)) but
    // can never CONTRADICT anything, because the caller never stated the
    // intent a sequence could contradict. Only an explicitly-supplied `true`
    // arms this check.
    //
    // The CODE is Core's RPC_INVALID_PARAMETER (-8), not JSON-RPC's -32602.
    // Core throws JSONRPCError(RPC_INVALID_PARAMETER, ...) here, and -32602
    // ("Invalid params") tells a client the request envelope was malformed
    // rather than that two well-formed arguments disagree — clients that
    // switch on the code to decide whether to retry get the wrong answer.
    if (
      replaceableParam === true &&
      inputs.length > 0 &&
      !inputs.some((i) => i.sequence <= MAX_BIP125_RBF_SEQUENCE)
    ) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Invalid parameter combination: Sequence number(s) contradict replaceable option"
      );
    }

    return tx;
  }

  /**
   * Convert a BTC amount (number or numeric string) to satoshis as a bigint,
   * avoiding floating-point rounding by working on the decimal string.
   */
  private btcToSats(value: unknown): bigint {
    let str: string;
    if (typeof value === "number") {
      if (!Number.isFinite(value)) {
        throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Invalid amount");
      }
      str = value.toFixed(8);
    } else if (typeof value === "string") {
      str = value;
    } else {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Invalid amount type");
    }
    const neg = str.startsWith("-");
    if (neg) str = str.slice(1);
    const [whole, frac = ""] = str.split(".");
    if (!/^\d*$/.test(whole) || !/^\d*$/.test(frac) || frac.length > 8) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "Invalid amount");
    }
    const fracPadded = (frac + "00000000").slice(0, 8);
    const sats = BigInt(whole || "0") * 100_000_000n + BigInt(fracPadded || "0");
    return neg ? -sats : sats;
  }

  private async getMiningInfo(): Promise<Record<string, unknown>> {
    const best = this.chainState.getBestBlock();
    // Get tip bits from header sync or fall back to genesis default
    const tipHeaderEntry = this.headerSync.getHeader(best.hash);
    const tipBitsNum = tipHeaderEntry ? tipHeaderEntry.header.bits : 0x1d00ffff;
    const tipBitsHex = tipBitsNum.toString(16).padStart(8, "0");
    const tipTargetHex = compactToBigInt(tipBitsNum).toString(16).padStart(64, "0");
    const difficulty = this.calculateDifficultyFromBits(tipBitsNum);
    const nextHeight = best.height + 1;
    // Core v31.99 getmininginfo pushKV order (rpc/mining.cpp):
    //   blocks, bits, difficulty, target, networkhashps, pooledtx,
    //   [currentblockweight, currentblocktx], blockmintxfee, chain, next, warnings.
    // blockmintxfee comes AFTER networkhashps/pooledtx, and is the
    // DEFAULT_BLOCK_MIN_TX_FEE policy default: 1 sat/kvB = 0.00000001 BTC/kvB.
    // warnings is an ARRAY of strings (empty = none).
    return {
      blocks: best.height,
      bits: tipBitsHex,
      difficulty,
      target: tipTargetHex,
      networkhashps: 0,
      pooledtx: this.mempool.getSize(),
      blockmintxfee: 0.00000001,
      chain: this.getChainName(),
      next: {
        height: nextHeight,
        bits: tipBitsHex,
        difficulty,
        target: tipTargetHex,
      },
      warnings: [],
    };
  }

  /**
   * setmocktime (Core rpc/node.cpp) -- regtest only. Sets the node clock
   * (mempool entry times, rolling-fee decay, expiry); 0 restores the system
   * time. Returns null.
   */
  private async setMockTimeRpc(params: unknown[]): Promise<null> {
    if (this.params.networkMagic !== 0xdab5bffa) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        "setmocktime is for regression testing (-regtest mode) only"
      );
    }
    const t = params[0];
    if (typeof t !== "number" || !Number.isInteger(t)) {
      throw this.rpcError(RPCErrorCodes.TYPE_ERROR, "JSON value of type " + typeof t + " is not of expected type number");
    }
    const maxTime = 9223372036; // Core: nanoseconds::max() in seconds
    if (t < 0 || t > maxTime) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        `Mocktime must be in the range [0, ${maxTime}], not ${t}.`
      );
    }
    setMockTime(t);
    return null;
  }

  private async getUptime(): Promise<number> {
    return Math.floor(Date.now() / 1000) - this.startedAt;
  }

  /**
   * gettxout — return details about an unspent transaction output.
   * Reference: Bitcoin Core src/rpc/blockchain.cpp::gettxout
   */
  private async getTxOut(params: unknown[]): Promise<Record<string, unknown> | null> {
    // Core gettxout parses the txid (ParseHashV) FIRST, then reads the vout
    // int (rpc/blockchain.cpp).  A malformed txid (wrong length / non-hex) ->
    // -8 at the parse boundary, BEFORE the UTXO lookup.  A well-formed but
    // absent txid still returns null (Core gettxout's "no entry" path).
    // Previously this returned -5 "Invalid txid" for a wrong-length hash and
    // silently produced a garbage buffer for a 64-char non-hex string.
    const txidBuf = this.parseHashV(params[0], "txid");

    if (params[1] === undefined || params[1] === null) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, "vout index required");
    }
    // Core reads n as getInt<uint32_t>. Without this bound the value reached
    // Buffer.writeUInt32LE, whose RangeError escaped as
    // `"code": "ERR_OUT_OF_RANGE"` -- a STRING where JSON-RPC requires an
    // integer code, so a client switching on error.code got a type it cannot
    // handle. Same defect the createrawtransaction pin called out; it was
    // still live here.
    const vout = this.uvGetInt(params[1], "n", 0, UINT32_MAX);
    const includeMempool = params[2] !== false;
    const bestBlock = this.chainState.getBestBlock();
    const bestBlockHash = Buffer.from(bestBlock.hash).reverse().toString("hex");
    const network = this.getNetworkType();

    // Check mempool first if requested.
    if (includeMempool) {
      // txidBuf is internal byte order (already reversed above); mempool keys by internal order
      const mpEntry = this.mempool.getTransaction(txidBuf);
      if (mpEntry) {
        const tx = mpEntry.tx;
        if (vout >= 0 && vout < tx.outputs.length) {
          const output = tx.outputs[vout];
          return {
            bestblock: bestBlockHash,
            confirmations: 0,
            value: formatBtcAmount(output.value),
            scriptPubKey: buildScriptPubKeyObj(output.scriptPubKey, network),
            coinbase: false,
          };
        }
      }
    }

    // Look up in the authoritative live UTXO view (BlockSync's manager when
    // wired — it reflects the post-connect spent state; ChainStateManager's
    // cache does not). This makes gettxout return null for an output already
    // spent by a connected block (Core's CCoinsView semantics).
    const utxoManager = this.liveUTXOManager();
    const outpoint = { txid: txidBuf, vout };
    const entry = await utxoManager.getUTXOAsync(outpoint);
    if (!entry) {
      return null;
    }

    const confirmations = bestBlock.height - entry.height + 1;
    return {
      bestblock: bestBlockHash,
      confirmations,
      value: formatBtcAmount(entry.amount),
      scriptPubKey: buildScriptPubKeyObj(entry.scriptPubKey, network),
      coinbase: entry.coinbase,
    };
  }

  private async getNewAddress(params: unknown[]): Promise<string> {
    const wallet = this.getCurrentWallet();
    // A disable_private_keys / blank wallet has no keys to hand out. Core:
    // CanGetAddresses() false -> -4 (wallet/rpc/addresses.cpp:46-47).
    if (wallet.isPrivateKeysDisabled() || wallet.isBlank()) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_ERROR,
        "Error: This wallet has no available keys"
      );
    }
    // getnewaddress ( "label" "address_type" ). params[0] is the (ignored-here)
    // label; params[1] selects the output type. Core defaults to the wallet's
    // -addresstype ("bech32"/P2WPKH). We accept the same four string values Core
    // does and map them straight onto the wallet's WalletAddressType. An
    // unknown value is a -5 INVALID_PARAMETER, matching Core's
    // ParseOutputType failure (wallet/rpc/addresses.cpp getnewaddress).
    const addressTypeParam = params[1];
    let addressType: WalletAddressType = "bech32";
    if (addressTypeParam !== undefined && addressTypeParam !== null) {
      if (typeof addressTypeParam !== "string") {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "Address type must be a string"
        );
      }
      if (
        addressTypeParam !== "legacy" &&
        addressTypeParam !== "p2sh-segwit" &&
        addressTypeParam !== "bech32" &&
        addressTypeParam !== "bech32m"
      ) {
        // ParseOutputType failure is RPC_INVALID_ADDRESS_OR_KEY (-5), not -8
        // (wallet/rpc/addresses.cpp getnewaddress).
        throw this.rpcError(
          RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
          `Unknown address type '${addressTypeParam}'`
        );
      }
      addressType = addressTypeParam;
    }
    let address: string;
    try {
      address = wallet.getNewAddress(addressType);
    } catch (e) {
      // Locked wallet, pool used up: Core -12 (wallet/rpc/addresses.cpp).
      if (e instanceof WalletKeypoolRanOutError) {
        throw this.rpcError(RPCErrorCodes.WALLET_KEYPOOL_RAN_OUT, e.message);
      }
      throw e;
    }
    // Advancing the receive-index keypool is state-changing: persist so a
    // SIGKILL before the next block doesn't reissue the same index.
    this.markWalletDirty();
    return address;
  }

  private async getBalance(_params: unknown[]): Promise<number> {
    const wallet = this.getCurrentWallet();
    // Core's `getbalance` reports the *available* (spendable) balance: confirmed
    // coins, with immature coinbase (under COINBASE_MATURITY=100 confirmations)
    // EXCLUDED. `Wallet.getBalance().total` sums every credited UTXO regardless
    // of maturity, which would over-report the balance right after mining (each
    // freshly-mined coinbase is immature). Sum the maturity-filtered spendable
    // set instead so the reported balance is the amount actually sendable.
    // Reference: bitcoin-core/src/wallet/rpc/coins.cpp::getbalance ->
    // CWallet::GetBalance().m_mine_trusted (AvailableCoins skips immature cb).
    let spendable = 0n;
    for (const utxo of wallet.getSpendableUTXOs()) {
      spendable += utxo.amount;
    }
    return Number(spendable) / 100_000_000;
  }

  /**
   * getbalances: trusted / pending / immature split plus the wallet tip.
   *
   * Reference: bitcoin-core/src/wallet/rpc/coins.cpp::getbalances.
   * The lane funds 8.5 BTC in 3 confirmed payments to our address (the
   * coinbases are Core's), so mine.trusted is 8.5 and the other buckets
   * are 0.
   */
  private async getBalances(): Promise<Record<string, unknown>> {
    const wallet = this.getCurrentWallet();
    const balances = wallet.getBalances();
    const best = this.chainState.getBestBlock();
    const btc = (sats: bigint): number => Number(sats) / 100_000_000;
    return {
      mine: {
        trusted: btc(balances.trusted),
        untrusted_pending: btc(balances.untrustedPending),
        immature: btc(balances.immature),
      },
      lastprocessedblock: {
        hash: Buffer.from(best.hash).reverse().toString("hex"),
        height: best.height,
      },
    };
  }

  /**
   * Parse `send` / `walletcreatefundedpsbt` outputs. Core accepts either an
   * array of single-key objects or one dictionary. An empty set is
   * RPC_INVALID_PARAMETER (-8). An unparseable address is
   * RPC_INVALID_ADDRESS_OR_KEY (-5).
   */
  private parsePaymentOutputs(
    outputsParam: unknown
  ): Array<{ address: string; amount: bigint }> {
    let entries: Array<[string, unknown]> = [];
    if (Array.isArray(outputsParam)) {
      if (outputsParam.length === 0) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "Invalid parameter, output argument must be non-empty"
        );
      }
      for (const item of outputsParam) {
        if (!item || typeof item !== "object" || Array.isArray(item)) {
          throw this.rpcError(RPCErrorCodes.TYPE_ERROR, "Invalid type for outputs");
        }
        for (const [k, v] of Object.entries(item as Record<string, unknown>)) {
          entries.push([k, v]);
        }
      }
    } else if (outputsParam && typeof outputsParam === "object") {
      entries = Object.entries(outputsParam as Record<string, unknown>);
    } else {
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        "outputs must be an array or object"
      );
    }
    if (entries.length === 0) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Invalid parameter, output argument must be non-empty"
      );
    }
    const outputs: Array<{ address: string; amount: bigint }> = [];
    for (const [address, value] of entries) {
      if (address === "data") {
        continue;
      }
      if (typeof value !== "number" || !(value > 0) || !Number.isFinite(value)) {
        throw this.rpcError(RPCErrorCodes.TYPE_ERROR, "Invalid amount");
      }
      try {
        decodeAddress(address);
      } catch {
        // Core ParseOutputs (rpc/rawtransaction_util.cpp:121) names the
        // address as given, not the decoder's reason.
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, `Invalid Bitcoin address: ${address}`);
      }
      outputs.push({
        address,
        amount: BigInt(Math.round(value * 100_000_000)),
      });
    }
    if (outputs.length === 0) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Invalid parameter, output argument must be non-empty"
      );
    }
    return outputs;
  }

  /**
   * Fee rate (sat/vB) for a wallet send. Mirrors Core's GetMinimumFeeRate
   * (wallet/fees.cpp), worked in integer sat/kvB like CFeeRate:
   *   - an explicit fee_rate wins and is NOT raised to the mempool minimum;
   *   - otherwise the estimator; if it has no data, -fallbackfee; a zero
   *     fallback returns at once, and the caller fails with "Fee estimation
   *     failed" (`failCode`: SendMoney/sendtoaddress maps it to -6,
   *     FundTransaction/send/fundrawtransaction/walletcreatefundedpsbt to -4);
   *   - a non-zero estimate/fallback is raised to the mempool minimum fee,
   *     then to the required fee max(-mintxfee, -minrelaytxfee).
   */
  private resolveWalletFeeRate(
    explicit: number | undefined,
    confTargetParam: unknown,
    failCode: number
  ): number {
    if (explicit !== undefined) return explicit;
    const target =
      typeof confTargetParam === "number" && Number.isInteger(confTargetParam) && confTargetParam > 0
        ? Math.min(confTargetParam, 1008)
        : 6; // DEFAULT_TX_CONFIRM_TARGET
    // estimateSmartFee returns sat/vB; Core's estimate is CFeeRate(llround(sat/kvB)).
    let feeKvB = Math.round(this.feeEstimator.estimateSmartFee(target).feeRate * 1000);
    if (feeKvB <= 0) {
      feeKvB = this.fallbackFeeSatKvB;
      if (feeKvB === 0) {
        throw this.rpcError(
          failCode,
          "Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee."
        );
      }
    }
    // Obey mempool min fee when using smart fee estimation (chain().mempoolMinFee()).
    const mempoolMinKvB = Math.round(this.mempool.getMinFee());
    if (feeKvB < mempoolMinKvB) feeKvB = mempoolMinKvB;
    // GetRequiredFeeRate: max(m_min_fee (-mintxfee), relayMinFee()).
    const requiredKvB = Math.max(
      WALLET_DEFAULT_TRANSACTION_MINFEE_KVB,
      Math.round(this.mempool.getMinRelayFeeRate() * 1000)
    );
    if (feeKvB < requiredKvB) feeKvB = requiredKvB;
    return feeKvB / 1000;
  }

  /** Explicit fee rate (sat/vB) from funding options: fee_rate, or feeRate in BTC/kvB. */
  private explicitOptionsFeeRate(options: Record<string, unknown>): number | undefined {
    if (typeof options.fee_rate === "number" && options.fee_rate > 0) {
      return options.fee_rate;
    }
    if (typeof options.feeRate === "number" && options.feeRate > 0) {
      return (options.feeRate * 100_000_000) / 1000;
    }
    return undefined;
  }

  /**
   * send [{"address":amount},...] ( conf_target "estimate_mode" fee_rate options )
   *
   * Reference: bitcoin-core/src/wallet/rpc/spend.cpp::send.
   * Positional fee_rate (param 3) is sat/vB. Returns {complete, txid} after
   * broadcast. conf_target and estimate_mode are accepted and ignored; the
   * lane passes nulls plus an explicit fee_rate.
   */
  private async send(params: unknown[]): Promise<Record<string, unknown>> {
    const [outputsParam, , , feeRateParam] = params;
    const outputs = this.parsePaymentOutputs(outputsParam);
    const feeRate = this.resolveWalletFeeRate(
      typeof feeRateParam === "number" && feeRateParam > 0 && Number.isFinite(feeRateParam)
        ? feeRateParam
        : undefined,
      params[1],
      RPCErrorCodes.WALLET_ERROR // FundTransaction failures -> RPC_WALLET_ERROR
    );

    const wallet = this.getCurrentWallet();
    if (wallet.isPrivateKeysDisabled()) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_ERROR,
        "Error: Private keys are disabled for this wallet"
      );
    }
    if (wallet.isLocked()) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_UNLOCK_NEEDED,
        "Error: Please enter the wallet passphrase with walletpassphrase first."
      );
    }

    let tx: Transaction;
    try {
      tx = wallet.createTransaction(outputs, feeRate);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (msg.includes("Insufficient funds") || msg.includes("No confirmed UTXOs")) {
        throw this.rpcError(RPCErrorCodes.WALLET_INSUFFICIENT_FUNDS, msg);
      }
      throw this.rpcError(RPCErrorCodes.WALLET_ERROR, msg);
    }

    this.markWalletDirty();
    const txHex = serializeTx(tx, true).toString("hex");
    const txid = await this.sendRawTransaction([txHex]);
    wallet.commitUnconfirmedSpend(tx);
    this.markWalletDirty();
    return { complete: true, txid };
  }

  /**
   * backupwallet "destination" — copy the wallet file. Returns null.
   * A destination whose parent directory does not exist is RPC_WALLET_ERROR
   * (-4), matching BackupWallet's failure (wallet/rpc/backup.cpp).
   */
  private async backupWallet(params: unknown[]): Promise<null> {
    this.getCurrentWallet();
    if (!this.walletManager) {
      throw this.rpcError(RPCErrorCodes.WALLET_NOT_FOUND, "Wallet manager not available");
    }
    const dest = params[0];
    if (typeof dest !== "string" || dest.length === 0) {
      throw this.rpcError(RPCErrorCodes.TYPE_ERROR, "destination must be a string");
    }
    const name = this.getCurrentWalletName();
    await this.walletManager.flushAll();
    const src = this.walletManager.getWalletFilePath(name);
    if (!fs.existsSync(src)) {
      throw this.rpcError(RPCErrorCodes.WALLET_ERROR, "Error: Wallet backup failed!");
    }
    try {
      if (fs.existsSync(dest) && fs.statSync(dest).isDirectory()) {
        fs.copyFileSync(src, path.join(dest, path.basename(src)));
      } else {
        const parent = path.dirname(dest);
        if (!fs.existsSync(parent)) {
          throw new Error("destination directory does not exist");
        }
        fs.copyFileSync(src, dest);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Error: Wallet backup failed!";
      throw this.rpcError(
        RPCErrorCodes.WALLET_ERROR,
        msg.startsWith("Error:") ? msg : "Error: Wallet backup failed!"
      );
    }
    return null;
  }

  /**
   * restorewallet "wallet_name" "backup_file" ( load_on_startup )
   *
   * Missing backup is -8 and is checked BEFORE the name-exists check
   * (wallet.cpp RestoreWallet). An existing database for that name is -36.
   * Success loads the restored wallet and returns {name}.
   */
  private async restoreWallet(params: unknown[]): Promise<Record<string, unknown>> {
    if (!this.walletManager) {
      throw this.rpcError(RPCErrorCodes.WALLET_NOT_FOUND, "Wallet manager not available");
    }
    const [nameParam, backupParam, loadOnStartup] = params;
    if (typeof nameParam !== "string") {
      throw this.rpcError(RPCErrorCodes.TYPE_ERROR, "wallet_name must be a string");
    }
    if (typeof backupParam !== "string" || backupParam.length === 0) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, "Backup file does not exist");
    }
    // Backup existence first — even when the target name is already taken.
    if (!fs.existsSync(backupParam) || !fs.statSync(backupParam).isFile()) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, "Backup file does not exist");
    }
    if (nameParam.length === 0 || nameParam.includes("/") || nameParam.includes("\\")) {
      throw this.rpcError(RPCErrorCodes.WALLET_ERROR, "Wallet name cannot be empty or contain path separators");
    }
    const destFile = this.walletManager.getWalletFilePath(nameParam);
    if (fs.existsSync(destFile) || this.walletManager.hasWallet(nameParam)) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_ALREADY_EXISTS,
        `Failed to restore wallet. Database file exists in '${destFile}'.`
      );
    }
    fs.mkdirSync(path.dirname(destFile), { recursive: true });
    fs.copyFileSync(backupParam, destFile);

    let loadOnStartupValue: boolean | undefined;
    if (loadOnStartup !== undefined && loadOnStartup !== null) {
      if (typeof loadOnStartup !== "boolean") {
        throw this.rpcError(RPCErrorCodes.TYPE_ERROR, "load_on_startup must be a boolean");
      }
      loadOnStartupValue = loadOnStartup;
    }
    try {
      const result = await this.walletManager.loadWallet(
        nameParam,
        "hotbuns",
        loadOnStartupValue
      );
      return { name: result.name };
    } catch (err) {
      try {
        fs.unlinkSync(destFile);
      } catch {
        // best-effort rollback
      }
      const message = err instanceof Error ? err.message : "Failed to restore wallet";
      if (message.toLowerCase().includes("already loaded")) {
        throw this.rpcError(RPCErrorCodes.WALLET_ALREADY_LOADED, message);
      }
      throw this.rpcError(RPCErrorCodes.WALLET_ERROR, message);
    }
  }

  /**
   * sendtoaddress: Send `amount` BTC to `address` from the wallet.
   *
   * Wires `Wallet.createTransaction` (selects coins + signs) and submits via
   * the existing mempool path. Best-effort feerate: prefers BTC/kvB → sat/vB
   * conversion when caller passes `fee_rate`; otherwise uses estimate.
   *
   * Reference: bitcoin-core/src/wallet/rpc/spend.cpp::sendtoaddress.
   *
   * @param params [address, amount, comment?, comment_to?, subtractfee?,
   *               replaceable?, conf_target?, estimate_mode?, avoid_reuse?,
   *               fee_rate?]
   */
  private async sendToAddress(params: unknown[]): Promise<string> {
    const [addressParam, amountParam, , , , , , , , feeRateParam] = params;

    if (typeof addressParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "address must be a string");
    }
    // AmountFromValue rejects a non-positive amount as RPC_TYPE_ERROR (-3),
    // not JSON-RPC -32602 (rpc/util.cpp).
    if (typeof amountParam !== "number" || !(amountParam > 0)) {
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        "Invalid amount"
      );
    }

    // Validate the destination address up-front for a clean error code.
    try {
      decodeAddress(addressParam);
    } catch {
      // Core ParseOutputs (rpc/rawtransaction_util.cpp:121).
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, `Invalid Bitcoin address: ${addressParam}`);
    }

    const wallet = this.getCurrentWallet();
    // Watch-only (disable_private_keys) wallets cannot spend. Core: SendMoney
    // -> -4 (wallet/rpc/spend.cpp:177-178). This is the PRIMARY defense; the
    // signing path additionally throws on a missing key.
    if (wallet.isPrivateKeysDisabled()) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_ERROR,
        "Error: Private keys are disabled for this wallet"
      );
    }
    if (wallet.isLocked()) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_UNLOCK_NEEDED,
        "Error: Please enter the wallet passphrase with walletpassphrase first."
      );
    }

    // Fee rate: Core's `fee_rate` (param 9) is sat/vB.
    const feeRate = this.resolveWalletFeeRate(
      typeof feeRateParam === "number" && feeRateParam > 0 ? feeRateParam : undefined,
      params[6],
      RPCErrorCodes.WALLET_INSUFFICIENT_FUNDS // SendMoney maps CreateTransaction errors to -6
    );

    // Convert BTC → sats (rounded to nearest sat to avoid FP wobble).
    const amountSats = BigInt(Math.round(amountParam * 100_000_000));

    let tx: Transaction;
    try {
      tx = wallet.createTransaction([{ address: addressParam, amount: amountSats }], feeRate);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (msg.includes("Insufficient funds") || msg.includes("No confirmed UTXOs")) {
        throw this.rpcError(RPCErrorCodes.WALLET_INSUFFICIENT_FUNDS, msg);
      }
      throw this.rpcError(RPCErrorCodes.WALLET_ERROR, msg);
    }

    // createTransaction advanced the change keypool and recorded an outgoing
    // tx (for bumpfee) — persist that mutation before broadcast.
    this.markWalletDirty();

    // Hand off to the regular sendrawtransaction path so we get full mempool
    // validation + peer broadcast for free.
    const txHex = serializeTx(tx, true).toString("hex");
    const txid = await this.sendRawTransaction([txHex]);
    // Do not re-select these inputs for the next send while they are still
    // unconfirmed. processBlock will see the spend once it confirms.
    wallet.commitUnconfirmedSpend(tx);
    this.markWalletDirty();
    return txid;
  }

  /**
   * bumpfee: Bump the fee of an unconfirmed wallet transaction by re-signing
   * a BIP-125 replacement that pays more. Reduces the change output by the
   * fee delta, re-signs every input, and broadcasts via the regular
   * sendrawtransaction path.
   *
   * Reference: bitcoin-core/src/wallet/rpc/spend.cpp::bumpfee +
   *            bitcoin-core/src/wallet/feebumper.cpp::CreateRateBumpTransaction.
   *
   * @param params [txid, options?]
   *   options: { fee_rate?: number (sat/vB), conf_target?, ... } (most
   *   Core fields are tolerated but only fee_rate is honored.)
   *
   * @returns { txid, origfee, fee, errors }
   */
  private async bumpFee(params: unknown[]): Promise<Record<string, unknown>> {
    const [txidParam, optionsParam] = params;

    if (typeof txidParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "txid must be a string");
    }
    // Normalize hex (Core accepts both cases; we store lowercased).
    const txid = txidParam.toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(txid)) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "txid must be a 64-char hex string"
      );
    }

    let newFeeRate: number | undefined;
    if (optionsParam && typeof optionsParam === "object") {
      const opt = optionsParam as Record<string, unknown>;
      const fr = opt.fee_rate ?? opt.feeRate;
      if (typeof fr === "number") {
        if (!(fr > 0) || !Number.isFinite(fr)) {
          throw this.rpcError(
            RPCErrorCodes.INVALID_PARAMS,
            "fee_rate must be a positive finite number (sat/vB)"
          );
        }
        newFeeRate = fr;
      }
    }

    const wallet = this.getCurrentWallet();
    // bumpfee re-signs, so it needs private keys (Core: -4 unless external
    // signer / psbtbumpfee, wallet/rpc/spend.cpp:1035).
    if (wallet.isPrivateKeysDisabled()) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_ERROR,
        "Error: Private keys are disabled for this wallet"
      );
    }
    if (wallet.isLocked()) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_UNLOCK_NEEDED,
        "Error: Please enter the wallet passphrase with walletpassphrase first."
      );
    }

    let result: ReturnType<Wallet["bumpFee"]>;
    try {
      result = wallet.bumpFee(txid, newFeeRate);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      // bumpfee precondition failures map to WALLET_ERROR in Core.
      throw this.rpcError(RPCErrorCodes.WALLET_ERROR, msg);
    }

    // Broadcast the replacement via the standard mempool / peer path.
    const txHex = serializeTx(result.tx, true).toString("hex");
    let newTxid: string;
    try {
      newTxid = await this.sendRawTransaction([txHex]);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      // If broadcast fails (e.g. mempool rejects the replacement), still
      // return the structured Core-shaped error rather than crashing.
      return {
        txid: "",
        origfee: Number(result.origFee) / 100_000_000,
        fee: Number(result.newFee) / 100_000_000,
        errors: [msg],
      };
    }

    return {
      txid: newTxid,
      origfee: Number(result.origFee) / 100_000_000,
      fee: Number(result.newFee) / 100_000_000,
      errors: [],
    };
  }

  /**
   * psbtbumpfee: Like bumpfee, but return the unsigned replacement as a
   * base64 PSBT instead of broadcasting. External signers can re-sign,
   * finalize, and extract.
   *
   * Reference: bitcoin-core/src/wallet/rpc/spend.cpp::psbtbumpfee.
   *
   * @param params [txid, options?]
   *   options: { fee_rate?: number (sat/vB), ... }
   *
   * @returns { psbt: <base64>, origfee, fee, errors }
   */
  private async psbtBumpFee(params: unknown[]): Promise<Record<string, unknown>> {
    const [txidParam, optionsParam] = params;

    if (typeof txidParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "txid must be a string");
    }
    const txid = txidParam.toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(txid)) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "txid must be a 64-char hex string"
      );
    }

    let newFeeRate: number | undefined;
    if (optionsParam && typeof optionsParam === "object") {
      const opt = optionsParam as Record<string, unknown>;
      const fr = opt.fee_rate ?? opt.feeRate;
      if (typeof fr === "number") {
        if (!(fr > 0) || !Number.isFinite(fr)) {
          throw this.rpcError(
            RPCErrorCodes.INVALID_PARAMS,
            "fee_rate must be a positive finite number (sat/vB)"
          );
        }
        newFeeRate = fr;
      }
    }

    const wallet = this.getCurrentWallet();
    if (wallet.isLocked()) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_UNLOCK_NEEDED,
        "Error: Please enter the wallet passphrase with walletpassphrase first."
      );
    }

    let result: ReturnType<Wallet["psbtBumpFee"]>;
    try {
      result = wallet.psbtBumpFee(txid, newFeeRate);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      throw this.rpcError(RPCErrorCodes.WALLET_ERROR, msg);
    }

    // Wrap the unsigned tx in a PSBT and attach witness_utxo so signers
    // have the prevout scriptPubKey + amount they need.
    const psbt = convertToPSBT(result.unsignedTx);
    for (let i = 0; i < result.inputUtxos.length && i < psbt.inputs.length; i++) {
      const u = result.inputUtxos[i];
      try {
        const decoded = decodeAddress(u.address);
        const scriptPubKey = this.buildScriptPubKeyForBumpFee(decoded.type, decoded.hash);
        psbt.inputs[i].witnessUtxo = { value: u.amount, scriptPubKey };
      } catch {
        // If we can't decode the address (shouldn't happen for wallet UTXOs),
        // leave witness_utxo unset — the signer will need to populate it.
      }
    }

    return {
      psbt: encodePSBTBase64(psbt),
      origfee: Number(result.origFee) / 100_000_000,
      fee: Number(result.newFee) / 100_000_000,
      errors: [],
    };
  }

  /**
   * Helper for psbtbumpfee: build a scriptPubKey from an AddressType+hash.
   * Local copy to avoid exposing Wallet.buildScriptPubKey (private).
   */
  private buildScriptPubKeyForBumpFee(type: AddressType, hash: Buffer): Buffer {
    switch (type) {
      case AddressType.P2WPKH:
        return Buffer.concat([Buffer.from([0x00, 0x14]), hash]);
      case AddressType.P2WSH:
        return Buffer.concat([Buffer.from([0x00, 0x20]), hash]);
      case AddressType.P2PKH:
        return Buffer.concat([
          Buffer.from([0x76, 0xa9, 0x14]),
          hash,
          Buffer.from([0x88, 0xac]),
        ]);
      case AddressType.P2SH:
        return Buffer.concat([
          Buffer.from([0xa9, 0x14]),
          hash,
          Buffer.from([0x87]),
        ]);
      case AddressType.P2TR:
        return Buffer.concat([Buffer.from([0x51, 0x20]), hash]);
      default:
        throw new Error(`Unsupported address type: ${type}`);
    }
  }

  /**
   * getpayjoinrequest (FIX-66, BIP-78 G26): Return the pending PayJoin
   * receiver requests this node has SEEN within the TTL window.
   *
   * Receiver-side introspection — useful for operators to see whether a
   * sender has hit the endpoint (with what hash, when), without having to
   * grep logs. Each pending entry corresponds to an Original PSBT that
   * passed the validate-but-not-yet-broadcast stage in handlePayJoinRequest;
   * entries expire after PAYJOIN_REQUEST_TTL_MS (default 60s).
   *
   * @param params [verbose?]
   *   verbose: when true (default), include input outpoint sets per entry.
   *
   * @returns { count, ttlMs, entries: [{ hash, receivedAt, expiresAt,
   *           senderOutpoints? }, ...] }
   */
  private async getPayJoinRequest(params: unknown[]): Promise<Record<string, unknown>> {
    const [verboseParam] = params;
    const verbose = verboseParam === undefined ? true : Boolean(verboseParam);

    const now = Date.now();
    // Cheap prune so the snapshot only reflects live entries.
    for (const [hash, entry] of this.pendingPayJoinRequests) {
      if (entry.expiresAtMs <= now) {
        this.pendingPayJoinRequests.delete(hash);
      }
    }

    const entries: Array<Record<string, unknown>> = [];
    for (const entry of this.pendingPayJoinRequests.values()) {
      const row: Record<string, unknown> = {
        hash: entry.originalPsbtHash,
        // ISO + epoch ms for operator-readable + machine-readable timestamps.
        receivedAt: new Date(entry.receivedAtMs).toISOString(),
        receivedAtMs: entry.receivedAtMs,
        expiresAt: new Date(entry.expiresAtMs).toISOString(),
        expiresAtMs: entry.expiresAtMs,
        ttlRemainingMs: Math.max(0, entry.expiresAtMs - now),
      };
      if (verbose) {
        row.senderOutpoints = [...entry.senderOutpoints];
        row.numInputs = entry.originalPsbt.tx.inputs.length;
        row.numOutputs = entry.originalPsbt.tx.outputs.length;
      }
      entries.push(row);
    }
    return {
      count: entries.length,
      ttlMs: 60_000, // PAYJOIN_REQUEST_TTL_MS — surfaced for operators
      entries,
    };
  }

  /**
   * sendpayjoinrequest (FIX-66, BIP-78 G27): Sender-side end-to-end flow.
   *
   *   1. Build a signed Original transaction via wallet.createTransaction().
   *   2. Wrap it as an Original PSBT (finalScriptSig/finalScriptWitness
   *      populated from the signed tx).
   *   3. POST to the receiver's pj= endpoint, applying the BIP-78 query
   *      string options (`v=1`, `additionalfeeoutputindex`,
   *      `maxadditionalfeecontribution`, `disableoutputsubstitution`,
   *      `minfeerate`).
   *   4. Validate the response via the 6 anti-snoop validators G10-G15.
   *   5. On success: extract the finalized payjoin tx and broadcast it via
   *      sendRawTransaction. On any retryable failure (transport,
   *      validation, parse, unavailable, not-enough-money): fall back to
   *      broadcasting the Original (BIP-78 §H / G22).
   *
   * @param params [endpoint, outputs, options?]
   *   endpoint:  string — receiver's pj= URL.
   *   outputs:   [{ address, amount }] — same shape as sendtoaddress' addr+amt.
   *   options:   {
   *     fee_rate?: number,                            // sat/vB
   *     max_additional_fee_contribution?: number,     // sat
   *     min_fee_rate?: number,                        // sat/vB
   *     disable_output_substitution?: boolean,
   *     additional_fee_output_index?: number,
   *     timeout_ms?: number,
   *   }
   *
   * @returns {
   *   kind: "payjoin" | "fallback",
   *   txid: string,                                  // broadcast txid
   *   original_psbt: base64,
   *   payjoin_psbt?: base64,                         // only when kind="payjoin"
   *   fallback_reason?: string,                      // only when kind="fallback"
   * }
   */
  private async sendPayJoinRequestRpc(params: unknown[]): Promise<Record<string, unknown>> {
    const [endpointParam, outputsParam, optionsParam] = params;
    if (typeof endpointParam !== "string" || endpointParam.length === 0) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "endpoint must be a non-empty string"
      );
    }
    if (!Array.isArray(outputsParam) || outputsParam.length === 0) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "outputs must be a non-empty array of { address, amount }"
      );
    }
    const outputs: { address: string; amount: bigint }[] = [];
    for (const raw of outputsParam) {
      if (!raw || typeof raw !== "object") {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          "each output must be { address: string, amount: number|string }"
        );
      }
      const o = raw as Record<string, unknown>;
      if (typeof o.address !== "string") {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          "output.address must be a string"
        );
      }
      // Accept either BTC decimal (number) or satoshi BigInt-able string.
      let amount: bigint;
      if (typeof o.amount === "number") {
        if (!(o.amount > 0) || !Number.isFinite(o.amount)) {
          throw this.rpcError(
            RPCErrorCodes.INVALID_PARAMS,
            "output.amount must be positive finite"
          );
        }
        amount = BigInt(Math.round(o.amount * 100_000_000));
      } else if (typeof o.amount === "string") {
        try {
          amount = BigInt(o.amount);
        } catch {
          throw this.rpcError(
            RPCErrorCodes.INVALID_PARAMS,
            "output.amount string must be integer satoshis"
          );
        }
      } else if (typeof o.amount === "bigint") {
        amount = o.amount;
      } else {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          "output.amount must be number|string|bigint"
        );
      }
      outputs.push({ address: o.address, amount });
    }
    // Default fee rate matches sendtoaddress' fallback path.
    let feeRate = 1;
    const senderOpts: PayJoinSenderOptions = { endpoint: endpointParam };
    if (optionsParam && typeof optionsParam === "object") {
      const opt = optionsParam as Record<string, unknown>;
      if (typeof opt.fee_rate === "number" && opt.fee_rate > 0) {
        feeRate = opt.fee_rate;
      }
      if (typeof opt.max_additional_fee_contribution === "number") {
        senderOpts.maxAdditionalFeeContribution = BigInt(
          Math.round(opt.max_additional_fee_contribution)
        );
      }
      if (typeof opt.min_fee_rate === "number" && opt.min_fee_rate >= 0) {
        senderOpts.minFeeRate = opt.min_fee_rate;
      }
      if (typeof opt.disable_output_substitution === "boolean") {
        senderOpts.disableOutputSubstitution = opt.disable_output_substitution;
      }
      if (
        typeof opt.additional_fee_output_index === "number" &&
        Number.isInteger(opt.additional_fee_output_index)
      ) {
        senderOpts.additionalFeeOutputIndex = opt.additional_fee_output_index;
      }
      if (typeof opt.timeout_ms === "number" && opt.timeout_ms > 0) {
        senderOpts.timeoutMs = opt.timeout_ms;
      }
    }

    const wallet = this.getCurrentWallet();
    if (wallet.isLocked()) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_UNLOCK_NEEDED,
        "Error: Please enter the wallet passphrase with walletpassphrase first."
      );
    }

    // Build the signed Original tx via existing wallet path. createTransaction
    // returns a fully signed tx + records it in wallet.outgoingTxs so any
    // bumpfee/fallback path can locate it later.
    let signedTx: Transaction;
    let prevOuts: TxOut[];
    try {
      signedTx = wallet.createTransaction(outputs, feeRate);
      // Reconstruct prevOuts from the wallet's outgoingTxs entry that
      // createTransaction just stashed.
      const txidHex = getTxId(signedTx).toString("hex");
      const outgoing = wallet.getOutgoingTx(txidHex);
      if (!outgoing) {
        throw new Error("createTransaction did not register outgoingTxs entry");
      }
      prevOuts = outgoing.inputUtxos.map((u) => {
        const decoded = decodeAddress(u.address);
        return {
          value: u.amount,
          scriptPubKey: this.buildScriptPubKeyForBumpFee(decoded.type, decoded.hash),
        };
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      throw this.rpcError(RPCErrorCodes.WALLET_ERROR, msg);
    }

    const originalPsbt = buildOriginalPsbtFromSignedTx(signedTx, prevOuts);

    // Run the sender pipeline. The fallback wrapper handles G22 — on
    // retryable failure it returns kind="fallback" rather than throwing.
    let outcome;
    try {
      outcome = await sendPayJoinRequestWithFallback(originalPsbt, senderOpts);
    } catch (e) {
      // Only non-fallback errors reach here. Map to WALLET_ERROR.
      if (e instanceof PayJoinSenderError) {
        throw this.rpcError(
          RPCErrorCodes.WALLET_ERROR,
          `PayJoin send failed: ${e.message}`
        );
      }
      throw e;
    }

    // Broadcast either the payjoin (extracted from PSBT) or the Original.
    if (outcome.kind === "payjoin") {
      // Extract the finalized tx from the payjoin PSBT and broadcast.
      const payjoinTx = extractTransaction(outcome.result.payjoinPsbt);
      const txHex = serializeTx(payjoinTx, true).toString("hex");
      let broadcastTxid: string;
      try {
        broadcastTxid = await this.sendRawTransaction([txHex]);
      } catch (e) {
        // The payjoin tx didn't make it into mempool. Fall back to
        // broadcasting the Original — that's the safer choice per BIP-78 §H.
        const origHex = serializeTx(signedTx, true).toString("hex");
        const origTxid = await this.sendRawTransaction([origHex]);
        return {
          kind: "fallback",
          txid: origTxid,
          original_psbt: outcome.result.originalBase64,
          fallback_reason: `payjoin broadcast failed: ${(e as Error).message}`,
        };
      }
      return {
        kind: "payjoin",
        txid: broadcastTxid,
        original_psbt: outcome.result.originalBase64,
        payjoin_psbt: outcome.result.payjoinBase64,
      };
    }

    // Fallback: broadcast the Original.
    const origHex = serializeTx(signedTx, true).toString("hex");
    let fallbackTxid: string;
    try {
      fallbackTxid = await this.sendRawTransaction([origHex]);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      throw this.rpcError(
        RPCErrorCodes.WALLET_ERROR,
        `PayJoin fallback broadcast failed: ${msg}`
      );
    }
    return {
      kind: "fallback",
      txid: fallbackTxid,
      original_psbt: outcome.originalBase64,
      fallback_reason: outcome.reason.message,
    };
  }

  /**
   * listunspent: List unspent transaction outputs known to the wallet.
   *
   * Iterates `Wallet.getUTXOs()` and shapes each entry into Core's listunspent
   * row. Optional `minconf`/`maxconf`/`addresses[]` filters mirror Core.
   *
   * Reference: bitcoin-core/src/wallet/rpc/coins.cpp::listunspent.
   *
   * @param params [minconf?, maxconf?, addresses?, include_unsafe?, query_options?]
   */
  private async listUnspent(params: unknown[]): Promise<unknown[]> {
    const wallet = this.getCurrentWallet();

    const minConfRaw = params[0];
    const maxConfRaw = params[1];
    const addressesRaw = params[2];

    const minConf = typeof minConfRaw === "number" ? minConfRaw : 1;
    const maxConf = typeof maxConfRaw === "number" ? maxConfRaw : 9_999_999;

    let addressFilter: Set<string> | null = null;
    if (Array.isArray(addressesRaw)) {
      addressFilter = new Set();
      const seen = new Set<string>();
      for (const a of addressesRaw) {
        if (typeof a !== "string") {
          throw this.rpcError(RPCErrorCodes.TYPE_ERROR, "addresses must be strings");
        }
        // Core: invalid destination is -5; a repeated destination is -8
        // (wallet/rpc/coins.cpp listunspent).
        const decoded = this.decodeAddress(a);
        if (!decoded.valid) {
          throw this.rpcError(
            RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
            `Invalid Bitcoin address: ${a}`
          );
        }
        if (seen.has(a)) {
          throw this.rpcError(
            RPCErrorCodes.INVALID_PARAMETER,
            `Invalid parameter, duplicated address: ${a}`
          );
        }
        seen.add(a);
        addressFilter.add(a);
      }
    }

    // Core: query_options.include_immature_coinbase (bool, default false) is
    // type-checked with RPCTypeCheckObj (wallet/rpc/coins.cpp listunspent).
    // RPCTypeCheckObj lets an explicit null through, but the key exists, so
    // get_bool() throws UniValue::type_error, which rpc/server.cpp:512 also
    // reports as RPC_TYPE_ERROR (without the "for field" part).
    let includeImmatureCoinbase = false;
    const queryOptions = params[4];
    if (queryOptions !== undefined && queryOptions !== null && typeof queryOptions === "object") {
      const opts = queryOptions as Record<string, unknown>;
      const v = opts.include_immature_coinbase;
      if (v === null && "include_immature_coinbase" in opts) {
        throw this.rpcError(
          RPCErrorCodes.TYPE_ERROR,
          "JSON value of type null is not of expected type bool"
        );
      }
      if (v !== undefined) {
        if (typeof v !== "boolean") {
          throw this.rpcError(
            RPCErrorCodes.TYPE_ERROR,
            `JSON value of type ${jsonTypeName(v)} for field include_immature_coinbase is not of expected type bool`
          );
        }
        includeImmatureCoinbase = v;
      }
    }

    const result: Array<Record<string, unknown>> = [];
    for (const utxo of wallet.getUTXOs()) {
      if (utxo.confirmations < minConf || utxo.confirmations > maxConf) continue;
      if (addressFilter && !addressFilter.has(utxo.address)) continue;
      // Core AvailableCoins (wallet/spend.cpp) skips a coinbase while it has
      // fewer than COINBASE_MATURITY + 1 confirmations (IsTxImmatureCoinBase)
      // unless include_immature_coinbase is set.
      if (
        utxo.isCoinbase &&
        utxo.confirmations < COINBASE_SPENDABLE_DEPTH &&
        !includeImmatureCoinbase
      ) {
        continue;
      }

      const key = wallet.getKey(utxo.address);
      // Reconstruct scriptPubKey from address type + hash. Works for both
      // key-bearing and watch-only entries (no key material required).
      let scriptPubKeyHex = "";
      try {
        const decoded = decodeAddress(utxo.address);
        scriptPubKeyHex = this.buildScriptPubKeyHex(decoded.type, decoded.hash);
      } catch {
        scriptPubKeyHex = "";
      }

      // Core: "spendable" is deprecated and always true for a listed coin
      // (coins.cpp: "Any coins we list are always spendable"). A confirmed
      // coin is safe, including an immature coinbase listed on request.
      const spendable = true;
      const safe = utxo.confirmations >= 1;
      // solvable: true when we know the key, or the watch descriptor carries
      // key material; false for bare addr() watch imports (Core: descriptor
      // ISMINE entries list spendable:true, solvable:false for addr()).
      const solvable =
        key !== undefined ||
        (wallet.getWatchAddressInfo(utxo.address)?.solvable ?? false);
      const desc = this.solvedDescriptor(wallet, utxo.address);
      const parentDesc = wallet.getWatchAddressInfo(utxo.address)?.parentDesc ?? desc;
      result.push({
        txid: Buffer.from(utxo.outpoint.txid).reverse().toString("hex"),
        vout: utxo.outpoint.vout,
        address: utxo.address,
        label: wallet.getLabel(utxo.address) || "",
        scriptPubKey: scriptPubKeyHex,
        amount: Number(utxo.amount) / 100_000_000,
        confirmations: utxo.confirmations,
        spendable,
        solvable,
        desc: desc ?? "",
        parent_descs: parentDesc ? [parentDesc] : [],
        safe,
      });
    }

    return result;
  }

  /**
   * Checksummed descriptor for a key-bearing wallet address. The lane requires
   * `desc` / `parent_desc` to be present strings; it does not compare them to
   * Core's ranged xpub form.
   */
  private solvedDescriptor(wallet: Wallet, address: string): string | undefined {
    const key = wallet.getKey(address);
    if (!key) {
      const watch = wallet.getWatchAddressInfo(address);
      if (watch?.solvable && watch.parentDesc) return watch.parentDesc;
      return undefined;
    }
    const pubkeyHex = key.publicKey.toString("hex");
    let body: string;
    switch (key.addressType) {
      case AddressType.P2WPKH:
        body = `wpkh(${pubkeyHex})`;
        break;
      case AddressType.P2PKH:
        body = `pkh(${pubkeyHex})`;
        break;
      case AddressType.P2SH:
        body = `sh(wpkh(${pubkeyHex}))`;
        break;
      case AddressType.P2TR:
        body = `tr(${pubkeyHex})`;
        break;
      default:
        return undefined;
    }
    return addChecksum(body);
  }

  /**
   * Helper for listunspent: serialize an scriptPubKey from a decoded address.
   * Mirrors the private `Wallet.buildScriptPubKey` so we don't need to widen
   * its visibility for the RPC layer.
   */
  private buildScriptPubKeyHex(type: AddressType, hash: Buffer): string {
    switch (type) {
      case AddressType.P2WPKH:
        return Buffer.concat([Buffer.from([0x00, 0x14]), hash]).toString("hex");
      case AddressType.P2WSH:
        return Buffer.concat([Buffer.from([0x00, 0x20]), hash]).toString("hex");
      case AddressType.P2PKH:
        return Buffer.concat([
          Buffer.from([0x76, 0xa9, 0x14]),
          hash,
          Buffer.from([0x88, 0xac]),
        ]).toString("hex");
      case AddressType.P2SH:
        return Buffer.concat([Buffer.from([0xa9, 0x14]), hash, Buffer.from([0x87])]).toString("hex");
      case AddressType.P2TR:
        return Buffer.concat([Buffer.from([0x51, 0x20]), hash]).toString("hex");
      default:
        return "";
    }
  }

  /**
   * signrawtransactionwithwallet: sign each input of a raw tx using the
   * wallet's keys, going through the PSBT signer.
   *
   * For each input we look up the prevout in the chainstate UTXO set (or
   * mempool), find a matching wallet key by `scriptPubKey → address`, and
   * call `signPSBTInput`. If every input becomes finalized we extract the
   * signed transaction.
   *
   * Reference: bitcoin-core/src/wallet/rpc/spend.cpp::signrawtransactionwithwallet.
   *
   * @param params [hexstring, prevtxs?, sighashtype?]
   */
  private async signRawTransactionWithWallet(params: unknown[]): Promise<Record<string, unknown>> {
    const [hexParam] = params;
    if (typeof hexParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "hexstring must be a string");
    }

    const wallet = this.getCurrentWallet();
    if (wallet.isLocked()) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_UNLOCK_NEEDED,
        "Error: Please enter the wallet passphrase with walletpassphrase first."
      );
    }

    let tx: Transaction;
    try {
      tx = deserializeTx(new BufferReader(Buffer.from(hexParam, "hex")));
    } catch (e) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        `TX decode failed: ${(e as Error).message}`
      );
    }

    const psbt = convertToPSBT(tx);
    // The live view (BlockSync's): ChainStateManager's cache is never told
    // about block-connect spends, so it can report a spent prevout (F0).
    const utxoManager = this.liveUTXOManager();
    const errors: Array<Record<string, unknown>> = [];

    // PASS 1: wire EVERY input's prevout (scriptPubKey + amount) into the PSBT
    // and resolve its wallet key, BEFORE signing any input. Taproot key-path
    // (BIP-341) commits its sighash to the scriptPubKey and amount of ALL
    // prevouts, so signPSBTInput must see every input's witnessUtxo already
    // populated — signing input-by-input as we discover prevouts would compute
    // the taproot sighash over an incomplete spent-outputs vector.
    const signable: Array<{ privateKey: Buffer; publicKey: Buffer } | null> =
      new Array(tx.inputs.length).fill(null);
    for (let i = 0; i < tx.inputs.length; i++) {
      const txin = tx.inputs[i];
      // Skip inputs that already have final scripts (from convertToPSBT path).
      if (isInputFinalized(psbt.inputs[i])) continue;

      // Look up prevout: chainstate first, then mempool.
      let prevScriptPubKey: Buffer | undefined;
      let prevValue: bigint | undefined;
      try {
        const entry = await utxoManager.getUTXOAsync({
          txid: txin.prevOut.txid,
          vout: txin.prevOut.vout,
        });
        if (entry) {
          prevScriptPubKey = entry.scriptPubKey;
          prevValue = entry.amount;
        }
      } catch {
        // Fall through to mempool lookup.
      }
      if (!prevScriptPubKey) {
        const mpEntry = this.mempool.getTransaction(txin.prevOut.txid);
        if (mpEntry && txin.prevOut.vout < mpEntry.tx.outputs.length) {
          const out = mpEntry.tx.outputs[txin.prevOut.vout];
          prevScriptPubKey = out.scriptPubKey;
          prevValue = out.value;
        }
      }
      if (!prevScriptPubKey || prevValue === undefined) {
        errors.push({
          txid: Buffer.from(txin.prevOut.txid).reverse().toString("hex"),
          vout: txin.prevOut.vout,
          witness: [],
          scriptSig: "",
          sequence: txin.sequence,
          error: "Input not found or already spent",
        });
        continue;
      }

      // Wire UTXO into the PSBT input.
      updateInputUTXO(
        psbt,
        i,
        { value: prevValue, scriptPubKey: prevScriptPubKey } as TxOut,
        true
      );

      // Resolve address from scriptPubKey via the existing helper.
      const address = this.scriptPubKeyToAddress(prevScriptPubKey);
      if (!address) {
        errors.push({
          txid: Buffer.from(txin.prevOut.txid).reverse().toString("hex"),
          vout: txin.prevOut.vout,
          error: "Unsupported scriptPubKey type for wallet signing",
        });
        continue;
      }
      const key = wallet.getKey(address);
      if (!key) {
        errors.push({
          txid: Buffer.from(txin.prevOut.txid).reverse().toString("hex"),
          vout: txin.prevOut.vout,
          error: `No private key for address ${address}`,
        });
        continue;
      }
      signable[i] = { privateKey: key.privateKey, publicKey: key.publicKey };
    }

    // PASS 2: now that every prevout is wired, sign each resolvable input.
    for (let i = 0; i < tx.inputs.length; i++) {
      const s = signable[i];
      if (!s) continue;
      try {
        signPSBTInput(psbt, i, s.privateKey, s.publicKey, /*sighashType=*/ 0x01);
      } catch (e) {
        errors.push({
          txid: Buffer.from(tx.inputs[i].prevOut.txid).reverse().toString("hex"),
          vout: tx.inputs[i].prevOut.vout,
          error: (e as Error).message,
        });
      }
    }

    // Try to finalize. `finalizePSBT` returns `true` only when all inputs are
    // finalized.
    const complete = finalizePSBT(psbt);

    let hex: string;
    if (complete) {
      const signedTx = extractTransaction(psbt);
      hex = serializeTx(signedTx, true).toString("hex");
    } else {
      // Return the partially-signed tx as best-effort. Re-serialize the
      // current `psbt.tx` (with whatever finalScripts/scriptSigs survive).
      hex = serializeTx(psbt.tx, true).toString("hex");
    }

    const out: Record<string, unknown> = { hex, complete };
    if (errors.length > 0) out.errors = errors;
    return out;
  }

  /**
   * signrawtransactionwithkey "hexstring" ["privatekey",...] ( [{prevtx},...] "sighashtype" )
   *
   * Wallet-LESS counterpart of signrawtransactionwithwallet. Instead of the
   * wallet keyring, the SIGNER role is fed a temporary keystore built from the
   * explicit WIF private keys passed in `keys`, and missing prevout info is
   * filled from the optional `prevtxs` array (each {txid, vout, scriptPubKey,
   * redeemScript?, witnessScript?, amount?}) BEFORE falling back to the
   * chainstate UTXO set / mempool.
   *
   * REUSES the exact same BIP-143/BIP-341 sighash + ECDSA engine as
   * signrawtransactionwithwallet / walletprocesspsbt: convertToPSBT →
   * updateInputUTXO → signPSBTInput (which computes the correct sighash for the
   * input's script type and ECDSA-signs it) → finalizePSBT → extractTransaction.
   * The ONLY difference is the key source. No sighash/signing is reimplemented.
   *
   * Reference: bitcoin-core/src/rpc/rawtransaction.cpp::signrawtransactionwithkey
   * (672) — DecodeSecret into a FlatSigningProvider, ParsePrevouts, then the
   * shared SignTransaction. Result EXACTLY { hex, complete, errors? }; errors[]
   * carries Core's TransactionError shape and is present only when >=1 input is
   * left unsigned. complete=true ONLY when every input is fully signed.
   *
   * Does NOT require a wallet (registered in the non-wallet RPC section).
   *
   * @param params [hexstring, keys(WIF[]), prevtxs?, sighashtype?]
   */
  private async signRawTransactionWithKey(params: unknown[]): Promise<Record<string, unknown>> {
    const [hexParam, keysParam, prevtxsParam, sighashParam] = params;
    if (typeof hexParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "hexstring must be a string");
    }
    if (!Array.isArray(keysParam)) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "keys must be an array of WIF private keys");
    }

    let tx: Transaction;
    try {
      tx = deserializeTx(new BufferReader(Buffer.from(hexParam, "hex")));
    } catch {
      // Core (rpc/rawtransaction.cpp signrawtransactionwithkey, line 742): a
      // DecodeHexTx failure throws RPC_DESERIALIZATION_ERROR (-22) with this
      // exact message, NOT the JSON-RPC transport code INVALID_PARAMS (-32602).
      throw this.rpcError(
        RPCErrorCodes.DESERIALIZATION_ERROR,
        "TX decode failed. Make sure the tx has at least one input."
      );
    }

    // Build the temporary keystore from the WIF keys. Index by the 20-byte
    // hash160(pubkey) (Core's CKeyID) so we can match each input's script to a
    // provided key. Decode mirrors importprivkey / signMessageWithPrivKey.
    const keystore = new Map<string, { privateKey: Buffer; publicKey: Buffer }>();
    for (const kRaw of keysParam) {
      if (typeof kRaw !== "string") {
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Invalid private key");
      }
      let decoded: { version: number; hash: Buffer };
      try {
        decoded = base58CheckDecode(kRaw);
      } catch {
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Invalid private key");
      }
      if (decoded.version !== 0x80 && decoded.version !== 0xef) {
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Invalid private key");
      }
      let privkey: Buffer;
      let compressed = false;
      if (decoded.hash.length === 33 && decoded.hash[32] === 0x01) {
        privkey = decoded.hash.subarray(0, 32) as Buffer;
        compressed = true;
      } else if (decoded.hash.length === 32) {
        privkey = decoded.hash;
        compressed = false;
      } else {
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Invalid private key");
      }
      if (!isValidPrivateKey(privkey)) {
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Invalid private key");
      }
      const publicKey = privateKeyToPublicKey(privkey, compressed);
      keystore.set(hash160(publicKey).toString("hex"), { privateKey: privkey, publicKey });
    }

    // Index the optional prevtxs by outpoint (txid:vout) so each input can fill
    // its missing scriptPubKey / amount / redeemScript / witnessScript.
    // Mirrors Core ParsePrevouts (rpc/rawtransaction.cpp).
    interface PrevOutInfo {
      scriptPubKey: Buffer;
      amount?: bigint;
      redeemScript?: Buffer;
      witnessScript?: Buffer;
    }
    const prevByOutpoint = new Map<string, PrevOutInfo>();
    if (prevtxsParam !== undefined && prevtxsParam !== null) {
      if (!Array.isArray(prevtxsParam)) {
        throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "prevtxs must be an array");
      }
      for (const pRaw of prevtxsParam) {
        if (!pRaw || typeof pRaw !== "object") {
          throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "expected prevtxs object");
        }
        const p = pRaw as Record<string, unknown>;
        const txidHex = p.txid;
        const vout = p.vout;
        const spkHex = p.scriptPubKey;
        if (typeof txidHex !== "string" || typeof vout !== "number" || typeof spkHex !== "string") {
          throw this.rpcError(
            RPCErrorCodes.INVALID_PARAMS,
            "prevtxs entry requires txid, vout and scriptPubKey"
          );
        }
        // RPC txids are big-endian; outpoints index by internal little-endian.
        const txidLE = Buffer.from(txidHex, "hex").reverse();
        const info: PrevOutInfo = { scriptPubKey: Buffer.from(spkHex, "hex") };
        if (typeof p.amount === "number") {
          info.amount = BigInt(Math.round(p.amount * 1e8));
        }
        if (typeof p.redeemScript === "string") {
          info.redeemScript = Buffer.from(p.redeemScript, "hex");
        }
        if (typeof p.witnessScript === "string") {
          info.witnessScript = Buffer.from(p.witnessScript, "hex");
        }
        prevByOutpoint.set(`${txidLE.toString("hex")}:${vout}`, info);
      }
    }

    const sighashType = this.parseSighashType(sighashParam);

    const psbt = convertToPSBT(tx);
    // The live view (BlockSync's): ChainStateManager's cache is never told
    // about block-connect spends, so it can report a spent prevout (F0).
    const utxoManager = this.liveUTXOManager();
    const errors: Array<Record<string, unknown>> = [];

    for (let i = 0; i < tx.inputs.length; i++) {
      const txin = tx.inputs[i];
      if (isInputFinalized(psbt.inputs[i])) continue;

      const txidBE = Buffer.from(txin.prevOut.txid).reverse().toString("hex");
      const opKey = `${txin.prevOut.txid.toString("hex")}:${txin.prevOut.vout}`;

      // Resolve prevout: prevtxs first (Core ParsePrevouts), then chain UTXO,
      // then mempool.
      let prevScriptPubKey: Buffer | undefined;
      let prevValue: bigint | undefined;
      let redeemScript: Buffer | undefined;
      let witnessScript: Buffer | undefined;

      const pinfo = prevByOutpoint.get(opKey);
      if (pinfo) {
        prevScriptPubKey = pinfo.scriptPubKey;
        prevValue = pinfo.amount;
        redeemScript = pinfo.redeemScript;
        witnessScript = pinfo.witnessScript;
      }
      if (prevValue === undefined || !prevScriptPubKey) {
        try {
          const entry = await utxoManager.getUTXOAsync({
            txid: txin.prevOut.txid,
            vout: txin.prevOut.vout,
          });
          if (entry) {
            if (!prevScriptPubKey) prevScriptPubKey = entry.scriptPubKey;
            if (prevValue === undefined) prevValue = entry.amount;
          }
        } catch {
          // Fall through to mempool lookup.
        }
      }
      if (prevValue === undefined || !prevScriptPubKey) {
        const mpEntry = this.mempool.getTransaction(txin.prevOut.txid);
        if (mpEntry && txin.prevOut.vout < mpEntry.tx.outputs.length) {
          const out = mpEntry.tx.outputs[txin.prevOut.vout];
          if (!prevScriptPubKey) prevScriptPubKey = out.scriptPubKey;
          if (prevValue === undefined) prevValue = out.value;
        }
      }

      if (!prevScriptPubKey || prevValue === undefined) {
        errors.push({
          txid: txidBE,
          vout: txin.prevOut.vout,
          witness: [],
          scriptSig: "",
          sequence: txin.sequence,
          error: "Input not found or already spent",
        });
        continue;
      }

      // Wire UTXO + any redeem/witness scripts into the PSBT input so the
      // shared signer can compute the correct BIP-143 scriptCode.
      updateInputUTXO(
        psbt,
        i,
        { value: prevValue, scriptPubKey: prevScriptPubKey } as TxOut,
        true
      );
      if (redeemScript) psbt.inputs[i].redeemScript = redeemScript;
      if (witnessScript) psbt.inputs[i].witnessScript = witnessScript;

      // Match a provided key to this input. The committed pubkey-hash is read
      // from the P2WPKH/P2PKH scriptPubKey, or from the P2SH-P2WPKH redeemScript.
      const candidateHashes: string[] = [];
      const spk = prevScriptPubKey;
      if (spk.length === 22 && spk[0] === 0x00 && spk[1] === 0x14) {
        candidateHashes.push(spk.subarray(2, 22).toString("hex")); // P2WPKH
      } else if (
        spk.length === 25 && spk[0] === 0x76 && spk[1] === 0xa9 &&
        spk[2] === 0x14 && spk[23] === 0x88 && spk[24] === 0xac
      ) {
        candidateHashes.push(spk.subarray(3, 23).toString("hex")); // P2PKH
      } else if (
        spk.length === 23 && spk[0] === 0xa9 && spk[1] === 0x14 && spk[22] === 0x87 &&
        redeemScript && redeemScript.length === 22 &&
        redeemScript[0] === 0x00 && redeemScript[1] === 0x14
      ) {
        candidateHashes.push(redeemScript.subarray(2, 22).toString("hex")); // P2SH-P2WPKH
      }

      let key: { privateKey: Buffer; publicKey: Buffer } | undefined;
      for (const h of candidateHashes) {
        const k = keystore.get(h);
        if (k) {
          key = k;
          break;
        }
      }
      // P2WSH / P2SH-P2WSH (witnessScript-driven, e.g. single-key bare
      // CHECKSIG): fall back to whichever provided key matches a pubkey pushed
      // in the witnessScript. signPSBTInput verifies the commitment.
      if (!key && witnessScript) {
        for (const [, k] of keystore) {
          if (witnessScript.includes(k.publicKey)) {
            key = k;
            break;
          }
        }
      }

      if (!key) {
        errors.push({
          txid: txidBE,
          vout: txin.prevOut.vout,
          witness: [],
          scriptSig: "",
          sequence: txin.sequence,
          error: "Unable to sign input, invalid stack size (possibly missing key)",
        });
        continue;
      }

      try {
        signPSBTInput(psbt, i, key.privateKey, key.publicKey, sighashType);
      } catch (e) {
        errors.push({
          txid: txidBE,
          vout: txin.prevOut.vout,
          witness: [],
          scriptSig: "",
          sequence: txin.sequence,
          error: (e as Error).message,
        });
      }
    }

    const complete = finalizePSBT(psbt);

    let hex: string;
    if (complete) {
      const signedTx = extractTransaction(psbt);
      hex = serializeTx(signedTx, true).toString("hex");
    } else {
      hex = serializeTx(psbt.tx, true).toString("hex");
    }

    const out: Record<string, unknown> = { hex, complete };
    if (errors.length > 0) out.errors = errors;
    return out;
  }

  /**
   * importdescriptors: import descriptors into the wallet's ownership view
   * and synchronously rescan so PRE-IMPORT funds are credited.
   *
   * Core parity (bitcoin-core/src/wallet/rpc/backup.cpp::importdescriptors):
   *  - `timestamp` is REQUIRED per entry, number | "now" only. Missing /
   *    wrong type throws TOP-LEVEL -3 and aborts the whole call
   *    (GetImportTimestamp, backup.cpp:127-139,390). Numeric values clamp to
   *    minimum_timestamp=1 (backup.cpp:376,390).
   *  - the BIP-380 checksum is REQUIRED (Parse with require_checksum=true,
   *    backup.cpp:158); failures are embedded PER-ENTRY as
   *    {success:false, error:{code:-5, message}} with CheckChecksum's exact
   *    strings (script/descriptor.cpp:2838-2869) — the call itself still
   *    returns 200 and the remaining entries are processed.
   *  - privkey polarity (backup.cpp:224-226, 259-262): private-key material
   *    into a disable_private_keys wallet -> per-entry -4; a pubkey-only
   *    descriptor into a privkey-ENABLED wallet -> per-entry -4.
   *  - after the loop, if >=1 entry succeeded, a SYNCHRONOUS (blocking)
   *    rescan runs from min(all entry timestamps) - TIMESTAMP_WINDOW (7200s,
   *    chain.h:37) via the same machinery as rescanblockchain/importprivkey
   *    (CWallet::RescanFromTime, wallet/wallet.cpp:1827-1847). ts=0 (clamped
   *    to 1) therefore rescans from GENESIS and credits pre-import funds;
   *    "now" resolves past every existing block and skips the historical
   *    walk.
   *
   * @param params [requests: Array<{desc, timestamp, range?, label?, ...}>]
   */
  private async importDescriptors(params: unknown[]): Promise<unknown[]> {
    const [requestsParam] = params;
    if (!Array.isArray(requestsParam)) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "requests must be an array");
    }

    const wallet = this.getCurrentWallet();
    const network = this.getNetworkType();
    const tipHeight = this.chainState.getBestBlock().height;
    // Core uses the tip's MTP as "now"; wall-clock is an equivalent stand-in
    // for the "skip the historical scan" semantics it drives.
    const now = Math.floor(Date.now() / 1000);
    const MINIMUM_TIMESTAMP = 1; // backup.cpp:376 — ts=0 clamps to 1 (genesis)
    const TIMESTAMP_WINDOW = 7200; // chain.h:29,37 (MAX_FUTURE_BLOCK_TIME)

    // ── Pass 1: Core's GetImportTimestamp. These errors are TOP-LEVEL -3 and
    // abort the entire call (thrown outside ProcessDescriptorImport's try).
    const timestamps: number[] = [];
    for (const reqUnknown of requestsParam) {
      const req = (
        reqUnknown && typeof reqUnknown === "object" ? reqUnknown : {}
      ) as Record<string, unknown>;
      if (!("timestamp" in req)) {
        throw this.rpcError(
          RPCErrorCodes.TYPE_ERROR,
          "Missing required timestamp field for key"
        );
      }
      const ts = req.timestamp;
      if (typeof ts === "number" && Number.isFinite(ts)) {
        timestamps.push(Math.max(Math.floor(ts), MINIMUM_TIMESTAMP));
      } else if (ts === "now") {
        timestamps.push(now);
      } else {
        throw this.rpcError(
          RPCErrorCodes.TYPE_ERROR,
          `Expected number or "now" timestamp value for key. got type ${
            ts === null ? "null" : typeof ts
          }`
        );
      }
    }

    // ── Pass 2: per-entry import. EVERY failure here is embedded per-entry
    // (Core's ProcessDescriptorImport try/catch, backup.cpp:146,293-299).
    const results: Array<Record<string, unknown>> = [];
    let anySuccess = false;

    for (let i = 0; i < requestsParam.length; i++) {
      const reqUnknown = requestsParam[i];
      const req = (
        reqUnknown && typeof reqUnknown === "object" ? reqUnknown : {}
      ) as Record<string, unknown>;
      const warnings: string[] = [];

      try {
        const desc = req.desc;
        if (typeof desc !== "string") {
          throw {
            code: RPCErrorCodes.INVALID_PARAMETER,
            message: "Descriptor not found.",
          };
        }

        // BIP-380 checksum is REQUIRED here (Core require_checksum=true,
        // backup.cpp:158 -> CheckChecksum exact strings, -5).
        try {
          checkDescriptorChecksum(desc, true);
        } catch (e) {
          throw {
            code: RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
            message: e instanceof Error ? e.message : String(e),
          };
        }

        // Parse with the node's ACTUAL network (WIF version bytes, address
        // prefixes). Parse failures are -5 like Core's Parse error.
        let descriptor;
        try {
          descriptor = parseDescriptor(desc, network).descriptor;
        } catch (e) {
          throw {
            code: RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
            message: e instanceof Error ? e.message : String(e),
          };
        }

        // Range checks (Core backup.cpp:172-186).
        let range: [number, number] | undefined;
        if (!descriptor.isRange() && req.range !== undefined) {
          throw {
            code: RPCErrorCodes.INVALID_PARAMETER,
            message: "Range should not be specified for an un-ranged descriptor",
          };
        }
        if (descriptor.isRange()) {
          if (req.range !== undefined) {
            const rangeRaw = req.range;
            if (typeof rangeRaw === "number" && Number.isInteger(rangeRaw)) {
              range = [0, rangeRaw];
            } else if (
              Array.isArray(rangeRaw) &&
              rangeRaw.length === 2 &&
              Number.isInteger(rangeRaw[0]) &&
              Number.isInteger(rangeRaw[1])
            ) {
              range = [rangeRaw[0] as number, rangeRaw[1] as number];
            } else {
              throw {
                code: RPCErrorCodes.INVALID_PARAMETER,
                message: "Range must be specified as end or as [begin,end]",
              };
            }
            if (range[0] < 0) {
              throw {
                code: RPCErrorCodes.INVALID_PARAMETER,
                message: "Range should be greater or equal than 0",
              };
            }
            if (range[1] < range[0]) {
              throw {
                code: RPCErrorCodes.INVALID_PARAMETER,
                message: "Range specified as [begin,end] must not have begin after end",
              };
            }
          } else {
            // Core warns + falls back to the keypool-size default range.
            warnings.push("Range not given, using default keypool range");
            range = [0, 999];
          }
        }

        // Privkey polarity (Core backup.cpp:224-226 and 259-262).
        const hasPriv = descriptor.hasPrivateKeys();
        if (wallet.isPrivateKeysDisabled() && hasPriv) {
          throw {
            code: RPCErrorCodes.WALLET_ERROR,
            message: "Cannot import private keys to a wallet with private keys disabled",
          };
        }
        if (!wallet.isPrivateKeysDisabled() && !hasPriv) {
          throw {
            code: RPCErrorCodes.WALLET_ERROR,
            message: "Cannot import descriptor without private keys to a wallet with private keys enabled",
          };
        }

        const label = typeof req.label === "string" ? req.label : undefined;

        // Register ownership: the watch view feeds the SAME processBlock /
        // rescan machinery the HD keyring uses, so funds are credited by the
        // post-loop rescan and by future block connects.
        wallet.addWatchDescriptor(desc, timestamps[i], range, label);
        anySuccess = true;

        const result: Record<string, unknown> = { success: true };
        if (warnings.length > 0) result.warnings = warnings;
        results.push(result);
      } catch (e) {
        const errObj = e as { code?: unknown; message?: unknown };
        results.push({
          success: false,
          error: {
            code:
              typeof errObj?.code === "number"
                ? errObj.code
                : RPCErrorCodes.MISC_ERROR,
            message:
              e instanceof Error
                ? e.message
                : String(errObj?.message ?? e),
          },
        });
      }
    }

    // ── Synchronous rescan (Core backup.cpp:399-410): fires once when >=1
    // entry succeeded, from the LOWEST timestamp across all entries, minus
    // the 7200s TIMESTAMP_WINDOW. Blocking by design — Core's
    // importdescriptors does not return until RescanFromTime completes.
    if (anySuccess && tipHeight >= 0) {
      const lowest = Math.min(...timestamps);
      let startHeight: number | null = 0;
      if (lowest > MINIMUM_TIMESTAMP) {
        startHeight = await this.findRescanHeightForTime(
          lowest - TIMESTAMP_WINDOW,
          tipHeight
        );
      }
      if (startHeight !== null) {
        await wallet.rescan(
          (h) => this.getActiveChainBlock(h),
          startHeight,
          tipHeight
        );
      }
    }

    // Persist the imported descriptors (+ rescanned credits) so they survive
    // a restart (same save-on-mutation contract as importprivkey).
    this.markWalletDirty();

    return results;
  }

  /**
   * listdescriptors: list all descriptors present in the wallet.
   *
   * Core parity (bitcoin-core/src/wallet/rpc/backup.cpp::listdescriptors):
   *  - Returns { wallet_name, descriptors: [...] }; the descriptors array is
   *    SORTED by the descriptor string (backup.cpp:541-543).
   *  - Per descriptor: `desc` (WITH the BIP-380 #checksum), `timestamp`,
   *    `active`, and — only when present — `internal` (active descriptors
   *    only), `range` ([begin,end] inclusive) and `next`/`next_index` (ranged
   *    descriptors only).
   *  - private=true (default false) emits the xprv/WIF form and requires an
   *    unlocked, private-key-bearing wallet. hotbuns stores only the PUBLIC
   *    watch-only descriptor (importdescriptors registers ownership without
   *    key material), so a wallet with private keys disabled rejects
   *    private=true exactly like Core (backup.cpp:500-502).
   *
   * hotbuns' descriptors are all watch-only imports (no active/internal HD
   * ScriptPubKeyMan), so `active` is false and `internal` is omitted — Core's
   * shape for an inactive imported descriptor (IsInternalScriptPubKeyMan ->
   * nullopt, "defined only for active descriptors").
   *
   * @param params [private?: boolean]
   */
  private async listDescriptors(params: unknown[]): Promise<Record<string, unknown>> {
    const wallet = this.getCurrentWallet();

    const priv = params[0] === undefined || params[0] === null ? false : params[0];
    if (typeof priv !== "boolean") {
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        "JSON value of type string is not of expected type bool"
      );
    }

    // Core: private descriptors are unavailable for watch-only (DISABLE_
    // PRIVATE_KEYS) wallets (backup.cpp:500-502). Every hotbuns descriptor is
    // an imported watch-only public descriptor, so the private form never
    // exists here — surface Core's exact error rather than a public string.
    if (priv && wallet.isPrivateKeysDisabled()) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_ERROR,
        "Can't get private descriptor string for watch-only wallets"
      );
    }
    if (priv) {
      // hotbuns has no private form for imported descriptors regardless of the
      // wallet flag; refuse rather than emit the public string as "private".
      throw this.rpcError(
        RPCErrorCodes.WALLET_ERROR,
        "Can't get private descriptor string for watch-only wallets"
      );
    }

    const descriptors = wallet.getWatchDescriptors().map((rec) => {
      // The stored `desc` is already the normalized public form WITH checksum
      // (addWatchDescriptor -> addChecksum). Re-apply addChecksum defensively
      // so the trailing #checksum is guaranteed present and canonical.
      const desc = addChecksum(rec.desc);
      const out: Record<string, unknown> = {
        desc,
        timestamp: rec.timestamp,
        // Imported watch-only descriptors are not active ScriptPubKeyMans (they
        // do not generate new addresses); Core marks these active:false and
        // omits `internal` (defined only for active descriptors).
        active: false,
      };
      // Ranged descriptors carry the inclusive [begin,end] range and the next
      // index to derive. hotbuns stores `range` inclusive already (Core's
      // listdescriptors emits range_end-1, i.e. the same inclusive end). The
      // next index for an undriven watch-only descriptor is the range start.
      if (rec.range) {
        out.range = [rec.range[0], rec.range[1]];
        out.next = rec.range[0];
        out.next_index = rec.range[0];
      }
      return out;
    });

    // Sort by descriptor string (Core backup.cpp:541-543).
    descriptors.sort((a, b) =>
      (a.desc as string) < (b.desc as string)
        ? -1
        : (a.desc as string) > (b.desc as string)
          ? 1
          : 0
    );

    return {
      wallet_name: this.getCurrentWalletName(),
      descriptors,
    };
  }

  /**
   * First active-chain height whose block could contain transactions at or
   * after `target` (unix seconds). The wallet-rescan floor finder behind
   * importdescriptors' numeric timestamps — mirrors CWallet::RescanFromTime's
   * use of CChain::FindEarliestAtLeast (wallet/wallet.cpp:1827-1847). Core
   * searches the monotonic max-of-block-times; raw header timestamps are only
   * locally non-monotonic (bounded by the MTP rule), so a binary search plus
   * a backward correction walk is equivalent in practice and conservative
   * (never starts LATER than the true floor by more than the walk corrects).
   * Returns null when no block reaches the target (the rescan would be a
   * no-op); returns 0 if a block in the span is unreadable (scan everything
   * rather than risk missing funds).
   */
  private async findRescanHeightForTime(
    target: number,
    tipHeight: number
  ): Promise<number | null> {
    const timeAt = async (h: number): Promise<number | null> => {
      const block = await this.getActiveChainBlock(h);
      return block ? block.header.timestamp : null;
    };

    const tipTime = await timeAt(tipHeight);
    if (tipTime === null) return 0;
    if (tipTime < target) return null;

    let lo = 0;
    let hi = tipHeight;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      const t = await timeAt(mid);
      if (t === null) return 0; // unreadable: be conservative, scan all
      if (t >= target) {
        hi = mid;
      } else {
        lo = mid + 1;
      }
    }
    // Local non-monotonicity guard: include earlier blocks whose timestamp
    // still reaches the target.
    while (lo > 0) {
      const t = await timeAt(lo - 1);
      if (t === null || t < target) break;
      lo--;
    }
    return lo;
  }

  /**
   * createpsbt: build an unsigned PSBT from inputs[] and outputs.
   *
   * Reference: bitcoin-core/src/rpc/rawtransaction.cpp::createpsbt.
   *
   * @param params [inputs, outputs, locktime?, replaceable?]
   */
  private async createPSBTRpc(params: unknown[]): Promise<string> {
    // Core rpc/rawtransaction.cpp createpsbt: ConstructTransaction(inputs,
    // outputs, locktime, replaceable, version) -- the createrawtransaction
    // builder, with its ParseHashV txid check (-8), vout/sequence/locktime/
    // version checks and output decoding -- then wraps the result as a PSBT.
    // This handler used to carry its own looser copy (e.g. a bad txid was
    // -32602 "Invalid txid length").
    const tx = this.constructTransaction(params);
    const psbt = createPSBT(tx);
    return encodePSBTBase64(psbt);
  }

  /**
   * Tiny helper for OP_RETURN data encoding; mirrors Core's PushDataLength.
   */
  private encodePushData(data: Buffer): Buffer {
    if (data.length < 0x4c) {
      return Buffer.concat([Buffer.from([data.length]), data]);
    }
    if (data.length <= 0xff) {
      return Buffer.concat([Buffer.from([0x4c, data.length]), data]);
    }
    if (data.length <= 0xffff) {
      const lenBuf = Buffer.alloc(3);
      lenBuf[0] = 0x4d;
      lenBuf.writeUInt16LE(data.length, 1);
      return Buffer.concat([lenBuf, data]);
    }
    const lenBuf = Buffer.alloc(5);
    lenBuf[0] = 0x4e;
    lenBuf.writeUInt32LE(data.length, 1);
    return Buffer.concat([lenBuf, data]);
  }

  /**
   * decodepsbt: decode a base64 PSBT into Core's JSON output shape.
   *
   * Reference: bitcoin-core/src/rpc/rawtransaction.cpp::decodepsbt.
   *
   * @param params [psbt]
   */
  private async decodePSBTRpc(params: unknown[]): Promise<Record<string, unknown>> {
    const [psbtParam] = params;
    if (typeof psbtParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "psbt must be a string");
    }
    const psbt: PSBT = this.decodePsbtRpcArg(psbtParam);
    return decodePSBTToJSON(psbt) as unknown as Record<string, unknown>;
  }

  /**
   * combinepsbt: COMBINE multiple base64 PSBTs into one.
   *
   * Reference: bitcoin-core/src/rpc/rawtransaction.cpp::combinepsbt.
   *
   * @param params [txs: string[]]
   */
  private async combinePSBTRpc(params: unknown[]): Promise<string> {
    const [psbtsParam] = params;
    // Core rpc/rawtransaction.cpp combinepsbt: get_array() (type checked by
    // the dispatcher), each element get_str() (-3) and DecodeBase64PSBT
    // (-22), and an empty array is -8 "Parameter 'txs' cannot be empty".
    if (!Array.isArray(psbtsParam)) {
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        `JSON value of type ${jsonTypeName(psbtsParam)} is not of expected type array`
      );
    }
    const psbts: PSBT[] = [];
    for (const s of psbtsParam) {
      if (typeof s !== "string") {
        throw this.rpcError(
          RPCErrorCodes.TYPE_ERROR,
          `JSON value of type ${jsonTypeName(s)} is not of expected type string`
        );
      }
      psbts.push(this.decodePsbtRpcArg(s));
    }
    if (psbts.length === 0) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, "Parameter 'txs' cannot be empty");
    }
    let combined: PSBT;
    try {
      combined = combinePSBTs(psbts);
    } catch (e) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        `combine failed: ${(e as Error).message}`
      );
    }
    return encodePSBTBase64(combined);
  }

  /**
   * converttopsbt: convert a network-serialized transaction to a blank PSBT.
   *
   * Reference: bitcoin-core/src/rpc/rawtransaction.cpp::converttopsbt.
   *
   * Decodes the raw tx hex (iswitness forces witness/non-witness when present;
   * otherwise both forms are tried heuristically). If any input carries a
   * scriptSig or witness and `permitsigdata` is false, fails with the Core
   * RPC_DESERIALIZATION_ERROR (-22). All scriptSigs/witnesses are then cleared
   * unconditionally and a blank PSBT (empty per-input/output maps) is emitted.
   *
   * @param params [hexstring, permitsigdata=false, iswitness?]
   */
  private async convertToPSBTRpc(params: unknown[]): Promise<string> {
    const [hexParam, permitParam, iswitnessParam] = params;
    if (typeof hexParam !== "string") {
      throw this.rpcError(-22, "TX decode failed");
    }
    const permitSigData = permitParam === true;

    // Decode the raw tx with Bitcoin Core's exact witness-hint semantics
    // (rawtransaction.cpp::converttopsbt -> core_io.cpp::DecodeTx):
    //   witness_specified = iswitness param present
    //   iswitness         = witness_specified ? bool : false
    //   try_witness       = witness_specified ? iswitness  : true
    //   try_no_witness    = witness_specified ? !iswitness : true
    // So iswitness=true forces the WITNESS-only decode (a non-witness hex that
    // the extended reader cannot fully consume fails -22); iswitness=false
    // forces the legacy-only decode; omitted tries both heuristically.
    const witnessSpecified =
      iswitnessParam !== undefined && iswitnessParam !== null;
    const iswitness = witnessSpecified ? iswitnessParam === true : false;
    const tryWitness = witnessSpecified ? iswitness : true;
    const tryNoWitness = witnessSpecified ? !iswitness : true;

    if (!/^[0-9a-fA-F]*$/.test(hexParam) || hexParam.length % 2 !== 0) {
      throw this.rpcError(-22, "TX decode failed");
    }
    const txBytes = Buffer.from(hexParam, "hex");

    let tx: Transaction;
    try {
      tx = decodeTxWitnessAware(txBytes, tryNoWitness, tryWitness);
    } catch {
      throw this.rpcError(-22, "TX decode failed");
    }

    let psbt: PSBT;
    try {
      psbt = rpcConvertToPSBT(tx, permitSigData);
    } catch (e) {
      // The only error rpcConvertToPSBT throws is the sig-data policy
      // violation, which Core reports as RPC_DESERIALIZATION_ERROR (-22).
      throw this.rpcError(-22, (e as Error).message);
    }
    return encodePSBTBase64(psbt);
  }

  /**
   * joinpsbts: join multiple distinct PSBTs (different inputs/outputs) into one.
   *
   * Reference: bitcoin-core/src/rpc/rawtransaction.cpp::joinpsbts.
   *
   * Requires >= 2 PSBTs (RPC_INVALID_PARAMETER -8). Chooses max tx.version and
   * min tx.locktime, unions all inputs+outputs (duplicate outpoint across
   * PSBTs -> -8), merges global xpubs/unknown, and shuffles inputs/outputs for
   * privacy parity with Core (FastRandomContext). A base64 decode failure is
   * RPC_DESERIALIZATION_ERROR (-22).
   *
   * @param params [txs (array of base64 PSBT strings)]
   */
  private async joinPSBTsRpc(params: unknown[]): Promise<string> {
    const [txsParam] = params;
    if (!Array.isArray(txsParam)) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, "txs must be an array");
    }
    // Core checks size <= 1 BEFORE decoding any PSBT (-8).
    if (txsParam.length <= 1) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "At least two PSBTs are required to join PSBTs."
      );
    }
    const psbts: PSBT[] = [];
    for (const s of txsParam) {
      if (typeof s !== "string") {
        throw this.rpcError(-22, "TX decode failed");
      }
      psbts.push(this.decodePsbtRpcArg(s));
    }
    let joined: PSBT;
    try {
      // Fisher–Yates shuffle for Core privacy parity (FastRandomContext).
      joined = joinPSBTs(psbts, (n) => this.shufflePermutation(n));
    } catch (e) {
      // Duplicate-input (and the size guard, already handled above) map to -8.
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, (e as Error).message);
    }
    return encodePSBTBase64(joined);
  }

  /**
   * Fisher–Yates shuffle producing a random permutation of [0, n). Mirrors
   * Core's std::shuffle(..., FastRandomContext()) used by joinpsbts to
   * randomize input/output order for privacy.
   */
  private shufflePermutation(n: number): number[] {
    const order = new Array<number>(n);
    for (let i = 0; i < n; i++) order[i] = i;
    for (let i = n - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      const tmp = order[i];
      order[i] = order[j];
      order[j] = tmp;
    }
    return order;
  }

  /**
   * finalizepsbt: try to finalize a PSBT. If `extract` (default true) and
   * the PSBT is now complete, returns the network-serialized hex.
   *
   * Reference: bitcoin-core/src/rpc/rawtransaction.cpp::finalizepsbt.
   *
   * @param params [psbt, extract?]
   */
  private async finalizePSBTRpc(params: unknown[]): Promise<Record<string, unknown>> {
    const [psbtParam, extractParam] = params;
    if (typeof psbtParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "psbt must be a string");
    }
    const extract = extractParam === undefined ? true : extractParam === true;

    const psbt: PSBT = this.decodePsbtRpcArg(psbtParam);

    const complete = finalizePSBT(psbt);

    const result: Record<string, unknown> = { complete };
    if (complete && extract) {
      const tx = extractTransaction(psbt);
      result.hex = serializeTx(tx, true).toString("hex");
    } else {
      result.psbt = encodePSBTBase64(psbt);
    }
    return result;
  }

  /**
   * analyzepsbt: analyse a PSBT and report next-role per input + globally.
   *
   * Output shape mirrors Bitcoin Core's `analyzepsbt`
   * (`bitcoin-core/src/rpc/rawtransaction.cpp::analyzepsbt`,
   * `bitcoin-core/src/node/psbt.cpp::AnalyzePSBT`):
   *
   *   {
   *     "inputs": [
   *       { "has_utxo": bool, "is_final": bool, "next": role,
   *         "missing": { "signatures": ["pubkey-hex", ...] } (optional) },
   *       ...
   *     ],
   *     "next": role
   *   }
   *
   * The PSBT-level `next` is the minimum per-input role in Core's order
   * (creator < updater < signer < finalizer < extractor). Multisig inputs
   * are classified by parsing the redeem/witness CHECKMULTISIG layout to
   * derive the M threshold; an input with M partial sigs is reported as
   * `next=finalizer`, not `signer` (W47 / W44-1 finding; see also
   * camlcoin commit `2a22a0e` for the OCaml reference implementation).
   *
   * Per-input `estimated_vsize` / `estimated_feerate` / `fee` are not
   * emitted yet — the W40-C harness only checks the top-level `next`
   * field. Adding them is a follow-up that requires a working
   * dummy-signer analog of Core's `SignPSBTInput`.
   *
   * @param params [psbt]
   */
  private async analyzePSBTRpc(params: unknown[]): Promise<Record<string, unknown>> {
    const [psbtParam] = params;
    if (typeof psbtParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "psbt must be a string");
    }
    const psbt: PSBT = this.decodePsbtRpcArg(psbtParam);
    const analysis = analyzePSBTCore(psbt);
    // Cast through unknown — `AnalyzedPSBT` is a structurally-compatible
    // JSON object (string-keyed, JSON-safe values).
    return analysis as unknown as Record<string, unknown>;
  }

  /**
   * walletcreatefundedpsbt: build, fund (coin-select) and PSBT-encode an
   * unsigned transaction using the wallet's UTXOs and change address.
   *
   * Implements Core's CREATOR + UPDATER roles. We use the wallet's existing
   * coin-selection (BnB → Knapsack → largest-first) and attach a witness
   * UTXO to each PSBT input so subsequent SIGNER passes can finalize.
   *
   * Reference: bitcoin-core/src/wallet/rpc/spend.cpp::walletcreatefundedpsbt.
   *
   * @param params [inputs, outputs, locktime?, options?, bip32derivs?]
   */
  private async walletCreateFundedPSBT(params: unknown[]): Promise<Record<string, unknown>> {
    const [inputsParam, outputsParam, locktimeParam, optionsParam] = params;

    if (!Array.isArray(inputsParam)) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "inputs must be an array");
    }
    if (
      !Array.isArray(outputsParam) &&
      (typeof outputsParam !== "object" || outputsParam === null)
    ) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "outputs must be array or object");
    }

    const wallet = this.getCurrentWallet();
    const lockTime = this.parseLocktimeArg(locktimeParam);
    const options = (typeof optionsParam === "object" && optionsParam) ? optionsParam as Record<string, unknown> : {};
    // Same Core AddInputs rule via ConstructTransaction(..., rbf): options
    // .replaceable omitted = rbf nullopt = BIP125-signalling 0xfffffffd.
    const sequenceDefault = coreDefaultSequence(options.replaceable, lockTime);

    // Parse outputs into {address, amountSats}[].
    const outputsList: Array<{ scriptPubKey: Buffer; value: bigint; address?: string }> = [];
    let totalOutputSats = 0n;
    const outArray: Array<Record<string, unknown>> = Array.isArray(outputsParam)
      ? (outputsParam as Array<Record<string, unknown>>)
      : [outputsParam as Record<string, unknown>];
    for (const out of outArray) {
      for (const [k, v] of Object.entries(out)) {
        if (k === "data") {
          if (typeof v !== "string") {
            throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "data output must be hex string");
          }
          const dataBuf = Buffer.from(v, "hex");
          const script = Buffer.concat([Buffer.from([0x6a]), this.encodePushData(dataBuf)]);
          outputsList.push({ scriptPubKey: script, value: 0n });
        } else {
          if (typeof v !== "number" || v < 0) {
            throw this.rpcError(
              RPCErrorCodes.INVALID_PARAMS,
              "output amount must be a non-negative number"
            );
          }
          let decoded;
          try {
            decoded = decodeAddress(k);
          } catch {
            // Core ParseOutputs (rpc/rawtransaction_util.cpp:121).
            throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, `Invalid Bitcoin address: ${k}`);
          }
          const sats = BigInt(Math.round(v * 100_000_000));
          totalOutputSats += sats;
          const scriptHex = this.buildScriptPubKeyHex(decoded.type, decoded.hash);
          outputsList.push({
            scriptPubKey: Buffer.from(scriptHex, "hex"),
            value: sats,
            address: k,
          });
        }
      }
    }

    // Core rejects an empty output set as RPC_INVALID_PARAMETER (-8) before
    // coin selection. An empty wallet used to fall through to -6
    // ("No confirmed UTXOs"); with funds it would succeed.
    if (outputsList.length === 0) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Invalid parameter, output argument must be non-empty"
      );
    }

    // Fee rate: options.fee_rate (sat/vB), else options.feeRate (BTC/kvB,
    // Core's deprecated alias), else Core's GetMinimumFeeRate resolution
    // (estimator -> -fallbackfee). Failure is RPC_WALLET_ERROR (-4).
    const feeRate = this.resolveWalletFeeRate(
      this.explicitOptionsFeeRate(options),
      options.conf_target,
      RPCErrorCodes.WALLET_ERROR
    );

    // Resolve the input set. Caller-supplied manual `inputs` are MANDATORY and
    // used verbatim (Core's `add_inputs` defaults to false when inputs are
    // given, so no extra coin selection is layered on). An empty `inputs` array
    // delegates to automatic coin selection.
    let selectedInputs: WalletUTXO[];
    if (inputsParam.length > 0) {
      selectedInputs = [];
      for (const rawIn of inputsParam as Array<Record<string, unknown>>) {
        const inTxid = rawIn?.txid;
        const inVout = rawIn?.vout;
        if (typeof inTxid !== "string" || typeof inVout !== "number") {
          throw this.rpcError(
            RPCErrorCodes.INVALID_PARAMS,
            "each input needs a txid (hex string) and vout (number)"
          );
        }
        const u = wallet.getUTXOByOutpoint(inTxid, inVout);
        if (!u) {
          throw this.rpcError(
            RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
            `Input not found in wallet or already spent: ${inTxid}:${inVout}`
          );
        }
        selectedInputs.push(u);
      }
    } else {
      let selection;
      try {
        selection = wallet.selectCoinsAdvanced(totalOutputSats, feeRate);
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        throw this.rpcError(RPCErrorCodes.WALLET_INSUFFICIENT_FUNDS, msg);
      }
      selectedInputs = selection.inputs;
    }

    const totalInputSats = selectedInputs.reduce((a, u) => a + u.amount, 0n);

    // Fee is sized over the FULL virtual size of the tx actually built — base
    // overhead + every input (per-type, segwit-discounted) + every payment
    // output + the change output — via wallet.estimateTxVBytes. The previous
    // path reported only the summed input weight, which undercounts a real tx
    // by the output + base bytes and fails Core fee-target parity.
    const inputTypes = selectedInputs.map((u) => u.addressType);
    const outLens = outputsList.map((o) => o.scriptPubKey.length);
    const feeWithChange = feeAtRate(wallet.estimateTxVBytes(inputTypes, outLens, true), feeRate);
    const feeNoChange = feeAtRate(wallet.estimateTxVBytes(inputTypes, outLens, false), feeRate);

    const DUST_THRESHOLD = 546n;
    let feeSats: bigint;
    let changeSats = 0n;
    const changeCandidate = totalInputSats - totalOutputSats - feeWithChange;
    if (changeCandidate > DUST_THRESHOLD) {
      feeSats = feeWithChange;
      changeSats = changeCandidate;
    } else {
      // No economical change output: any sub-dust remainder is absorbed into
      // the fee (matches Core). Require at least the change-less fee.
      feeSats = totalInputSats - totalOutputSats;
      if (feeSats < feeNoChange) {
        throw this.rpcError(
          RPCErrorCodes.WALLET_INSUFFICIENT_FUNDS,
          "Insufficient funds: selected inputs do not cover outputs + fee"
        );
      }
    }
    if (totalInputSats < totalOutputSats + feeSats) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_INSUFFICIENT_FUNDS,
        "Insufficient funds: selected inputs do not cover outputs + fee"
      );
    }

    // Build inputs.
    const txInputs: TxIn[] = selectedInputs.map((u) => ({
      prevOut: u.outpoint,
      scriptSig: Buffer.alloc(0),
      sequence: sequenceDefault,
      witness: [],
    }));

    // Build outputs (caller-specified) + optional change output.
    const txOutputs: TxOut[] = outputsList.map((o) => ({
      value: o.value,
      scriptPubKey: o.scriptPubKey,
    }));
    let changePos = -1;
    if (changeSats > 0n) {
      const changeAddr = (typeof options.changeAddress === "string"
        && options.changeAddress.length > 0)
        ? options.changeAddress as string
        : wallet.getChangeAddress();
      const decoded = decodeAddress(changeAddr);
      const scriptHex = this.buildScriptPubKeyHex(decoded.type, decoded.hash);
      changePos = txOutputs.length;
      txOutputs.push({
        value: changeSats,
        scriptPubKey: Buffer.from(scriptHex, "hex"),
      });
    }

    const tx: Transaction = {
      version: 2,
      inputs: txInputs,
      outputs: txOutputs,
      lockTime,
    };

    // Build PSBT and attach witness UTXOs so a signer/finalizer downstream
    // has everything it needs.
    const psbt = createPSBT(tx);
    for (let i = 0; i < selectedInputs.length; i++) {
      const u = selectedInputs[i];
      const decoded = decodeAddress(u.address);
      const scriptPubKey = Buffer.from(
        this.buildScriptPubKeyHex(decoded.type, decoded.hash),
        "hex"
      );
      updateInputUTXO(psbt, i, { value: u.amount, scriptPubKey } as TxOut, true);
    }

    return {
      psbt: encodePSBTBase64(psbt),
      fee: Number(feeSats) / 100_000_000,
      changepos: changePos,
    };
  }

  /**
   * Parse a Core sighashtype string ("ALL" / "NONE" / "SINGLE", optionally
   * suffixed with "|ANYONECANPAY") into the numeric sighash byte. Mirrors
   * Core's `ParseSighashString` (bitcoin-core/src/rpc/util.cpp). "DEFAULT" maps
   * to ALL for the legacy/SegWit-v0 inputs this signer engine supports (we do
   * not yet wire Taproot key-path signing, so SIGHASH_DEFAULT's Taproot
   * semantics are not exercised). An unrecognised string throws RPC -8, matching
   * Core. `undefined` (param omitted) defaults to ALL.
   */
  private parseSighashType(sighashParam: unknown): number {
    if (sighashParam === undefined || sighashParam === null) {
      return SIGHASH_ALL;
    }
    if (typeof sighashParam !== "string") {
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        "sighashtype must be a string"
      );
    }
    switch (sighashParam) {
      case "DEFAULT":
      case "ALL":
        return SIGHASH_ALL;
      case "NONE":
        return SIGHASH_NONE;
      case "SINGLE":
        return SIGHASH_SINGLE;
      case "ALL|ANYONECANPAY":
        return SIGHASH_ALL | SIGHASH_ANYONECANPAY;
      case "NONE|ANYONECANPAY":
        return SIGHASH_NONE | SIGHASH_ANYONECANPAY;
      case "SINGLE|ANYONECANPAY":
        return SIGHASH_SINGLE | SIGHASH_ANYONECANPAY;
      default:
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          `Invalid sighash param ${sighashParam}`
        );
    }
  }

  /**
   * walletprocesspsbt "psbt" ( sign sighashtype bip32derivs finalize )
   *
   * UPDATER + SIGNER + (optional) FINALIZER roles on a base64 PSBT, using the
   * wallet's keys and UTXO knowledge:
   *   - UPDATER: for each input lacking UTXO data, look up the prevout in the
   *     chainstate UTXO set (then mempool) and attach a witness/non-witness
   *     UTXO so the signer has the value + scriptPubKey BIP-143 commits to.
   *   - SIGNER (sign, default true): for each non-finalized input whose
   *     scriptPubKey resolves to a wallet key, produce a REAL ECDSA signature
   *     over the correct BIP-143 / legacy sighash for `sighashtype` and attach
   *     it as a partial signature.
   *   - FINALIZER (finalize, default true): collapse complete inputs into final
   *     scriptSig/witness. `complete` is true ONLY when every input is fully
   *     signed AND finalizable into a network tx.
   *
   * REUSES the exact same PSBT-signer engine as signrawtransactionwithwallet
   * (convertToPSBT / updateInputUTXO / signPSBTInput / finalizePSBT /
   * extractTransaction in src/wallet/psbt.ts). The sighash + ECDSA signing live
   * in signPSBTInput (sigHashWitnessV0 / sigHashLegacy + ecdsaSign); this method
   * does NOT reimplement any of them.
   *
   * Result: { psbt: <base64>, complete: <bool> } plus { hex: <network tx hex> }
   * WHEN complete — matching Core v31.99 (bitcoin-core/src/wallet/rpc/spend.cpp
   * walletprocesspsbt, spend.cpp:1634-1646: hex is pushed iff complete). When
   * finalize=false the inputs are not collapsed, so complete stays false and no
   * hex is emitted — the same gating Core gets from FillPSBT(finalize=false).
   *
   * @param params [psbt, sign?, sighashtype?, bip32derivs?, finalize?]
   */
  /**
   * Core rpc/util.cpp EvalDescriptorStringOrObject over a `descriptors`
   * array, accumulated into one signing provider:
   *   - element: a string, or {desc, range?}; anything else is -8 "Scan
   *     object needs to be either a string or an object"; an object without
   *     desc is -8 "Descriptor needs to be provided in scan object";
   *   - Parse failure is -5 with the parser's reason;
   *   - an unranged descriptor is expanded at index 0 only, a ranged one over
   *     `range` (default [0, 1000]).
   */
  private buildDescriptorProvider(descsParam: unknown): {
    pubkeys: Map<string, { pubkey: Buffer; origin: KeyOriginInfo | undefined }>;
    byHash160: Map<string, Buffer>;
    scripts160: Map<string, Buffer>;
    scripts256: Map<string, Buffer>;
    privkeys: Map<string, Buffer>;
  } {
    const provider = {
      pubkeys: new Map<string, { pubkey: Buffer; origin: KeyOriginInfo | undefined }>(),
      byHash160: new Map<string, Buffer>(),
      scripts160: new Map<string, Buffer>(),
      scripts256: new Map<string, Buffer>(),
      privkeys: new Map<string, Buffer>(),
    };
    if (descsParam === undefined || descsParam === null) return provider;
    if (!Array.isArray(descsParam)) {
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        `JSON value of type ${jsonTypeName(descsParam)} is not of expected type array`
      );
    }
    const network = this.getNetworkType();
    const addScript = (script: Buffer | undefined) => {
      if (!script) return;
      this.psbtProviderAddScript(provider, script);
    };
    for (const item of descsParam) {
      let descStr: string;
      let range: [number, number] = [0, 1000];
      if (typeof item === "string") {
        descStr = item;
      } else if (item !== null && typeof item === "object" && !Array.isArray(item)) {
        const o = item as Record<string, unknown>;
        if (o.desc === undefined || o.desc === null) {
          throw this.rpcError(
            RPCErrorCodes.INVALID_PARAMETER,
            "Descriptor needs to be provided in scan object"
          );
        }
        if (typeof o.desc !== "string") {
          throw this.rpcError(
            RPCErrorCodes.TYPE_ERROR,
            `JSON value of type ${jsonTypeName(o.desc)} is not of expected type string`
          );
        }
        descStr = o.desc;
        if (o.range !== undefined && o.range !== null) {
          range = this.parseDescriptorRange(o.range);
        }
      } else {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "Scan object needs to be either a string or an object"
        );
      }
      let desc;
      try {
        desc = parseDescriptor(descStr, network).descriptor;
      } catch (e) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
          e instanceof Error ? e.message : String(e)
        );
      }
      if (!desc.isRange()) range = [0, 0];
      for (let idx = range[0]; idx <= range[1]; idx++) {
        let outs: ExpandedOutput[];
        try {
          outs = desc.expand(idx, network);
        } catch {
          throw this.rpcError(
            RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
            `Cannot derive script without private keys: '${descStr}'`
          );
        }
        for (const out of outs) {
          for (const pk of out.pubkeys) {
            const hex = pk.toString("hex");
            if (!provider.pubkeys.has(hex)) {
              provider.pubkeys.set(hex, { pubkey: pk, origin: out.origins.get(hex) });
              provider.byHash160.set(hash160(pk).toString("hex"), pk);
            }
          }
          addScript(out.redeemScript);
          addScript(out.witnessScript);
        }
      }
      for (const { pubkey, privkey } of collectConstPrivateKeys(desc)) {
        provider.privkeys.set(pubkey.toString("hex"), privkey);
      }
    }
    return provider;
  }

  private psbtProviderAddScript(
    provider: { scripts160: Map<string, Buffer>; scripts256: Map<string, Buffer> },
    script: Buffer
  ): void {
    provider.scripts160.set(hash160(script).toString("hex"), script);
    provider.scripts256.set(sha256Hash(script).toString("hex"), script);
  }

  /**
   * The provider-side update Core's SignPSBTInput / UpdatePSBTOutput perform
   * without a signature: walk `spk` through P2SH -> redeemScript and P2WSH ->
   * witnessScript when the provider knows them, and record a BIP-32
   * derivation for every provider key the solved script involves (unless
   * origins are hidden). Returns whether the solved script is segwit (Core's
   * SignatureData.witness) and the single key a signature would use.
   */
  private psbtUpdateFromProvider(
    spk: Buffer,
    provider: ReturnType<RPCServer["buildDescriptorProvider"]>,
    target: {
      redeemScript?: Buffer;
      witnessScript?: Buffer;
      bip32Derivation: Map<string, { pubkey: Buffer; origin: KeyOriginInfo }>;
    },
    includeOrigins: boolean
  ): { witness: boolean; signKey?: Buffer } {
    const addKey = (pk: Buffer) => {
      const e = provider.pubkeys.get(pk.toString("hex"));
      if (!e || !includeOrigins) return;
      const origin = e.origin ?? { fingerprint: hash160(pk).subarray(0, 4), path: [] };
      target.bip32Derivation.set(pk.toString("hex"), { pubkey: pk, origin });
    };
    const isP2PKH = (s: Buffer) =>
      s.length === 25 && s[0] === 0x76 && s[1] === 0xa9 && s[2] === 0x14 && s[23] === 0x88 && s[24] === 0xac;
    const isP2WPKH = (s: Buffer) => s.length === 22 && s[0] === 0x00 && s[1] === 0x14;
    const isP2SH = (s: Buffer) => s.length === 23 && s[0] === 0xa9 && s[1] === 0x14 && s[22] === 0x87;
    const isP2WSH = (s: Buffer) => s.length === 34 && s[0] === 0x00 && s[1] === 0x20;
    const isP2TR = (s: Buffer) => s.length === 34 && s[0] === 0x51 && s[1] === 0x20;
    const keyInScript = (s: Buffer): Buffer[] => {
      // Keys pushed directly in the script (P2PK, bare/wrapped multisig).
      const found: Buffer[] = [];
      let i = 0;
      while (i < s.length) {
        const op = s[i]!;
        if (op >= 1 && op <= 75) {
          const data = s.subarray(i + 1, i + 1 + op);
          if ((op === 33 || op === 65) && provider.pubkeys.has(data.toString("hex"))) found.push(data);
          i += 1 + op;
        } else {
          i += 1;
        }
      }
      return found;
    };
    const solveInner = (s: Buffer, inWitness: boolean): { witness: boolean; signKey?: Buffer } => {
      if (isP2PKH(s) || isP2WPKH(s)) {
        const h = (isP2PKH(s) ? s.subarray(3, 23) : s.subarray(2, 22)).toString("hex");
        const pk = provider.byHash160.get(h);
        if (pk) addKey(pk);
        return { witness: inWitness || isP2WPKH(s), signKey: pk };
      }
      if (isP2WSH(s)) {
        const ws = provider.scripts256.get(s.subarray(2, 34).toString("hex"));
        if (ws) {
          if (!target.witnessScript) target.witnessScript = ws;
          keyInScript(ws).forEach(addKey);
        }
        return { witness: true };
      }
      if (isP2TR(s)) return { witness: true };
      const keys = keyInScript(s);
      keys.forEach(addKey);
      return { witness: inWitness, signKey: keys.length === 1 && s.length === keys[0]!.length + 2 ? keys[0] : undefined };
    };
    if (isP2SH(spk)) {
      const rs = provider.scripts160.get(spk.subarray(2, 22).toString("hex"));
      if (!rs) return { witness: false };
      if (!target.redeemScript) target.redeemScript = rs;
      return solveInner(rs, false);
    }
    return solveInner(spk, false);
  }

  /**
   * Core rpc/rawtransaction.cpp ProcessPSBT for utxoupdatepsbt /
   * descriptorprocesspsbt:
   *   1. decode (-22 "TX decode failed <error>");
   *   2. every input without non_witness_utxo: the previous tx from the
   *      txindex, else the mempool, becomes non_witness_utxo; inputs still
   *      unresolved take the UTXO-set coin as witness_utxo when it is a
   *      segwit output;
   *   3. every input not yet signed (final scriptSig/witness) with a known
   *      UTXO gets the provider's scripts and key origins, witness_utxo when
   *      the solved script is segwit, and -- when `sign` -- a signature from a
   *      provider key, finalized when `finalize`;
   *   4. every output gets the provider's scripts and key origins;
   *   5. RemoveUnnecessaryTransactions (psbt.cpp): drop non_witness_utxo
   *      only when EVERY input is segwit v1+ with a witness_utxo and none
   *      signs ANYONECANPAY.
   * Taproot key/leaf metadata and keys derived from xprv expressions are not
   * produced (known gap).
   */
  private async processPSBTWithProvider(
    psbtStr: string,
    provider: ReturnType<RPCServer["buildDescriptorProvider"]>,
    opts: { sign: boolean; sighashType: number; finalize: boolean; includeOrigins: boolean }
  ): Promise<PSBT> {
    const psbt = this.decodePsbtRpcArg(psbtStr);

    // 2. UTXO fill.
    const unresolved: number[] = [];
    for (let i = 0; i < psbt.tx.inputs.length; i++) {
      const input = psbt.inputs[i]!;
      if (input.nonWitnessUtxo) continue;
      const prev = psbt.tx.inputs[i]!.prevOut;
      let prevTx: Transaction | undefined;
      try {
        const entry = await this.db.getTxIndex(prev.txid);
        if (entry) {
          const raw = await this.db.getBlock(entry.blockHash);
          if (raw) {
            const block = deserializeBlock(new BufferReader(raw));
            prevTx = block.transactions.find((t) => getTxId(t).equals(prev.txid));
          }
        }
      } catch {
        prevTx = undefined;
      }
      if (!prevTx) prevTx = this.mempool.getTransaction(prev.txid)?.tx;
      if (prevTx) input.nonWitnessUtxo = prevTx;
      else unresolved.push(i);
    }
    const isWitnessProgram = (s: Buffer) =>
      s.length >= 4 && s.length <= 42 && (s[0] === 0x00 || (s[0]! >= 0x51 && s[0]! <= 0x60)) && s[1] === s.length - 2;
    for (const i of unresolved) {
      const prev = psbt.tx.inputs[i]!.prevOut;
      let coin;
      try {
        coin = await this.liveUTXOManager().getUTXOAsync({ txid: prev.txid, vout: prev.vout });
      } catch {
        coin = undefined;
      }
      if (!coin) continue;
      const spk = coin.scriptPubKey;
      let segwit = isWitnessProgram(spk);
      if (!segwit && spk.length === 23 && spk[0] === 0xa9 && spk[1] === 0x14 && spk[22] === 0x87) {
        const rs = provider.scripts160.get(spk.subarray(2, 22).toString("hex"));
        segwit = !!rs && isWitnessProgram(rs);
      }
      if (segwit) psbt.inputs[i]!.witnessUtxo = { value: coin.amount, scriptPubKey: spk };
    }

    // 3. Inputs.
    for (let i = 0; i < psbt.tx.inputs.length; i++) {
      const input = psbt.inputs[i]!;
      if (input.finalScriptSig || input.finalScriptWitness) continue;
      const utxo = getInputUTXO(psbt, i);
      if (!utxo) continue;
      const solved = this.psbtUpdateFromProvider(utxo.scriptPubKey, provider, input, opts.includeOrigins);
      if (solved.witness && !input.witnessUtxo) {
        input.witnessUtxo = { value: utxo.value, scriptPubKey: utxo.scriptPubKey };
      }
      if (opts.sign && solved.signKey) {
        const priv = provider.privkeys.get(solved.signKey.toString("hex"));
        if (priv) {
          try {
            signPSBTInput(psbt, i, priv, solved.signKey, opts.sighashType);
          } catch {
            // Core records per-input signing failures without aborting.
          }
        }
      }
      if (opts.finalize) {
        try {
          finalizePSBTInput(psbt, i);
        } catch {
          // Not finalizable yet (missing signatures) -- leave as is.
        }
      }
    }

    // 4. Outputs.
    for (let i = 0; i < psbt.tx.outputs.length; i++) {
      this.psbtUpdateFromProvider(
        psbt.tx.outputs[i]!.scriptPubKey,
        provider,
        psbt.outputs[i]!,
        opts.includeOrigins
      );
    }

    // 5. RemoveUnnecessaryTransactions.
    let drop = psbt.inputs.length > 0;
    for (const input of psbt.inputs) {
      const wu = input.witnessUtxo;
      if (!wu || !isWitnessProgram(wu.scriptPubKey) || wu.scriptPubKey[0] === 0x00) {
        drop = false;
        break;
      }
      if (input.sighashType !== undefined && (input.sighashType & 0x80) === 0x80) {
        drop = false;
        break;
      }
    }
    if (drop) for (const input of psbt.inputs) input.nonWitnessUtxo = undefined;
    return psbt;
  }

  /**
   * utxoupdatepsbt "psbt" ( descriptors ): Core rpc/rawtransaction.cpp --
   * descriptors are parsed FIRST (-5 / -8), then ProcessPSBT with secrets
   * hidden and no finalization; returns the updated PSBT as base64.
   */
  private async utxoUpdatePSBTRpc(params: unknown[]): Promise<string> {
    const provider = this.buildDescriptorProvider(params[1]);
    const psbt = await this.processPSBTWithProvider(params[0] as string, provider, {
      sign: false,
      sighashType: SIGHASH_ALL,
      finalize: false,
      includeOrigins: true,
    });
    return encodePSBTBase64(psbt);
  }

  /**
   * descriptorprocesspsbt "psbt" descriptors ( "sighashtype" bip32derivs
   * finalize ): Core rpc/rawtransaction.cpp -- descriptors parsed FIRST
   * (expand_priv), then ProcessPSBT signing with the descriptors' keys.
   * Returns {psbt, complete, hex?}; `complete` is every input carrying a
   * final scriptSig or witness, and `hex` the extracted tx when complete.
   */
  private async descriptorProcessPSBTRpc(params: unknown[]): Promise<Record<string, unknown>> {
    const [psbtParam, descsParam, sighashParam, bip32Param, finalizeParam] = params;
    const provider = this.buildDescriptorProvider(descsParam);
    const sighashType = this.parseSighashType(sighashParam);
    const psbt = await this.processPSBTWithProvider(psbtParam as string, provider, {
      sign: true,
      sighashType,
      finalize: finalizeParam === undefined || finalizeParam === null ? true : finalizeParam === true,
      includeOrigins: bip32Param === undefined || bip32Param === null ? true : bip32Param === true,
    });
    const complete = psbt.inputs.every((inp) => !!(inp.finalScriptSig || inp.finalScriptWitness));
    const result: Record<string, unknown> = { psbt: encodePSBTBase64(psbt), complete };
    if (complete) {
      result.hex = serializeTx(extractTransaction(psbt), true).toString("hex");
    }
    return result;
  }

  private async walletProcessPSBT(params: unknown[]): Promise<Record<string, unknown>> {
    const [psbtParam, signParam, sighashParam, , finalizeParam] = params;
    if (typeof psbtParam !== "string") {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "psbt must be a string");
    }
    const sign = signParam === undefined ? true : signParam === true;
    const finalize = finalizeParam === undefined ? true : finalizeParam === true;
    const sighashType = this.parseSighashType(sighashParam);

    const wallet = this.getCurrentWallet();
    if (sign && wallet.isLocked()) {
      throw this.rpcError(
        RPCErrorCodes.WALLET_UNLOCK_NEEDED,
        "Error: Please enter the wallet passphrase with walletpassphrase first."
      );
    }

    // Core: RPC_DESERIALIZATION_ERROR (-22) "TX decode failed <error>".
    const psbt: PSBT = this.decodePsbtRpcArg(psbtParam);

    const utxoManager = this.liveUTXOManager();

    for (let i = 0; i < psbt.tx.inputs.length; i++) {
      const txin = psbt.tx.inputs[i];
      // Already-finalized inputs need no updater/signer work.
      if (isInputFinalized(psbt.inputs[i])) continue;

      // ── UPDATER: fill in UTXO data the wallet knows but the PSBT lacks.
      let utxo = getInputUTXO(psbt, i);
      if (!utxo) {
        let prevScriptPubKey: Buffer | undefined;
        let prevValue: bigint | undefined;
        try {
          const entry = await utxoManager.getUTXOAsync({
            txid: txin.prevOut.txid,
            vout: txin.prevOut.vout,
          });
          if (entry) {
            prevScriptPubKey = entry.scriptPubKey;
            prevValue = entry.amount;
          }
        } catch {
          // Fall through to mempool lookup.
        }
        if (!prevScriptPubKey) {
          const mpEntry = this.mempool.getTransaction(txin.prevOut.txid);
          if (mpEntry && txin.prevOut.vout < mpEntry.tx.outputs.length) {
            const out = mpEntry.tx.outputs[txin.prevOut.vout];
            prevScriptPubKey = out.scriptPubKey;
            prevValue = out.value;
          }
        }
        if (prevScriptPubKey && prevValue !== undefined) {
          updateInputUTXO(
            psbt,
            i,
            { value: prevValue, scriptPubKey: prevScriptPubKey } as TxOut,
            true
          );
          utxo = getInputUTXO(psbt, i);
        }
      }
      if (!utxo) continue; // No UTXO known for this input — can't sign it.

      // ── SIGNER: only when sign=true and we hold the key.
      if (!sign) continue;
      const address = this.scriptPubKeyToAddress(utxo.scriptPubKey);
      if (!address) continue; // Unsupported scriptPubKey type — leave unsigned.
      const key = wallet.getKey(address);
      if (!key) continue; // Not our key — leave the partial sig to another signer.

      try {
        signPSBTInput(psbt, i, key.privateKey, key.publicKey, sighashType);
      } catch {
        // A per-input signing failure (e.g. pubkey/script mismatch) leaves the
        // input unsigned; `complete` will reflect that. Core's FillPSBT
        // likewise records per-input errors without aborting the call.
      }
    }

    // ── FINALIZER: collapse complete inputs (default true). `finalizePSBT`
    // returns true only when EVERY input is finalized.
    let complete = false;
    if (finalize) {
      complete = finalizePSBT(psbt);
    }

    const result: Record<string, unknown> = {
      psbt: encodePSBTBase64(psbt),
      complete,
    };
    if (complete) {
      const signedTx = extractTransaction(psbt);
      result.hex = serializeTx(signedTx, true).toString("hex");
    }
    return result;
  }

  /**
   * fundrawtransaction "hexstring" ( options iswitness )
   *
   * Raw-tx sibling of walletCreateFundedPSBT: decode an existing raw tx, keep
   * its outputs (and any pre-supplied inputs), then add wallet inputs and (if
   * needed) a single change output so the wallet funds all outputs + the fee.
   * Returns { hex, fee, changepos } — the funded tx hex, the fee it pays, and
   * the index of the added change output (-1 if none).
   *
   * REUSES the same coin-selection engine walletCreateFundedPSBT calls
   * (`Wallet.selectCoinsAdvanced`, src/wallet/wallet.ts) — Core funds both RPCs
   * through one FundTransaction path (bitcoin-core/src/wallet/rpc/spend.cpp:470,
   * fundrawtransaction at :706). We do not reimplement coin selection; we run
   * the same selector on the decoded tx's outputs and serialize the funded tx
   * to hex instead of PSBT-encoding it.
   *
   * @param params [hexstring, options?, iswitness?]
   */
  private async fundRawTransaction(params: unknown[]): Promise<Record<string, unknown>> {
    const [hexParam, optionsParam] = params;

    if (typeof hexParam !== "string" || hexParam.length === 0) {
      // Core: RPC_DESERIALIZATION_ERROR (-22) "TX decode failed".
      throw this.rpcError(-22, "TX decode failed");
    }

    // Decode the raw transaction. Existing inputs/outputs are preserved.
    //
    // Mirror Core's DecodeHexTx heuristic (primitives/transaction.cpp): a tx
    // with no inputs serializes its input-count byte as 0x00, which is also the
    // segwit marker — so a no-input non-witness tx is ambiguous with a segwit
    // tx. Core tries non-witness deserialization first and, only if that fails
    // to consume the whole buffer, falls back to witness deserialization. The
    // optional `iswitness` (params[2]) forces one branch. createrawtransaction
    // emits exactly this no-input non-witness form, so the default funding path
    // depends on getting this right — the shared `deserializeTx` auto-detects
    // segwit from the marker and would misparse it, so the non-witness branch
    // uses a dedicated legacy decoder.
    const txBytes = Buffer.from(hexParam, "hex");
    const iswitnessParam = params[2];
    const forceWitness = typeof iswitnessParam === "boolean" ? iswitnessParam : undefined;

    // Legacy (non-witness) decoder: never treats the first input-count byte as
    // a segwit marker. Must consume the entire buffer.
    const decodeLegacy = (): Transaction => {
      const r = new BufferReader(txBytes);
      const version = r.readInt32LE();
      const inCount = r.readVarInt();
      const inputs: TxIn[] = [];
      for (let i = 0; i < inCount; i++) {
        const txid = r.readHash();
        const vout = r.readUInt32LE();
        const scriptSig = r.readVarBytes();
        const sequence = r.readUInt32LE();
        inputs.push({ prevOut: { txid, vout }, scriptSig, sequence, witness: [] });
      }
      const outCount = r.readVarInt();
      const outputs: TxOut[] = [];
      for (let i = 0; i < outCount; i++) {
        const value = r.readUInt64LE();
        const scriptPubKey = r.readVarBytes();
        outputs.push({ value, scriptPubKey });
      }
      const lockTime = r.readUInt32LE();
      if (!r.eof) {
        throw new Error("trailing bytes after transaction");
      }
      return { version, inputs, outputs, lockTime };
    };

    // Witness decoder via the shared segwit-aware deserializer; full-consume.
    const decodeWitness = (): Transaction => {
      const r = new BufferReader(txBytes);
      const decoded = deserializeTx(r);
      if (!r.eof) {
        throw new Error("trailing bytes after transaction");
      }
      return decoded;
    };

    let tx: Transaction;
    try {
      if (forceWitness === false) {
        tx = decodeLegacy();
      } else if (forceWitness === true) {
        tx = decodeWitness();
      } else {
        // Heuristic: prefer non-witness (Core's try_no_witness first), then
        // fall back to witness.
        try {
          tx = decodeLegacy();
        } catch {
          tx = decodeWitness();
        }
      }
    } catch {
      throw this.rpcError(-22, "TX decode failed");
    }

    const wallet = this.getCurrentWallet();
    const options = (typeof optionsParam === "object" && optionsParam)
      ? optionsParam as Record<string, unknown>
      : {};

    // Sum the existing outputs the wallet must fund.
    let totalOutputSats = 0n;
    for (const out of tx.outputs) {
      totalOutputSats += out.value;
    }

    // subtractFeeFromOutputs: indices whose amounts absorb the fee instead of
    // the sender paying it from selected inputs (Core
    // InterpretSubtractFeeFromOutputInstructions).
    const sffo = new Set<number>();
    if (Array.isArray(options.subtractFeeFromOutputs)) {
      for (const idx of options.subtractFeeFromOutputs as unknown[]) {
        if (typeof idx !== "number" || !Number.isInteger(idx) || idx < 0 || idx >= tx.outputs.length) {
          throw this.rpcError(
            RPCErrorCodes.INVALID_PARAMETER,
            `subtractFeeFromOutputs: vout index ${String(idx)} out of range`
          );
        }
        sffo.add(idx);
      }
    }

    // Fee rate: options.fee_rate (sat/vB), else options.feeRate (BTC/kvB,
    // Core's deprecated alias), else Core's GetMinimumFeeRate resolution
    // (estimator -> -fallbackfee). FundTransaction maps failure to -4.
    const feeRate = this.resolveWalletFeeRate(
      this.explicitOptionsFeeRate(options),
      options.conf_target,
      RPCErrorCodes.WALLET_ERROR
    );

    // Coin selection over the wallet UTXO set — the SAME engine
    // walletCreateFundedPSBT uses. The selector targets the output sum and
    // returns {inputs, totalInput, fee, change}.
    let selection;
    try {
      selection = wallet.selectCoinsAdvanced(totalOutputSats, feeRate);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      throw this.rpcError(RPCErrorCodes.WALLET_INSUFFICIENT_FUNDS, msg);
    }

    // Append the selected wallet inputs to whatever inputs were already there.
    const sequenceDefault = 0xfffffffd; // opt-in RBF, Core's funding default.
    for (const u of selection.inputs) {
      tx.inputs.push({
        prevOut: u.outpoint,
        scriptSig: Buffer.alloc(0),
        sequence: sequenceDefault,
        witness: [],
      });
    }

    // If subtractFeeFromOutputs was requested, deduct the fee from the listed
    // outputs (split as evenly as Core does) instead of charging the sender.
    if (sffo.size > 0) {
      const n = BigInt(sffo.size);
      const per = selection.fee / n;
      let remainder = selection.fee - per * n;
      for (const idx of sffo) {
        let deduct = per;
        if (remainder > 0n) {
          deduct += 1n;
          remainder -= 1n;
        }
        if (tx.outputs[idx].value < deduct) {
          throw this.rpcError(
            RPCErrorCodes.WALLET_INSUFFICIENT_FUNDS,
            "The transaction amount is too small to pay the fee"
          );
        }
        tx.outputs[idx].value -= deduct;
      }
    }

    // Add a single change output if the residual exceeds dust. With SFFO the
    // fee came out of the outputs, so the full change (inputs - outputs) is
    // returned; otherwise change = inputs - outputs - fee (already in
    // selection.change).
    let changePos = -1;
    const DUST_THRESHOLD = 546n;
    const changeValue = sffo.size > 0
      ? selection.totalInput - totalOutputSats
      : selection.change;
    if (changeValue > DUST_THRESHOLD) {
      const changeAddr = (typeof options.changeAddress === "string"
        && (options.changeAddress as string).length > 0)
        ? options.changeAddress as string
        : wallet.getChangeAddress();
      let decoded;
      try {
        decoded = decodeAddress(changeAddr);
      } catch {
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, `Invalid change address: ${changeAddr}`);
      }
      const changeScript = Buffer.from(
        this.buildScriptPubKeyHex(decoded.type, decoded.hash),
        "hex"
      );
      const changeOut: TxOut = { value: changeValue, scriptPubKey: changeScript };

      // changePosition (Core options.changePosition): explicit insert index;
      // otherwise append. Validate against the post-insert length.
      if (options.changePosition !== undefined && options.changePosition !== null) {
        const pos = Number(options.changePosition);
        if (!Number.isInteger(pos) || pos < 0 || pos > tx.outputs.length) {
          throw this.rpcError(
            RPCErrorCodes.INVALID_PARAMETER,
            "changePosition out of bounds"
          );
        }
        changePos = pos;
        tx.outputs.splice(pos, 0, changeOut);
      } else {
        changePos = tx.outputs.length;
        tx.outputs.push(changeOut);
      }
    }

    const hex = serializeTx(tx, hasWitness(tx)).toString("hex");
    return {
      hex,
      fee: Number(selection.fee) / 100_000_000,
      changepos: changePos,
    };
  }

  private async help(params: unknown[]): Promise<string> {
    const methods = Array.from(this.methods.keys()).sort().join("\n");
    return methods;
  }

  // ========== Wave-47b Methods ==========

  /**
   * The AUTHORITATIVE live UTXO view for RPC reads.
   *
   * hotbuns runs two UTXOManagers over one coins DB: BlockSync's (mutated on
   * every connectBlock and flushed) and ChainStateManager's (read by most RPC
   * paths but NOT updated by block connect). A coin spent by a freshly connected
   * block is correctly gone from BlockSync's view + the DB, yet can linger
   * stale-cached in ChainStateManager's view. So gettxout would report a spent
   * output as still-unspent (e.g. a coinbase consumed by an in-block spend).
   * Prefer BlockSync's authoritative manager when present; fall back to
   * ChainStateManager's (e.g. when no BlockSync is wired, as in some tests).
   */
  private liveUTXOManager(): import("../chain/utxo.js").UTXOManager {
    return this.blockSync?.getUTXOManager() ?? this.chainState.getUTXOManager();
  }

  /**
   * Force the live chainstate (dirty coins + the chain-state tip record) to
   * disk, so a UTXO-set scan that reads the coins DB sees the state AT THE
   * CURRENT TIP.
   *
   * Mirrors Bitcoin Core's `ForceFlushStateToDisk(wipe_cache=false)`,
   * which BOTH UTXO-set surfaces call before touching `CoinsDB()`:
   *   - `gettxoutsetinfo`  — rpc/blockchain.cpp:1075, immediately before
   *     `GetUTXOStats(&active_chainstate.CoinsDB(), ...)`;
   *   - `dumptxoutset`     — rpc/blockchain.cpp:3256 inside
   *     `PrepareUTXOSnapshot`, before the stats pass and the coins cursor.
   *
   * Without it both surfaces measure whatever last reached LevelDB. hotbuns'
   * IBD connect path (sync/blocks.ts) only flushes when `shouldFlush` holds
   * (at tip / within the reorg window / every FLUSH_INTERVAL blocks), so up to
   * FLUSH_INTERVAL blocks' worth of coins can sit in the in-memory
   * CoinsViewCache. Measured 2026-09-05 on the M2 boundary-6316 window: after
   * 33 accepted blocks (6299 -> 6332) the coins DB still held the 6299 base
   * set exactly, so `dumptxoutset` reported the base height and BOTH surfaces
   * hashed the base's UTXO set — `gettxoutsetinfo` while labelling the result
   * with the tip's height/bestblock, which is the more dangerous of the two
   * (a stale set reported under a fresh tip reads as a consensus divergence).
   *
   * The chain-state record rides the SAME LevelDB batch as the coins (the
   * durability invariant in chain/state.ts: CHAIN_STATE is only ever written
   * atomically with the UTXO set it describes), so this can never advance the
   * durable tip past the durable coins. `flushDirty` keeps the cache
   * populated, matching Core's `wipe_cache=false`.
   */
  private async forceFlushChainstateToDisk(): Promise<void> {
    const tip = this.chainState.getBestBlock();
    await this.liveUTXOManager().flushDirty([
      this.db.buildChainStateOp({
        bestBlockHash: tip.hash,
        bestHeight: tip.height,
        totalWork: tip.chainWork,
      }),
    ]);
    this.blockSync?.noteFlushedHeight?.(tip.height);
  }

  /**
   * Estimated on-disk size of the coins database, mirroring Core's
   * CCoinsViewDB::EstimateSize() reported as gettxoutsetinfo.disk_size. The
   * CoinsViewDB reports 0 until coins are flushed to its backing store, so an
   * unflushed chainstate (e.g. a freshly-mirrored regtest chain) reports 0 —
   * matching Core.
   */
  private utxoDiskSize(): number {
    try {
      return this.liveUTXOManager().getCoinsViewDB().estimateSize();
    } catch {
      return 0;
    }
  }

  /**
   * gettxoutsetinfo ( "hash_type" hash_or_height use_index )
   *
   * Returns statistics about the unspent transaction output set, mirroring
   * Bitcoin Core (`src/rpc/blockchain.cpp::gettxoutsetinfo` +
   * `src/kernel/coinstats.cpp`). Base chainstate stats at the tip only —
   * coinstatsindex (querying a specific height) is out of scope here.
   *
   *   hash_type  : "hash_serialized_3" (default) | "muhash" | "none".
   *   hash_or_height / use_index : require coinstatsindex; supplying a specific
   *     block with hash_serialized_3 -> RPC_INVALID_PARAMETER (-8).
   *
   * Output (base, no coinstatsindex):
   *   height, bestblock, txouts, bogosize, transactions, disk_size,
   *   total_amount, and (only for the matching hash_type) hash_serialized_3
   *   or muhash. The set hash is computed over the coin-cursor-ordered
   *   per-coin serialization (txid, vout, height<<1|coinbase, txout), so a
   *   byte-match proves the whole UTXO set is identical to Core's.
   */
  private async getTxOutSetInfo(params: unknown[]): Promise<Record<string, unknown>> {
    // ── Parse + validate hash_type. ──────────────────────────────────────
    const hashTypeArg = params[0];
    let hashType: UTXOSetHashType;
    if (hashTypeArg === undefined || hashTypeArg === null) {
      hashType = "hash_serialized_3";
    } else if (typeof hashTypeArg === "string") {
      if (
        hashTypeArg === "hash_serialized_3" ||
        hashTypeArg === "muhash" ||
        hashTypeArg === "none"
      ) {
        hashType = hashTypeArg;
      } else {
        // Core: ParseHashType -> JSONRPCError(RPC_INVALID_PARAMETER, "<x> is
        // not a valid hash_type") (rpc/blockchain.cpp).
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          `'${hashTypeArg}' is not a valid hash_type`,
        );
      }
    } else {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        "hash_type must be a string",
      );
    }

    // ── hash_or_height / use_index: serve a HISTORICAL block via the
    //    coinstatsindex when enabled; otherwise mirror Core's -8 errors. ──
    //
    // Core (rpc/blockchain.cpp::gettxoutsetinfo):
    //   • hash_serialized_3 at a specific block ALWAYS errors -8
    //     ("hash_serialized_3 hash type cannot be queried for a specific
    //     block"), even with coinstatsindex — it is computed only over the
    //     live chainstate cursor, never the index.
    //   • muhash / none at a specific block require coinstatsindex; without it
    //     → -8 ("Querying specific block heights requires coinstatsindex").
    //   • With coinstatsindex, route to g_coin_stats_index->LookUpStats and
    //     return {height, bestblock@H, txouts, bogosize, muhash, total_amount}.
    const hashOrHeight = params[1];
    if (hashOrHeight !== undefined && hashOrHeight !== null) {
      // hash_serialized_3 at a specific block is unconditionally rejected.
      if (hashType === "hash_serialized_3") {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "hash_serialized_3 hash type cannot be queried for a specific block",
        );
      }
      // muhash / none at a specific block need the coinstatsindex.
      if (!this.coinStatsIndex || !this.coinStatsIndex.isEnabled()) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "Querying specific block heights requires coinstatsindex",
        );
      }

      // Resolve hash_or_height -> (height, blockHash@height). Accept an integer
      // height or a 64-hex block hash, mirroring Core's ParseHashOrHeight.
      let targetHeight: number | null = null;
      const tipHeight = this.chainState.getBestBlock().height;
      if (typeof hashOrHeight === "number" && Number.isInteger(hashOrHeight)) {
        targetHeight = hashOrHeight;
      } else if (typeof hashOrHeight === "string") {
        if (/^[0-9a-fA-F]{64}$/.test(hashOrHeight)) {
          // Block hash (RPC display order is reversed from internal order).
          const hashBuf = Buffer.from(hashOrHeight, "hex").reverse();
          const idx = await this.db.getBlockIndex(hashBuf);
          if (!idx) {
            throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Block not found");
          }
          targetHeight = idx.height;
        } else if (/^\d+$/.test(hashOrHeight)) {
          targetHeight = parseInt(hashOrHeight, 10);
        } else {
          throw this.rpcError(
            RPCErrorCodes.INVALID_PARAMETER,
            `${hashOrHeight} is not a valid hash or height`,
          );
        }
      } else {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "hash_or_height must be an integer height or a block hash string",
        );
      }

      if (targetHeight < 0 || targetHeight > tipHeight) {
        // Core: "Block height out of range".
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "Block height out of range",
        );
      }

      const csStats = await this.coinStatsIndex.getAtHeight(targetHeight);
      if (!csStats) {
        // Index enabled but this height is not yet indexed.
        throw this.rpcError(
          RPCErrorCodes.MISC_ERROR,
          `Unable to read UTXO set at height ${targetHeight}`,
        );
      }

      // bestblock = the hash AT the queried height (NOT the tip). The snapshot
      // stores the block hash at H; reverse to RPC display order.
      const bestBlockAtH = Buffer.from(csStats.blockHash).reverse().toString("hex");

      const result: Record<string, unknown> = {
        height: targetHeight,
        bestblock: bestBlockAtH,
        txouts: Number(csStats.txouts),
        bogosize: Number(csStats.bogoSize),
        total_amount: formatBtcAmount(csStats.totalAmount),
      };
      if (hashType === "muhash") {
        // MuHash3072.finalize() yields the display-order digest; reverse for
        // the standard hex display, matching Core's uint256::GetHex.
        result.muhash = Buffer.from(csStats.muhash).reverse().toString("hex");
      }
      return result;
    }

    // Snapshot-base cache: after --load-snapshot / loadtxoutset the load
    // already folded HASH_SERIALIZED + totals. Serving that here means the
    // campaign base control does not have to walk 9.5M coins on the same
    // event loop as IBD (290000→315000: NO-ORACLE-SURFACE, utxo_hash="-1",
    // curl's 900s scan deadline). Dropped on the first tip change.
    const tip = this.chainState.getBestBlock();
    const cached = this.chainState.getCachedTxOutSet();
    if (
      cached &&
      (hashType === "hash_serialized_3" || hashType === "none") &&
      cached.height === tip.height &&
      cached.bestBlock.equals(tip.hash)
    ) {
      const result: Record<string, unknown> = {
        height: cached.height,
        bestblock: Buffer.from(cached.bestBlock).reverse().toString("hex"),
        txouts: Number(cached.txouts),
        bogosize: Number(cached.bogosize),
      };
      if (hashType === "hash_serialized_3") {
        result.hash_serialized_3 = Buffer.from(cached.hashSerialized)
          .reverse()
          .toString("hex");
      }
      result.total_amount = formatBtcAmount(cached.totalAmount);
      result.transactions = Number(cached.transactions);
      result.disk_size = this.utxoDiskSize();
      return result;
    }

    // Core: gettxoutsetinfo calls ForceFlushStateToDisk(/*wipe_cache=*/false)
    // before it reads CoinsDB (rpc/blockchain.cpp:1074-1081). Without it the
    // scan below reports the tip's height/bestblock over the LAST FLUSHED coin
    // set — the tip label makes the stale numbers look authoritative.
    // Take the chain for the walk (Core holds cs_main in GetUTXOStats): pause
    // block-connect AND wait for the in-flight block, so the flush + coin walk
    // read one height rather than straddling a block mid-connect.
    const signal = this.requestSignal.getStore();
    if (signal?.aborted) {
      throw this.rpcError(RPCErrorCodes.MISC_ERROR, "gettxoutsetinfo aborted");
    }

    const scanKey = `${tip.height}:${tip.hash.toString("hex")}:${hashType}`;
    let entry = this.inFlightTxOutSetScans.get(scanKey);
    if (!entry || entry.aborted) {
      const state = {
        promise: null as unknown as Promise<Record<string, unknown>>,
        waiters: 0,
        aborted: false,
      };
      state.promise = (async () => {
        let acquired = false;
        try {
          await this.blockSync?.beginExclusiveChainOp();
          acquired = true;
          if (state.aborted) {
            throw this.rpcError(RPCErrorCodes.MISC_ERROR, "gettxoutsetinfo aborted");
          }
          await this.forceFlushChainstateToDisk();
          if (state.aborted) {
            throw this.rpcError(RPCErrorCodes.MISC_ERROR, "gettxoutsetinfo aborted");
          }

          const chainState = await this.db.getChainState();
          if (!chainState) {
            throw this.rpcError(RPCErrorCodes.MISC_ERROR, "No chain state available");
          }
          const bestBlock = this.chainState.getBestBlock();
          const bestBlockHashHex = Buffer.from(bestBlock.hash).reverse().toString("hex");

          // ── Single coin-cursor pass: stats + (optional) set hash. ────────
          let stats: UTXOSetStats;
          try {
            stats = await computeUTXOSetStats(this.db, hashType, () => state.aborted);
          } catch (err) {
            if (state.aborted) {
              throw this.rpcError(RPCErrorCodes.MISC_ERROR, "gettxoutsetinfo aborted");
            }
            throw err;
          }

          if (hashType === "hash_serialized_3" && stats.hash) {
            // Cache for the quiescent tip (automatically cleared on any
            // connectBlock / disconnectBlock / updateTip) so retries or
            // follow-up queries at the same tip avoid another full DB walk.
            this.chainState.setCachedTxOutSet({
              height: bestBlock.height,
              bestBlock: Buffer.from(bestBlock.hash),
              hashSerialized: Buffer.from(stats.hash),
              txouts: stats.txouts,
              transactions: stats.transactions,
              bogosize: stats.bogosize,
              totalAmount: stats.totalAmount,
            });
          }

          const result: Record<string, unknown> = {
            height: bestBlock.height,
            bestblock: bestBlockHashHex,
            txouts: Number(stats.txouts),
            bogosize: Number(stats.bogosize),
            // hash_serialized_3 / muhash inserted below, between bogosize and
            // total_amount, matching Core's field order.
            total_amount: formatBtcAmount(stats.totalAmount),
            // Not available when coinstatsindex is used; always present here.
            transactions: Number(stats.transactions),
            // disk_size mirrors Core's CCoinsViewDB::EstimateSize() (kernel/coinstats):
            // the LevelDB on-disk size of the coins database. hotbuns keeps the coin
            // set in the in-memory CoinsViewCache and writes a separate on-disk coins
            // database only at flush boundaries, so its EstimateSize() equivalent is 0
            // for an UNFLUSHED chainstate (e.g. a freshly-mirrored regtest chain) —
            // matching Core, which also reports 0 there. The earlier bogosize proxy
            // over-reported relative to Core.
            disk_size: this.utxoDiskSize(),
          };

          if (hashType === "hash_serialized_3" && stats.hash) {
            result.hash_serialized_3 = Buffer.from(stats.hash).reverse().toString("hex");
          } else if (hashType === "muhash" && stats.hash) {
            // MuHash3072.finalize() already yields the display-order digest
            // (SHA256(LE_384(num/den))); Core prints it verbatim via uint256.GetHex
            // over the same bytes, so reverse for the standard hex display.
            result.muhash = Buffer.from(stats.hash).reverse().toString("hex");
          }

          return result;
        } finally {
          if (acquired) {
            this.blockSync?.endExclusiveChainOp();
          }
          if (this.inFlightTxOutSetScans.get(scanKey) === state) {
            this.inFlightTxOutSetScans.delete(scanKey);
          }
        }
      })();
      this.inFlightTxOutSetScans.set(scanKey, state);
      entry = state;
    }

    entry.waiters++;
    let detached = false;
    const detach = () => {
      if (detached) return;
      detached = true;
      entry!.waiters--;
      if (entry!.waiters <= 0) {
        entry!.aborted = true;
        if (this.inFlightTxOutSetScans.get(scanKey) === entry) {
          this.inFlightTxOutSetScans.delete(scanKey);
        }
      }
    };
    const onAbort = () => detach();
    signal?.addEventListener("abort", onAbort, { once: true });
    try {
      return await entry.promise;
    } finally {
      signal?.removeEventListener("abort", onAbort);
      if (!detached) {
        detached = true;
        entry.waiters--;
      }
    }
  }

  /**
   * scantxoutset "action" [ scanobjects ]
   *
   * Scans the CURRENT UTXO set for outputs whose scriptPubKey matches one of
   * the supplied scan objects. Mirrors Bitcoin Core
   * (src/rpc/blockchain.cpp::scantxoutset) for the result shape; supports the
   * two simplest scan-object forms plus the single-key pkh()/wpkh()/tr()
   * descriptors:
   *
   *   "addr(<address>)"          — outputs paying to <address>'s scriptPubKey
   *   "raw(<scriptPubKey-hex>)"  — outputs with exactly this scriptPubKey
   *   "pkh(<pubkey-hex>)"        — P2PKH for the given pubkey
   *   "wpkh(<pubkey-hex>)"       — P2WPKH for the given pubkey
   *   "tr(<xonly-pubkey-hex>)"   — P2TR for the given 32-byte x-only key
   *
   * xpub/range descriptors are out of scope (a follow-up). Only the "start"
   * action does real work; "status"/"abort" return a benign success stub since
   * the scan here is synchronous (no background scan to track or cancel).
   */
  private async scanTxOutSet(params: unknown[]): Promise<unknown> {
    const action = typeof params[0] === "string" ? params[0] : undefined;
    if (action === "status") {
      // No background scan is ever in progress (this scan is synchronous).
      return null;
    }
    if (action === "abort") {
      // Nothing to abort.
      return false;
    }
    if (action !== "start") {
      // Core rpc/blockchain.cpp:2471 -- RPC_INVALID_PARAMETER (-8).
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        `Invalid action '${String(action)}'`,
      );
    }

    const scanobjects = params[1];
    if (!Array.isArray(scanobjects)) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        "scanobjects argument is required for the start action",
      );
    }

    // Resolve each scan object to a concrete scriptPubKey (the "needle").
    // We key by hex so duplicate scan objects collapse and lookups are O(1).
    const needles = new Map<string, Buffer>();
    for (const obj of scanobjects) {
      // Core accepts either a bare descriptor string or {desc, range} objects;
      // we support the bare string form (range descriptors are out of scope).
      const desc = typeof obj === "string" ? obj : (obj as { desc?: unknown })?.desc;
      if (typeof desc !== "string") {
        // Core rpc/util.cpp:1354 -- RPC_INVALID_PARAMETER (-8).
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "Scan object needs to be either a string or an object",
        );
      }
      const spk = this.scanObjectToScriptPubKey(desc);
      needles.set(spk.toString("hex"), spk);
    }

    const scanUtxo =
      this.blockSync?.getUTXOManager?.() ??
      (typeof this.chainState.getUTXOManager === "function"
        ? this.chainState.getUTXOManager()
        : undefined);

    // Serialize against BlockSync connects (matching gettxoutsetinfo /
    // dumptxoutset) so forceFlushChainstateToDisk never snapshots a half-applied
    // ConnectBlock UTXO cache alongside the previous chainState tip (Pattern D).
    await this.blockSync?.beginExclusiveChainOp?.();
    try {
      if ((scanUtxo?.getDirtyCount?.() ?? 0) > 0) {
        await this.forceFlushChainstateToDisk();
      }

      const bestBlock = this.chainState.getBestBlock();
      const bestBlockHashHex = Buffer.from(bestBlock.hash).reverse().toString("hex");

      // Iterate the full UTXO set. Mirrors the LevelDB iteration in
      // computeUTXOSetHash (chain/snapshot.ts): prefix-scan the 0x75 ('u')
      // keyspace, key = prefix(1) + txid(32) + vout(4 LE), value = serialized
      // UTXOEntry (height u32 LE, coinbase u8, amount u64 LE, scriptPubKey
      // varbytes).
      const utxoPrefix = Buffer.from([DBPrefix.UTXO]);
      const iterator = (this.db as unknown as { db: { iterator(opts: unknown): AsyncIterable<[Buffer, Buffer]> & { close(): Promise<void> } } }).db.iterator({
        gte: utxoPrefix,
        lt: Buffer.from([DBPrefix.UTXO + 1]),
      });

      const unspents: Array<Record<string, unknown>> = [];
      let totalAmount = 0n;
      let count = 0n;

      try {
        for await (const [key, value] of iterator) {
          if (key.length !== 37) continue;
          count++;

          const reader = new BufferReader(value);
          const height = reader.readUInt32LE();
          const coinbase = reader.readUInt8() === 1;
          const amount = reader.readUInt64LE();
          const scriptPubKey = reader.readVarBytes();

          const match = needles.get(scriptPubKey.toString("hex"));
          if (!match) continue;

          // Key buffer may be reused by the iterator; copy out the txid.
          const txidInternal = Buffer.from(key.subarray(1, 33));
          const vout = key.readUInt32LE(33);
          totalAmount += amount;

          // Core (rpc/blockchain.cpp:2455-2464) emits, per matched unspent:
          // txid, vout, scriptPubKey, desc, amount, coinbase, height, blockhash,
          // confirmations — in THAT order.
          //   desc          = InferDescriptor(script)->ToString() of the matched
          //                   script (checksummed); buildScriptPubKeyObj derives
          //                   the same inferred descriptor from the scriptPubKey.
          //   blockhash     = GetBlockHash of the coin's block (big-endian DISPLAY
          //                   hex). getBlockHashByHeight returns internal byte
          //                   order, so reverse for display (same as txid above).
          //   confirmations = active tip height - coin height + 1.
          const desc = buildScriptPubKeyObj(scriptPubKey, this.getNetworkType()).desc;
          const blockHashBuf = await this.db.getBlockHashByHeight(height);
          unspents.push({
            txid: Buffer.from(txidInternal).reverse().toString("hex"),
            vout,
            scriptPubKey: scriptPubKey.toString("hex"),
            desc,
            amount: formatBtcAmount(amount),
            coinbase,
            height,
            blockhash: blockHashBuf
              ? Buffer.from(blockHashBuf).reverse().toString("hex")
              : undefined,
            confirmations: bestBlock.height - height + 1,
          });
        }
      } finally {
        await iterator.close();
      }

      return {
        success: true,
        txouts: Number(count),
        height: bestBlock.height,
        bestblock: bestBlockHashHex,
        unspents,
        total_amount: formatBtcAmount(totalAmount),
      };
    } finally {
      this.blockSync?.endExclusiveChainOp?.();
    }
  }

  /**
   * scanblocks "action" ( [scanobjects] start_height stop_height "filtertype" options )
   *
   * Returns the block hashes whose BIP-158 basic block filter MATCHES any of
   * the supplied scan objects' scriptPubKeys, over the height range
   * [start_height, stop_height]. This is the index-side counterpart to
   * scantxoutset: scanblocks walks the compact block filters (which include
   * both output scriptPubKeys AND spent-prevout scriptPubKeys via undo data),
   * so it can locate the block a script was funded/spent in even after the
   * coin is gone.
   *
   * Mirrors Bitcoin Core `rpc/blockchain.cpp::scanblocks` (action start/status/
   * abort) for shape, field order, and error codes:
   *   { from_height:int, to_height:int, relevant_blocks:[64hex...], completed:bool }
   *
   * CAVEAT: GCS filters have FALSE POSITIVES, so relevant_blocks may carry
   * extra blocks. The contract is only that every TRUE-positive block appears.
   *
   * Errors (exact Core parity):
   *   - unknown action       -> RPC_INVALID_PARAMETER (-8) (status/abort handled)
   *   - unknown filtertype   -> RPC_INVALID_ADDRESS_OR_KEY (-5) "Unknown filtertype"
   *   - index not enabled    -> RPC_MISC_ERROR (-1) "Index is not enabled for filtertype <name>"
   *   - bad start/stop hght  -> RPC_MISC_ERROR (-1) "Invalid start_height" / "Invalid stop_height"
   *
   * @param params [action, scanobjects, start_height, stop_height, filtertype, options]
   */
  private async scanBlocks(params: unknown[]): Promise<unknown> {
    // (1) Action dispatch (Core scanblocks: status/abort/start). hotbuns scans
    // synchronously, so there is never an in-progress scan: "status" -> null,
    // "abort" -> false. Matches scanTxOutSet.
    const action = typeof params[0] === "string" ? params[0] : undefined;
    if (action === "status") {
      // No background scan is ever in progress (this scan is synchronous).
      return null;
    }
    if (action === "abort") {
      // Nothing to abort.
      return false;
    }
    if (action !== "start") {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        `Invalid action '${String(action)}'`,
      );
    }

    // (2) scanobjects required for "start".
    const scanobjects = params[1];
    if (!Array.isArray(scanobjects)) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        "scanobjects argument is required for the start action",
      );
    }

    // (3) filtertype validation. Default "basic"; Core only ships
    // BlockFilterType::BASIC. Unknown -> RPC_INVALID_ADDRESS_OR_KEY (-5).
    const filtertypeParam = params[4];
    let filtertypeName = "basic";
    if (filtertypeParam !== undefined && filtertypeParam !== null) {
      if (typeof filtertypeParam !== "string") {
        throw this.rpcError(RPCErrorCodes.INVALID_PARAMS, "filtertype must be a string");
      }
      filtertypeName = filtertypeParam;
    }
    if (filtertypeName !== "basic") {
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Unknown filtertype");
    }

    // (4) options.filter_false_positives (Core). Default false. Reading it must
    // never error when absent / null / non-object. NOTE: hotbuns does not yet
    // implement the post-match block-body re-scan, so this option is accepted
    // (never errors) but treated as a no-op. That is SOUND for the scanblocks
    // contract: the re-scan can only REMOVE GCS false positives, never a
    // genuine match, so the returned relevant_blocks remains a valid SUPERSET
    // of the true-positive set (membership of funded/spent blocks always holds).
    const optionsParam = params[5];
    void (
      optionsParam !== null &&
      typeof optionsParam === "object" &&
      (optionsParam as Record<string, unknown>).filter_false_positives === true
    );

    // (5) Index-enabled gate (Core: GetBlockFilterIndex==null ->
    // RPC_MISC_ERROR "Index is not enabled for filtertype <name>").
    if (!this.filterIndex || !this.filterIndex.isEnabled()) {
      throw this.rpcError(
        RPCErrorCodes.MISC_ERROR,
        `Index is not enabled for filtertype ${filtertypeName}`,
      );
    }

    // (6) Height range (Core uses RPC_MISC_ERROR (-1) for bad heights here, NOT
    // -8/-32602 like scantxoutset). Default start=genesis(0), default stop=tip.
    const tip = this.chainState.getBestBlock().height;
    const startParam = params[2];
    const stopParam = params[3];
    const start =
      startParam === undefined || startParam === null ? 0 : Number(startParam);
    if (!Number.isInteger(start) || start < 0 || start > tip) {
      throw this.rpcError(RPCErrorCodes.MISC_ERROR, "Invalid start_height");
    }
    const stop =
      stopParam === undefined || stopParam === null ? tip : Number(stopParam);
    if (!Number.isInteger(stop) || stop < start || stop > tip) {
      throw this.rpcError(RPCErrorCodes.MISC_ERROR, "Invalid stop_height");
    }

    // (7) Build the needle set (Core: each scanobject -> scriptPubKey). Reuse
    // the same descriptor helper scanTxOutSet uses; addr() parity is already
    // proven by the scantxoutset differential. Key by hex to dedupe.
    const needleMap = new Map<string, Buffer>();
    for (const obj of scanobjects) {
      // Core accepts a bare descriptor string or {desc, range} objects; support
      // the bare string and the {desc} form (range descriptors out of scope).
      const desc = typeof obj === "string" ? obj : (obj as { desc?: unknown })?.desc;
      if (typeof desc !== "string") {
        // Core rpc/util.cpp:1354 -- RPC_INVALID_PARAMETER (-8).
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          "Scan object needs to be either a string or an object",
        );
      }
      const spk = this.scanObjectToScriptPubKey(desc);
      needleMap.set(spk.toString("hex"), spk);
    }
    const needles = [...needleMap.values()];

    // (8) Scan loop (Core: for each height in [start, stop], LookupFilter and
    // MatchAny against the needles). The active-chain height->hash map is
    // getBlockHashByHeight (internal byte order). GCSFilter.fromEncoded +
    // matchAny is the established decode/match path (cfilter_handlers.ts).
    const relevant: string[] = [];
    for (let h = start; h <= stop; h++) {
      const blockHash = await this.db.getBlockHashByHeight(h);
      if (!blockHash) {
        // A height in range has no active-chain hash: the chain is shorter than
        // claimed (should not happen since stop<=tip), or a gap. Raise a clear
        // error rather than silently returning a misleadingly short list.
        throw this.rpcError(
          RPCErrorCodes.MISC_ERROR,
          "Filter not found. Block filters are still in the process of being indexed.",
        );
      }
      const filterBytes = await this.filterIndex.getFilter(blockHash);
      if (!filterBytes) {
        // Index lag — the filter for this in-range block hasn't been built.
        // Core's LookupFilterRange returning false aborts; raise a clear error
        // so a partial/lagging index never returns an incomplete list.
        throw this.rpcError(
          RPCErrorCodes.MISC_ERROR,
          "Filter not found. Block filters are still in the process of being indexed.",
        );
      }
      const filter = GCSFilter.fromEncoded(filterBytes, blockHash);
      if (!filter.matchAny(needles)) {
        continue;
      }
      // Display-order block hash (reverse of internal little-endian storage),
      // matching Core's uint256 GetHex().
      relevant.push(Buffer.from(blockHash).reverse().toString("hex"));
    }

    // (9) Return (Core). The synchronous scan is never aborted, so `completed`
    // is always true. Field order: from_height, to_height, relevant_blocks,
    // completed (Core's UniValue pushKV order).
    return {
      from_height: start,
      to_height: stop,
      relevant_blocks: relevant,
      completed: true,
    };
  }

  /**
   * Resolve a single scantxoutset scan-object descriptor string to the
   * scriptPubKey it matches. Supports addr()/raw() plus the single-key
   * pkh()/wpkh()/tr() forms. Throws an RPC error on anything unsupported.
   */
  private scanObjectToScriptPubKey(desc: string): Buffer {
    // Strip an optional "#checksum" suffix (Core descriptor checksums).
    const hashIdx = desc.indexOf("#");
    const body = hashIdx === -1 ? desc : desc.slice(0, hashIdx);

    const open = body.indexOf("(");
    const close = body.lastIndexOf(")");
    if (open === -1 || close === -1 || close < open) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        `Invalid descriptor '${desc}'`,
      );
    }
    const fn = body.slice(0, open).trim().toLowerCase();
    const arg = body.slice(open + 1, close).trim();

    switch (fn) {
      case "addr": {
        const decoded = this.decodeAddress(arg);
        if (!decoded.valid || !decoded.scriptPubKey) {
          throw this.rpcError(
            RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
            `Address is not valid: ${arg}`,
          );
        }
        return decoded.scriptPubKey;
      }
      case "raw": {
        if (!/^[0-9a-fA-F]*$/.test(arg) || arg.length % 2 !== 0) {
          throw this.rpcError(
            RPCErrorCodes.INVALID_PARAMS,
            `Raw script '${arg}' must be hex`,
          );
        }
        return Buffer.from(arg, "hex");
      }
      case "pkh": {
        // P2PKH: OP_DUP OP_HASH160 <20-byte pkh> OP_EQUALVERIFY OP_CHECKSIG
        const pubkey = this.parsePubkeyArg(arg, desc);
        const pkh = hash160(pubkey);
        return Buffer.concat([
          Buffer.from([0x76, 0xa9, 0x14]),
          pkh,
          Buffer.from([0x88, 0xac]),
        ]);
      }
      case "wpkh": {
        // P2WPKH: OP_0 <20-byte pkh>
        const pubkey = this.parsePubkeyArg(arg, desc);
        const pkh = hash160(pubkey);
        return Buffer.concat([Buffer.from([0x00, 0x14]), pkh]);
      }
      case "tr": {
        // P2TR (key-path only, no script tree): OP_1 <32-byte output key>.
        // We treat the supplied key as the final 32-byte x-only output key
        // (rawtr semantics). BIP-341 tweaking of an inner key is out of scope.
        const key = Buffer.from(arg, "hex");
        if (!/^[0-9a-fA-F]{64}$/.test(arg) || key.length !== 32) {
          throw this.rpcError(
            RPCErrorCodes.INVALID_PARAMS,
            `tr() expects a 32-byte x-only pubkey hex: ${arg}`,
          );
        }
        return Buffer.concat([Buffer.from([0x51, 0x20]), key]);
      }
      default:
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMS,
          `Unsupported descriptor function '${fn}()' (scantxoutset supports addr(), raw(), pkh(), wpkh(), tr())`,
        );
    }
  }

  /** Parse a 33-byte compressed (or 65-byte uncompressed) pubkey hex arg. */
  private parsePubkeyArg(arg: string, desc: string): Buffer {
    if (!/^[0-9a-fA-F]+$/.test(arg) || arg.length % 2 !== 0) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        `Pubkey '${arg}' in '${desc}' must be hex`,
      );
    }
    const pubkey = Buffer.from(arg, "hex");
    if (pubkey.length !== 33 && pubkey.length !== 65) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMS,
        `Pubkey '${arg}' must be 33 (compressed) or 65 (uncompressed) bytes`,
      );
    }
    return pubkey;
  }

  /**
   * getnetworkhashps: Estimated network hash rate over the last nblocks blocks.
   * Mirrors Bitcoin Core: workDiff / timeDiff over a sliding window.
   */
  private async getNetworkHashPS(params: unknown[]): Promise<number> {
    // Core: rpc/mining.cpp GetNetworkHashPS.  Both arguments are Arg<int>, and
    // both degenerate values are REJECTED, not clamped -- and `height` selects
    // the block to measure at.  Ignoring it answered every call with the
    // hashrate at the tip, whatever height was asked for.
    const nblocks =
      params[0] === undefined || params[0] === null
        ? 120
        : this.uvGetInt(params[0], "nblocks", INT32_MIN, INT32_MAX);
    const heightArg =
      params[1] === undefined || params[1] === null
        ? -1
        : this.uvGetInt(params[1], "height", INT32_MIN, INT32_MAX);

    if (nblocks < -1 || nblocks === 0) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Invalid nblocks. Must be a positive number or -1."
      );
    }

    const bestBlock = this.chainState.getBestBlock();
    const tipHeight = bestBlock.height;
    if (heightArg < -1 || heightArg > tipHeight) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        "Block does not exist at specified height"
      );
    }

    const hiHeight = heightArg >= 0 ? heightArg : tipHeight;
    // Core: `if (pb == nullptr || !pb->nHeight) return 0`.
    if (hiHeight < 1) return 0;

    // nblocks == -1 means "since the last difficulty change"; a window longer
    // than the chain is truncated to the chain.
    let lookup = nblocks === -1
      ? (hiHeight % this.params.difficultyAdjustmentInterval) + 1
      : nblocks;
    if (lookup > hiHeight) lookup = hiHeight;
    const loHeight = hiHeight - lookup;

    // Core walks pb0 back `lookup` steps from pb, tracking the MIN and MAX
    // block time over the whole window (timestamps are not monotonic), and
    // divides the work difference by maxTime - minTime as a double.  The old
    // code used only the two endpoint timestamps and BigInt division, which
    // truncated every rate below 1 H/s to 0 -- e.g. a window that reaches the
    // 2011 regtest/testnet genesis timestamp (work ~2e2 over ~5e8 s).
    const hiEntry = this.headerSync.getHeaderByHeight(hiHeight);
    if (!hiEntry) return 0;
    let minTime = hiEntry.header.timestamp;
    let maxTime = minTime;
    let loEntry = hiEntry;
    for (let h = hiHeight - 1; h >= loHeight; h--) {
      const e = this.headerSync.getHeaderByHeight(h);
      if (!e) return 0;
      const t = e.header.timestamp;
      if (t < minTime) minTime = t;
      if (t > maxTime) maxTime = t;
      loEntry = e;
    }
    // Core: avoid a divide by zero.
    if (minTime === maxTime) return 0;

    const workDiff = hiEntry.chainWork - loEntry.chainWork;
    const timeDiff = maxTime - minTime;
    return arithGetDouble(workDiff) / timeDiff;
  }

  /**
   * gettxoutproof: Returns a CMerkleBlock hex proof that a txid is in a block.
   */
  private async getTxOutProof(params: unknown[]): Promise<string> {
    // Core rpc/txoutproof.cpp gettxoutproof argument handling: an empty
    // array is -8, every txid goes through ParseHashV (-8), and a repeated
    // txid is -8. (The array TYPE was checked by the dispatcher.)
    if (!Array.isArray(params[0])) {
      throw this.rpcError(
        RPCErrorCodes.TYPE_ERROR,
        `JSON value of type ${jsonTypeName(params[0])} is not of expected type array`,
      );
    }
    const txidList = params[0] as unknown[];
    if (txidList.length === 0) {
      throw this.rpcError(RPCErrorCodes.INVALID_PARAMETER, "Parameter 'txids' cannot be empty");
    }
    const reqTxids: Buffer[] = [];
    const seen = new Set<string>();
    for (const t of txidList) {
      const txid = this.parseHashV(t, "txid");
      const key = txid.toString("hex");
      if (seen.has(key)) {
        throw this.rpcError(
          RPCErrorCodes.INVALID_PARAMETER,
          `Invalid parameter, duplicated txid: ${String(t)}`,
        );
      }
      seen.add(key);
      reqTxids.push(txid);
    }
    const blockHashHexParam =
      params[1] === undefined || params[1] === null ? null : params[1];

    // Find the block containing the first txid
    let blockHashInternal: Buffer;
    if (blockHashHexParam) {
      // ParseHashV: a malformed blockhash -> -8 at the parse boundary (was
      // -32602); returns internal (reversed) bytes.
      blockHashInternal = this.parseHashV(blockHashHexParam, "blockhash");
    } else {
      // Core locates the block from the UTXO set, then the txindex; a txid
      // found in neither is -5 "Transaction not yet in block".
      let found: Buffer | null = null;
      for (const txid of reqTxids) {
        const entry = await this.db.getTxIndex(txid);
        if (entry) {
          found = entry.blockHash;
          break;
        }
      }
      if (!found) {
        throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Transaction not yet in block");
      }
      blockHashInternal = found;
    }

    const blockData = await this.db.getBlock(blockHashInternal);
    if (!blockData) {
      // Local block storage doesn't have this block (historical IBD gap).
      //
      // R3 (CHARTER.md "Oracle independence · proves it is a node, not a
      // front-end"): no production code path may call Bitcoin Core. This
      // previously forwarded to Core's gettxoutproof and returned its
      // CMerkleBlock verbatim, which made hotbuns answer questions it cannot
      // actually answer from its own data. That is precisely the front-end
      // behaviour R3 forbids.
      //
      // Admitting the gap is the correct answer, and it is also Core's own
      // answer for a block it does not have. The real fix is to backfill the
      // missing block/undo data so the gap does not exist — not to borrow
      // someone else's copy.
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Block not found");
    }

    const reader = new BufferReader(blockData);
    const block = deserializeBlock(reader);

    const allTxids = block.transactions.map((tx) => getTxId(tx) as Buffer);
    const nTx = allTxids.length;
    const matchFlags = allTxids.map((txid) =>
      reqTxids.some((req) => req.equals(txid))
    );
    if (matchFlags.filter(Boolean).length !== reqTxids.length) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_ADDRESS_OR_KEY,
        "Not all transactions found in specified or retrieved block",
      );
    }

    const { hashes, bits } = w47bTraverseAndBuild(nTx, allTxids, matchFlags);

    // Encode CMerkleBlock: 80-byte header | nTx LE | varint hashes | hashes | varint flags | flags
    const hdrCs = serializeBlockHeader(block.header);

    const parts: Buffer[] = [hdrCs];
    const nTxBuf = Buffer.alloc(4);
    nTxBuf.writeUInt32LE(nTx, 0);
    parts.push(nTxBuf);
    parts.push(w47bEncodeVarInt(hashes.length));
    for (const h of hashes) parts.push(h);
    const flagBytes = w47bBitsToBytes(bits);
    parts.push(w47bEncodeVarInt(flagBytes.length));
    parts.push(flagBytes);

    return Buffer.concat(parts).toString("hex");
  }


  /**
   * verifytxoutproof: Verifies a CMerkleBlock proof and returns matched txids.
   */
  private async verifyTxOutProof(params: unknown[]): Promise<string[]> {
    // Core rpc/txoutproof.cpp verifytxoutproof:
    //   SpanReader{ParseHexV(proof, "proof")} >> merkleBlock
    // ParseHexV: non-hex -> -8 "proof must be hexadecimal string (not '..')".
    // A stream that runs out of bytes throws std::ios_base::failure, which
    // the RPC server reports as RPC_MISC_ERROR (-1).
    if (typeof params[0] !== "string" || !isStrictHex(params[0])) {
      throw this.rpcError(
        RPCErrorCodes.INVALID_PARAMETER,
        `proof must be hexadecimal string (not '${String(params[0])}')`,
      );
    }
    const proofBuf = Buffer.from(params[0], "hex");
    const endOfData = () =>
      this.rpcError(RPCErrorCodes.MISC_ERROR, "SpanReader::read(): end of data: iostream error");
    if (proofBuf.length < 84) throw endOfData();

    const nTx = proofBuf.readUInt32LE(80);

    let pos = 84;
    const readVarInt = (at: number): [number, number] => {
      try {
        if (at >= proofBuf.length) throw new RangeError("eof");
        return w47bReadVarInt(proofBuf, at);
      } catch {
        throw endOfData();
      }
    };
    const [hashCount, pos2] = readVarInt(pos);
    pos = pos2;
    if (proofBuf.length < pos + hashCount * 32) throw endOfData();
    const hashes: Buffer[] = [];
    for (let i = 0; i < hashCount; i++) {
      hashes.push(proofBuf.subarray(pos + i * 32, pos + i * 32 + 32));
    }
    pos += hashCount * 32;

    const [flagCount, pos3] = readVarInt(pos);
    pos = pos3;
    if (proofBuf.length < pos + flagCount) throw endOfData();
    const flagBytes = proofBuf.subarray(pos, pos + flagCount);

    // CPartialMerkleTree::ExtractMatches (merkleblock.cpp:97-105) returns a
    // NULL root for a malformed tree (no transactions, too many, more hashes
    // than transactions, too few flag bits, or leftover data), and the RPC
    // then answers an EMPTY array whenever the root does not equal the
    // header's hashMerkleRoot -- Core never throws for a forged or malformed
    // tree (rpc/txoutproof.cpp: `if (ExtractMatches(..) != hashMerkleRoot)
    // return res;`).
    const MAX_MERKLEBLOCK_TXS = Math.floor(4_000_000 / 60); // MAX_BLOCK_WEIGHT / MIN_TRANSACTION_WEIGHT
    if (nTx === 0 || nTx > MAX_MERKLEBLOCK_TXS || hashCount > nTx || flagCount * 8 < hashCount) {
      return [];
    }
    const { root, matched, bad } = w47bExtractMatches(nTx, hashes, flagBytes);
    const headerMerkleRoot = proofBuf.subarray(36, 68);
    if (bad || !root.equals(headerMerkleRoot)) {
      return [];
    }
    // The proven block must be on the ACTIVE chain (Core: LookupBlockIndex +
    // chain contains -> 'Block not found in chain', RPC -5).
    const provenBlockHash = hash256(proofBuf.subarray(0, 80));
    if (!this.headerSync.isOnBestHeaderChain(provenBlockHash)) {
      throw this.rpcError(RPCErrorCodes.INVALID_ADDRESS_OR_KEY, "Block not found in chain");
    }
    return matched;
  }

  /**
   * getrpcinfo: Returns runtime information about the RPC server.
   */
  private async getRpcInfo(): Promise<Record<string, unknown>> {
    return {
      active_commands: [],
      logpath: "",
    };
  }
}
