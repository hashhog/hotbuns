/**
 * Block download and validation during Initial Block Download (IBD).
 *
 * Implements parallel block fetching from multiple peers using a sliding window,
 * in-order block processing for UTXO validation, and stall detection with
 * adaptive timeouts.
 */

import type { ChainDB, BlockIndexRecord, BatchOperation } from "../storage/database.js";
import { DBPrefix } from "../storage/database.js";
import type { ConsensusParams } from "../consensus/params.js";
import type { Peer } from "../p2p/peer.js";
import { canServeWitnessBlocks } from "../p2p/peer.js";
import type { PeerManager } from "../p2p/manager.js";
import type { NetworkMessage, InvVector } from "../p2p/messages.js";
import { InvType } from "../p2p/messages.js";
import { BanScores } from "../p2p/manager.js";
import { HeaderSync, MissingAncestorHeaderError, type HeaderChainEntry } from "./headers.js";
import type { ChainStateManager, ChainManagementResult } from "../chain/state.js";
import type { Mempool } from "../mempool/mempool.js";
import {
  Block,
  deserializeBlock,
  getBlockHash,
  serializeBlock,
  serializeBlockHeader,
  validateBlock,
  blockMutation,
} from "../validation/block.js";
import { isCoinbase, getTxId as getTxIdOf, markTxImmutable } from "../validation/tx.js";
import type { Transaction } from "../validation/tx.js";
import { BufferReader, BufferWriter } from "../wire/serialization.js";
import { UTXOManager } from "../chain/utxo.js";
import {
  FATAL_ERROR_TOKEN,
  abortNode,
  fatalRefusal,
  isFatal,
} from "../chain/fatal.js";
import {
  shouldSkipScripts,
  type AssumeValidContext,
} from "../consensus/assumevalid.js";
import { coreConnectBlockChecks } from "../consensus/connect_block.js";
import {
  clampScriptThreads,
  scriptCheckPoolSize,
} from "../validation/script_check_queue.js";
import {
  RssFlushGate,
  formatMemoryBreakdown,
  snapshotMemory,
} from "../chain/memory_snapshot.js";
import {
  CompactBlockManager,
  COMPACT_BLOCK_VERSION_2,
  MAX_HIGH_BANDWIDTH_PEERS,
  MAX_CMPCTBLOCK_DEPTH,
  MAX_BLOCKTXN_DEPTH,
  createCompactBlockFromBlock,
  createBlockTxnResponse,
} from "../p2p/compact_blocks.js";
import type {
  BlockTxnPayload,
  CmpctBlockPayload,
  GetBlockTxnPayload,
} from "../p2p/messages.js";
import { randomBytes } from "node:crypto";

/**
 * Classify a connect-block error string into one of three buckets so the
 * bounded-retry banner can name the right failure class.
 *
 * Pre-2026-05 the FATAL banner unconditionally claimed "Permanent UTXO
 * corruption" regardless of why connectBlock failed. That was correct for
 * genuine half-flushed-UTXO wedges (e.g. the Apr 28 lunarblock EMFILE event)
 * but actively misleading for consensus-rule mismatches: the May tapscript
 * MAX_OPS_PER_SCRIPT failure at height 944,279 fired the same chainstate-
 * corruption banner and burned operator time chasing a chainstate ghost when
 * the real fix was a script.ts rule.
 *
 *   "consensus"  — script / tx-validation rule mismatch with Bitcoin Core.
 *                  Operator action: file a bug, do NOT wipe the datadir.
 *   "chainstate" — block body / undo data missing on disk; the chain tip
 *                  advanced past data that never persisted. Operator action:
 *                  wipe and re-sync (or restore from a snapshot).
 *   "unknown"    — couldn't classify; emit a neutral banner with the raw
 *                  error string and let the operator triage.
 *
 * "Missing UTXO" classification: per the lunarblock 944,186 evidence and
 * d9d9af4 commit, this is classified as a *consensus-failure* secondary
 * effect. A script-rule failure mid-block can leave the in-memory cache
 * half-applied; the next attempt then reports "Missing UTXO" as a downstream
 * symptom of the original consensus failure. If we ever observe a Missing-
 * UTXO without a preceding script-rule failure in the same block, the
 * classification needs revisiting.
 */
export function classifyCallbackError(
  err: unknown
): "consensus" | "chainstate" | "unknown" {
  if (err === null || err === undefined) return "unknown";
  const raw = err instanceof Error ? err.message : String(err);
  if (raw.length === 0) return "unknown";
  const s = raw.toLowerCase();

  // Gate 6: a system fault is never a verdict, whatever else the string
  // carries. Checked BEFORE the consensus list so a fault message that
  // happens to embed a consensus-looking word ("script verification failed:
  // RangeError ...", "missing utxo" after a torn cache) can never be
  // classified "consensus". (It may still be "chainstate" below.)
  const systemFault = isSystemFaultMessage(s);

  // Consensus / script / tx-validation rule failures. Deterministic
  // mismatches with Core's rules → bug in script.ts / tx.ts / block.ts,
  // NOT a corrupt chainstate.
  const consensusPatterns = [
    "tapscript execution failed",
    "tapscript",
    "script number too long",
    "script_size",
    "max_ops",
    "invalid signature",
    "script verification failed",
    "p2wpkh script verification failed",
    "p2wsh script verification failed",
    "taproot key-path signature verification failed",
    "taproot verify returned false",
    "parallel signature verification failed",
    "merkle root mismatch",
    "witness commitment mismatch",
    "duplicate input",
    "coinbase scriptsig",
    "exceeds max_money",
    "negative value",
    "transaction has no inputs",
    "transaction has no outputs",
    "missing utxo", // secondary effect of script failure (see comment above)
    "bip34 requires height",
    "bad-txns",
    "bad-blk",
    "bad-cb-amount",
    // validateBlock's CheckBlock / ContextualCheckBlock(Header) rejects
    // (Core BLOCK_CONSENSUS): bad-cb-height / -missing / -multiple / -length,
    // the nVersion floors, and the block weight limit.
    "bad-cb-",
    "bad-version(",
    "block weight exceeds maximum",
    "pays too much",
    "non-final",
    "bad sigops",
    "sigops cost",
    "coinbase value",
    "immature coinbase",
    "sequence locks not satisfied",
    "does not match expected header",
  ];
  if (!systemFault) {
    for (const pat of consensusPatterns) {
      if (s.includes(pat)) return "consensus";
    }
  }

  // Genuine chainstate / on-disk corruption. The persisted chain tip has
  // advanced past blocks whose body or undo data is missing. Operator
  // should wipe + re-sync.
  const chainstatePatterns = [
    "block_in_storage=no",
    "header_in_mem=true",
    "undo data missing",
    "missing undo",
    "failed to find block in chainstate",
    "chain_tip pointing at",
    "block body is missing",
    "lost in hard crash",
    "level_database_not_open",
    "leveldb: not found",
  ];
  for (const pat of chainstatePatterns) {
    if (s.includes(pat)) return "chainstate";
  }

  return "unknown";
}

/**
 * Gate 6: markers of a fault of THIS node (the latch, an explicit
 * SystemFaultError, OOM, an I/O / LevelDB error, a dead or timed-out script
 * worker). Lower-cased input. Any match makes a connect failure a
 * non-verdict: no BLOCK_FAILED mark, no punishment.
 */
const SYSTEM_FAULT_MARKERS = [
  FATAL_ERROR_TOKEN,
  "systemfaulterror",
  "system fault",
  "out of memory",
  "maximum call stack",
  "no space left",
  "enospc",
  "i/o error",
  "io error:",
  "level_",
  "leveldb",
  "worker result timeout",
  "worker pool failed",
  "script-check pool shutdown",
];

export function isSystemFaultMessage(lower: string): boolean {
  for (const m of SYSTEM_FAULT_MARKERS) {
    if (lower.includes(m)) return true;
  }
  return false;
}

/** A reorg intermediate that failed a consensus rule (see BlockSync). */
type ReorgInvalidIntermediate = { hash: Buffer; height: number; error: string };

/**
 * True when a connect failure is a BLOCK_MUTATED-class rejection: the bytes we
 * received do not commit to the header (bad merkle root, duplicate-tx merkle
 * malleation, witness commitment / nonce malleation, unexpected witness).
 *
 * Bitcoin Core (validation.cpp CheckBlock / CheckWitnessMalleation ->
 * BLOCK_MUTATED; InvalidBlockFound skips BLOCK_FAILED_VALID for it): the peer
 * is punished, but the BLOCK is NOT marked invalid — the same header may be
 * served correctly by an honest peer. Marking it would permanently refuse a
 * valid block because one peer garbled it.
 */
export function isBlockMutationError(err: string): boolean {
  const s = err.toLowerCase();
  return (
    s.includes("merkle root mismatch") ||
    s.includes("bad-txnmrklroot") ||
    s.includes("bad-txns-duplicate") ||
    s.includes("bad-witness-merkle-match") ||
    s.includes("bad-witness-nonce-size") ||
    s.includes("witness commitment mismatch") ||
    s.includes("unexpected-witness")
  );
}

/**
 * True when a connect failure is a consensus VERDICT on the block (Core
 * state.IsInvalid() with a result other than BLOCK_MUTATED) — the block may be
 * marked failed (InvalidBlockFound) and never fetched again. False for
 * mutation, for "cannot decide yet" refusals (missing ancestor header /
 * partial MTP window), for the view-out-of-sync coordination gate, and for
 * local I/O or chainstate errors: those are retried, never marked.
 */
export function isInvalidBlockVerdict(err: string): boolean {
  if (classifyCallbackError(err) !== "consensus") return false;
  if (isBlockMutationError(err)) return false;
  const s = err.toLowerCase();
  if (s.includes("missing-ancestor-header")) return false;
  if (s.includes("view-out-of-sync")) return false;
  // Scheduling mismatch (body is not the block on the header chain at that
  // height), not a rule the block broke.
  if (s.includes("does not match expected header")) return false;
  return true;
}

/**
 * Map a connectBlock error string to a canonical BIP-22 result token.
 * Returns the most specific BIP-22 string possible, or "rejected" as fallback.
 * Reference: Bitcoin Core BIP22ValidationResult() in src/rpc/mining.cpp.
 */
function bip22FromConnectError(err: string): string {
  const s = err.toLowerCase();
  // IsFinalTx (nLockTime) and BIP-68 SequenceLocks failures both map to
  // "bad-txns-nonfinal" per Core validation.cpp:2558 + :4147.
  if (s.includes("non-final") || s.includes("nonfinal") || s.includes("bad-txns-nonfinal") ||
      s.includes("sequence locks not satisfied") || s.includes("sequence lock"))
    return "bad-txns-nonfinal";
  if (s.includes("missing") && s.includes("utxo")) return "bad-txns-inputs-missingorspent";
  if (s.includes("missing utxo") || s.includes("inputs-missingorspent"))
    return "bad-txns-inputs-missingorspent";
  if (s.includes("coinbase") && s.includes("immature")) return "bad-txns-premature-spend-of-coinbase";
  // Non-coinbase tx where sum(inputs) < sum(outputs).
  // Core consensus/tx_verify.cpp::CheckTxInputs "bad-txns-in-belowout".
  // connect_block.ts emits "...outputs exceed inputs...(bad-txns-in-belowout)".
  if (s.includes("bad-txns-in-belowout") || s.includes("outputs exceed inputs")) return "bad-txns-in-belowout";
  // W93: emit canonical token directly when the error string is already
  // prefixed "bad-cb-amount:" (coreConnectBlockChecks now emits this).
  if (s.includes("bad-cb-amount") ||
      ((s.includes("coinbase value") || s.includes("coinbase output")) && s.includes("exceeds")) ||
      (s.includes("coinbase") && s.includes("pays too much"))) return "bad-cb-amount";
  // W93: accumulated fee out-of-range is its own canonical token.
  if (s.includes("accumulated-fee-outofrange")) return "bad-txns-accumulated-fee-outofrange";
  if (s.includes("bad-blk-sigops") || s.includes("sigops")) return "bad-blk-sigops";
  // BIP-30 duplicate-txid overwrite: connect_block emits
  // "bad-txns-BIP30: tried to overwrite transaction ...". Core
  // (validation.cpp:2471) rejects with "bad-txns-BIP30"; surface the exact
  // token instead of collapsing to the generic "rejected" fallback. Placed
  // before the merkle/script catch-alls so the specific token wins.
  if (s.includes("bad-txns-bip30") || s.includes("overwrite transaction")) return "bad-txns-BIP30";
  if (s.includes("merkle")) return "bad-txnmrklroot";
  if (s.includes("witness commitment")) return "bad-witness-merkle-match";
  if (s.includes("coinbase scriptsig") || s.includes("bad-cb-length")) return "bad-cb-length";
  if (s.includes("bip34") || s.includes("bad-cb-height")) return "bad-cb-height";
  if (s.includes("high-hash") || s.includes("proof of work")) return "high-hash";
  // Connect-block script verification failures.
  // Bitcoin Core validation.cpp:2122 uses "block-script-verify-flag-failed (%s)".
  if (s.includes("script") || s.includes("checksig") || s.includes("tapscript") ||
      s.includes("witness program") || s.includes("script verify") || s.includes("block-script-verify")) {
    return "block-script-verify-flag-failed";
  }
  return "rejected";
}

/** Maximum blocks in-flight at once (across all peers). */
const DEFAULT_WINDOW_SIZE = 512;

/** Flush UTXO cache to disk every N blocks during IBD. */
const FLUSH_INTERVAL = 2000;

/** Maximum blocks in-flight per peer.
 *
 *  Lowered from 16 → 4 on 2026-05-27 to fix the IBD pace cap observed at
 *  ~0.4 blk/min (mainnet h=76133 stuck 5 min, h=76134 stuck 1 min, etc.).
 *
 *  Root cause: Bitcoin Core serves blocks SERIALLY (one block per
 *  ProcessGetData call).  With 16 blocks queued at a peer, each block waits
 *  ~5-30 s behind the head of the queue.  For the *critical* block (the one
 *  at nextHeightToProcess), this serial delay STALLS the entire pipeline —
 *  no other block can be processed until the critical one arrives, and the
 *  DUP-REQ fallback only fires every ~30 s.
 *
 *  Worse, while a peer is busy serving its 16-block queue, its
 *  `lastResponse` stays old (> 120 s often), so the DUP-REQ peer-eligibility
 *  filter (`lastResponse > 0 && (now - lastResponse) < 120000`) excludes it
 *  as a duplicate target.  Most peers being saturated → DUP-REQ logs
 *  "sent to 0 extra peers" silently → only one peer is actually racing.
 *
 *  Setting the cap to 4 keeps peers cycling responses every ~1-5 s, which:
 *    1. Keeps `lastResponse` recent across the fleet so DUP-REQ has more
 *       eligible duplicate targets.
 *    2. Bounds the head-of-line blocking on the critical block to at most
 *       ~4 sequential serves (≈ 4-20 s) instead of 16 (≈ 16-80 s).
 *    3. Bitcoin Core itself uses MAX_BLOCKS_IN_TRANSIT_PER_PEER = 16, but
 *       Core also uses parallel script verification + a much shorter
 *       per-block serve loop.  Hotbuns' Bun-JS script verify is slower
 *       than Core's libsecp256k1 batch, so the queue clears slower per peer.
 */
const MAX_IN_FLIGHT_PER_PEER = 4;

/** Base timeout for stall detection (milliseconds).
 *  Must be long enough for large blocks (~1 MB pre-SegWit, 1-4 MB post-SegWit)
 *  being downloaded from slow peers during IBD.  30s was too aggressive and
 *  caused rapid steal/re-request cycles that prevented 1 MB blocks from ever
 *  completing transfer. */
const BASE_STALL_TIMEOUT = 120000;

/** Stall timeout for live tip blocks (milliseconds).
 *  At/near the chain tip we are fetching 1-2 newly mined blocks rather than
 *  draining a deep IBD queue; waiting the 120s-300s IBD timeout on a single
 *  stalling peer causes >120s tip-follow stalls (DONE Cell 1b(a)). */
const TIP_BLOCK_STALL_TIMEOUT = 15_000;

/** Delay (milliseconds) before hedging an undelivered post-IBD tip block to a
 *  second announcing peer so a single slow peer cannot push tip-follow median
 *  latency above 10 s (DONE Cell 1b(a)). */
const TIP_BLOCK_HEDGE_DELAY_MS = 1_500;

/** Maximum extra peers hedged per post-IBD tip block before stall timeout. */
const MAX_TIP_BLOCK_HEDGES = 2;

/** Maximum tip distance (bestHeader.height - activeHeight) for low-bandwidth
 *  single-block MSG_CMPCT_BLOCK getdata requests (Core FindNextBlocksToDownload). */
const MAX_LOW_BW_CMPCT_TIP_DISTANCE = 2;

/** Timeout (milliseconds) waiting for a BIP-152 blocktxn reply before falling
 *  back to an explicit MSG_WITNESS_BLOCK getdata on the same pending request. */
const BLOCKTXN_FALLBACK_TIMEOUT_MS = 5_000;

/** Bounded FIFO cap for hashes whose compact-block fetch/reconstruction failed
 *  so retries fall back cleanly to MSG_WITNESS_BLOCK without unbounded growth. */
const MAX_COMPACT_FAILED_BLOCKS = 256;

/** Maximum post-IBD tip blocks buffered in the in-memory UTXO cache before a
 *  periodic atomic UTXO + CHAIN_STATE flush (~1 hour on mainnet). */
const POST_IBD_FLUSH_BLOCKS = 6;

/** Maximum wall time (ms) between periodic post-IBD UTXO + CHAIN_STATE flushes
 *  (Core DATABASE_WRITE_INTERVAL = 1 hour). */
const POST_IBD_FLUSH_INTERVAL_MS = 60 * 60 * 1000;

/** Distance from bestHeader within which blocks use TIP_BLOCK_STALL_TIMEOUT. */
const TIP_STALL_WINDOW = 8;

/** Short cooldown (milliseconds) applied after a peer replies NOTFOUND for a
 *  pending block so requestBlocks() immediately reassigns to another peer. */
const NOTFOUND_COOLDOWN_MS = 15_000;

/** Maximum timeout after repeated stalls (milliseconds). */
const MAX_STALL_TIMEOUT = 300000;

/** Interval for progress logging (milliseconds). */
const LOG_INTERVAL = 10000;

/** Minimum interval (milliseconds) between forced getheaders re-polls once the
 *  block frontier has drained every known header. See the "header-sync idle
 *  catch-all" in handleStalled(). Keeps a truly-at-tip node from spamming
 *  getheaders while still recovering a wedged header sync within a few
 *  seconds. */
const HEADER_DRAIN_POLL_MS = 5000;

/** Maximum items per getdata message.
 *  Mirrors Bitcoin Core net_processing.cpp:128 MAX_GETDATA_SZ = 1000.
 *  Using the INV cap (50000) here caused 50× bandwidth amplification on
 *  inv→getdata fan-out. */
const MAX_GETDATA_ITEMS = 1000;

/** How long a tx-request in-flight marker is honored before we allow a
 *  re-request from another announcing peer. Roughly Core's GETDATA_TX_INTERVAL
 *  (60s) — long enough that a serving peer has time to deliver, short enough
 *  that a dropped/never-served tx can be re-fetched from someone else. */
const TX_REQUEST_EXPIRY_MS = 60_000;

/** FIFO bound on {@link BlockSync.recentlyRejectedTxs}.
 *  Core sizes m_lazy_recent_rejects at 120_000 entries
 *  (txdownloadman_impl.h:68); ours is an exact Set rather than a rolling
 *  bloom filter, so we keep a tighter bound to cap memory. */
const MAX_RECENT_REJECTED_TXS = 10_000;

/** FIFO bound on {@link BlockSync.recentlyConfirmedTxs}. Core's
 *  RecentConfirmedTransactionsFilter is a 48_000-entry rolling bloom
 *  (txdownloadman_impl.h:125); we hold both txid and wtxid hex per tx, so
 *  48_000 keys is roughly 24_000 transactions — about two mainnet blocks. */
const MAX_RECENT_CONFIRMED_TXS = 48_000;

/** Minimum interval between unconditional expiry sweeps of
 *  {@link BlockSync.requestedTxInFlight}. The sweep is driven from the
 *  existing 1s stall tick, not a new timer. */
const TX_INFLIGHT_SWEEP_INTERVAL_MS = 5_000;

/** Hard ceiling on {@link BlockSync.requestedTxInFlight}. The time-based
 *  sweep is the primary bound; this is the backstop for the case where the
 *  event loop is starved and the 1s tick does not run — an inv storm must
 *  never be able to grow the map without limit. Sized well above the
 *  steady-state working set (Core caps announcements per peer at
 *  MAX_PEER_TX_ANNOUNCEMENTS = 5000). */
const MAX_TX_INFLIGHT = 50_000;

/** Maximum downloaded blocks buffered in memory before throttling requests.
 *  At mainnet heights (500K+), blocks average 2-4MB serialized but expand to
 *  10-20MB as JS objects (transactions, witnesses, Buffers).  32 blocks keeps
 *  ~320-640MB in the heap — manageable under a 4GB RSS cap.  Early small blocks
 *  are processed fast enough that a larger buffer isn't needed. */
const MAX_DOWNLOADED_BUFFER = 32;

/**
 * Mirror of Bitcoin Core's MIN_BLOCKS_TO_KEEP (validation.cpp).
 * Unrequested blocks further than this many heights ahead of the active
 * tip are silently ignored — they cannot contribute to chain selection
 * in the near future and could be used for memory exhaustion by a peer.
 * Core: `if (fTooFarAhead) return true;` (validation.cpp:4325).
 */
const MIN_BLOCKS_TO_KEEP = 288;

/**
 * Maximum depth (number of blocks below the active validated tip) the
 * fork-aware block-download descent will walk to find the fork point and
 * lower the download floor.  The descent bound is now supplied per-call by
 * `reorgDepthCap()` (UNBOUNDED on an archive node — Core-parity, follows the
 * most-work chain to the fork point at any depth — and MIN_BLOCKS_TO_KEEP on a
 * pruned node, matching `handleReorgUtxoAndCollect`).  This module constant is
 * retained only as the pruned-node value surfaced in the diagnostic log below.
 * (Bitcoin Core has no fixed reorg-depth cap; 288 = MIN_BLOCKS_TO_KEEP, the
 * pruned-node undo-retention floor.)
 */
const MAX_FORK_DOWNLOAD_DEPTH = 288;

/** How often (in connected blocks) to ask the prune manager whether files
 *  should be pruned.  Bitcoin Core checks during chainstate flushes; hotbuns
 *  flushes every FLUSH_INTERVAL (2000) blocks during IBD, but we run the
 *  prune scan a bit more often near the tip so disk usage doesn't drift far
 *  past target.  100 is small enough to bound overshoot and large enough that
 *  the O(file_count) iteration is rare. */
const PRUNE_CHECK_INTERVAL = 100;

/**
 * Tracks a pending block request.
 */
export interface PendingBlockRequest {
  height: number;
  peer: string;
  requestedAt: number;
  timeout: number; // Current timeout for this request
  /** Timestamp of last duplicate request sent for this block. */
  lastDupAt?: number;
  /** Peers that already received a post-IBD hedge request for this tip block. */
  hedgedPeers?: Set<string>;
  /** Timestamp of the most recent post-IBD hedge request. */
  lastHedgeAt?: number;
  /** True when this pending request used BIP-152 MSG_CMPCT_BLOCK / cmpctblock. */
  compactRequested?: boolean;
  /** Timestamp when getblocktxn was sent for this pending compact block. */
  blockTxnRequestedAt?: number;
}

/**
 * State for block download progress.
 */
export interface BlockDownloadState {
  /** Blocks that have been requested but not yet received. */
  pendingBlocks: Map<string, PendingBlockRequest>;
  /** Blocks that have been downloaded but not yet processed. */
  downloadedBlocks: Map<string, Block>;
  /** Next height to process (connect to chain). */
  nextHeightToProcess: number;
  /** Next height to request from peers. */
  nextHeightToRequest: number;
}

/**
 * Per-peer tracking for in-flight requests.
 */
interface PeerInFlight {
  count: number;
  lastResponse: number;
  stallTimeout: number; // Adaptive timeout
  blocksDelivered: number; // Tracks actual block deliveries for peer quality
  cooldownUntil: number; // Don't assign blocks until this timestamp
  notFoundUntil?: number; // Don't re-assign even in Pass 3 right after NOTFOUND
}

/**
 * Block synchronization manager for IBD.
 *
 * Downloads full blocks after headers are synced, validates them,
 * updates the UTXO set, and persists to the database.
 */
/**
 * Unserved getdata entries kept per peer. Core has no explicit cap because it
 * stops reading a peer whose getdata queue is not empty; here messages keep
 * arriving while a queue drains, so the queue is bounded at one maximal
 * getdata (Core MAX_INV_SZ) and the excess is dropped.
 */
export const GETDATA_QUEUE_MAX = 50_000;

/**
 * Stop serving a peer's getdata while more than this many bytes are unsent to
 * it (Core DEFAULT_MAXSENDBUFFER, net.h: 1000 KB; fPauseSend).
 */
export const GETDATA_MAX_SEND_BUFFER = 1000 * 1000;

/**
 * Total getblocktxn indexes a peer may have parked on its getdata queue. Core
 * never parks a getblocktxn: it leaves the message in the peer's receive
 * buffer while getdata is pending or fPauseSend is set, and stops reading at
 * -maxreceivebuffer. Here the decoded request is already in memory, and the
 * entry cap above counts entries, not their size, so a peer that stops
 * reading could otherwise park 50,000 requests of tens of thousands of
 * indexes each. Four times the largest valid request (indexes are uint16
 * differentials, so at most 65,536 per block) leaves room for any honest
 * peer; past it, new getblocktxn are dropped until the queue drains.
 */
export const GETBLOCKTXN_QUEUED_INDEXES_MAX = 4 * 65_536;

/** How often a send-paused getdata queue re-checks the peer's send buffer. */
const GETDATA_PAUSE_POLL_MS = 50;

/**
 * A getblocktxn waiting on the same per-peer queue as getdata. Core handles
 * GETBLOCKTXN in the per-peer ProcessMessage loop, which takes one message
 * per pass, none while fPauseSend is set, and only once the getdata queue
 * is empty, so a peer's getblocktxn replies are serial and in order with
 * its getdata.
 */
interface GetBlockTxnItem {
  getBlockTxn: GetBlockTxnPayload;
}

/** A peer's unserved getdata / getblocktxn entries; items[head..] are still pending. */
interface GetDataQueue {
  items: (InvVector | GetBlockTxnItem)[];
  head: number;
  /** Sum of indexes over the getblocktxn items still pending. */
  getBlockTxnIndexes: number;
}

function isGetBlockTxnItem(item: InvVector | GetBlockTxnItem): item is GetBlockTxnItem {
  return (item as GetBlockTxnItem).getBlockTxn !== undefined;
}

export class BlockSync {
  private db: ChainDB;
  private params: ConsensusParams;
  private headerSync: HeaderSync;
  private peerManager: PeerManager | null;
  private state: BlockDownloadState;
  private windowSize: number;

  /** Per-peer in-flight tracking. */
  private peerInFlight: Map<string, PeerInFlight>;
  /**
   * Per-peer getdata requests not served yet (Core Peer::m_getdata_requests),
   * and the serve loop draining each one. See {@link handleGetData}.
   */
  private getDataQueues = new Map<Peer, GetDataQueue>();
  private getDataServing = new Map<Peer, Promise<void>>();

  /** UTXO manager with proper layered cache. */
  private utxoManager: UTXOManager;

  /** Timer for stall detection. */
  private stallCheckInterval: ReturnType<typeof setInterval> | null;

  /** Timer for progress logging. */
  private logInterval: ReturnType<typeof setInterval> | null;

  /** One-shot timer for post-IBD tip-block hedging (~1.5s). */
  private tipHedgeTimer: ReturnType<typeof setTimeout> | null = null;

  /** BIP-152 compact block negotiation & reconstruction manager. */
  private compactBlockManager: CompactBlockManager = new CompactBlockManager();

  /** Hashes currently being reconstructed from an incoming cmpctblock so
   *  onHeadersProcessed doesn't fire a redundant full-block getdata before
   *  reconstruction completes. */
  private reconstructingCompactBlocks: Set<string> = new Set();

  /** Bounded set of block hashes for which compact-block fetch/reconstruction
   *  failed or timed out; subsequent requests fall back to MSG_WITNESS_BLOCK. */
  private compactFailedBlocks: Set<string> = new Set();

  /** Timestamp of the last durable UTXO + CHAIN_STATE flush. */
  private lastFlushTime: number = Date.now();

  /** Last time we force-polled peers for more headers after draining the
   *  known-header frontier. See the "header-sync idle catch-all" in
   *  handleStalled(). Rate-limits the forced getheaders. */
  private lastHeaderDrainPoll: number = 0;

  /** Timestamp when sync started. */
  private startTime: number;

  /** Blocks processed since start. */
  private blocksProcessed: number;

  /** Whether IBD is complete. */
  private ibdComplete: boolean;
  // One-way latch: set true the FIRST time initial IBD completes, NEVER flipped
  // back. ibdComplete is transiently set false again when a heavier competing
  // fork is discovered (so requestBlocks re-enters the download path), which
  // would wrongly gate the reorg-drop fork-body storage; this latch records
  // "the node has synced at least once" so maybeStoreForkBody fires for a
  // competing fork at an established tip but NOT during genuine initial IBD.
  private hasCompletedInitialSync: boolean = false;

  /** Running flag. */
  private running: boolean;

  /** Lock to prevent concurrent block processing. */
  private processing: boolean;

  /**
   * Latched by {@link stop}. Unlike `running` (which is also false before
   * `start()` and after `haltSync`, where submitblock may still connect
   * buffered bodies), this means "shutdown has been requested": the connect
   * loop must not START another block (Core's ActivateBestChain checks
   * ShutdownRequested between blocks, never mid-block).
   */
  private stopRequested: boolean = false;

  /**
   * Count of in-flight gettxoutsetinfo / whole-set scans. While > 0 the
   * connect loop yields (Core holds cs_main in GetUTXOStats). Nested so a
   * scan that starts during another still resumes only on the last resume.
   */
  private utxoScanPause = 0;

  /** Last height at which UTXO cache was flushed to disk. */
  private lastFlushedHeight: number;
  /** RSS flush trigger with re-arm; see RssFlushGate. */
  private readonly rssFlushGate = new RssFlushGate();

  /** Consecutive failures at the same height — used to detect permanent UTXO
   *  corruption that cannot be fixed by cache-clearing alone. */
  private consecutiveFailures: number;
  private lastFailedHeight: number;

  /** Most recent connectBlock failure message — captured by every warn/error
   *  site that returns false. Read by the bounded-retry banner so it can
   *  classify the failure as consensus vs chainstate vs unknown. */
  private lastConnectError: string;

  /** Reorg-atomicity signal (Core ActivateBestChainStep parity). When a
   *  reorg-tip connect FAILS after the competing chain was partially connected
   *  in-memory (old chain disconnected, B1/B2 reconnected), `connectBlock`
   *  atomically restores the ORIGINAL active-chain tip via
   *  `utxoManager.clearCache(oldTip)` and records that original tip hash here.
   *  The caller's generic failure-cleanup (`processOrderedBlocks`) reads this to
   *  SKIP its own `clearCache(getHeaderByHeight(lastFlushed))` — which, mid-reorg,
   *  would re-point the UTXO view at the COMPETING branch (the best-header chain's
   *  height entry is the losing fork B2, not the active-chain tip A2) and settle
   *  the node on the wrong branch. Set on a reorg-abort restore, consumed + reset
   *  by the caller. Null when the last connect performed no reorg-abort. */
  private reorgAbortRestoredTip: Buffer | null;
  /** Gate 6: the active tip a reorg-in-progress connect must restore if it
   *  THROWS (abortFailedReorg only runs on the return-false paths). */
  private connectReorgRestoreTip: Buffer | null = null;
  /** Gate 6: height of the last connect that threw a system fault. A second
   *  fault at the same height (after the view was rewound) latches AbortNode. */
  private systemFaultHeight = -1;

  /** Set when connectBlock rolled back a non-reorg failed block's UTXO
   *  mutations cleanly via utxoManager.rollbackBlockTx(), leaving earlier
   *  valid unflushed blocks intact in the UTXO cache. */
  private rolledBackFailedBlockTx: boolean = false;

  /** Reorg-deferral signal (Core AcceptBlock/ActivateBestChain parity). A
   *  heavier competing fork tip (e.g. B105) can reach `connectBlock` BEFORE its
   *  bridging bodies (fork+1 .. old active tip = B102..B104) have been persisted
   *  to disk as side branches — they are still in flight / being stored on the
   *  P2P path. The reorg dispatch cannot rebuild the UTXO view from the fork
   *  point without those bodies. This is a TRANSIENT ordering condition, NOT a
   *  validation failure: Core's AcceptBlock stores the block and ActivateBestChain
   *  simply waits until every block on the most-work path has BLOCK_HAVE_DATA
   *  before connecting it — it never rejects the block or punishes the peer.
   *  When `handleReorgUtxoAndCollect` detects a missing bridging body it sets this
   *  flag and returns WITHOUT mutating the view; `connectBlock` then aborts the
   *  connect cleanly (no view mutation, no consensus error) and the caller
   *  (`processOrderedBlocksInner`) keeps the fork-tip block buffered, re-requests
   *  the missing bodies, and NEVER bans the peer. Consumed + reset by the caller. */
  private reorgDeferredMissingBodies: boolean = false;

  /** Core InvalidBlockFound parity for a reorg INTERMEDIATE (validation.cpp
   *  ActivateBestChainStep -> ConnectTip failure on a block below the new tip).
   *  When `handleReorgUtxoAndCollect` connects a stored side-branch body (e.g.
   *  B1) and it fails a CONSENSUS rule, the verdict belongs to THAT block, not
   *  to the fork tip being connected (B2x). Set here, consumed by
   *  `processOrderedBlocksInner`, which marks the intermediate invalid (its
   *  descendants become FAILED_CHILD), punishes the peer that delivered the
   *  intermediate (Core BlockChecked via mapBlockSource) and returns to the
   *  most-work valid chain. Never set for a non-verdict (missing ancestor
   *  header, missing body, mutation, I/O). */
  private reorgInvalidIntermediate: ReorgInvalidIntermediate | null = null;

  /** Core mapBlockSource analogue for competing-fork bodies stored to disk by
   *  `maybeStoreForkBody`: hashHex -> peerKey of the deliverer. Those bodies are
   *  only validated later, as a reorg intermediate, after the download-buffer
   *  peer record is gone; this lets that late verdict still reach the peer.
   *  Bounded FIFO (FORK_BODY_SOURCE_MAX). */
  private forkBodySource: Map<string, string> = new Map();
  private static readonly FORK_BODY_SOURCE_MAX = 1024;

  /** Sticky record that the most recent processing pass DEFERRED a block
   *  (fork tip awaiting bridging bodies) rather than rejecting it.
   *
   *  `reorgDeferredMissingBodies` above is consumed and cleared inside
   *  `processOrderedBlocksInner`, so by the time `injectBlock` regains control
   *  it is already false — the deferral is invisible to the submitblock path.
   *  That is why a deferred block used to fall through to `return null`
   *  (= success) with no reason string: connectBlock deliberately records no
   *  error for a deferral (it is not a failure), and the flag that WOULD have
   *  explained it was gone.
   *
   *  This field survives that clear so `injectBlock` can answer "inconclusive"
   *  (BIP-22: not fully validated) instead of "rejected". Reset per submission
   *  alongside `lastConnectError`. */
  private lastConnectDeferred: boolean = false;

  /** Hash of the reorg intermediate that carried the most recent pass's
   *  consensus failure (`reorgInvalidIntermediate`, which
   *  `processOrderedBlocksInner` consumes before `injectBlock` regains
   *  control). Core's submitblock only listens for BlockChecked of the
   *  SUBMITTED block (rpc/mining.cpp submitblock_StateCatcher); when ConnectTip
   *  fails on an intermediate, BlockChecked fires for that block instead and
   *  submitblock answers "inconclusive". Reset per submission. */
  private lastConnectFailedIntermediate: Buffer | null = null;

  /** Reorg-to-ancestor HALT signal (crash-recovery / reorg-integrity class).
   *  Set by {@link haltSync} when the sync loop detects an IMPOSSIBLE reorg —
   *  the block it keeps being asked to (re)connect at `nextHeightToProcess` is
   *  already an ANCESTOR of the active validated tip (no reorg is possible / the
   *  target is already connected), so every retry re-trips the `view-out-of-sync`
   *  gate forever. Without this, the loop rewinds to `lastFlushedHeight+1` and
   *  spins at 100% CPU re-requesting + re-serving the same block indefinitely
   *  (observed 174k+ retries after a spurious header invalidation on the modern
   *  replay). When set, `requestBlocks`/`processOrderedBlocks` early-return so the
   *  node stops spinning and hard-fails loudly (RPC stays up for triage). Non-null
   *  value is the human-readable halt reason. */
  private syncHalted: string | null = null;

  /** GAP3 fix (reorg-drop part 2/2): hashHex of competing-fork ("side-branch")
   *  bodies BELOW the active frontier that we have already persisted to disk via
   *  `maybeStoreForkBody`. The request loop consults this set so an evicted-but-
   *  on-disk bridging body is not endlessly re-requested while we wait for the
   *  fork tip to arrive and drive the reorg. Cleared whenever the frontier rolls
   *  back (the bodies may need re-evaluation) and pruned as entries are connected
   *  on the active chain. Bounded by MAX_FORK_DOWNLOAD_DEPTH-worth of bridging
   *  bodies per fork. */
  private forkBodiesOnDisk: Set<string> = new Set();

  /**
   * Tracks which peer (peerKey = "host:port") delivered each downloaded block.
   * Keyed by the same hashHex used in state.downloadedBlocks.  Absent for
   * blocks injected via submitblock (no peer source).  Used by
   * processOrderedBlocksInner to call peer.misbehaving(100) on BLOCK_MUTATED
   * (connectBlock() returns false) — G16 fix.
   */
  private downloadedBlockPeers: Map<string, string>;

  /** Chain state manager — updated after each connected block so RPC
   *  methods like getblockcount reflect the latest chain tip. */
  private chainStateManager: ChainStateManager | null;

  /** Mempool — used to refill transactions disconnected by a chain reorg
   *  (Pattern B, mempool-refill-on-reorg / Bitcoin Core's
   *  MaybeUpdateMempoolForReorg).  Wired via setMempool() from cli.ts.
   *  Reference: camlcoin lib/sync.ml:2354-2363 (canonical shape:
   *  add_transaction per disconnected non-coinbase tx after disconnect
   *  loop completes).  Cross-impl audit:
   *  CORE-PARITY-AUDIT/_mempool-refill-on-reorg-fleet-result-2026-05-05.md. */
  private mempool: Mempool | null = null;

  /**
   * Transaction-request dedup map (classic inv→getdata relay, W-txrelay).
   * Keyed by the inv hash hex we requested (txid for MSG_TX, wtxid for
   * MSG_WTX) → wall-clock ms of the request. When multiple peers announce
   * the same tx we only `getdata` it once until the entry expires
   * (TX_REQUEST_EXPIRY_MS) — mirrors the effect of Bitcoin Core's
   * TxRequestTracker in-flight bookkeeping (net_processing.cpp
   * m_txdownloadman.AddTxAnnouncement), collapsed to a single-attempt
   * time-boxed dedup since hotbuns has no per-peer request scheduler.
   * Entries are opportunistically pruned in {@link isTxRequestInFlight}.
   */
  private requestedTxInFlight: Map<string, number> = new Map();

  /**
   * Small bounded set of inv-hash hex (txid/wtxid) we recently declined to
   * request because we already saw them rejected. hotbuns has no global
   * recent-rejects filter (Core's m_recent_rejects); this is a best-effort
   * local guard so a rejected-tx re-announce storm doesn't cause repeated
   * getdata churn. Populated via {@link markTxRejected}; bounded FIFO.
   */
  private recentlyRejectedTxs: Set<string> = new Set();

  /**
   * Bounded set of inv-hash hex (BOTH txid and wtxid) for transactions we saw
   * confirmed in a recently connected block. Mirrors Bitcoin Core's
   * RecentConfirmedTransactionsFilter (txdownloadman_impl.h:122-127): once a
   * tx is mined it leaves the mempool, so without this filter every peer that
   * re-announces it makes us issue a fresh getdata and re-run
   * acceptToMemoryPool only to reject it. Populated by
   * {@link markTxsConfirmed}, reset by {@link onBlockDisconnected} (Core
   * resets on reorg for exactly the same reason — see
   * TxDownloadManagerImpl::BlockDisconnected).
   */
  private recentlyConfirmedTxs: Set<string> = new Set();
  /** Insertion-order ring of {@link recentlyConfirmedTxs} for FIFO eviction
   *  (see {@link addRecentlyConfirmed}). */
  private recentlyConfirmedRing: string[] = [];
  private recentlyConfirmedHead = 0;

  /** Wall-clock ms of the last unconditional {@link sweepTxRequestsInFlight}. */
  private lastTxInFlightSweep: number = 0;

  /** Orphan pool — wired via {@link setOrphanPool} from cli.ts. Consulted by
   *  {@link alreadyHaveTx} so a tx already parked in the orphanage is neither
   *  re-requested nor re-validated. Core does the same inside AlreadyHaveTx
   *  (txdownloadman_impl.cpp:139, `m_orphanage->HaveTx`). */
  private orphanPool: import("../mempool/orphan_pool.js").OrphanPool | null = null;

  /** Prune manager — wired via setPruneManager() from cli.ts when the
   *  operator passes `--prune=N`.  After every successful connectBlock,
   *  we call `pruneManager.maybePrune(height)` which is a no-op outside
   *  automatic-prune mode (manual mode `--prune=1` only triggers via the
   *  `pruneblockchain` RPC).  Mirrors Bitcoin Core's
   *  `validation.cpp::ConnectTip` → `m_blockman.FindFilesToPrune` call. */
  private pruneManager: import("../storage/pruning.js").PruneManager | null = null;

  /** Throttle counter for auto-prune scans.  Auto-prune iterates over all
   *  block-file-info records to compute current usage, which is O(file_count)
   *  — cheap, but pointless to run on every single connected block during
   *  IBD.  We scan once per `PRUNE_CHECK_INTERVAL` blocks, matching Core's
   *  per-flush cadence (it checks during chainstate flushes, ~every 100
   *  blocks during IBD). */
  private blocksSincePruneCheck: number = 0;

  /** Optional BIP-157/158 compact-block-filter index. Wired via
   *  `setBlockFilterIndex()` from cli.ts when `--blockfilterindex=1`.
   *  When set, every successful new-tip block connect calls
   *  `filterIndex.indexBlock(...)` so the filter + filter-header chain
   *  stays in lockstep with the chain.  Mirrors Bitcoin Core's
   *  `BlockFilterIndex::CustomAppend` (src/index/blockfilterindex.cpp),
   *  which the BaseIndex worker invokes per `BlockConnected` notification.
   *
   *  Surface: REST `/rest/blockfilter/<filtertype>/<hash>` and
   *  `/rest/blockfilterheaders/<filtertype>/<count>/<hash>` (rest.ts).
   *  Reference: BIP-157, BIP-158. */
  private filterIndex: import("../storage/indexes.js").BlockFilterIndex | null = null;

  /**
   * Persistent, reorg-safe coinstatsindex (Bitcoin Core -coinstatsindex
   * parity). Present (non-null) only when the operator passed
   * `--coinstatsindex=1`; cli.ts constructs it and wires it via
   * `setCoinStatsIndex()`. Every successful `connectBlock` calls
   * `coinStatsIndex.indexBlock(block, height, spentOutputs)` so the per-height
   * UTXO MuHash3072 + counts snapshot is maintained on the PRIMARY block
   * connect path — the same path that maintains txindex / blockfilterindex,
   * NOT only the submitblock RPC path. The reorg disconnect side rewinds it in
   * `disconnectBlockUtxo`. Reference:
   * bitcoin-core/src/index/coinstatsindex.cpp::CustomAppend / CustomRewind.
   */
  private coinStatsIndex: import("../storage/indexes.js").PersistentCoinStatsIndex | null = null;

  /**
   * Optional txospenderindex (Bitcoin Core -txospenderindex parity). Present
   * (non-null) only when the operator passed `--txospenderindex=1`; cli.ts
   * constructs it and wires it via `setTxoSpenderIndex()`. Every successful
   * `connectBlock` calls `txoSpenderIndex.indexBlock(block, height)` so the
   * spent-outpoint -> spending-tx mapping is maintained on the PRIMARY connect
   * path (P2P/IBD + submitblock) — the same path that maintains txindex /
   * blockfilterindex / coinstatsindex. The LIVE reorg disconnect side rewinds it
   * in `disconnectBlockUtxo`. Reference:
   * bitcoin-core/src/index/txospenderindex.cpp::CustomAppend / CustomRemove.
   */
  private txoSpenderIndex: import("../storage/indexes.js").TxoSpenderIndex | null = null;

  /**
   * Number of parallel script-verification workers (Core -par).
   * 1 = sequential; 0/undefined = auto; clamped to MAX_SCRIPTCHECK_THREADS=15.
   * Controlled via --script-threads=N CLI flag.
   */
  private scriptThreads: number;

  constructor(
    db: ChainDB,
    params: ConsensusParams,
    headerSync: HeaderSync,
    peerManager?: PeerManager,
    chainStateManager?: ChainStateManager,
    scriptThreads?: number,
    maxCacheBytes?: number
  ) {
    this.db = db;
    this.params = params;
    this.headerSync = headerSync;
    this.peerManager = peerManager ?? null;
    this.chainStateManager = chainStateManager ?? null;
    this.scriptThreads = clampScriptThreads(scriptThreads, maxCacheBytes);
    this.windowSize = DEFAULT_WINDOW_SIZE;
    this.peerInFlight = new Map();
    this.utxoManager = new UTXOManager(db, maxCacheBytes);
    this.stallCheckInterval = null;
    this.logInterval = null;
    this.startTime = 0;
    this.blocksProcessed = 0;
    this.ibdComplete = false;
    this.running = false;
    this.processing = false;
    this.lastFlushedHeight = 0;
    this.consecutiveFailures = 0;
    this.lastFailedHeight = -1;
    this.lastConnectError = "";
    this.reorgAbortRestoredTip = null;
    this.downloadedBlockPeers = new Map();

    this.state = {
      pendingBlocks: new Map(),
      downloadedBlocks: new Map(),
      nextHeightToProcess: 1, // Genesis is already validated
      nextHeightToRequest: 1,
    };
  }

  /** Optional shared ScriptExecutionCache (defaults to mempool's cache when wired). */
  private scriptExecutionCache?: import("../validation/script_execution_cache.js").ScriptExecutionCache;

  /** Optional TxIngressQueue pause/resume controller (cs_main parity during block connect). */
  private txIngressQueue: { pause(): void; resume(): void } | null = null;
  /** Reference-counted depth of active block-connect critical sections. */
  private blockConnectCriticalDepth = 0;

  /**
   * Wire the relayed-tx ingress queue so {@link BlockSync} pauses `tx`
   * draining while connecting blocks (Bitcoin Core `cs_main` parity:
   * `AcceptToMemoryPool` never preempts or races `ConnectTip`).
   */
  setTxIngressQueue(q: { pause(): void; resume(): void } | null): void {
    if (this.blockConnectCriticalDepth > 0 && this.txIngressQueue && this.txIngressQueue !== q) {
      this.txIngressQueue.resume();
    }
    this.txIngressQueue = q;
    if (this.blockConnectCriticalDepth > 0 && this.txIngressQueue) {
      this.txIngressQueue.pause();
    }
  }

  private beginBlockConnectCriticalSection(): void {
    this.blockConnectCriticalDepth++;
    if (this.blockConnectCriticalDepth === 1) {
      this.txIngressQueue?.pause();
    }
  }

  private endBlockConnectCriticalSection(): void {
    if (this.blockConnectCriticalDepth === 0) return;
    this.blockConnectCriticalDepth--;
    if (this.blockConnectCriticalDepth === 0) {
      this.txIngressQueue?.resume();
    }
  }

  /**
   * Wire the mempool reference used for refill-on-reorg.  Optional:
   * when not set, the connect path runs the same as before (no refill).
   * Mirrors Mempool.readdTransactions behavior — coinbases are skipped
   * and re-add failures are tolerated (txs that conflict against the
   * new-chain UTXO are dropped silently, matching Core's
   * MaybeUpdateMempoolForReorg semantics).  See Pattern B audit.
   */
  setMempool(mempool: Mempool): void {
    this.mempool = mempool;
    // One coin view (F0): the mempool must read the view blocks connect
    // through, not ChainStateManager's second cache, which block connect
    // never updates (a confirmed-spent coin stayed "unspent" there).
    // (Optional call only for test doubles that stub a few Mempool methods.)
    mempool.setUTXOManager?.(this.utxoManager);
  }

  /** Optional explicit ScriptExecutionCache override (otherwise shared from mempool). */
  setScriptExecutionCache(
    cache: import("../validation/script_execution_cache.js").ScriptExecutionCache,
  ): void {
    this.scriptExecutionCache = cache;
  }

  private getScriptExecutionCache():
    | import("../validation/script_execution_cache.js").ScriptExecutionCache
    | undefined {
    return this.scriptExecutionCache ?? this.mempool?.getScriptExecutionCache?.();
  }

  /**
   * Wire the orphan pool so {@link alreadyHaveTx} can consult it.
   *
   * Core checks the orphanage first inside AlreadyHaveTx
   * (txdownloadman_impl.cpp:139). Without it, a tx parked in our orphanage
   * awaiting its parent is re-requested from every peer that announces it and
   * re-run through acceptToMemoryPool on every delivery, only to be
   * missing-inputs-rejected and dropped as a duplicate orphan add.
   */
  setOrphanPool(orphanPool: import("../mempool/orphan_pool.js").OrphanPool): void {
    this.orphanPool = orphanPool;
  }

  /**
   * Wire the prune manager.
   *
   * When the operator passes `--prune=N` (N≥550 MiB or N=1 manual mode),
   * cli.ts constructs a PruneManager and registers it here so we can call
   * `maybePrune(height)` after every successful connectBlock.
   *
   * Mirrors Bitcoin Core's `m_blockman.FindFilesToPrune` invocation in
   * `validation.cpp::FlushStateToDisk` (called from `ConnectTip`).
   *
   * No-op outside automatic-prune mode: in manual mode (`-prune=1`) the
   * scan is gated on `pruneManager.isAutomaticPruning()` inside
   * `findFilesToPrune`, and the manual `pruneblockchain` RPC handles its
   * own dispatch via `pruneManager.pruneBlockchain(targetHeight, ...)`.
   */
  setPruneManager(pruneManager: import("../storage/pruning.js").PruneManager): void {
    this.pruneManager = pruneManager;
  }

  /**
   * Core-parity reorg / fork-download depth bound.
   *
   * Bitcoin Core has NO reorg-depth cap: `ActivateBestChainStep`
   * (validation.cpp) follows the most-work valid chain back to the fork point
   * at ANY depth. `MIN_BLOCKS_TO_KEEP = 288` is a PRUNING-only undo-retention
   * floor, NOT a consensus reorg cap — capping reorgs at 288 on an archive node
   * is a Class-A consensus divergence (the node would refuse a >288 reorg to a
   * higher-work valid chain and stay on the losing minority branch = chain
   * split). So the bound is gated on pruning:
   *
   *   • archive node (no `--prune`, undo data always on disk) → UNBOUNDED,
   *     matching Core. Peak memory is still bounded by `MAX_REORG_BATCH_OPS`
   *     in `handleReorgUtxoAndCollect`, which aborts the dispatch cleanly on
   *     overflow (caller falls back to the legacy in-place connect) — the same
   *     fail-safe as missing undo data, never a silent wrong-chain settle.
   *
   *   • pruned node (`--prune=N`) → retain the `MIN_BLOCKS_TO_KEEP` (288)
   *     window: a reorg deeper than the retained undo cannot be serviced (the
   *     block/undo bodies have been deleted), so the walk is bounded and the
   *     reorg naturally aborts when the first missing body is hit
   *     (`db.getBlock` → null / `disconnectBlockUtxo` → false), which surfaces
   *     as the loud UTXO-divergence log + legacy-connect fallback. This mirrors
   *     Core's model where a pruned too-deep reorg is a physical failure, not a
   *     policy cap.
   */
  private reorgDepthCap(): number {
    return this.pruneManager?.isPruneMode()
      ? MIN_BLOCKS_TO_KEEP
      : Number.MAX_SAFE_INTEGER;
  }

  /**
   * Wire the BIP-157/158 compact-block-filter index.
   *
   * When the operator passes `--blockfilterindex=1`, cli.ts constructs a
   * `BlockFilterIndex` and registers it here. Every successful
   * `connectBlock` calls `filterIndex.indexBlock(block, height,
   * spentOutputs)` after the block is persisted so the filter +
   * filter-header chain advances in lockstep with the chain tip.
   *
   * No-op when not wired (default off, matches Bitcoin Core's
   * `DEFAULT_BLOCKFILTERINDEX = false`).
   *
   * Reference: bitcoin-core/src/index/blockfilterindex.cpp::CustomAppend.
   */
  setBlockFilterIndex(
    filterIndex: import("../storage/indexes.js").BlockFilterIndex
  ): void {
    this.filterIndex = filterIndex;
  }

  /**
   * Wire the persistent, reorg-safe coinstatsindex.
   *
   * When the operator passes `--coinstatsindex=1`, cli.ts constructs a
   * `PersistentCoinStatsIndex` and registers it here. Every successful
   * `connectBlock` calls `coinStatsIndex.indexBlock(block, height,
   * spentOutputs)` so the per-height UTXO MuHash3072 + counts snapshot is
   * maintained on the PRIMARY connect path; the reorg disconnect side
   * (`disconnectBlockUtxo`) calls `removeBlock(height)`.
   *
   * No-op when not wired (default off, matches Bitcoin Core's
   * `DEFAULT_COINSTATSINDEX = false`).
   *
   * Reference: bitcoin-core/src/index/coinstatsindex.cpp::CustomAppend.
   */
  setCoinStatsIndex(
    coinStatsIndex: import("../storage/indexes.js").PersistentCoinStatsIndex
  ): void {
    this.coinStatsIndex = coinStatsIndex;
  }

  /**
   * Wire the txospenderindex.
   *
   * When the operator passes `--txospenderindex=1`, cli.ts constructs a
   * `TxoSpenderIndex` and registers it here. Every successful `connectBlock`
   * calls `txoSpenderIndex.indexBlock(block, height)` so the spent-outpoint ->
   * spending-tx mapping is maintained on the PRIMARY connect path; the LIVE
   * reorg disconnect side (`disconnectBlockUtxo`) calls `removeBlock(block,
   * height)`.
   *
   * No-op when not wired (default off, matches Bitcoin Core's
   * `DEFAULT_TXOSPENDERINDEX = false`).
   *
   * Reference: bitcoin-core/src/index/txospenderindex.cpp::CustomAppend.
   */
  setTxoSpenderIndex(
    txoSpenderIndex: import("../storage/indexes.js").TxoSpenderIndex
  ): void {
    this.txoSpenderIndex = txoSpenderIndex;
  }

  /**
   * Re-derive the block-sync frontier from the ChainStateManager's current
   * (rolled-back) tip.
   *
   * `invalidateblock` (and any other path that rolls the active chain back via
   * `ChainStateManager.invalidateBlock` / `disconnectBlock`) rewinds the
   * VALIDATED chain state, but the BlockSync IBD frontier
   * (`state.nextHeightToProcess`) is a SEPARATE high-water mark that is only
   * advanced on connect — it is never lowered. After an invalidateblock that
   * rolls the tip from N back to F, the frontier is left at N+1, so a
   * subsequently-submitted competing-chain block at a height in (F, N] takes
   * the `headerEntry.height < nextHeightToProcess` early-return in
   * `injectBlock` ("duplicate", stored only as a side-branch) and NEVER reaches
   * the connect/reorg dispatch in `connectBlock`. The node then cannot adopt
   * the more-work competing chain even though every block is valid — it sits
   * stuck at F. This was caught by the coinstatsindex reorg-safety harness
   * (test-suite/coinstats/*_coinstatsindex.sh): invalidateblock(F+1) then
   * submitblock B's F+1..N+3 left hotbuns pinned at F while Core reorged to B.
   *
   * Fix: after a rollback, snap the frontier back down to `tip.height + 1` and
   * evict any buffered/pending blocks at heights >= the new frontier (stale
   * chain-A bodies that would otherwise be re-fed). Resubmitted competing
   * blocks at heights in (F, N] then route through the normal connect path,
   * where the pre-connect reorg dispatch (`handleReorgUtxoAndCollect`) and the
   * coinstatsindex connect hook fire as on any active-tip extension.
   *
   * Mirrors Bitcoin Core's InvalidateBlock, which rolls back the active chain
   * AND re-derives the set of candidate tips so a competing branch can be
   * activated by a later block (validation.cpp::InvalidateBlock →
   * ActivateBestChain). No-op when no ChainStateManager is wired.
   */
  /**
   * True iff `hash` (at `height`) is already ON the active validated chain —
   * i.e. it is the active-chain block at that height, an ANCESTOR of (or equal
   * to) the current active tip.  Walks the header chain back from the active tip
   * via `prevBlock` down to `height` and compares hashes (Bitcoin Core
   * CChain::Contains / GetAncestor).  Bounded by `MAX_FORK_DOWNLOAD_DEPTH`.
   *
   * Used to detect the "reorg-to-ancestor" impossible-reorg livelock: after a
   * (spurious or real) header invalidation the loop can end up being asked to
   * (re)connect a block that is already an ancestor of the active tip — there is
   * nothing to reorg to, the `view-out-of-sync` gate rejects it on every attempt,
   * and a naive rewind+retry spins forever.  Returns false when no
   * ChainStateManager is wired (the guard simply doesn't fire).
   */
  private isAncestorOfActiveTip(hash: Buffer, height: number): boolean {
    if (!this.chainStateManager) return false;
    const tip = this.chainStateManager.getBestBlock();
    // A block strictly above the active tip cannot be an ancestor of it.
    if (height > tip.height) return false;
    if (tip.hash.equals(hash)) return true;
    let cursor: HeaderChainEntry | undefined = this.headerSync.getHeader(tip.hash);
    let steps = 0;
    while (cursor && steps <= this.reorgDepthCap()) {
      if (cursor.height === height) {
        return cursor.hash.equals(hash);
      }
      if (cursor.height < height) return false; // walked past it
      if (cursor.height === 0) return false;
      cursor = this.headerSync.getHeader(cursor.header.prevBlock);
      steps++;
    }
    return false;
  }

  /**
   * Hard-halt the block-sync loop with a loud, actionable error and STOP
   * spinning.  Crash-recovery / reorg-integrity safety valve: a stuck node that
   * fails loudly is far better than a silent 100%-CPU livelock that re-requests
   * and re-serves the same block 18k times/minute (the reorg-to-ancestor wedge).
   *
   * Clears the running flag + the stall/log timers so no further
   * `requestBlocks` / `processOrderedBlocks` work is scheduled, and latches
   * `syncHalted` so the two hot entrypoints early-return.  Deliberately does NOT
   * `process.exit` — the RPC server keeps serving so an operator can inspect the
   * chain state, `reconsiderblock`, or trigger a reindex.
   */
  private haltSync(reason: string): void {
    if (this.syncHalted !== null) return;
    this.syncHalted = reason;
    this.running = false;
    if (this.stallCheckInterval) {
      clearInterval(this.stallCheckInterval);
      this.stallCheckInterval = null;
    }
    if (this.logInterval) {
      clearInterval(this.logInterval);
      this.logInterval = null;
    }
    this.clearTipHedgeTimer();
    console.error(
      `\n*** [SYNC-HALTED] Block sync stopped — ${reason} ***\n` +
        `The node has stopped advancing the chain to avoid a 100%-CPU retry\n` +
        `livelock. RPC remains available for triage. Investigate the invalidated\n` +
        `/ competing header state (getchaintips, reconsiderblock) or reindex.\n`
    );
  }

  /**
   * Snap the IBD request/process pointers up to `height + 1`.
   *
   * Snapshot activation moves the validated tip from genesis to the
   * assumeUTXO base; `start()` only reads CHAIN_STATE once. loadtxoutset
   * on a running node must raise the frontier or it keeps requesting
   * from height 1 against a header pointer at the base.
   */
  advanceFrontierPast(height: number): void {
    const newFrontier = height + 1;
    if (newFrontier > this.state.nextHeightToProcess) {
      this.state.nextHeightToProcess = newFrontier;
    }
    if (newFrontier > this.state.nextHeightToRequest) {
      this.state.nextHeightToRequest = newFrontier;
    }
    if (height > this.lastFlushedHeight) {
      this.lastFlushedHeight = height;
      this.lastFlushTime = Date.now();
    }
  }

  /** Record a durable UTXO + CHAIN_STATE flush performed by an external caller
   *  (e.g. RPC forceFlushChainstateToDisk). */
  noteFlushedHeight(height: number): void {
    if (height > this.lastFlushedHeight) {
      this.lastFlushedHeight = height;
    }
    this.lastFlushTime = Date.now();
  }

  /** RPC chain writers waiting for the chain lock (see withChainLock). */
  private chainLockWaiters = 0;
  /** Hashes on the best header chain whose bodies are on disk and that
   *  reconsiderblock asked to re-activate; the connect loop reads them from
   *  disk instead of waiting for a peer (bounded by the reconsidered fork). */
  private reactivateFromDisk: Set<string> = new Set();

  /**
   * The chain lock — Core's cs_main + m_chainstate_mutex for chain writers.
   *
   * The connect loop has always been serialized by the `processing` flag; RPC
   * chain writers (invalidateblock, reconsiderblock, preciousblock) used to run
   * beside it as ordinary concurrent tasks (audit HB-2): invalidateblock
   * disconnected through ChainStateManager's second coin view while the loop
   * was mid-connect, so the loop's flush could land a block on top of a
   * rolled-back coin set. A writer now waits for the in-flight block to
   * finish (the loop yields between blocks once a writer is waiting), holds
   * `processing` for its whole run, and kicks the loop when it is done.
   */
  async withChainLock<T>(fn: () => Promise<T>): Promise<T> {
    this.chainLockWaiters++;
    try {
      while (this.processing) {
        await new Promise<void>((resolve) => setTimeout(resolve, 2));
      }
      this.processing = true;
    } finally {
      this.chainLockWaiters--;
    }
    try {
      return await fn();
    } finally {
      this.processing = false;
      if (this.chainLockWaiters === 0) {
        void this.processOrderedBlocks().catch(() => {});
        this.requestBlocks();
      }
    }
  }

  /**
   * Make the on-disk coins + CHAIN_STATE equal the live view (Core: a
   * FlushStateToDisk before handing chainstate to another writer). Caller
   * holds the chain lock.
   */
  private async flushLiveViewForChainWriter(): Promise<void> {
    const extraOps = await this.buildViewTipChainStateOps();
    await this.utxoManager.flush(extraOps);
    if (extraOps.length > 0 && this.lastViewTipHeight !== null) {
      this.lastFlushedHeight = this.lastViewTipHeight;
    }
  }

  /**
   * invalidateblock, end to end — Core Chainstate::InvalidateBlock
   * (validation.cpp) -> InvalidChainFound -> RecalculateBestHeader, under the
   * chain lock:
   *   1. flush the live view, reset ChainStateManager's own cache to the tip,
   *      so the disconnect reads the same coins the connect loop wrote;
   *   2. disconnect the active branch down to the block's parent and mark the
   *      block BLOCK_FAILED_VALID and its descendants BLOCK_FAILED_CHILD in the
   *      block index (descendants from the in-memory header tree: O(fork));
   *   3. flag the block + descendants failed in the HEADER layer, re-seat the
   *      best header off the failed branch (and onto any other most-work valid
   *      branch), so the download scheduler, inv/headers/cmpctblock handlers
   *      and the connect loop never fetch or connect them again (HB-10);
   *   4. re-point the live view at the new tip and roll the download frontier
   *      back;
   *   5. MaybeUpdateMempoolForReorg: the disconnected txs go back to the
   *      mempool (Mempool.updateForReorg) before ActivateBestChain.
   */
  async invalidateBlock(blockHash: Buffer): Promise<ChainManagementResult> {
    const cs = this.chainStateManager;
    if (!cs) return { success: false, error: "chain state unavailable" };
    return this.withChainLock(async () => {
      if (isFatal()) {
        return { success: false, error: "node is in a fatal state (AbortNode latched)" };
      }
      const t0 = Date.now();
      await this.flushLiveViewForChainWriter();
      const tFlush = Date.now();
      cs.resetCoinsViewToTip();
      const known = this.headerSync.getHeader(blockHash);
      const descendants = known
        ? this.headerSync.collectDescendants(blockHash).map((e) => e.hash)
        : undefined;
      const tDesc = Date.now();
      let result: ChainManagementResult;
      // Core: MaybeUpdateMempoolForReorg after each DisconnectTip, with
      // fAddToMempool = (++disconnected <= 10).
      let disconnected = 0;
      const onDisconnected = this.mempool
        ? (txs: Transaction[], height: number, prevHash: Buffer) =>
            this.updateMempoolForDisconnect(txs, height, prevHash, ++disconnected <= 10)
        : undefined;
      try {
        result = await cs.invalidateBlock(blockHash, descendants, onDisconnected);
        console.log(
          `[invalidateblock] ${blockHash.toString("hex").slice(0, 16)}: ` +
            `${result.success ? `disconnected ${result.blocksAffected ?? 0}` : `failed: ${result.error}`}` +
            `, ${descendants?.length ?? "?"} descendant(s); flush ${tFlush - t0} ms, ` +
            `descendants ${tDesc - tFlush} ms, disconnect+mark ${Date.now() - tDesc} ms`
        );
      } finally {
        // Whatever happened, the live view must re-read the (possibly
        // rolled-back) disk state at the manager's tip.
        this.discardView(cs.getBestBlock().hash);
      }
      if (!result.success) return result;
      const newTip = cs.getBestBlock();
      if (known) {
        this.headerSync.invalidateHeader(blockHash, newTip.hash);
        this.headerSync.promoteMostWorkHeader();
      }
      this.rollFrontierToActiveTip();
      for (const [hex] of this.state.downloadedBlocks) {
        const e = this.headerSync.getHeader(Buffer.from(hex, "hex"));
        if (e && e.status === "invalid") {
          this.state.downloadedBlocks.delete(hex);
          this.downloadedBlockPeers.delete(hex);
        }
      }
      for (const [hex] of this.state.pendingBlocks) {
        const e = this.headerSync.getHeader(Buffer.from(hex, "hex"));
        if (e && e.status === "invalid") this.state.pendingBlocks.delete(hex);
      }
      // ActivateBestChain before returning (Core: the invalidateblock RPC
      // calls ActivateBestChain after InvalidateBlock). A stored side branch
      // that now has the most work is connected from disk; an invalid block
      // on it fails ConnectBlock and the tip settles on its valid prefix.
      await this.activateBestChainFromDisk();
      const settled = cs.getBestBlock();
      if (this.peerManager) this.peerManager.updateBestHeight(settled.height);
      if (this.mempool) this.mempool.setTipHeight(settled.height);
      return result;
    });
  }

  /**
   * Core InvalidateBlock -> MaybeUpdateMempoolForReorg (validation.cpp), run
   * right after ChainStateManager disconnects the block at `height`, while
   * the coins and the chain tip are at its parent `prevHash`: the block's txs
   * go back to the pool in block order, refused ones take their in-mempool
   * descendants with them, the clusters the re-added parents rejoin are
   * trimmed to the cluster limits by chunk feerate, then entries non-final /
   * sequence-locked / immature at the new tip+1 are dropped.
   *
   * It has to run per disconnected block, not once at the final tip: a child
   * confirmed one block after its parent is admitted while the parent is
   * still a confirmed coin (its own cluster); only when the parent's block is
   * disconnected does UpdateTransactionsFromBlock join them, and Trim then
   * drops the lowest chunk feerate. Admitting the parent first would instead
   * refuse whichever child comes last at the cluster limit.
   *
   * Core passes fAddToMempool = (++disconnected <= 10): past the first 10
   * blocks the txs are not re-accepted, only their in-pool spenders removed.
   * Best effort: a failure here must not fail the invalidate.
   */
  private async updateMempoolForDisconnect(
    txs: Transaction[],
    height: number,
    prevHash: Buffer,
    addToMempool: boolean
  ): Promise<void> {
    const mempool = this.mempool;
    if (!mempool) return;
    try {
      // ChainStateManager flushed the disconnect to disk; the mempool reads
      // BlockSync's live view, which must re-read it at the parent.
      this.discardView(prevHash);
      mempool.setTipHeight(height - 1);
      await mempool.updateForReorg(
        txs,
        () => addToMempool,
        () => height - 1
      );
    } catch (err) {
      console.warn(
        `[invalidateblock] mempool update after disconnect failed: ${
          err instanceof Error ? err.message : String(err)
        }`
      );
    }
  }

  /**
   * reconsiderblock — Core ResetBlockFailureFlags (block, descendants AND
   * ancestors) + ActivateBestChain, under the chain lock. Bodies of the
   * reconsidered branch already on disk are connected from disk.
   */
  async reconsiderBlock(blockHash: Buffer): Promise<ChainManagementResult> {
    const cs = this.chainStateManager;
    if (!cs) return { success: false, error: "chain state unavailable" };
    return this.withChainLock(async () => {
      const known = this.headerSync.getHeader(blockHash);
      const descendants = known
        ? this.headerSync.collectDescendants(blockHash).map((e) => e.hash)
        : undefined;
      const result = await cs.reconsiderBlock(blockHash, descendants);
      if (!result.success) return result;
      if (!known) return result;
      this.headerSync.reconsiderHeader(blockHash);
      this.headerSync.promoteMostWorkHeader();
      // ActivateBestChain before returning (Core reconsiderblock).
      await this.activateBestChainFromDisk();
      return result;
    });
  }

  /**
   * Core ActivateBestChain for the RPC chain writers (invalidateblock,
   * reconsiderblock), caller holding the chain lock: stage the bodies already
   * on disk (BLOCK_HAVE_DATA) along the best header chain above the active
   * tip and connect them now. When that chain forks below the tip, the
   * connect loop's reorg dispatch disconnects back to the fork point and
   * reads the bridging side-branch bodies from disk; a block that fails
   * ConnectBlock is marked failed and the tip stays on the valid prefix.
   */
  private async activateBestChainFromDisk(): Promise<void> {
    const cs = this.chainStateManager;
    if (!cs) return;
    this.rollFrontierToActiveTip();
    const tip = cs.getBestBlock();
    const best = this.headerSync.getBestHeader();
    if (!best) return;
    // Fork point of the active tip and the best header chain. Normally the
    // tip is on that chain (fork = tip); an equal-work tie won by an earlier
    // branch (reconsiderblock) puts the best header beside the tip instead.
    let fork = this.headerSync.getHeader(tip.hash);
    while (fork && fork.height > 0) {
      const onBest = this.headerSync.getHeaderByHeight(fork.height);
      if (onBest && onBest.hash.equals(fork.hash)) break;
      fork = this.headerSync.getHeader(fork.header.prevBlock);
    }
    if (!fork) return;
    const staged: string[] = [];
    for (let h = fork.height + 1; h <= best.height; h++) {
      const e = this.headerSync.getHeaderByHeight(h);
      if (!e || e.status === "invalid") break;
      const idx = await this.db.getBlockIndex(e.hash);
      if (!idx || !(idx.status & 8 /* HAVE_DATA */)) break;
      staged.push(e.hash.toString("hex"));
    }
    // Reorg only to a branch with more work than the tip, or equal work that
    // the header layer already preferred; the connect loop's reorg dispatch
    // then disconnects back to the fork point.
    const reach = fork.height + staged.length;
    const reachEntry = reach > fork.height ? this.headerSync.getHeaderByHeight(reach) : undefined;
    const tipEntry = this.headerSync.getHeader(tip.hash);
    if (fork.height < tip.height &&
        (!reachEntry || !tipEntry || reachEntry.chainWork < tipEntry.chainWork)) {
      return;
    }
    for (const hex of staged) this.reactivateFromDisk.add(hex);
    if (fork.height < tip.height) this.state.nextHeightToProcess = fork.height + 1;
    if (this.reactivateFromDisk.size > 0) {
      await this.processOrderedBlocksInner(true);
    }
  }

  /** preciousblock — serialized with connect like every chain writer. */
  async preciousBlock(blockHash: Buffer): Promise<ChainManagementResult> {
    const cs = this.chainStateManager;
    if (!cs) return { success: false, error: "chain state unavailable" };
    return this.withChainLock(() => cs.preciousBlock(blockHash));
  }

  /**
   * Snap the connect/request frontier to the active tip + 1 and re-point the
   * live view at the tip. Unlike {@link resyncFrontierAfterRollback} this also
   * runs when the frontier is already below the tip's successor.
   */
  private rollFrontierToActiveTip(): void {
    if (!this.chainStateManager) return;
    const tip = this.chainStateManager.getBestBlock();
    const newFrontier = tip.height + 1;
    this.resyncFrontierAfterRollback();
    this.state.nextHeightToProcess = newFrontier;
    if (this.state.nextHeightToRequest > newFrontier) {
      this.state.nextHeightToRequest = newFrontier;
    }
    if (this.lastFlushedHeight > tip.height) {
      this.lastFlushedHeight = tip.height;
    }
  }

  resyncFrontierAfterRollback(): void {
    if (!this.chainStateManager) return;
    const tip = this.chainStateManager.getBestBlock();
    const tipHeight = tip.height;
    const newFrontier = tipHeight + 1;
    if (newFrontier >= this.state.nextHeightToProcess) {
      // Frontier already at/below the new tip — nothing to roll back.
      return;
    }
    // CRITICAL: BlockSync owns a SEPARATE UTXOManager instance from the
    // ChainStateManager (both back the same LevelDB, but each has its own
    // in-memory cache + view-best-block pointer; see the constructor's
    // `new UTXOManager(db, ...)`). invalidateBlock rolled the chain back via
    // ChainStateManager.disconnectBlock, which flushed the rolled-back UTXO
    // state to disk and re-pointed *its* view at the fork tip — but BlockSync's
    // utxoManager still caches the pre-rollback set and points its view at the
    // OLD tip. The next connectBlock then trips coreConnectBlockChecks'
    // `view-out-of-sync` gate (the cached view-best != the new block's prev).
    // Drop BlockSync's stale cache and re-point its view at the now-persisted
    // fork tip so subsequent connects lazy-load the correct rolled-back coins.
    this.discardView(tip.hash);
    this.state.nextHeightToProcess = newFrontier;
    if (this.state.nextHeightToRequest > newFrontier) {
      this.state.nextHeightToRequest = newFrontier;
    }
    if (this.lastFlushedHeight > tipHeight) {
      this.lastFlushedHeight = tipHeight;
    }
    // Evict buffered + pending blocks at heights at/above the new frontier:
    // those are stale chain-A bodies (or speculative downloads) that must not
    // be auto-reconnected ahead of the operator re-feeding the chosen branch.
    for (const [hex, blk] of this.state.downloadedBlocks) {
      const entry = this.headerSync.getHeader(getBlockHash(blk.header));
      if (entry && entry.height >= newFrontier) {
        this.state.downloadedBlocks.delete(hex);
        this.downloadedBlockPeers.delete(hex);
      }
    }
    for (const [hex, pending] of this.state.pendingBlocks) {
      if (pending.height >= newFrontier) {
        this.state.pendingBlocks.delete(hex);
      }
    }
    // GAP3 fix (reorg-drop part 2/2): the frontier moved, so the set of
    // suppressed competing-fork bodies must be re-evaluated from scratch — clear
    // the on-disk markers (the bodies themselves stay on disk; only the
    // re-request-suppression hint is dropped). Purely an optimization marker:
    // this does NOT alter invalidateblock's rollback/reorg semantics.
    this.forkBodiesOnDisk.clear();
    console.log(
      `[invalidateblock] block-sync frontier rolled back to height ${tipHeight} ` +
        `(nextHeightToProcess=${newFrontier})`
    );
  }

  /**
   * Start the block download process.
   * Should be called after headers are synced.
   */
  async start(): Promise<void> {
    if (this.running) {
      return;
    }

    this.running = true;
    this.startTime = Date.now();
    this.lastFlushTime = Date.now();
    this.blocksProcessed = 0;

    // Load chain state to determine starting point
    const chainState = await this.db.getChainState();
    if (chainState) {
      this.state.nextHeightToProcess = chainState.bestHeight + 1;
      this.state.nextHeightToRequest = chainState.bestHeight + 1;
      this.lastFlushedHeight = chainState.bestHeight;
    }

    // Register message handlers
    if (this.peerManager) {
      this.registerWithPeerManager(this.peerManager);
    }

    // Start stall detection timer. Also drives the unconditional tx-request
    // expiry sweep — reusing this tick rather than adding a second timer.
    this.stallCheckInterval = setInterval(() => {
      this.sweepTxRequestsInFlight();
      this.handleStalled();
    }, 1000);

    // Start progress logging
    this.logInterval = setInterval(() => {
      this.logProgress();
    }, LOG_INTERVAL);

    // Begin requesting blocks
    this.requestBlocks();
  }

  /**
   * Stop the block sync process.
   */
  async stop(): Promise<void> {
    this.running = false;
    this.stopRequested = true;

    if (this.stallCheckInterval) {
      clearInterval(this.stallCheckInterval);
      this.stallCheckInterval = null;
    }

    if (this.logInterval) {
      clearInterval(this.logInterval);
      this.logInterval = null;
    }
    this.clearTipHedgeTimer();

    // Core parity (validation.cpp ActivateBestChain + init.cpp Shutdown):
    // shutdown interrupts block connection BETWEEN blocks — the block being
    // connected always finishes — and then FlushStateToDisk writes the coins
    // and the best block in one atomic batch.
    //
    // History: Bug #132 waited only 5 s for the in-flight connect and then
    // DISCARDED the whole dirty UTXO cache (clearCache) while that connect was
    // still running. The connect loop also ignored `running=false` whenever
    // bodies were buffered, so blocks kept connecting after "Stopping
    // services...", the in-flight block then read the torn cache and failed
    // bad-txns-inputs-missingorspent (its valid header marked invalid), and no
    // CHAIN_STATE was written for the heights whose height->hash entries had
    // already been persisted per block — the next boot refused to start
    // ("chainstate incomplete ... wipe the datadir").
    //
    // Now: `stopRequested` stops the loop before it starts another block, we
    // wait for the in-flight connect to finish (no deadline — a connect is
    // bounded work; if the supervisor SIGKILLs us instead, boot rolls the
    // height index back to the durable tip, see ChainStateManager.load), and
    // then flush every dirty coin together with CHAIN_STATE for the block the
    // in-memory view actually reflects.
    const waitStart = Date.now();
    let nextLog = waitStart + 10_000;
    // A chain operation that rewinds the coins DB under this view
    // (dumptxoutset rollback: rewind -> dump -> replay) must finish before the
    // shutdown flush below writes the VIEW's tip as CHAIN_STATE -- flushing
    // mid-rewind would label the rolled-back coins with the original tip
    // (HB-14). The operation sees `stopRequested` and interrupts its dump, then
    // restores the chain (Core: TemporaryRollback's destructor reconsiders).
    while (this.processing || this.chainOpActive > 0) {
      await new Promise<void>((resolve) => setTimeout(resolve, 10));
      if (Date.now() >= nextLog) {
        console.log(
          `[shutdown] waiting for the in-flight block connect / chain operation to finish ` +
            `(${Math.round((Date.now() - waitStart) / 1000)}s)`
        );
        nextLog = Date.now() + 10_000;
      }
    }
    // Gate 6 (Core: no FlushStateToDisk after AbortNode): the in-memory view
    // may be exactly the state that could not be made durable. Leave the
    // disk at its last committed flush; the restart replays from there.
    if (isFatal()) {
      console.error(
        `[shutdown] FATAL error latched — NOT flushing the UTXO cache ` +
          `(disk stays at height ${this.lastFlushedHeight})`
      );
      return;
    }
    const extraOps = await this.buildViewTipChainStateOps();
    await this.utxoManager.flush(extraOps);
    const tip = extraOps.length > 0 ? this.lastViewTipHeight : null;
    if (tip !== null) this.lastFlushedHeight = tip;
    console.log(
      `[shutdown] block sync stopped; UTXO cache flushed with chain state` +
        (tip !== null ? ` at height ${tip}` : ` (view at genesis/fresh sentinel)`)
    );
  }

  /** Height resolved by the last {@link buildViewTipChainStateOps} call. */
  private lastViewTipHeight: number | null = null;

  /**
   * CHAIN_STATE put for the block the in-memory UTXO view reflects (its best
   * block pointer), so a coins flush and the durable tip always move together.
   * Returns [] when the view is at the all-zero fresh sentinel or its tip
   * header is unknown (then nothing is claimed beyond what is on disk).
   */
  private async buildViewTipChainStateOps(): Promise<BatchOperation[]> {
    this.lastViewTipHeight = null;
    const viewTip = await this.utxoManager.getCoinsViewCache().getBestBlock();
    if (viewTip.equals(Buffer.alloc(32))) return [];
    const entry = this.headerSync.getHeader(viewTip);
    if (!entry) {
      console.warn(
        `[chainstate] UTXO view tip ${viewTip.toString("hex").slice(0, 16)} has no ` +
          `header entry; flushing without a CHAIN_STATE update`
      );
      return [];
    }
    this.lastViewTipHeight = entry.height;
    return [
      {
        type: "put",
        prefix: DBPrefix.CHAIN_STATE,
        key: Buffer.alloc(0),
        value: this.serializeChainState(entry.hash, entry.height, entry.chainWork),
      },
    ];
  }

  /**
   * Connected peers we may request BLOCKS from: they must be able to serve
   * witness blocks (Core FindNextBlocksToDownload skips !CanServeWitnesses
   * peers; CanServeBlocks needs NODE_NETWORK or NODE_NETWORK_LIMITED).  The
   * handshake accepts any peer >= MIN_PEER_PROTO_VERSION (31800) like Core,
   * so an old / non-witness inbound peer stays connected but is never asked
   * for blocks.
   */
  private getBlockDownloadPeers(): Peer[] {
    if (!this.peerManager) return [];
    return this.peerManager.getConnectedPeers().filter(
      (peer) =>
        peer.connType !== "feeler" &&
        (!peer.versionPayload ||
          peer.versionPayload.services === undefined ||
          canServeWitnessBlocks(peer.versionPayload.services))
    );
  }

  /**
   * Register message handlers with the peer manager.
   */
  registerWithPeerManager(peerManager: PeerManager): void {
    this.peerManager = peerManager;

    // Handle incoming block messages
    peerManager.onMessage("block", (peer, msg) => {
      if (msg.type === "block") {
        this.handleBlock(peer, msg.payload.block).catch((err) => {
          console.error(`Error handling block from ${peer.host}:${peer.port}:`, err);
        });
      }
    });

    // Handle inv messages (for post-IBD)
    peerManager.onMessage("inv", (peer, msg) => {
      if (msg.type === "inv") {
        this.handleInv(peer, msg.payload.inventory).catch((err) => {
          console.error(`Error handling inv from ${peer.host}:${peer.port}:`, err);
        });
      }
    });

    // Handle getdata requests (serve blocks to peers)
    peerManager.onMessage("getdata", (peer, msg) => {
      if (msg.type === "getdata") {
        this.handleGetData(peer, msg.payload.inventory).catch((err) => {
          console.error(`Error handling getdata from ${peer.host}:${peer.port}:`, err);
        });
      }
    });

    // Handle notfound messages — peer doesn't have a block we requested.
    // Without this, the pending request lingers until stall timeout,
    // blocking the processing pipeline for the full timeout duration.
    peerManager.onMessage("notfound", (peer, msg) => {
      if (msg.type === "notfound" && msg.payload?.inventory) {
        const peerKey = `${peer.host}:${peer.port}`;
        for (const inv of msg.payload.inventory) {
          if (
            inv.type === InvType.MSG_TX ||
            inv.type === InvType.MSG_WTX ||
            inv.type === InvType.MSG_WITNESS_TX
          ) {
            // The peer can't serve a tx we asked for. Free the in-flight
            // marker immediately so the next announcer can be asked, instead
            // of stalling relay for the full TX_REQUEST_EXPIRY_MS.
            // Core: TxDownloadManagerImpl::ReceivedNotFound →
            // m_txrequest.ReceivedResponse (txdownloadman_impl.cpp:288-296).
            this.requestedTxInFlight.delete(inv.hash.toString("hex"));
            continue;
          }
          if (
            inv.type === InvType.MSG_BLOCK ||
            inv.type === InvType.MSG_WITNESS_BLOCK ||
            inv.type === InvType.MSG_CMPCT_BLOCK
          ) {
            const hashHex = inv.hash.toString("hex");
            const pending = this.state.pendingBlocks.get(hashHex);
            if (pending && pending.peer === peerKey) {
              console.log(`NOTFOUND: block hash=${hashHex.slice(0, 16)} from=${peerKey}, clearing pending`);
              if (inv.type === InvType.MSG_CMPCT_BLOCK) {
                this.markCompactFailed(hashHex);
              }
              this.state.pendingBlocks.delete(hashHex);
              this.compactBlockManager.clearPendingBlockTxn(peerKey, hashHex);
              peer.removeBlockInFlight(hashHex);
              const peerInfo = this.peerInFlight.get(peerKey);
              if (peerInfo) {
                peerInfo.count = Math.max(0, peerInfo.count - 1);
                // Penalize peer — it claimed to have blocks but doesn't.
                // Put it in a brief cooldown so requestBlocks() reassigns to
                // another peer immediately instead of re-asking this peer.
                peerInfo.stallTimeout = Math.min(
                  300000,
                  peerInfo.stallTimeout * 2
                );
                const notFoundDeadline = Date.now() + NOTFOUND_COOLDOWN_MS;
                peerInfo.cooldownUntil = Math.max(
                  peerInfo.cooldownUntil,
                  notFoundDeadline
                );
                peerInfo.notFoundUntil = Math.max(
                  peerInfo.notFoundUntil ?? 0,
                  notFoundDeadline
                );
              }
              if (pending.height < this.state.nextHeightToRequest) {
                this.state.nextHeightToRequest = Math.max(
                  pending.height,
                  this.state.nextHeightToProcess
                );
              }
            }
          }
        }
        // Re-request from different peers
        this.requestBlocks();
      }
    });

    // BIP 152: Handle compact block messages — reconstruct from mempool via
    // CompactBlockManager (falling back to getblocktxn or full-block getdata
    // only for missing txs / collisions).
    peerManager.onMessage("cmpctblock", (peer, msg) => {
      if (msg.type === "cmpctblock") {
        this.handleCompactBlock(peer, msg.payload).catch((err) => {
          console.error(`Error handling cmpctblock from ${peer.host}:${peer.port}:`, err);
        });
      }
    });

    // BIP 152: Handle sendcmpct — record peer's compact block preferences and
    // promote eligible outbound peers to high-bandwidth mode post-IBD.
    peerManager.onMessage("sendcmpct", (peer, msg) => {
      if (msg.type === "sendcmpct") {
        const peerKey = `${peer.host}:${peer.port}`;
        this.compactBlockManager.handleSendCmpct(
          peerKey,
          msg.payload.enabled,
          msg.payload.version
        );
        if (msg.payload.version === COMPACT_BLOCK_VERSION_2) {
          peer.providesCmpctBlocks = true;
          peer.requestedHbCmpctBlocks = msg.payload.enabled;
        }
        console.log(
          `Peer ${peer.host}:${peer.port} supports compact blocks: ` +
          `version=${msg.payload.version}, announce=${msg.payload.enabled}`
        );
        if (this.hasCompletedInitialSync) {
          this.maybePromoteHighBandwidthPeers();
        }
      }
    });

    // BIP 152: Handle getblocktxn — peer requesting missing txs for compact block
    // reconstruction they are performing. Core: ProcessGetBlockTxn
    // (net_processing.cpp), MAX_BLOCKTXN_DEPTH = 10.
    peerManager.onMessage("getblocktxn", (peer, msg) => {
      if (msg.type !== "getblocktxn") return;

      this.handleGetBlockTxn(peer, msg.payload).catch((err) => {
        console.error(`Error handling getblocktxn from ${peer.host}:${peer.port}:`, err);
      });
    });

    // BIP 152: Handle blocktxn — complete compact block reconstruction and
    // connect immediately without waiting for any scheduler tick.
    peerManager.onMessage("blocktxn", (peer, msg) => {
      if (msg.type === "blocktxn") {
        this.handleBlockTxn(peer, msg.payload).catch((err) => {
          console.error(`Error handling blocktxn from ${peer.host}:${peer.port}:`, err);
        });
      }
    });

    // On new peer connection, request blocks if needed and fill HB compact slots.
    peerManager.onMessage("__connect__", (peer) => {
      if (this.running && this.hasCompletedInitialSync) {
        this.maybePromoteHighBandwidthPeers();
      }
      if (this.running && !this.ibdComplete) {
        this.requestBlocks();
      }
    });

    // On peer disconnect, eagerly clean per-peer block-sync state.  Mirrors
    // Bitcoin Core PeerManagerImpl::FinalizeNode (net_processing.cpp:1675-1730)
    // which erases vBlocksInFlight + m_node_states[nodeid] when a peer is
    // dropped.  Without this, three classes of bug ride on the 1 s
    // `handleStalled` poll:
    //
    //   1. `peerInFlight[peerKey].count` leaks — the only paths that
    //      decrement are handleBlock-on-delivery, the in-band stall handler
    //      (lines 3180-3183), and the deadlock-fix path (lines 3267-3270).
    //      The disconnect-cleanup loop (lines 3206-3214) used to delete the
    //      pending entries but not touch the per-peer count.  If the same
    //      host:port reconnected (common on mainnet, outbound dest port is
    //      always 8333), the new peer inherited a stuck count > 0.  Over an
    //      hour of churn this saturates every entry above
    //      MAX_IN_FLIGHT_PER_PEER (=16) and `requestBlocks()` silently
    //      refuses to assign anything.
    //
    //   2. Bug #139 fixed the headers side (header-sync state cleared on
    //      disconnect — see headers.ts:258); but blocks had no equivalent.
    //      Symptom: `pend=0 dl=1` (one out-of-order future block in the
    //      buffer, zero outstanding requests) for hours, even with 10
    //      connected peers, because the only catch-all path
    //      (handleStalled lines 3199-3217) bails when pendingBlocks.size==0.
    //      Observed live on mainnet 2026-05-27 at h=76051 — 14 hours stuck
    //      after a peer-churn burst left zero pendings and no recovery
    //      trigger fired.
    //
    //   3. peerInFlight + downloadedBlockPeers Maps grew without bound,
    //      one stale entry per ever-seen host:port.  Not user-visible but
    //      a slow memory leak over multi-day uptime.
    //
    // The fix here removes pending entries for this peer, decrements the
    // count (so a reconnect doesn't inherit the stale value), purges the
    // peerInFlight entry, prunes downloadedBlockPeers references, and
    // forces a fresh requestBlocks() — the new peer (or any survivor) can
    // now pick up the gap immediately rather than waiting for the next
    // poll tick.
    peerManager.onMessage("__disconnect__", (peer) => {
      // Core FinalizeNode: a gone peer's unserved getdata is discarded.
      this.getDataQueues.delete(peer);
      const peerKey = `${peer.host}:${peer.port}`;
      this.compactBlockManager.removePeer(peerKey);
      if (!this.running) return;
      if (this.hasCompletedInitialSync) {
        this.maybePromoteHighBandwidthPeers();
      }
      let cleared = 0;
      for (const [hashHex, pending] of this.state.pendingBlocks) {
        if (pending.peer === peerKey) {
          this.state.pendingBlocks.delete(hashHex);
          if (pending.height < this.state.nextHeightToRequest) {
            this.state.nextHeightToRequest = pending.height;
          }
          cleared++;
        }
      }
      // Drop the per-peer in-flight tracker so a reconnect starts fresh.
      // This is the core leak fix — without it, a reconnect at the same
      // host:port carries forward a stuck count.
      this.peerInFlight.delete(peerKey);
      // Erase downloadedBlockPeers references — these are advisory (used to
      // misbehavior-score the deliverer if validation later fails), and a
      // stale ref to a disconnected peer is useless.
      for (const [hashHex, key] of this.downloadedBlockPeers) {
        if (key === peerKey) {
          this.downloadedBlockPeers.delete(hashHex);
        }
      }
      // Whether or not we cleared pendings, the topology changed — re-run
      // requestBlocks so a surviving / freshly-connected peer can fill the
      // gap immediately rather than waiting for the next 1 s stall tick.
      // This is what closes the `pend=0 dl=1` deadlock above.
      if (!this.ibdComplete || cleared > 0) {
        this.requestBlocks();
      }
      if (cleared > 0) {
        console.log(
          `[disconnect-cleanup] cleared ${cleared} pending blocks from ${peerKey}`
        );
      }
    });

    // When new headers are fully processed (callback fires AFTER headerSync
    // has updated bestHeader), re-enter IBD if we have blocks to download.
    // This replaces the old "headers" message handler which suffered from a
    // race condition: the message handler ran before headerSync finished
    // processing headers asynchronously, so bestHeader was stale.
    // Pre-base header backfill done: release the held connect loop.
    this.headerSync.onPreBaseBackfillComplete(() => {
      if (!this.running) return;
      void this.processOrderedBlocks();
    });

    this.headerSync.onHeadersProcessed((newTipHeight: number) => {
      if (!this.running) return;
      // GAP2 fix (reorg-drop part 1/2): a heavier competing branch that forks
      // BELOW the active validated tip can have a header tip whose HEIGHT is at
      // or below the processing frontier (more work per block, fewer blocks),
      // so the height-only `newTipHeight >= nextHeightToProcess` test would miss
      // it and never re-enter the download path — leaving the fork's bridging
      // bodies unrequested. Also re-enter when the best header now carries MORE
      // WORK than the active validated tip (Bitcoin Core moves chain selection
      // on greater nChainWork, not greater height). `lowerDownloadFloorForFork`
      // inside `requestBlocks` then lowers the floor to the fork point. For a
      // normal extension this collapses to the original height condition.
      const bestHeader = this.headerSync.getBestHeader();
      const moreWorkThanActiveTip =
        bestHeader !== null &&
        this.chainStateManager !== null &&
        bestHeader.chainWork > this.chainStateManager.getBestBlock().chainWork;
      if (newTipHeight >= this.state.nextHeightToProcess || moreWorkThanActiveTip) {
        if (this.ibdComplete) {
          this.ibdComplete = false;
        }
        this.requestBlocks();
      }
    });

    this.headerSync.onPeerHeaderAnnounced((_peer, announcedHeight: number) => {
      if (!this.running || !this.hasCompletedInitialSync) return;
      if (announcedHeight >= this.state.nextHeightToProcess) {
        this.maybeHedgeTipBlock();
      }
    });
  }

  /** Clear any armed post-IBD tip-block hedge timer. */
  private clearTipHedgeTimer(): void {
    if (this.tipHedgeTimer) {
      clearTimeout(this.tipHedgeTimer);
      this.tipHedgeTimer = null;
    }
  }

  /** Record a block hash whose compact-block fetch/reconstruction failed or
   *  timed out so retries use MSG_WITNESS_BLOCK instead of looping on compact. */
  private markCompactFailed(hashHex: string): void {
    if (this.compactFailedBlocks.has(hashHex)) return;
    if (this.compactFailedBlocks.size >= MAX_COMPACT_FAILED_BLOCKS) {
      const oldest = this.compactFailedBlocks.values().next().value;
      if (oldest !== undefined) {
        this.compactFailedBlocks.delete(oldest);
      }
    }
    this.compactFailedBlocks.add(hashHex);
  }

  /** Whether a peer has negotiated BIP-152 compact blocks v2 (either via
   *  Peer.handleMessage pre/post-verack or BlockSync's sendcmpct listener). */
  private peerSupportsCompactV2(peer: Peer): boolean {
    if (peer.providesCmpctBlocks) return true;
    const peerKey = `${peer.host}:${peer.port}`;
    return this.compactBlockManager.getState(peerKey).peerVersion === COMPACT_BLOCK_VERSION_2;
  }

  /**
   * Promote up to MAX_HIGH_BANDWIDTH_PEERS (3) connected outbound peers to
   * BIP-152 high-bandwidth mode by sending `sendcmpct(enabled=true, version=2)`.
   * High-bandwidth peers push `cmpctblock` immediately upon mining/receiving a
   * new tip block without waiting for a `headers`/`inv` -> `getdata` RTT.
   */
  private maybePromoteHighBandwidthPeers(): void {
    if (!this.running || !this.hasCompletedInitialSync || !this.peerManager) {
      return;
    }
    if (this.compactBlockManager.getHighBandwidthPeerCount() >= MAX_HIGH_BANDWIDTH_PEERS) {
      return;
    }
    const candidates = this.getBlockDownloadPeers().filter((p) => {
      if (p.connType === "inbound" || p.connType === "feeler") return false;
      if (!this.peerSupportsCompactV2(p)) return false;
      const pk = `${p.host}:${p.port}`;
      return !this.compactBlockManager.isHighBandwidthPeer(pk);
    });
    for (const peer of candidates) {
      if (this.compactBlockManager.getHighBandwidthPeerCount() >= MAX_HIGH_BANDWIDTH_PEERS) {
        break;
      }
      const peerKey = `${peer.host}:${peer.port}`;
      const ok = peer.send({
        type: "sendcmpct",
        payload: { enabled: true, version: COMPACT_BLOCK_VERSION_2 },
      });
      if (ok) {
        this.compactBlockManager.sentSendCmpct(peerKey, true);
      }
    }
  }

  /** Arm a one-shot timer to hedge an undelivered post-IBD tip block after
   *  TIP_BLOCK_HEDGE_DELAY_MS (~1.5s). */
  private scheduleTipBlockHedge(requestedAt: number): void {
    if (!this.running || !this.hasCompletedInitialSync) return;
    const delay = Math.max(0, TIP_BLOCK_HEDGE_DELAY_MS - (Date.now() - requestedAt));
    this.clearTipHedgeTimer();
    this.tipHedgeTimer = setTimeout(() => {
      this.tipHedgeTimer = null;
      this.maybeHedgeTipBlock();
    }, delay);
    (this.tipHedgeTimer as { unref?: () => void }).unref?.();
  }

  /**
   * Hedge an undelivered post-IBD tip block to a second announcing peer once
   * TIP_BLOCK_HEDGE_DELAY_MS has elapsed since initial request.
   */
  private maybeHedgeTipBlock(): void {
    if (
      !this.running ||
      !this.hasCompletedInitialSync ||
      !this.peerManager ||
      this.syncHalted !== null
    ) {
      return;
    }
    const critEntry = this.headerSync.getHeaderByHeight(this.state.nextHeightToProcess);
    if (!critEntry) return;
    const critHashHex = critEntry.hash.toString("hex");
    if (this.state.downloadedBlocks.has(critHashHex)) return;
    const pending = this.state.pendingBlocks.get(critHashHex);
    if (!pending) return;

    const now = Date.now();
    const age = now - pending.requestedAt;
    if (age < TIP_BLOCK_HEDGE_DELAY_MS) {
      this.scheduleTipBlockHedge(pending.requestedAt);
      return;
    }
    if (!pending.hedgedPeers) {
      pending.hedgedPeers = new Set();
    }
    if (pending.hedgedPeers.size >= MAX_TIP_BLOCK_HEDGES) return;
    if (pending.lastHedgeAt !== undefined && now - pending.lastHedgeAt < TIP_BLOCK_HEDGE_DELAY_MS) {
      return;
    }

    const candidates = this.getBlockDownloadPeers()
      .filter((p) => {
        const pk = `${p.host}:${p.port}`;
        if (pk === pending.peer || pending.hedgedPeers!.has(pk)) return false;
        const pi = this.peerInFlight.get(pk);
        if (pi && (pi.stallTimeout >= MAX_STALL_TIMEOUT || pi.cooldownUntil > now)) {
          return false;
        }
        return typeof p.bestKnownHeight === "number" && p.bestKnownHeight >= pending.height;
      })
      .sort((a, b) => {
        const aOut = a.connType === "inbound" || a.connType === "feeler" ? 1 : 0;
        const bOut = b.connType === "inbound" || b.connType === "feeler" ? 1 : 0;
        if (aOut !== bOut) return aOut - bOut;
        const aInfo = this.peerInFlight.get(`${a.host}:${a.port}`);
        const bInfo = this.peerInFlight.get(`${b.host}:${b.port}`);
        return (aInfo?.stallTimeout ?? BASE_STALL_TIMEOUT) - (bInfo?.stallTimeout ?? BASE_STALL_TIMEOUT);
      });

    const hedgePeer = candidates[0];
    if (!hedgePeer) return;

    const hedgeKey = `${hedgePeer.host}:${hedgePeer.port}`;
    pending.hedgedPeers.add(hedgeKey);
    pending.lastHedgeAt = now;
    // Hedge always asks for MSG_WITNESS_BLOCK directly so we race full-block
    // delivery against any slow peer or compact-block round-trip.
    this.sendGetData(hedgePeer, [critEntry.hash], false);
    if (pending.hedgedPeers.size < MAX_TIP_BLOCK_HEDGES) {
      this.scheduleTipBlockHedge(now);
    }
  }

  /** Fallback to a tracked full-block getdata when compact block reconstruction
   *  fails (e.g., short-ID collision or malformed partial block). */
  private fallbackFullBlockFromCompact(
    peer: Peer,
    blockHash: Buffer,
    hashHex: string,
    height: number
  ): void {
    const peerKey = `${peer.host}:${peer.port}`;
    this.markCompactFailed(hashHex);
    this.compactBlockManager.clearPendingBlockTxn(peerKey, hashHex);
    const existingPending = this.state.pendingBlocks.get(hashHex);
    if (existingPending) {
      existingPending.compactRequested = false;
      existingPending.blockTxnRequestedAt = undefined;
    } else if (!this.state.downloadedBlocks.has(hashHex)) {
      let peerInfo = this.peerInFlight.get(peerKey);
      if (!peerInfo) {
        peerInfo = {
          count: 0,
          lastResponse: 0,
          stallTimeout: BASE_STALL_TIMEOUT,
          blocksDelivered: 0,
          cooldownUntil: 0,
        };
        this.peerInFlight.set(peerKey, peerInfo);
      }
      const now = Date.now();
      this.state.pendingBlocks.set(hashHex, {
        height,
        peer: peerKey,
        requestedAt: now,
        timeout: TIP_BLOCK_STALL_TIMEOUT,
      });
      peerInfo.count++;
      if (height === this.state.nextHeightToProcess && this.hasCompletedInitialSync) {
        this.scheduleTipBlockHedge(now);
      }
    }
    this.sendGetData(peer, [blockHash], false);
  }

  /**
   * Handle an incoming BIP-152 cmpctblock message: accept the embedded header,
   * reconstruct from Mempool in O(|mempool|) SipHash lookups, and connect
   * immediately (or request only missing txs via getblocktxn).
   */
  private async handleCompactBlock(peer: Peer, payload: CmpctBlockPayload): Promise<void> {
    const header = payload.header;
    const blockHash = getBlockHash(header);
    const hashHex = blockHash.toString("hex");
    const peerKey = `${peer.host}:${peer.port}`;

    if (
      this.state.downloadedBlocks.has(hashHex) ||
      this.reconstructingCompactBlocks.has(hashHex) ||
      this.compactBlockManager.hasAnyPendingBlockTxn(hashHex)
    ) {
      return;
    }

    this.reconstructingCompactBlocks.add(hashHex);
    this.beginBlockConnectCriticalSection();
    try {
      let headerEntry = this.headerSync.getHeader(blockHash);
      // Known-invalid block: never fetch or reconstruct again (Core BLOCK_CACHED_INVALID).
      if (headerEntry?.status === "invalid") return;

      if (!headerEntry) {
        const parentEntry = this.headerSync.getHeader(header.prevBlock);
        if (parentEntry) {
          const claimed = parentEntry.chainWork + this.headerSync.getHeaderWork(header.bits);
          const minPowChecked = claimed >= this.headerSync.getAntiDoSWorkThreshold();
          await this.headerSync.processHeaders([header], peer, minPowChecked);
          headerEntry = this.headerSync.getHeader(blockHash);
          if (!headerEntry) {
            if (minPowChecked) {
              peer.misbehaving(100, "block-invalid-header");
            }
            return;
          }
        } else {
          // Unknown parent: ask for headers so BlockSync takes over normally.
          this.headerSync.requestHeaders(peer, true);
          return;
        }
      }

      peer.updateSyncedHeaders?.(headerEntry.height);

      // Already connected on the active chain: nothing to reconstruct.
      if (
        headerEntry.height < this.state.nextHeightToProcess &&
        this.isAncestorOfActiveTip(blockHash, headerEntry.height)
      ) {
        return;
      }

      const tipHeight = this.state.nextHeightToProcess - 1;
      const depth = tipHeight - headerEntry.height;
      if (depth > MAX_CMPCTBLOCK_DEPTH) {
        console.log(
          `Ignoring cmpctblock from ${peer.host}:${peer.port} — ` +
          `depth=${depth} exceeds MAX_CMPCTBLOCK_DEPTH=${MAX_CMPCTBLOCK_DEPTH} ` +
          `(hash=${hashHex.slice(0, 16)})`
        );
        return;
      }

      const partial = this.compactBlockManager.startBlockReconstruction(
        payload,
        hashHex,
        peerKey,
        Math.max(0, depth)
      );
      if (!partial) {
        this.fallbackFullBlockFromCompact(peer, blockHash, hashHex, headerEntry.height);
        return;
      }

      const mempoolView = this.mempool ?? {
        getTransaction: () => null,
        getAllEntries: () => [],
      };
      const missing = this.compactBlockManager.tryFillFromMempool(partial, mempoolView);

      if (missing.length === 0) {
        this.compactBlockManager.clearPendingBlockTxn(peerKey, hashHex);
        const segwitActive = headerEntry.height >= this.params.segwitHeight;
        const reconstructed = partial.getBlock(segwitActive);
        if (reconstructed) {
          await this.handleBlock(peer, reconstructed);
          return;
        }
        // Short-ID collision failed merkle/witness validation: fetch full block.
        this.fallbackFullBlockFromCompact(peer, blockHash, hashHex, headerEntry.height);
        return;
      }

      // Request only the missing transactions via getblocktxn, keeping the block
      // tracked in pendingBlocks so stall/hedge/disconnect recovery still applies.
      const now = Date.now();
      const existingPending = this.state.pendingBlocks.get(hashHex);
      if (!existingPending) {
        let peerInfo = this.peerInFlight.get(peerKey);
        if (!peerInfo) {
          peerInfo = {
            count: 0,
            lastResponse: 0,
            stallTimeout: BASE_STALL_TIMEOUT,
            blocksDelivered: 0,
            cooldownUntil: 0,
          };
          this.peerInFlight.set(peerKey, peerInfo);
        }
        this.state.pendingBlocks.set(hashHex, {
          height: headerEntry.height,
          peer: peerKey,
          requestedAt: now,
          timeout: TIP_BLOCK_STALL_TIMEOUT,
          compactRequested: true,
          blockTxnRequestedAt: now,
        });
        peerInfo.count++;
        peer.addBlockInFlight(hashHex);
        if (headerEntry.height === this.state.nextHeightToProcess && this.hasCompletedInitialSync) {
          this.scheduleTipBlockHedge(now);
        }
      } else {
        existingPending.compactRequested = true;
        existingPending.blockTxnRequestedAt = now;
      }
      const req = this.compactBlockManager.createGetBlockTxn(blockHash, missing);
      if (!peer.send({ type: "getblocktxn", payload: req })) {
        this.fallbackFullBlockFromCompact(peer, blockHash, hashHex, headerEntry.height);
      }
    } finally {
      this.endBlockConnectCriticalSection();
      this.reconstructingCompactBlocks.delete(hashHex);
    }
  }

  /**
   * Handle an incoming BIP-152 blocktxn response: complete compact block
   * reconstruction and immediately connect via handleBlock.
   */
  private async handleBlockTxn(peer: Peer, payload: BlockTxnPayload): Promise<void> {
    const peerKey = `${peer.host}:${peer.port}`;
    const hashHex = payload.blockHash.toString("hex");
    // Ignore unsolicited, duplicate, or late blocktxn messages for which we
    // did not request missing transactions from this peer.
    if (!this.compactBlockManager.hasPendingBlockTxn(peerKey, hashHex)) {
      return;
    }
    const headerEntry = this.headerSync.getHeader(payload.blockHash);
    const segwitActive = headerEntry ? headerEntry.height >= this.params.segwitHeight : true;
    const block = this.compactBlockManager.handleBlockTxn(peerKey, payload, segwitActive);
    if (block) {
      await this.handleBlock(peer, block);
      return;
    }
    if (
      headerEntry &&
      headerEntry.status !== "invalid" &&
      !this.state.downloadedBlocks.has(hashHex) &&
      !(
        headerEntry.height < this.state.nextHeightToProcess &&
        this.isAncestorOfActiveTip(payload.blockHash, headerEntry.height)
      )
    ) {
      this.fallbackFullBlockFromCompact(peer, payload.blockHash, hashHex, headerEntry.height);
    }
  }

  /**
   * Process a received block message from a peer.
   */
  async handleBlock(peer: Peer, block: Block): Promise<void> {
    this.beginBlockConnectCriticalSection();
    try {
      await this.handleBlockInner(peer, block);
    } finally {
      this.endBlockConnectCriticalSection();
    }
  }

  private async handleBlockInner(peer: Peer, block: Block): Promise<void> {
    const blockHash = getBlockHash(block.header);
    const hashHex = blockHash.toString("hex");
    const peerKey = `${peer.host}:${peer.port}`;

    // Core net_processing.cpp ProcessMessage "block": IsBlockMutated on
    // receipt, BEFORE any download state, header or buffer is touched,
    // whenever the parent is known (the segwit rule set is
    // DeploymentActiveAfter(prev, SEGWIT)). A mutated body says nothing about
    // the block: punish the sender, free only its request, re-request from
    // another peer; never buffer the body and never mark the block.
    const parentEntry = this.headerSync.getHeader(block.header.prevBlock);
    if (parentEntry) {
      const why = blockMutation(block, parentEntry.height + 1 >= this.params.segwitHeight);
      if (why !== null) {
        this.rejectMutatedOnReceipt(peer, peerKey, hashHex, parentEntry.height + 1, why);
        return;
      }
    }

    // Check if we requested this block
    const pending = this.state.pendingBlocks.get(hashHex);
    if (!pending) {
      // Unrequested block - could be from inv response post-IBD
      // Check if it's the next block we need
      let headerEntry = this.headerSync.getHeader(blockHash);
      if (!headerEntry && parentEntry) {
        // A block whose header we have not seen yet, but whose PARENT we know
        // (a miner's block pushed before its header, BBH / rustoshi RU-5).
        // Core ProcessNewBlock -> AcceptBlock -> AcceptBlockHeader accepts the
        // header from the block itself; min_pow_checked is set when the claimed
        // work clears the anti-DoS threshold (net_processing.cpp "block":
        // prev_block->nChainWork + GetBlockProof >= GetAntiDoSWorkThreshold()).
        // A header that fails its checks is Core BLOCK_INVALID_HEADER (punish);
        // a low-work one is BLOCK_HEADER_LOW_WORK (ignored, not punished).
        const claimed = parentEntry.chainWork + this.headerSync.getHeaderWork(block.header.bits);
        const minPowChecked = claimed >= this.headerSync.getAntiDoSWorkThreshold();
        await this.headerSync.processHeaders([block.header], peer, minPowChecked);
        headerEntry = this.headerSync.getHeader(blockHash);
        if (!headerEntry) {
          if (minPowChecked) {
            peer.misbehaving(100, "block-invalid-header");
          }
          return;
        }
      }
      if (headerEntry) {
        // Body from this peer for a header we know: last common block
        // (getpeerinfo.synced_blocks) plus last common header.
        peer.updateSyncedBlocks?.(headerEntry.height);
      }
      if (!headerEntry) {
        // Neither the block's header nor its parent is known. Core:
        // AcceptBlockHeader -> "prev-blk-not-found" (BLOCK_MISSING_PREV) ->
        // MaybePunishNodeForBlock -> Misbehaving.
        // G17 fix: score the peer so it cannot flood us with garbage blocks.
        peer.misbehaving(100, "block-invalid-header");
        return;
      }

      // A body for a block already known invalid: Core AcceptBlockHeader
      // answers "duplicate-invalid" (BLOCK_CACHED_INVALID) and never stores or
      // re-validates it. Drop it without punishing (inbound announcement of a
      // cached-invalid block is not punished in Core).
      if (headerEntry.status === "invalid") {
        return;
      }

      // G19c: fTooFarAhead — Core's MIN_BLOCKS_TO_KEEP=288 cap.
      // Unrequested blocks that are more than 288 heights ahead of the
      // active tip cannot advance chain selection soon and could be used
      // for memory exhaustion.  Silently ignore them.
      // Core: if (!fRequested && fTooFarAhead) return true;  (validation.cpp:4325)
      const activeHeight = this.state.nextHeightToProcess - 1;
      const fTooFarAhead = headerEntry.height > activeHeight + MIN_BLOCKS_TO_KEEP;
      if (fTooFarAhead) {
        return;
      }

      // GAP3 fix (reorg-drop part 2/2): a below-frontier competing-fork body
      // delivered unsolicited (inv-driven, post-IBD) must NOT be dropped by the
      // `height >= nextHeightToProcess` gate below — it is a bridging body the
      // reorg dispatch needs on disk. Persist it as a side branch; the fork tip
      // (which is at/above the frontier) then drives the reorg.
      if (await this.maybeStoreForkBody(block, blockHash, hashHex, peerKey)) {
        await this.processOrderedBlocks();
        return;
      }

      // Store it if it's useful and we have room in the buffer
      if (headerEntry.height >= this.state.nextHeightToProcess &&
          this.state.downloadedBlocks.size < MAX_DOWNLOADED_BUFFER) {
        this.state.downloadedBlocks.set(hashHex, block);
        this.downloadedBlockPeers.set(hashHex, peerKey); // G16: track peer source
        // Try to process blocks in order
        await this.processOrderedBlocks();
      }
      return;
    }

    // Remove from pending
    this.state.pendingBlocks.delete(hashHex);
    this.compactFailedBlocks.delete(hashHex);
    this.compactBlockManager.clearPendingBlockTxn(peerKey, hashHex);
    if (pending.peer !== peerKey) {
      this.compactBlockManager.clearPendingBlockTxn(pending.peer, hashHex);
    }
    if (pending.height === this.state.nextHeightToProcess) {
      this.clearTipHedgeTimer();
    }
    peer.removeBlockInFlight(hashHex);
    // Clear any raced/duplicate in-flight markers for this block on other peers
    // (including pending.peer when a second peer delivered the block first).
    if (this.peerManager) {
      for (const connectedPeer of this.peerManager.getConnectedPeers()) {
        connectedPeer.removeBlockInFlight?.(hashHex);
      }
    }
    peer.updateSyncedBlocks?.(pending.height);

    // Decrement the in-flight count on the peer that actually held the pending
    // assignment (pending.peer), not an unrelated peer that raced delivery.
    const assignedPeerInfo = this.peerInFlight.get(pending.peer);
    if (assignedPeerInfo) {
      assignedPeerInfo.count = Math.max(0, assignedPeerInfo.count - 1);
    }

    // Update delivery quality tracking on the peer that delivered the block.
    const peerInfo = this.peerInFlight.get(peerKey);
    if (peerInfo) {
      peerInfo.lastResponse = Date.now();
      peerInfo.blocksDelivered++;
      // Decay timeout on successful response
      peerInfo.stallTimeout = Math.max(
        BASE_STALL_TIMEOUT,
        Math.floor(peerInfo.stallTimeout * 0.9)
      );
    }

    // Store in downloaded blocks
    this.state.downloadedBlocks.set(hashHex, block);
    this.downloadedBlockPeers.set(hashHex, peerKey); // G16: track peer source

    // GAP3 fix (reorg-drop part 2/2): if this is a competing-fork body BELOW
    // the active processing frontier (a bridging body the fork-aware download
    // floor of part 1 pulled in), persist it to disk as a side branch and stop
    // here — the reorg dispatch reads it back from disk when the fork TIP
    // connects. Post-IBD only; a normal active-chain / fork-tip block returns
    // false and follows the usual ordered-connect path below unchanged.
    if (await this.maybeStoreForkBody(block, blockHash, hashHex)) {
      // The fork tip may already be buffered; let processOrderedBlocks fire the
      // reorg if so, and request any still-missing bridging/tip bodies.
      await this.processOrderedBlocks();
      this.requestBlocks();
      return;
    }

    // Try to process blocks in order
    await this.processOrderedBlocks();

    // Request more blocks if needed
    this.requestBlocks();
  }

  /**
   * A block body that failed Core's IsBlockMutated on receipt (witness
   * stripped / swapped, merkle mismatch, CVE-2012-2459 duplicate). Core
   * (net_processing.cpp ProcessMessage "block"): Misbehaving(peer, "mutated
   * block"), RemoveBlockRequest(hash, peer), return. The block is NOT marked
   * failed (validation.cpp InvalidBlockFound skips BLOCK_MUTATED) and the body
   * is not buffered, so the same hash is fetched again from another peer.
   *
   * Before 2026-10-08 the body was buffered, failed connect with a
   * non-verdict, was discarded and re-requested -- from the same peer, which
   * was never punished: one peer serving one witness-stripped block held the
   * node at height-1 forever (fleet-conformance MAL).
   *
   * The sender is disconnected by misbehaving(), so its other requests are
   * freed too (Core FinalizeNode releases a peer's vBlocksInFlight) instead of
   * waiting out the 120 s stall timeout.
   */
  private rejectMutatedOnReceipt(
    peer: Peer,
    peerKey: string,
    hashHex: string,
    height: number,
    why: string
  ): void {
    const mine = this.state.pendingBlocks.get(hashHex);
    const freedHere = mine !== undefined && mine.peer === peerKey;
    console.warn(
      `[mutated-block] ${hashHex.slice(0, 16)} height=${height} from ${peerKey}: ${why} ` +
        `-- punishing the sender, block NOT marked, re-requesting from another peer`
    );
    peer.misbehaving(100, `mutated block: ${why}`);
    if (!peer.shouldDisconnect && !freedHere) return; // noban / manual peer
    let lowest = Infinity;
    let freed = 0;
    for (const [h, req] of this.state.pendingBlocks) {
      if (req.peer !== peerKey) continue;
      // A noban/manual peer stays connected: free only the mutated request.
      if (!peer.shouldDisconnect && h !== hashHex) continue;
      this.state.pendingBlocks.delete(h);
      peer.removeBlockInFlight(h);
      freed++;
      if (req.height < lowest) lowest = req.height;
    }
    const info = this.peerInFlight.get(peerKey);
    if (info) info.count = Math.max(0, info.count - freed);
    if (lowest !== Infinity && lowest < this.state.nextHeightToRequest) {
      this.state.nextHeightToRequest = Math.max(lowest, this.state.nextHeightToProcess);
    }
    this.requestBlocks();
  }

  /**
   * Persist a competing-fork ("side-branch") block body so a later reorg can
   * read it back.
   *
   * A block whose height is BELOW the active processing frontier is not on the
   * active chain right now, but a future heavier sibling may trigger a reorg.
   * The reorg dispatch (`handleReorgUtxoAndCollect`, step 3) reconnects the
   * intermediate fork blocks by reading their bodies via `db.getBlock` — so the
   * bridging fork bodies MUST be on disk before the fork tip connects.
   *
   * Pre-fix (reorg-drop part 2 gap, GAP3) the submitblock path stored these via
   * `injectBlock`'s inline side-branch code, but the live P2P receive path
   * (`handleBlock`) only ever buffered downloaded blocks in the in-memory
   * `downloadedBlocks` map. A below-tip heavier fork arriving over P2P therefore
   * had its bridging bodies (forkPoint+1 .. activeTip) live ONLY in RAM; when the
   * fork tip reached `connectBlock`, the reorg dispatch's `db.getBlock` lookups
   * returned null → "intermediate block body missing" → fall back to the legacy
   * in-place connect → permanent `view-out-of-sync` wedge. This helper is the
   * shared store used by BOTH paths so the bodies reach disk identically.
   *
   * Idempotent: `db.putBlock` is hash-keyed, so re-storing the same body is a
   * no-op except for write amplification. Best-effort: a put failure surfaces
   * later as a "missing block" reorg-dispatch log line, never chain-state
   * corruption. Mirrors Bitcoin Core's AcceptBlock, which writes a valid block
   * body to disk regardless of whether it is on the active chain
   * (validation.cpp::AcceptBlock → SaveBlockToDisk).
   */
  private async storeSideBranchBlock(
    block: Block,
    blockHash: Buffer,
    hashHex: string
  ): Promise<void> {
    try {
      await this.db.putBlock(blockHash, serializeBlock(block));
      // W109 FIX-33: set BLOCK_HAVE_DATA (8) in the block index after writing
      // the body so FindMostWorkChain / prune / AssumeUTXO see HAVE_DATA on
      // these blocks. Mirrors Core blockstorage.cpp::WriteBlock which sets
      // BLOCK_HAVE_DATA before the dirty-index flush.
      const sideBranchIdx = await this.db.getBlockIndex(blockHash);
      if (sideBranchIdx && !(sideBranchIdx.status & 8 /* HAVE_DATA */)) {
        await this.db.updateBlockStatus(
          blockHash,
          sideBranchIdx.status | 8 /* HAVE_DATA */,
        );
      }
    } catch (err) {
      console.warn(
        `[side-branch] failed to store side-branch block ${hashHex.slice(0, 16)}: ${
          err instanceof Error ? err.message : String(err)
        }`
      );
    }
  }

  /**
   * GAP3 fix (reorg-drop part 2/2): route a passively-received P2P block that is
   * a competing-fork body BELOW the active processing frontier through the same
   * side-branch storage the submitblock path uses, instead of dropping it or
   * leaving it stranded in the in-memory download buffer.
   *
   * Returns true when the block was handled as a side-branch body (the caller
   * must NOT additionally buffer/connect it on the active frontier); false when
   * the block is a normal active-frontier block and should follow the usual
   * download-buffer + `processOrderedBlocks` path unchanged.
   *
   * Gated to POST-IBD only (mirrors blockbrew part 2, which keeps raw
   * ConnectBlock during IBD and only routes through the side-branch-aware
   * ProcessSubmittedBlock at/after the tip): during initial sync blocks arrive
   * in order and extend the tip; competing forks below the tip are a
   * steady-state / at-tip phenomenon, and `requestBlocks`'s fork-aware floor
   * (part 1) only lowers below the active tip once a heavier header chain is
   * known. The active-tip EXTENSION path is untouched — a block at/above the
   * frontier returns false immediately, so normal IBD + steady-state extension
   * connect exactly as before (invariant 1).
   *
   * Once the bridging bodies are on disk, the fork TIP block (which IS at/above
   * the frontier and so connects through `connectBlock`) drives the existing
   * pre-connect reorg dispatch (`handleReorgUtxoAndCollect`) which reads those
   * bodies back and switches the active tip to the heavier branch — the same
   * reorg machinery `invalidateblock` → `resyncFrontierAfterRollback` exercises.
   */
  private async maybeStoreForkBody(
    block: Block,
    blockHash: Buffer,
    hashHex: string,
    peerKey?: string
  ): Promise<boolean> {
    // Only side-branch a competing fork once the node has synced at least once
    // (NOT during genuine initial IBD). Use the one-way hasCompletedInitialSync
    // latch, NOT ibdComplete — the latter is transiently flipped false when a
    // heavier fork is discovered (onHeadersProcessed), which previously left
    // every bridging fork body un-persisted -> connectBlock found null on disk
    // -> view-out-of-sync wedge (the original blocker re-manifesting).
    if (!this.hasCompletedInitialSync) return false;
    if (!this.chainStateManager) return false;

    const headerEntry = this.headerSync.getHeader(blockHash);
    if (!headerEntry) return false;

    // Only below-frontier blocks are side-branch bodies; at/above the frontier
    // is the normal active-chain (or fork-tip) path → leave it to the caller.
    if (headerEntry.height >= this.state.nextHeightToProcess) return false;

    // Confirm this is a genuine competing-fork body, NOT a block on the active
    // validated chain (a re-delivered active-chain body must not be treated as a
    // side branch). We walk the active validated chain's ancestry down to this
    // block's height and compare the hash at that height: if it differs, this is
    // a fork body. (Bitcoin Core CChain::Contains / FindFork.)
    const activeTip = this.chainStateManager.getBestBlock();
    let onActiveChain = false;
    {
      let cursor: HeaderChainEntry | undefined = this.headerSync.getHeader(
        activeTip.hash
      );
      let steps = 0;
      while (cursor && steps <= this.reorgDepthCap()) {
        if (cursor.height === headerEntry.height) {
          onActiveChain = cursor.hash.equals(blockHash);
          break;
        }
        if (cursor.height < headerEntry.height) break; // walked past it
        if (cursor.height === 0) break;
        cursor = this.headerSync.getHeader(cursor.header.prevBlock);
        steps++;
      }
    }
    if (onActiveChain) return false; // active-chain body — normal handling

    // Genuine below-frontier competing-fork body: persist it to disk so the
    // reorg dispatch can read it when the fork tip connects, then drop the
    // in-memory copy (it will be re-read from disk during the reorg).
    await this.storeSideBranchBlock(block, blockHash, hashHex);
    this.forkBodiesOnDisk.add(hashHex);
    const source = peerKey ?? this.downloadedBlockPeers.get(hashHex);
    if (source !== undefined) {
      this.forkBodySource.delete(hashHex);
      this.forkBodySource.set(hashHex, source);
      if (this.forkBodySource.size > BlockSync.FORK_BODY_SOURCE_MAX) {
        const oldest = this.forkBodySource.keys().next().value;
        if (oldest !== undefined) this.forkBodySource.delete(oldest);
      }
    }
    this.state.downloadedBlocks.delete(hashHex);
    this.downloadedBlockPeers.delete(hashHex);
    console.log(
      `[fork-body] stored competing-fork body height=${headerEntry.height} ` +
        `hash=${hashHex.slice(0, 16)} below active frontier ` +
        `${this.state.nextHeightToProcess} as a side branch (reorg pending fork tip)`
    );
    return true;
  }

  /**
   * Inject a block directly (e.g. from submitblock RPC) without a peer.
   * Clears any pending request for this block and stores it in the download
   * buffer for in-order processing.
   */
  async injectBlock(block: Block): Promise<string | null> {
    // Core ProcessNewBlock: AcceptBlock (the "already have it?" decision) and
    // ActivateBestChain run under cs_main, so a submitblock racing the SAME
    // block over P2P sees either "not yet stored" (and connects it itself ->
    // null) or "stored/connected" (-> "duplicate"), never a half-connected
    // in-between. This used to run unlocked: when the P2P loop held
    // `processing` mid-connect of the block, the processOrderedBlocks() call
    // below returned at once, the frontier had not advanced yet, no connect
    // error was recorded, and the classifier answered "rejected" for a valid
    // block (fleet-conformance SUBP2P finding 6, 2026-10-08). Hold the chain
    // lock for the whole decision + connect.
    return this.withChainLock(() => this.injectBlockLocked(block));
  }

  /** Connect buffered in-order bodies while the caller holds the chain lock
   *  (processOrderedBlocks' guards, minus the `processing` re-entry check). */
  private async processOrderedBlocksLocked(): Promise<void> {
    if (this.stopRequested || isFatal() || this.syncHalted !== null ||
        this.utxoScanPause > 0 || this.holdForPreBaseHeaders()) {
      return;
    }
    await this.processOrderedBlocksInner(true);
  }

  private async injectBlockLocked(block: Block): Promise<string | null> {
    this.beginBlockConnectCriticalSection();
    try {
      return await this.injectBlockLockedInner(block);
    } finally {
      this.endBlockConnectCriticalSection();
    }
  }

  private async injectBlockLockedInner(block: Block): Promise<string | null> {
    const blockHash = getBlockHash(block.header);
    const hashHex = blockHash.toString("hex");

    // Per-submission reset of the shared connect-error scratchpad.
    //
    // `lastConnectError` is a BlockSync-instance field that `connectBlock`
    // populates on a failed connect (validation.cpp-style reject reason) and
    // the BIP-22 classifier at the tail of this method reads back to map into
    // a submitblock result string ("bad-txns-nonfinal", etc).  `connectBlock`
    // clears it at its own start (line ~3127), so the *connect decision* is
    // always per-block.  But when a submitted block never reaches
    // `connectBlock` — e.g. its header is a competing sibling that is not the
    // active header at its height, so `processOrderedBlocksInner` can't find
    // its body and breaks without connecting — the classifier below would read
    // the STALE reason left by a PREVIOUS rejected block and wrongly report it
    // for THIS block.  A single non-final-locktime rejection would then poison
    // every subsequent submitblock with "bad-txns-nonfinal".  Finality is a
    // pure per-tx property in Core (IsFinalTx, consensus/tx_verify.cpp — no
    // persisted state), so this scratchpad must be scoped per submission.
    // Reset it here, mirroring the per-block reset connectBlock already does
    // for the P2P/connect path.
    this.lastConnectError = "";
    // Same per-submission scoping for the deferral marker: a deferral from a
    // previous submitblock must not be reported against this one.
    this.lastConnectDeferred = false;
    this.lastConnectFailedIntermediate = null;

    let headerEntry = this.headerSync.getHeader(blockHash);
    // Core AcceptBlockHeader: a known header flagged failed answers
    // "duplicate-invalid" (BLOCK_CACHED_INVALID) — never re-validated, never
    // reconnected (submitblock of an invalidateblock'ed block).
    if (headerEntry && headerEntry.status === "invalid") {
      return "duplicate-invalid";
    }
    // ...and a new header whose parent is failed is "bad-prevblk".
    if (!headerEntry) {
      const parentEntry = this.headerSync.getHeader(block.header.prevBlock);
      if (parentEntry && parentEntry.status === "invalid") {
        return "bad-prevblk";
      }
    }
    if (!headerEntry) {
      // Header not known yet — try to accept it directly from the block.
      // This allows submitblock to work even when header sync is stalled
      // (e.g. after IBD completes but chain work hasn't reached nMinimumChainWork,
      // causing the anti-DoS PRESYNC to block new headers from peers).
      // minPowChecked=true: Core's submitblock calls
      // ProcessNewBlock(..., /*min_pow_checked=*/true, ...) (rpc/mining.cpp);
      // a locally submitted block is not subject to the P2P anti-DoS
      // threshold. processHeaders refuses every header handed in with
      // `false`, so passing `false` here would refuse every new header
      // submitblock brings.
      const accepted = await this.headerSync.processHeaders([block.header], null, true);
      if (accepted > 0) {
        headerEntry = this.headerSync.getHeader(blockHash);
      }
      if (!headerEntry) {
        return "inconclusive"; // Still unknown (orphan or invalid header)
      }
      // Re-enter IBD if we were past it, since we now have new headers
      if (this.ibdComplete && headerEntry.height >= this.state.nextHeightToProcess) {
        this.ibdComplete = false;
      }
    }

    // Below the processing frontier: either a block we already hold, or a
    // side-branch block that does not out-work the active tip.
    if (headerEntry.height < this.state.nextHeightToProcess) {
      // Core submitblock (rpc/mining.cpp) answers "duplicate" only when
      // ProcessNewBlock reports new_block=false, i.e. AcceptBlock found
      // BLOCK_HAVE_DATA already set (fAlreadyHave). A side-branch block seen
      // for the first time is written to disk (new_block=true) but not
      // connected, so BlockChecked never fires for it and the answer is
      // "inconclusive".
      if (await this.db.hasBlock(blockHash)) {
        return "duplicate";
      }
      // Side-branch storage: persist the block body even though it's
      // not on the active chain right now (see storeSideBranchBlock for
      // the full rationale — a future heavier sibling reorg reads the
      // bridging bodies back via db.getBlock).
      await this.storeSideBranchBlock(block, blockHash, hashHex);
      return "inconclusive";
    }

    // Reject blocks that are too far ahead of the processing frontier.
    // Without this check, a fast feeder (submitblock at 20+ blk/s) fills the
    // downloadedBlocks Map with thousands of out-of-order blocks, causing
    // unbounded RSS growth (~1.7MB/block * 5000 blocks = 8.5GB).
    // Allow the next block to process and a small buffer ahead of it.
    if (headerEntry.height > this.state.nextHeightToProcess + MAX_DOWNLOADED_BUFFER &&
        this.state.downloadedBlocks.size >= MAX_DOWNLOADED_BUFFER) {
      return "inconclusive"; // Signal caller to retry later
    }

    // Clear any pending request for this block
    const pending = this.state.pendingBlocks.get(hashHex);
    if (pending) {
      this.state.pendingBlocks.delete(hashHex);
      const peerInfo = this.peerInFlight.get(pending.peer);
      if (peerInfo) {
        peerInfo.count = Math.max(0, peerInfo.count - 1);
      }
    }

    console.log(`INJECT: block height=${headerEntry.height} hash=${hashHex.slice(0, 16)} (submitblock)`);

    // Store in downloaded blocks
    this.state.downloadedBlocks.set(hashHex, block);

    // Snapshot height before processing so we can detect if the block
    // was rejected (processOrderedBlocks is void — failure is implicit).
    const heightBefore = this.state.nextHeightToProcess;
    const injectedHeight = headerEntry.height;

    // Try to process blocks in order (we hold the chain lock; withChainLock
    // kicks the loop and requestBlocks() when it releases it)
    await this.processOrderedBlocksLocked();

    // BIP-22 rejection propagation: if the injected block was next in line
    // but nextHeightToProcess did not advance, connectBlock rejected it.
    // Propagate the rejection reason as a BIP-22 string so the caller
    // (submitblock RPC) can return the right error rather than null (= success).
    // Without this, the harness sees chain-height unchanged → classifies as
    // "accept (chain didn't advance)" which is incorrect.
    if (injectedHeight === heightBefore && this.state.nextHeightToProcess <= heightBefore) {
      const err = this.lastConnectError;
      const errL = err.toLowerCase();
      // Not validated, not rejected: the connect loop is held for the
      // snapshot pre-base header backfill, or a consensus check refused to
      // decide on a missing ancestor header. BIP-22 "inconclusive".
      if (this.headerSync.hasPreBaseHeaderGap() || errL.includes("missing-ancestor-header")) {
        return "inconclusive";
      }
      // The failure was a reorg intermediate's, not this block's: Core's
      // BlockChecked fired for the intermediate, so submitblock of the fork
      // tip is "inconclusive" (the tip is a failed child, never checked).
      // (Cast: TS keeps the per-submission `= null` narrowing across the await.)
      const failedInterm = this.lastConnectFailedIntermediate as Buffer | null;
      if (failedInterm && !failedInterm.equals(blockHash)) {
        return "inconclusive";
      }
      if (errL.includes("non-final") || errL.includes("nonfinal") || errL.includes("bad-txns-nonfinal") ||
          errL.includes("sequence locks not satisfied") || errL.includes("sequence lock")) {
        return "bad-txns-nonfinal";
      }
      // Gate 6: a system fault / the AbortNode latch is not a BIP-22 reject
      // reason. Return the bare fatal token; submitblock answers
      // RPC_VERIFY_ERROR (-25) for it.
      if (isFatal() || err.startsWith(FATAL_ERROR_TOKEN)) {
        return FATAL_ERROR_TOKEN;
      }
      if (err) {
        // Map other connectBlock failures to BIP-22 strings.
        return bip22FromConnectError(err);
      }
      // The block was next in line and the tip did NOT advance, but
      // connectBlock recorded no reason. Falling through to `return null`
      // here reported SUCCESS for a block that was never connected — the
      // exact outcome the comment above says must not happen.
      //
      // Measured 2026-08-05: hotbuns at 960958, fleet tip 961165,
      // `submitblock <961059>` returned {"result":null} and the tip stayed at
      // 960958. Nothing in the response distinguished it from a real accept,
      // so the node looked healthy while silently refusing to advance. See
      // receipts/rustoshi-block-gap-wedge-2026-08-04.md ("class C").
      //
      // There are TWO ways to arrive here with no reason string, and they are
      // not the same answer:
      //
      // 1. DEFERRED — connectBlock returned false at the
      //    `reorgDeferredMissingBodies` guard: a fork tip arrived before its
      //    bridging bodies, so the competing branch cannot be rebuilt yet. It
      //    deliberately records NO error because this is not a failure; Core
      //    does the same, keeping the block on disk and waiting for the path
      //    bodies (ActivateBestChainStep requires BLOCK_HAVE_DATA on every
      //    block of the most-work path). The block is valid and may connect
      //    later. BIP-22 calls this **inconclusive** — not fully validated.
      //
      // 2. Genuinely failed with an empty reason. Core's submitblock returns
      //    the reject reason verbatim and "rejected" precisely when that
      //    string is EMPTY (rpc/mining.cpp BIP22ValidationResult).
      //
      // An earlier version of this fix returned "rejected" for both, which
      // mislabels a deferral as a consensus rejection — wrong in the more
      // common direction, since the deferral path is the one that actually
      // fires on a live reorg.
      if (this.lastConnectDeferred) {
        return "inconclusive";
      }
      return "rejected";
    }

    return null; // success
  }

  /**
   * Handle inv messages (announcements of new blocks).
   * Used post-IBD to learn about new blocks.
   */
  private async handleInv(peer: Peer, inventory: InvVector[]): Promise<void> {
    // Once initial sync has completed, ibdComplete transiently flips false
    // while a newly announced tip block is in flight. Do not drop peer inv
    // announcements during that window, or other peers' bestKnownHeight never
    // advances to the new tip height.
    if (!this.ibdComplete && !this.hasCompletedInitialSync) {
      // During initial IBD, ignore inv messages
      return;
    }

    const blocksToRequest: Buffer[] = [];
    const peerKey = `${peer.host}:${peer.port}`;
    const bestHeader = this.headerSync.getBestHeader();
    // Transaction inv items to fetch, preserving the announced inv type so the
    // getdata echoes MSG_WTX/MSG_TX per the peer's wtxidrelay negotiation.
    const txsToRequest: InvVector[] = [];
    let needHeaders = false;

    for (const inv of inventory) {
      if (inv.type === InvType.MSG_BLOCK || inv.type === InvType.MSG_WITNESS_BLOCK) {
        const hashHex = inv.hash.toString("hex");

        // Check if we already have this block
        const existing = await this.db.getBlockIndex(inv.hash);
        if (existing && (existing.status & 4) !== 0) {
          // Already have and validated — still a header in common
          // (Core UpdateBlockAvailability).
          const known = this.headerSync.getHeader(inv.hash);
          if (known) peer.updateSyncedHeaders?.(known.height);
          continue;
        }

        // Check if we have the header
        const headerEntry = this.headerSync.getHeader(inv.hash);
        if (headerEntry) {
          // Core UpdateBlockAvailability: an announced header we already
          // know is last-in-common with this peer (nSyncHeight).
          peer.updateSyncedHeaders?.(headerEntry.height);
        }
        if (!headerEntry) {
          // Unknown header — request headers from this peer so we learn
          // about the new chain, then the onHeadersProcessed callback will
          // trigger block downloads.
          needHeaders = true;
          continue;
        }
        // Already known to be invalid (failed itself or descends from a failed
        // block): Core never fetches a BLOCK_FAILED block again, and does not
        // punish an INBOUND peer for merely announcing it (BLOCK_CACHED_INVALID
        // in MaybePunishNodeForBlock). Without this every reconnect of the
        // peer that holds the invalid chain re-downloaded and re-validated it.
        if (headerEntry.status === "invalid") {
          continue;
        }

        // Check if already pending or downloaded
        if (
          !this.state.pendingBlocks.has(hashHex) &&
          !this.state.downloadedBlocks.has(hashHex)
        ) {
          blocksToRequest.push(inv.hash);
          // Track frontier/tip inv-driven fetches in pendingBlocks so stall
          // timeout, NOTFOUND, and peer disconnect immediately reassign them.
          if (headerEntry.height >= this.state.nextHeightToProcess) {
            let peerInfo = this.peerInFlight.get(peerKey);
            if (!peerInfo) {
              peerInfo = {
                count: 0,
                lastResponse: 0,
                stallTimeout: BASE_STALL_TIMEOUT,
                blocksDelivered: 0,
                cooldownUntil: 0,
              };
              this.peerInFlight.set(peerKey, peerInfo);
            }
            const requestTimeout = this.isTipBlock(headerEntry.height, bestHeader)
              ? TIP_BLOCK_STALL_TIMEOUT
              : peerInfo.stallTimeout;
            const now = Date.now();
            this.state.pendingBlocks.set(hashHex, {
              height: headerEntry.height,
              peer: peerKey,
              requestedAt: now,
              timeout: requestTimeout,
            });
            peerInfo.count++;
            if (headerEntry.height === this.state.nextHeightToProcess && this.hasCompletedInitialSync) {
              this.scheduleTipBlockHedge(now);
            }
          }
        } else if (
          this.hasCompletedInitialSync &&
          headerEntry.height === this.state.nextHeightToProcess &&
          this.state.pendingBlocks.has(hashHex)
        ) {
          // Another peer announced the in-flight tip block: hedge immediately if
          // TIP_BLOCK_HEDGE_DELAY_MS has already elapsed.
          this.maybeHedgeTipBlock();
        }
      } else if (inv.type === InvType.MSG_TX || inv.type === InvType.MSG_WTX) {
        // Classic transaction announcement → getdata (BIP-339 aware).
        // Reference: bitcoin-core net_processing.cpp ProcessMessage(INV),
        // the `inv.IsGenTxMsg()` branch (~L4079): outside IBD, feed the
        // announcement into the tx-download manager which decides whether to
        // request. hotbuns collapses that to: request unless we already have
        // the tx, recently rejected it, or already have a request in flight.
        //
        // NOTE: the Erlay set-reconciliation path (src/p2p/erlay.ts) is a
        // SEPARATE mechanism and is intentionally not consulted here — this is
        // the classic fluff/inv→getdata loop.

        // Block-relay-only and feeler peers must never relay transactions to us
        // (Core RejectIncomingTxs → reject_tx_invs, net_processing.cpp:5601).
        if (peer.connType === "block_relay" || peer.connType === "feeler") {
          continue;
        }

        // Honor the wtxidrelay negotiation: ignore inv items that don't match
        // (Core net_processing.cpp:4059-4063 — MSG_TX ignored for wtxid peers
        // and vice-versa).
        if (peer.wtxidRelay && inv.type === InvType.MSG_TX) continue;
        if (!peer.wtxidRelay && inv.type === InvType.MSG_WTX) continue;

        const hashHex = inv.hash.toString("hex");

        // AlreadyHaveTx: orphanage / recent-rejects / recent-confirmed /
        // mempool — all O(1). Core: txdownloadman_impl.cpp:199, the
        // `if (AlreadyHaveTx(gtxid, ...)) return true;` early-out inside
        // AddTxAnnouncement.
        if (this.alreadyHaveInv(inv, hashHex)) continue;

        // In-flight request from another peer? (single-attempt dedup)
        if (this.isTxRequestInFlight(hashHex)) continue;

        this.requestedTxInFlight.set(hashHex, Date.now());
        txsToRequest.push({ type: inv.type, hash: inv.hash });
      }
    }

    if (blocksToRequest.length > 0) {
      const tipDistance = bestHeader
        ? bestHeader.height - (this.state.nextHeightToProcess - 1)
        : Infinity;
      const preferCompact =
        this.hasCompletedInitialSync &&
        blocksToRequest.length === 1 &&
        tipDistance <= MAX_LOW_BW_CMPCT_TIP_DISTANCE &&
        peer.connType !== "inbound";
      const usedCompact = this.sendGetData(peer, blocksToRequest, preferCompact);
      if (usedCompact) {
        const pending = this.state.pendingBlocks.get(blocksToRequest[0]!.toString("hex"));
        if (pending) pending.compactRequested = true;
      }
    }

    if (txsToRequest.length > 0) {
      this.sendTxGetData(peer, txsToRequest);
    }

    // If we saw block inv(s) with unknown headers, ask the peer for headers.
    // Use force=true because the peer's startHeight from the version handshake
    // is stale — the peer has new blocks we don't know about yet.
    // After headers arrive and are processed, the onHeadersProcessed callback
    // will trigger requestBlocks() to download the actual block data.
    if (needHeaders) {
      this.headerSync.requestHeaders(peer, true);
    }
  }

  /**
   * Distance of a block from the tip, or Infinity when its header is unknown
   * (Core: ActiveChain().Height() - pindex->nHeight).
   */
  private blockDepth(hash: Buffer): number {
    const entry = this.headerSync.getHeader(hash);
    if (!entry) return Infinity;
    return this.state.nextHeightToProcess - 1 - entry.height;
  }

  /**
   * Serve getblocktxn. Core ProcessGetBlockTxn (net_processing.cpp): unknown
   * block -> nothing; deeper than MAX_BLOCKTXN_DEPTH -> the full block instead
   * (the peer's compact-block state is stale); an out-of-range index is a
   * protocol violation and gets no reply; otherwise blocktxn.
   */
  private handleGetBlockTxn(peer: Peer, req: GetBlockTxnPayload): Promise<void> {
    // Each request is a full-block read and parse. It used to start as its
    // own detached promise, so 100 messages of 57 bytes meant 100 concurrent
    // reads, replies pushed into a full send buffer, and work continuing for
    // a peer already gone. It now waits on the peer's getdata queue and is
    // served under the same pause and drop-on-disconnect rules.
    // Only drop while a serve loop is draining the queue; if a pass threw and
    // ended the loop, enqueueing restarts it rather than starving the peer.
    const queue = this.getDataQueues.get(peer);
    const parked = queue ? queue.getBlockTxnIndexes : 0;
    const serving = this.getDataServing.get(peer);
    if (serving && parked > 0 && parked + req.indexes.length > GETBLOCKTXN_QUEUED_INDEXES_MAX) {
      console.warn(
        `getblocktxn from ${peer.host}:${peer.port} dropped: ${parked} indexes already queued`,
      );
      return serving;
    }
    return this.enqueueGetData(peer, [{ getBlockTxn: req }]);
  }

  /** Serve one queued getblocktxn (Core ProcessGetBlockTxn). */
  private async serveGetBlockTxn(peer: Peer, req: GetBlockTxnPayload): Promise<void> {
    const rawBlock = await this.db.getBlock(req.blockHash);
    if (!rawBlock || peer.state === "disconnected") return;
    const block = deserializeBlock(new BufferReader(rawBlock));
    if (this.blockDepth(req.blockHash) > MAX_BLOCKTXN_DEPTH) {
      peer.send({ type: "block", payload: { block } });
      return;
    }
    const resp = createBlockTxnResponse(block, req);
    if (!resp) {
      console.log(
        `Ignoring getblocktxn from ${peer.host}:${peer.port} — out-of-bounds tx index`,
      );
      return;
    }
    peer.send({ type: "blocktxn", payload: resp });
  }

  /**
   * Queue a peer's getdata and serve it incrementally (Core ProcessGetData,
   * net_processing.cpp:2518-2585). The returned promise settles when this
   * peer's queue is empty, it disconnected, or a pass threw.
   *
   * Each getdata used to start its own loop that read, parsed and
   * re-serialized every requested block back to back, kept going after the
   * peer left, and stacked with the next getdata: 1.8 MB of requests bought
   * ~100 GB of disk and CPU (audit H1). Now, like Core:
   *  - requests go on one per-peer FIFO, capped at MAX_INV_SZ entries;
   *  - a pass serves the leading tx items and at most one block, then yields
   *    the event loop so other peers and RPC run between blocks;
   *  - nothing is served while the peer has more than
   *    {@link GETDATA_MAX_SEND_BUFFER} bytes unsent (Core fPauseSend);
   *  - the queue is dropped when the peer disconnects (Core FinalizeNode);
   *  - blocks go out as the stored bytes, not parsed and re-serialized
   *    (Core sends what it read from disk, net_processing.cpp:2407).
   */
  private handleGetData(peer: Peer, inventory: InvVector[]): Promise<void> {
    return this.enqueueGetData(peer, inventory);
  }

  /** Append to the peer's queue (capped) and make sure its serve loop runs. */
  private enqueueGetData(peer: Peer, inventory: (InvVector | GetBlockTxnItem)[]): Promise<void> {
    let queue = this.getDataQueues.get(peer);
    if (!queue) {
      queue = { items: [], head: 0, getBlockTxnIndexes: 0 };
      this.getDataQueues.set(peer, queue);
    }
    const room = GETDATA_QUEUE_MAX - (queue.items.length - queue.head);
    if (inventory.length > room) {
      console.warn(
        `getdata/getblocktxn from ${peer.host}:${peer.port}: ${inventory.length - Math.max(room, 0)} items over the ${GETDATA_QUEUE_MAX}-entry queue dropped`,
      );
    }
    for (let i = 0; i < inventory.length && i < room; i++) {
      const item = inventory[i];
      if (isGetBlockTxnItem(item)) queue.getBlockTxnIndexes += item.getBlockTxn.indexes.length;
      queue.items.push(item);
    }

    let serving = this.getDataServing.get(peer);
    if (!serving) {
      serving = this.serveGetDataQueue(peer).finally(() => {
        this.getDataServing.delete(peer);
        const q = this.getDataQueues.get(peer);
        if (q && q.head >= q.items.length) this.getDataQueues.delete(peer);
      });
      this.getDataServing.set(peer, serving);
    }
    return serving;
  }

  /** Drain one peer's getdata queue, one {@link processGetDataPass} at a time. */
  private async serveGetDataQueue(peer: Peer): Promise<void> {
    for (;;) {
      const queue = this.getDataQueues.get(peer);
      if (!queue || queue.head >= queue.items.length) return;
      if (peer.state === "disconnected") {
        this.getDataQueues.delete(peer);
        return;
      }
      if (this.getDataSendPaused(peer)) {
        await new Promise((r) => setTimeout(r, GETDATA_PAUSE_POLL_MS));
        continue;
      }
      await this.processGetDataPass(peer, queue);
      if (queue.head > 1024 && queue.head * 2 > queue.items.length) {
        queue.items = queue.items.slice(queue.head);
        queue.head = 0;
      }
      if (queue.head < queue.items.length) {
        await new Promise<void>((r) => setImmediate(r));
      }
    }
  }

  /** Core fPauseSend: too many of this peer's bytes are still unsent. */
  private getDataSendPaused(peer: Peer): boolean {
    return typeof peer.pendingSendBytes === "function" &&
      peer.pendingSendBytes() > GETDATA_MAX_SEND_BUFFER;
  }

  /**
   * One Core ProcessGetData pass: the leading tx items, then at most one
   * block item, then a notfound for the tx items we could not serve.
   */
  private async processGetDataPass(peer: Peer, queue: GetDataQueue): Promise<void> {
    // notfound accumulator for tx items we can't serve — lets the peer stop
    // waiting and re-request the tx elsewhere (Core ProcessGetData →
    // NetMsgType::NOTFOUND, net_processing.cpp:2570-2585).
    const notFound: InvVector[] = [];

    while (queue.head < queue.items.length && !this.getDataSendPaused(peer)) {
      const inv = queue.items[queue.head];
      if (
        isGetBlockTxnItem(inv) ||
        (inv.type !== InvType.MSG_TX &&
          inv.type !== InvType.MSG_WTX &&
          inv.type !== InvType.MSG_WITNESS_TX)
      ) {
        break;
      }
      queue.head++;
      // Serve an unconfirmed transaction from the mempool by txid/wtxid.
      // Reference: bitcoin-core net_processing.cpp ProcessGetData →
      // FindTxForGetData (L2494) → MakeAndPushMessage(TX). On a miss we
      // append to notfound rather than silently dropping.
      const tx = this.findMempoolTxForInv(inv);
      if (tx) {
        const txMsg: NetworkMessage = {
          type: "tx",
          payload: { tx },
        };
        peer.send(txMsg);
        // Core ProcessGetData: a peer fetching the tx is the
        // acknowledgement that ends its unbroadcast state.
        this.mempool?.removeUnbroadcastTx(getTxIdOf(tx));
      } else {
        notFound.push({ type: inv.type, hash: inv.hash });
      }
    }

    if (queue.head < queue.items.length && !this.getDataSendPaused(peer)) {
      const inv = queue.items[queue.head++];
      if (isGetBlockTxnItem(inv)) {
        // A getblocktxn costs a block read, so it takes the block slot.
        queue.getBlockTxnIndexes -= inv.getBlockTxn.indexes.length;
        await this.serveGetBlockTxn(peer, inv.getBlockTxn);
      } else if (
        inv.type === InvType.MSG_BLOCK ||
        inv.type === InvType.MSG_WITNESS_BLOCK ||
        inv.type === InvType.MSG_CMPCT_BLOCK
      ) {
        await this.serveGetDataBlock(peer, inv);
      }
      // Any other inv type is skipped, as before.
    }

    if (notFound.length > 0) {
      // Peer.send returns false when the bytes never left (no socket,
      // already disconnected, or BIP-324 handshake not ready). A caller
      // that ignores that cannot tell a dropped notfound from one a peer
      // received — the getdata handler then logs nothing. Surface it.
      const reached = peer.send({ type: "notfound", payload: { inventory: notFound } });
      if (reached === false) {
        throw new Error(
          `notfound did not reach ${peer.host}:${peer.port} (${notFound.length} inv)`,
        );
      }
    }
  }

  /** Serve one block item of a getdata. */
  private async serveGetDataBlock(peer: Peer, inv: InvVector): Promise<void> {
    const rawBlock = await this.db.getBlock(inv.hash);
    if (!rawBlock || peer.state === "disconnected") return;
    // Core ProcessGetBlockData, IsMsgCmpctBlk arm: a block within
    // MAX_CMPCTBLOCK_DEPTH of the tip goes out as a BIP-152 cmpctblock
    // (version 2, coinbase prefilled, wtxid short IDs); deeper blocks,
    // and blocks we have no header for, go out in full.
    if (inv.type === InvType.MSG_CMPCT_BLOCK && this.blockDepth(inv.hash) <= MAX_CMPCTBLOCK_DEPTH) {
      const block = deserializeBlock(new BufferReader(rawBlock));
      peer.send({
        type: "cmpctblock",
        payload: createCompactBlockFromBlock(
          block,
          randomBytes(8).readBigUInt64LE(0),
        ),
      });
    } else {
      // The stored bytes are the witness serialization, which is what the
      // old parse + serializeBlock round trip produced for every block type.
      peer.send({ type: "rawblock", payload: { raw: rawBlock } });
    }
  }

  /**
   * True if the tx named by this inv item (txid for MSG_TX/MSG_WITNESS_TX,
   * wtxid for MSG_WTX) is already in the mempool.
   */
  private mempoolHasInv(inv: InvVector): boolean {
    return this.findMempoolTxForInv(inv) !== null;
  }

  /**
   * Look up the mempool transaction referenced by an inv item. MSG_TX and
   * MSG_WITNESS_TX carry a txid; MSG_WTX carries a wtxid. Both are now O(1)
   * map probes.
   *
   * PREVIOUSLY the MSG_WTX branch was a full linear scan of the mempool that
   * re-serialized and double-SHA256'd every entry to recompute its wtxid —
   * O(mempool) hashes for EVERY announced or requested wtxid inv item, and
   * `getAllTxids()` additionally allocated one 32-byte Buffer per pool entry
   * per call. Since essentially every modern peer negotiates `wtxidrelay`,
   * that scan ran on the majority of inv items. Bitcoin Core answers the same
   * question from `index_by_wtxid` on its indexed_transaction_set
   * (txmempool.h), i.e. O(1); the mempool now carries the same index.
   */
  private findMempoolTxForInv(inv: InvVector): Transaction | null {
    if (!this.mempool) return null;

    if (inv.type === InvType.MSG_TX || inv.type === InvType.MSG_WITNESS_TX) {
      const entry = this.mempool.getTransaction(inv.hash);
      return entry ? entry.tx : null;
    }

    if (inv.type === InvType.MSG_WTX) {
      const entry = this.mempool.getTransactionByWtxidHex(inv.hash.toString("hex"));
      return entry ? entry.tx : null;
    }

    return null;
  }

  /**
   * O(1) "already have this inv item's tx?" probe for the announcement path.
   *
   * Same set of sources as {@link alreadyHaveTx}, but an inv carries only ONE
   * hash — whichever form the announcing peer chose — so we can only probe the
   * source that understands that form. Mirrors Core's AlreadyHaveTx being
   * called with a GenTxid on the announcement path
   * (txdownloadman_impl.cpp:199).
   */
  private alreadyHaveInv(inv: InvVector, hashHex: string): boolean {
    if (this.orphanPool !== null && this.orphanPool.hasHex(hashHex, hashHex)) {
      return true;
    }
    if (this.recentlyRejectedTxs.has(hashHex)) return true;
    if (this.recentlyConfirmedTxs.has(hashHex)) return true;
    return this.mempoolHasInv(inv);
  }

  /**
   * True if we already have a getdata in flight for this tx (by inv-hash hex)
   * within the expiry window. Opportunistically prunes expired markers.
   */
  private isTxRequestInFlight(hashHex: string): boolean {
    const at = this.requestedTxInFlight.get(hashHex);
    if (at === undefined) return false;
    if (Date.now() - at > TX_REQUEST_EXPIRY_MS) {
      this.requestedTxInFlight.delete(hashHex);
      return false;
    }
    return true;
  }

  /**
   * Unconditional expiry sweep of the tx-request in-flight map.
   *
   * `isTxRequestInFlight` only ever prunes the ONE key it is asked about, so a
   * marker for a tx that is announced once and never announced again is never
   * revisited and stays in the map forever. Core has no such hazard: its
   * TxRequestTracker expires announcements on every `GetRequestable` pass
   * (txrequest.cpp, the `expired` out-param plumbed through
   * TxDownloadManagerImpl::GetRequestsToSend) regardless of whether a
   * particular hash is looked up again.
   *
   * Driven from the existing 1s stall tick — deliberately NOT a new timer —
   * and rate-limited to TX_INFLIGHT_SWEEP_INTERVAL_MS. Also enforces
   * MAX_TX_INFLIGHT as a backstop for a starved event loop, evicting the
   * oldest insertions first (Map preserves insertion order, and entries are
   * only ever inserted with `Date.now()`, so insertion order IS age order).
   *
   * @returns number of markers dropped.
   */
  sweepTxRequestsInFlight(now: number = Date.now()): number {
    if (now - this.lastTxInFlightSweep < TX_INFLIGHT_SWEEP_INTERVAL_MS) return 0;
    this.lastTxInFlightSweep = now;

    let dropped = 0;
    for (const [hashHex, at] of this.requestedTxInFlight) {
      if (now - at > TX_REQUEST_EXPIRY_MS) {
        this.requestedTxInFlight.delete(hashHex);
        dropped++;
      }
    }

    // Backstop: if the tick has been starved, time-based expiry alone may not
    // have run recently enough. Never let the map exceed the hard cap.
    if (this.requestedTxInFlight.size > MAX_TX_INFLIGHT) {
      const excess = this.requestedTxInFlight.size - MAX_TX_INFLIGHT;
      let n = 0;
      for (const hashHex of this.requestedTxInFlight.keys()) {
        if (n++ >= excess) break;
        this.requestedTxInFlight.delete(hashHex);
        dropped++;
      }
    }

    return dropped;
  }

  /**
   * AlreadyHaveTx — O(1) "do we already know about this transaction?" probe.
   *
   * Mirrors the SHAPE of Bitcoin Core's
   * `TxDownloadManagerImpl::AlreadyHaveTx` (txdownloadman_impl.cpp:125-147):
   * orphanage, then recent-rejects, then recent-confirmed, then mempool.
   * Core's filters are rolling bloom filters (approximate, self-expiring);
   * ours are exact bounded FIFO Sets, which trades a little memory for zero
   * false positives — a false positive here would silently drop a real tx.
   *
   * Used on BOTH sides of the relay loop, exactly as Core does:
   *  - announcement side (`handleInv`) so we never getdata something we have;
   *  - receipt side (the cli.ts `tx` handler) so a duplicate that slipped
   *    through announcement dedup costs a map probe instead of a full
   *    acceptToMemoryPool with its UTXO reads and script verification.
   *
   * Callers pass both hashes; either matching is a hit. (Core prefers the
   * wtxid on the receipt path to dodge witness malleation, but it can only do
   * that because its mempool is indexed by both. hotbuns' mempool is keyed by
   * txid only, so we check the wtxid against the hash-set filters and the
   * txid against the mempool.)
   */
  alreadyHaveTx(txidHex: string, wtxidHex: string): boolean {
    if (this.orphanPool !== null && this.orphanPool.hasHex(wtxidHex, txidHex)) {
      return true;
    }
    if (
      this.recentlyRejectedTxs.has(wtxidHex) ||
      this.recentlyRejectedTxs.has(txidHex)
    ) {
      return true;
    }
    if (
      this.recentlyConfirmedTxs.has(wtxidHex) ||
      this.recentlyConfirmedTxs.has(txidHex)
    ) {
      return true;
    }
    return this.mempool !== null && this.mempool.hasTxidHex(txidHex);
  }

  /**
   * Record that a transaction was accepted into the mempool.
   *
   * Core: `TxDownloadManagerImpl::MempoolAcceptedTx`
   * (txdownloadman_impl.cpp:323-333) — `ForgetTxHash` for both the txid and
   * the wtxid, so the request tracker stops holding a slot for a tx we now
   * have. The orphanage side of Core's function is handled in cli.ts
   * (`processOrphanCascade`), which owns the orphan pool.
   */
  onMempoolAcceptedTx(txidHex: string, wtxidHex: string): void {
    this.requestedTxInFlight.delete(txidHex);
    this.requestedTxInFlight.delete(wtxidHex);
  }

  /**
   * Record every transaction in a newly connected block as recently confirmed.
   *
   * Core: `TxDownloadManagerImpl::BlockConnected` (txdownloadman_impl.cpp:
   * 95-108) inserts the txid — and the wtxid when it differs — into
   * RecentConfirmedTransactionsFilter, and forgets any outstanding request.
   * Without this, a mined tx leaves the mempool and every subsequent
   * announcement of it triggers a fresh getdata plus a full
   * acceptToMemoryPool that can only end in rejection.
   *
   * @param hashes one `{txidHex, wtxidHex}` per transaction in the block
   *               (callers should skip the coinbase; it is never relayed).
   */
  markTxsConfirmed(hashes: Iterable<{ txidHex: string; wtxidHex: string }>): void {
    for (const { txidHex, wtxidHex } of hashes) {
      this.requestedTxInFlight.delete(txidHex);
      this.requestedTxInFlight.delete(wtxidHex);
      this.addRecentlyConfirmed(txidHex);
      if (wtxidHex !== txidHex) this.addRecentlyConfirmed(wtxidHex);
    }
  }

  /**
   * Bounded-FIFO insert into {@link recentlyConfirmedTxs}.
   *
   * Eviction used `values().next()` on the Set, which in JSC walks the
   * tombstones earlier deletes left in the ordered hash table — O(tombstones)
   * per eviction under steady churn. Every connected block inserts ~2 keys per
   * tx into a set already at its 48,000 cap during IBD, so this was 4.7% of
   * main-thread time in the 515000 R4 slice profile. The ring evicts exactly
   * the key the iterator would have: keys are only appended (duplicates are
   * skipped) and removed oldest-first or all at once (onBlockDisconnected).
   */
  private addRecentlyConfirmed(hashHex: string): void {
    if (this.recentlyConfirmedTxs.has(hashHex)) return;
    if (this.recentlyConfirmedTxs.size >= MAX_RECENT_CONFIRMED_TXS) {
      const oldest = this.recentlyConfirmedRing[this.recentlyConfirmedHead]!;
      this.recentlyConfirmedTxs.delete(oldest);
      this.recentlyConfirmedRing[this.recentlyConfirmedHead] = hashHex;
      this.recentlyConfirmedHead =
        (this.recentlyConfirmedHead + 1) % this.recentlyConfirmedRing.length;
    } else {
      this.recentlyConfirmedRing.push(hashHex);
    }
    this.recentlyConfirmedTxs.add(hashHex);
  }

  /**
   * Reset the recently-confirmed filter on a chain reorg.
   *
   * Core: `TxDownloadManagerImpl::BlockDisconnected`
   * (txdownloadman_impl.cpp:112-123) — transactions from a disconnected block
   * go back to being relayable, and keeping them in the filter would make us
   * refuse to re-download them.
   */
  onBlockDisconnected(): void {
    this.recentlyConfirmedTxs.clear();
    this.recentlyConfirmedRing = [];
    this.recentlyConfirmedHead = 0;
    this.onActiveTipChange();
  }

  /**
   * Drop the recent-rejects filter whenever the active tip moves.
   *
   * Core: `TxDownloadManagerImpl::ActiveTipChange`
   * (txdownloadman_impl.cpp:88-92) — `RecentRejectsFilter().reset()` on EVERY
   * tip change, connect or disconnect.
   *
   * This matters more than it looks. Most mempool rejections are transient
   * policy calls, not verdicts: below the rolling minimum fee, non-final
   * locktime, ancestor/descendant limits, mempool full. A tx rejected for any
   * of those at height N is very often perfectly acceptable at height N+1, and
   * a filter that never forgets would blacklist it from ever being downloaded
   * again. Core solves that by wiping the filter on each new tip; our filter
   * only had FIFO eviction, which is not the same thing at all.
   *
   * (This was latent rather than harmful before this wave only because
   * `markTxRejected` had no callers anywhere in the tree, so the filter was
   * never populated. Wiring the drainers makes the reset mandatory.)
   */
  onActiveTipChange(): void {
    this.recentlyRejectedTxs.clear();
  }

  /**
   * Record that an announced/received tx was rejected so we stop re-requesting
   * it on subsequent announcements. Bounded FIFO. Also clears any in-flight
   * request marker. Best-effort local stand-in for Core's m_recent_rejects.
   *
   * Callers pass every hash form they hold (txid and wtxid); an inv may have
   * named either. Must NOT be called for a missing-inputs rejection — Core
   * routes TX_MISSING_INPUTS into the orphanage instead of the rejects filter
   * (net_processing.cpp / txdownloadman_impl.cpp MempoolRejectedTx) precisely
   * so the tx can still be reconsidered once its parent arrives.
   */
  markTxRejected(...hashHexes: string[]): void {
    for (const hashHex of hashHexes) {
      this.requestedTxInFlight.delete(hashHex);
      if (this.recentlyRejectedTxs.has(hashHex)) continue;
      this.recentlyRejectedTxs.add(hashHex);
      while (this.recentlyRejectedTxs.size > MAX_RECENT_REJECTED_TXS) {
        // Drop oldest insertion (Set preserves insertion order).
        const oldest = this.recentlyRejectedTxs.values().next().value;
        if (oldest === undefined) break;
        this.recentlyRejectedTxs.delete(oldest);
      }
    }
  }

  /**
   * Clear the in-flight request marker for a tx once it arrives (called from
   * the tx message handler). Keyed by both txid and wtxid hex so either the
   * MSG_TX or MSG_WTX request marker is cleared.
   *
   * Core equivalent: `m_txrequest.ReceivedResponse` from
   * `TxDownloadManagerImpl::ReceivedTx` (txdownloadman_impl.cpp:510-512) —
   * note Core drains the tracker BEFORE the AlreadyHaveTx drop check, so a
   * duplicate delivery still frees the slot. Callers must do the same.
   */
  clearTxRequestInFlight(...hashHexes: string[]): void {
    for (const h of hashHexes) this.requestedTxInFlight.delete(h);
  }

  /**
   * Test/observability hook: current in-flight tx-request marker count.
   */
  getTxRequestInFlightCount(): number {
    return this.requestedTxInFlight.size;
  }

  /**
   * Send a getdata for transaction inv items, echoing the announced inv type
   * (MSG_WTX vs MSG_TX) so the request matches the peer's wtxidrelay setting.
   * Reference: bitcoin-core net_processing.cpp SendMessages tx-request loop
   * (~L6206): `gtxid.IsWtxid() ? MSG_WTX : (MSG_TX | fetch flags)`.
   */
  private sendTxGetData(peer: Peer, items: InvVector[]): void {
    for (let i = 0; i < items.length; i += MAX_GETDATA_ITEMS) {
      const batch = items.slice(i, i + MAX_GETDATA_ITEMS);
      peer.send({ type: "getdata", payload: { inventory: batch } });
    }
  }

  /**
   * GAP2 fix — fork-aware download floor (reorg-drop fix part 1/2).
   *
   * Ports the shipped rustoshi Unit-E E3 download floor / blockbrew
   * StartBlockDownload ancestry descent, which mirror Bitcoin Core's
   * `FindNextBlocksToDownload` (net_processing.cpp ~1394-1543): the block we
   * still need on the path from the best header tip back to the fork point is
   * *every* block whose body we lack and which is NOT already on the active
   * validated chain — NOT just the blocks strictly above the active tip.
   *
   * THE BUG. hotbuns' `requestBlocks` walks the download frontier by HEIGHT
   * (`getHeaderByHeight`) starting from `nextHeightToRequest`, which is floored
   * at `chainState.bestHeight + 1` (the active validated tip). When a heavier
   * competing branch forks BELOW the active tip (active tip A at height H, fork
   * point F < H, fork tip B at height T with MORE work), HeaderSync makes B the
   * best header and `updateBestChain` re-points `headersByHeight` along the
   * fork for heights F+1..T. But the height floor stays at H+1, so only the
   * fork bodies ABOVE the active tip (H+1..T) are ever requested. The BRIDGING
   * fork bodies F+1..H — the blocks the reorg needs to rebuild the UTXO view
   * from the fork point up — are never getdata-d, so the connect fails forever
   * with "UTXO view best block <F> does not match block prev ... (view-out-of-
   * sync)" and the node stays stuck on the minority chain. This was the SOLE
   * disqualifier proven by tools/reorg-hotbuns-proof.sh.
   *
   * THE FIX. When the best header tip is a competing fork that diverges at/below
   * the active validated tip and carries MORE work, descend the fork tip's
   * ancestry to its fork point (the deepest ancestor already on the active
   * chain) and lower `nextHeightToRequest` to fork-point+1, with NO active-tip
   * height floor. The existing height-keyed walk in `requestBlocks` then reads
   * the FORK branch entries (already re-pointed into `headersByHeight`) at those
   * heights and requests the bridging bodies. Bounded by
   * `MAX_FORK_DOWNLOAD_DEPTH` (a deeper reorg would be refused by the reorg
   * dispatch anyway).
   *
   * INVARIANT (no-fork / steady-state unchanged): when the best header tip is a
   * simple EXTENSION of the active tip (best header is a descendant of the
   * active tip, the normal IBD / steady-state case), this is a no-op — the fork
   * point IS the active tip, fork-point+1 == the existing floor, so the floor
   * is never lowered and the download set is byte-for-byte identical. Only a
   * genuine below/beside-tip heavier fork moves the floor.
   *
   * No-op when no ChainStateManager is wired (the active validated tip can't be
   * resolved), preserving the legacy floor for stub/test connectors.
   */
  private lowerDownloadFloorForFork(bestHeader: HeaderChainEntry): void {
    if (!this.chainStateManager) return;

    const activeTip = this.chainStateManager.getBestBlock();

    // Fast path / steady-state guard: if the best header tip IS the active tip,
    // or carries no more work than it, there is no heavier competing branch to
    // bridge. A simple extension (best header descends from the active tip) has
    // strictly more work but its fork point is the active tip itself, so the
    // descent below would stop immediately at H and never lower the floor —
    // but short-circuiting here keeps the common path allocation-free.
    if (bestHeader.hash.equals(activeTip.hash)) return;
    if (bestHeader.chainWork <= activeTip.chainWork) return;

    // Build the active validated chain's ancestor hash-set, walking up from the
    // active tip, bounded by MAX_FORK_DOWNLOAD_DEPTH. Membership in this set is
    // our "on the active chain" test (Bitcoin Core CChain::Contains), used to
    // locate the fork point as the deepest fork ancestor already on-chain.
    const activeChainHashes = new Set<string>();
    {
      let cursor: HeaderChainEntry | undefined = this.headerSync.getHeader(
        activeTip.hash
      );
      let steps = 0;
      while (cursor && steps <= this.reorgDepthCap()) {
        activeChainHashes.add(cursor.hash.toString("hex"));
        if (cursor.height === 0) break; // reached genesis
        cursor = this.headerSync.getHeader(cursor.header.prevBlock);
        steps++;
      }
    }
    // If the active tip header itself isn't resolvable (pre-init / stub), bail
    // and leave the legacy floor untouched.
    if (activeChainHashes.size === 0) return;

    // Descend the fork tip's ancestry until we reach the fork point — the first
    // ancestor that is on the active chain. The fork point's child (the first
    // fork-branch block ABOVE it) is the lowest height whose body we must
    // request. Bounded by MAX_FORK_DOWNLOAD_DEPTH so a malformed/deep fork can't
    // drive the floor arbitrarily low (a reorg that deep would be refused).
    let forkChildHeight: number | null = null;
    let cursor: HeaderChainEntry | undefined = bestHeader;
    let steps = 0;
    while (cursor && steps <= this.reorgDepthCap()) {
      if (activeChainHashes.has(cursor.hash.toString("hex"))) {
        // `cursor` is the fork point (on the active chain). Its child on the
        // fork branch is height cursor.height + 1.
        forkChildHeight = cursor.height + 1;
        break;
      }
      if (cursor.height === 0) {
        // Reached genesis without meeting the active chain — the fork diverges
        // at genesis (fork point height 0), so the first body we need is
        // height 1. This is the tools/reorg-hotbuns-proof.sh topology.
        forkChildHeight = 1;
        break;
      }
      cursor = this.headerSync.getHeader(cursor.header.prevBlock);
      steps++;
    }

    if (forkChildHeight === null) {
      // Did not reach the fork point within MAX_FORK_DOWNLOAD_DEPTH — the
      // divergence is deeper than the reorg dispatch would accept. Leave the
      // floor where it is; the reorg would be refused regardless.
      console.log(
        `[fork-download] competing fork tip height ${bestHeader.height} forks ` +
          `deeper than MAX_FORK_DOWNLOAD_DEPTH=${MAX_FORK_DOWNLOAD_DEPTH} below the ` +
          `active tip (height ${activeTip.height}); not lowering the download floor ` +
          `(a reorg this deep would be refused)`
      );
      return;
    }

    // Extension guard (Core parity + CPU-spin fix). A best header that simply
    // EXTENDS the active tip has its fork point AT the active tip, so
    // forkChildHeight == activeTip.height + 1. That is NOT a below-tip reorg:
    // there are no bridging bodies at/below the frontier to pull in, and the
    // ordinary height-ascending download already handles it. Only a fork whose
    // fork point is STRICTLY BELOW the active tip (forkChildHeight <=
    // activeTip.height, i.e. fork point height < activeTip.height) needs the
    // floor lowered below the frontier.
    //
    // The pre-fix code only gated on `forkChildHeight < nextHeightToRequest`,
    // so whenever the request pointer had already advanced past an extension
    // tip (nextHeightToRequest > activeTip.height + 1 — the normal "headers
    // ahead of blocks" / near-tip state), it re-lowered the floor and re-logged
    // "[fork-download] ... forks below the active tip" on EVERY requestBlocks /
    // onHeadersProcessed call. With headers streaming in near the tip this
    // became an unbounded log flood that pegged the event loop, starved the P2P
    // keep-alive (peers timed out to zero), and wedged RPC — observed live at
    // the chain tip where the fork point equalled the active tip in every
    // occurrence (a mislabelled extension, never a real below-tip fork). Making
    // the extension case a true no-op — as this function's own contract already
    // promised — eliminates the spin while leaving genuine below-tip reorgs
    // (forkChildHeight <= activeTip.height) fully handled.
    if (forkChildHeight > activeTip.height) {
      return;
    }

    // Only LOWER the floor — never raise it. A genuine below-tip fork lowers the
    // floor to the fork point + 1 so the bridging bodies (fork point + 1 ..
    // active tip) are requested.
    if (forkChildHeight < this.state.nextHeightToRequest) {
      console.log(
        `[fork-download] heavier competing fork (tip height ${bestHeader.height}, ` +
          `work ${bestHeader.chainWork}) forks below the active tip ` +
          `(height ${activeTip.height}); lowering block-download floor ` +
          `from ${this.state.nextHeightToRequest} to ${forkChildHeight} so the ` +
          `bridging fork bodies are requested`
      );
      this.state.nextHeightToRequest = forkChildHeight;
    }
  }

  /**
   * True when `height` is a live tip-follow block (post-initial-sync, or
   * within TIP_STALL_WINDOW of a min-work-satisfied bestHeader) that should
   * use the prompt TIP_BLOCK_STALL_TIMEOUT rather than the 120s IBD timeout.
   */
  private isTipBlock(height: number, bestHeader: HeaderChainEntry | null): boolean {
    if (this.hasCompletedInitialSync) {
      return true;
    }
    return (
      bestHeader !== null &&
      bestHeader.height - height < TIP_STALL_WINDOW &&
      bestHeader.chainWork >= this.params.nMinimumChainWork
    );
  }

  /**
   * Request the next batch of blocks from available peers.
   */
  requestBlocks(): void {
    if (this.syncHalted !== null || !this.running || !this.peerManager) {
      return;
    }

    let bestHeader = this.headerSync.getBestHeader();
    if (!bestHeader) {
      return;
    }

    // Pointer vs scheduler (Core net_processing.cpp FindNextBlocksToDownload).
    // Core's scheduler walks the header INDEX toward the most-work chain
    // (pindexBestKnownBlock / m_best_header); m_best_header is updated in
    // AddToBlockIndex whenever a TREE-valid header out-works it, so the two
    // cannot diverge. hotbuns' requestBlocks uses getBestHeader().height as a
    // hard ceiling on a height walk of headersByHeight. If that pointer lags
    // the index, the walk bails at `nextHeightToRequest > bestHeader.height`
    // and the node sits at 100% with dl=0 — the 2026-09-07 stall (pointer
    // 965848, headerChain 967863, 15h). Re-seat the pointer onto the
    // most-work valid header before deciding there is nothing to download.
    if (this.headerSync.promoteMostWorkHeader()) {
      bestHeader = this.headerSync.getBestHeader()!;
      if (this.ibdComplete) {
        this.ibdComplete = false;
      }
    }

    // GAP2 fix (reorg-drop part 1/2): before walking the by-height download
    // frontier, lower the floor to the fork point if the best header tip is a
    // heavier competing branch forking at/below the active validated tip. This
    // is the ONLY change to the request path — for a simple extension (normal
    // IBD / steady state) it is a no-op and the floor is untouched.
    this.lowerDownloadFloorForFork(bestHeader);

    // Hard stop: if downloaded blocks buffer is full, do NOT request more.
    // This prevents unbounded memory growth when processing can't keep up
    // with downloads. Previously, the window calculation allowed accumulating
    // thousands of blocks in the downloadedBlocks Map (each holding a full
    // deserialized Block), eating 500MB-1.5GB of heap and triggering
    // constant GC, which slowed processing further in a vicious cycle.
    if (this.state.downloadedBlocks.size >= MAX_DOWNLOADED_BUFFER) {
      return;
    }

    // PARALLEL CRITICAL BLOCK REQUEST: if the block at nextHeightToProcess
    // is NOT in downloadedBlocks and IS pending, request it from ALL peers.
    // This ensures the most critical block arrives as fast as possible by
    // racing multiple peers against each other.
    const critEntry = this.headerSync.getHeaderByHeight(this.state.nextHeightToProcess);
    if (critEntry) {
      const critHashHex = critEntry.hash.toString("hex");
      if (!this.state.downloadedBlocks.has(critHashHex)) {
        const critPending = this.state.pendingBlocks.get(critHashHex);
        const critAge = critPending ? Date.now() - critPending.requestedAt : 0;
        // After 30s of waiting, blast the request to all peers
        if (critPending && critAge > 30000) {
          const allPeers = this.getBlockDownloadPeers();
          for (const p of allPeers) {
            const pk = `${p.host}:${p.port}`;
            if (pk !== critPending.peer) {
              this.sendGetData(p, [critEntry.hash]);
            }
          }
        }
      }
    }

    // Check if we've caught up
    if (this.state.nextHeightToRequest > bestHeader.height) {
      // All headers have been requested
      if (
        this.state.pendingBlocks.size === 0 &&
        this.state.downloadedBlocks.size === 0 &&
        this.state.nextHeightToProcess > bestHeader.height
      ) {
        void this.completeIBD();
      }
      return;
    }

    // Get connected peers
    const peers = this.getBlockDownloadPeers();
    if (peers.length === 0) {
      return;
    }

    // Calculate how many more blocks we can request.
    // Cap total outstanding (pending + downloaded) to MAX_DOWNLOADED_BUFFER
    // to bound memory usage from buffered Block objects.
    const currentInFlight = this.state.pendingBlocks.size;
    const totalOutstanding = currentInFlight + this.state.downloadedBlocks.size;
    const effectiveWindow = Math.max(
      4,
      Math.min(this.windowSize, MAX_DOWNLOADED_BUFFER * 2) - totalOutstanding
    );
    const available = effectiveWindow;
    if (available <= 0) {
      return;
    }

    // Build a list of blocks to request, distributed across peers
    const peerQueues: Map<string, Buffer[]> = new Map();

    // Initialize peer queues
    for (const peer of peers) {
      const peerKey = `${peer.host}:${peer.port}`;
      let peerInfo = this.peerInFlight.get(peerKey);
      if (!peerInfo) {
        peerInfo = {
          count: 0,
          lastResponse: 0, // Unknown responsiveness — don't assume responsive
          stallTimeout: BASE_STALL_TIMEOUT,
          blocksDelivered: 0,
          cooldownUntil: 0,
        };
        this.peerInFlight.set(peerKey, peerInfo);
      }
      peerQueues.set(peerKey, []);
    }

    // Sort peers by responsiveness: prefer peers that have actually delivered
    // blocks recently (low stallTimeout AND recent lastResponse).
    // This prevents the round-robin from spreading critical blocks across
    // non-responsive peers that accept getdata but never respond.
    let peerIndex = 0;
    const now = Date.now();
    const peerList = Array.from(peers).sort((a, b) => {
      // Steady-state post-IBD: prioritize outbound relay/manual peers ahead of
      // inbound peers so inbound crawlers/spies cannot beat outbound full-relay
      // peers when both announce a new tip block.
      if (this.hasCompletedInitialSync) {
        const aIsInbound = a.connType === "inbound" ? 1 : 0;
        const bIsInbound = b.connType === "inbound" ? 1 : 0;
        if (aIsInbound !== bIsInbound) return aIsInbound - bIsInbound;
      }
      const aKey = `${a.host}:${a.port}`;
      const bKey = `${b.host}:${b.port}`;
      const aInfo = this.peerInFlight.get(aKey);
      const bInfo = this.peerInFlight.get(bKey);
      const aTimeout = aInfo?.stallTimeout ?? BASE_STALL_TIMEOUT;
      const bTimeout = bInfo?.stallTimeout ?? BASE_STALL_TIMEOUT;
      // Primary: sort by recency of last response (more recent = better)
      const aRecent = aInfo?.lastResponse ?? 0;
      const bRecent = bInfo?.lastResponse ?? 0;
      // Primary: peers that have delivered blocks are strongly preferred
      const aDelivered = aInfo?.blocksDelivered ?? 0;
      const bDelivered = bInfo?.blocksDelivered ?? 0;
      const aHasDelivered = aDelivered > 0 ? 0 : 1;
      const bHasDelivered = bDelivered > 0 ? 0 : 1;
      if (aHasDelivered !== bHasDelivered) return aHasDelivered - bHasDelivered;
      // Secondary: peers that responded recently are preferred
      const aActive = (now - aRecent) < 60000 ? 0 : 1;
      const bActive = (now - bRecent) < 60000 ? 0 : 1;
      if (aActive !== bActive) return aActive - bActive;
      // Tertiary: lower stallTimeout is better
      return aTimeout - bTimeout;
    });
    let requested = 0;

    // Cap how far ahead requests can get relative to processing.  Without
    // this, the request pointer races ahead filling the buffer with blocks
    // at heights far beyond what can be processed, while the one block we
    // actually need at nextHeightToProcess might be missing.
    const maxRequestHeight = this.state.nextHeightToProcess + MAX_DOWNLOADED_BUFFER * 2;

    // For the first few blocks closest to the processing frontier,
    // assign them to the MOST responsive peer (index 0 in sorted list)
    // instead of round-robin. This ensures the blocks we need most
    // urgently go to the peer most likely to deliver them.
    const criticalWindow = 4; // First 4 blocks get priority assignment

    while (
      this.state.nextHeightToRequest <= bestHeader.height &&
      this.state.nextHeightToRequest <= maxRequestHeight &&
      requested < available
    ) {
      const height = this.state.nextHeightToRequest;
      const headerEntry = this.headerSync.getHeaderByHeight(height);

      if (!headerEntry) {
        // Missing header, skip
        this.state.nextHeightToRequest++;
        continue;
      }

      const hashHex = headerEntry.hash.toString("hex");

      // Never request a block whose header is known invalid (Core
      // FindNextBlocksToDownload skips BLOCK_FAILED_MASK). invalidateHeader
      // normally re-seats the by-height index off such a branch; this is the
      // belt-and-braces guard for the request walk itself.
      if (headerEntry.status === "invalid") {
        this.state.nextHeightToRequest++;
        continue;
      }

      // Skip if already pending, downloaded, or being reconstructed from cmpctblock
      if (
        this.state.pendingBlocks.has(hashHex) ||
        this.state.downloadedBlocks.has(hashHex) ||
        this.reconstructingCompactBlocks.has(hashHex)
      ) {
        this.state.nextHeightToRequest++;
        continue;
      }

      // GAP3 fix (reorg-drop part 2/2): skip a competing-fork bridging body we
      // already persisted to disk as a side branch (it was evicted from the
      // in-memory buffer to bound memory). Re-requesting it would loop until the
      // fork tip drives the reorg; the body is already on disk for the reorg
      // dispatch to read, so there is nothing to fetch.
      if (this.forkBodiesOnDisk.has(hashHex)) {
        this.state.nextHeightToRequest++;
        continue;
      }

      // Core FindNextBlocksToDownload only asks a peer for a block on ITS best
      // known chain (pindexBestKnownBlock). hotbuns tracks that per peer as a
      // height (bestKnownHeight, raised by its headers/inv): when some peer
      // has announced this height, do not ask peers that have not — they
      // answer NOTFOUND (an invalid block announced by one peer was fetched
      // from the honest peer first, twice). Peers with no recorded height, or
      // no announcer at all, keep the old any-peer behaviour.
      const announced = (p: Peer): boolean =>
        typeof p.bestKnownHeight !== "number" || p.bestKnownHeight >= height;
      const someoneAnnounced = peerList.some(
        (p) => typeof p.bestKnownHeight === "number" && p.bestKnownHeight >= height
      );

      // For blocks near the processing frontier, strongly prefer the best peer
      const isCritical = (height - this.state.nextHeightToProcess) < criticalWindow;
      const startIdx = isCritical ? 0 : peerIndex;
      const tipBlock = this.isTipBlock(height, bestHeader);

      // Find a peer with capacity:
      //   Pass 1: healthy, non-cooldown peer that announced this height (when
      //           any peer has announced it) — preserves no-NOTFOUND preference.
      //   Pass 2: if every peer that announced this height is stalling, in
      //           cooldown, or at capacity, assign to any other healthy
      //           non-cooldown peer rather than looping back to the stalled
      //           announcer (the 1745s live tip-block stall trap).
      //   Pass 3: last-resort fallback to any peer with capacity (even if in
      //           cooldown or stalling) so single-peer setups never wedge.
      let assigned = false;
      const assignTo = (peer: Peer, peerKey: string, peerInfo: PeerInFlight): void => {
        const queue = peerQueues.get(peerKey)!;
        queue.push(headerEntry.hash);
        const now = Date.now();
        this.state.pendingBlocks.set(hashHex, {
          height,
          peer: peerKey,
          requestedAt: now,
          timeout: tipBlock ? TIP_BLOCK_STALL_TIMEOUT : peerInfo.stallTimeout,
        });
        peerInfo.count++;
        assigned = true;
        requested++;
        if (tipBlock && this.hasCompletedInitialSync && height === this.state.nextHeightToProcess) {
          this.scheduleTipBlockHedge(now);
        }
      };

      const assignNow = Date.now();
      const anyHealthyAnnouncer =
        someoneAnnounced &&
        peerList.some((p) => {
          if (!announced(p)) return false;
          const pi = this.peerInFlight.get(`${p.host}:${p.port}`)!;
          return (
            pi.stallTimeout < MAX_STALL_TIMEOUT &&
            pi.cooldownUntil <= assignNow
          );
        });
      for (let attempts = 0; attempts < peerList.length; attempts++) {
        const idx = isCritical ? attempts : ((startIdx + attempts) % peerList.length);
        const peer = peerList[idx % peerList.length];
        const peerKey = `${peer.host}:${peer.port}`;
        const peerInfo = this.peerInFlight.get(peerKey)!;

        if (someoneAnnounced && !announced(peer)) {
          if (!isCritical) peerIndex++;
          continue;
        }

        // Skip peers that have been persistently stalling — they likely can't
        // serve blocks at these heights (e.g. pruned nodes).
        if (peerInfo.stallTimeout >= MAX_STALL_TIMEOUT) {
          if (!isCritical) peerIndex++;
          continue;
        }
        // Skip peers in cooldown after stalling or NOTFOUND
        if (peerInfo.cooldownUntil > assignNow) {
          if (!isCritical) peerIndex++;
          continue;
        }
        if (peerInfo.count < MAX_IN_FLIGHT_PER_PEER) {
          assignTo(peer, peerKey, peerInfo);
          if (!isCritical) peerIndex++;
          break;
        }

        if (!isCritical) peerIndex++;
      }

      if (!assigned && someoneAnnounced && !anyHealthyAnnouncer) {
        // Pass 2: no healthy announcing peer exists (every announcer is
        // stalling or in cooldown). Prefer any healthy non-cooldown peer over
        // re-assigning to a stalled announcer. Never bypass announced(peer)
        // when a healthy announcer is merely busy at MAX_IN_FLIGHT_PER_PEER.
        for (let attempts = 0; attempts < peerList.length; attempts++) {
          const idx = isCritical ? attempts : ((startIdx + attempts) % peerList.length);
          const peer = peerList[idx % peerList.length];
          const peerKey = `${peer.host}:${peer.port}`;
          const peerInfo = this.peerInFlight.get(peerKey)!;
          if (peerInfo.stallTimeout >= MAX_STALL_TIMEOUT) continue;
          if (peerInfo.cooldownUntil > assignNow) continue;
          if (peerInfo.count < MAX_IN_FLIGHT_PER_PEER) {
            assignTo(peer, peerKey, peerInfo);
            if (!isCritical) peerIndex++;
            break;
          }
        }
      }

      if (!assigned && !anyHealthyAnnouncer) {
        // Pass 3: no healthy announcer exists and all healthy peers are in
        // cooldown / stalling (e.g. single-peer setup). Fall back to ANY peer
        // with capacity that has not just replied NOTFOUND, so downloads never
        // permanently wedge and NOTFOUND never causes a synchronous spin loop.
        for (let attempts = 0; attempts < peerList.length; attempts++) {
          const peer = peerList[peerIndex % peerList.length];
          const fbKey = `${peer.host}:${peer.port}`;
          const fbInfo = this.peerInFlight.get(fbKey)!;
          if ((fbInfo.notFoundUntil ?? 0) > assignNow) {
            peerIndex++;
            continue;
          }
          if (fbInfo.count < MAX_IN_FLIGHT_PER_PEER) {
            assignTo(peer, fbKey, fbInfo);
            peerIndex++;
            break;
          }
          peerIndex++;
        }
      }
      if (!assigned) {
        // Truly at capacity, waiting on busy healthy announcer, or all peers
        // are in NOTFOUND cooldown.
        break;
      }

      this.state.nextHeightToRequest++;
    }

    // Send getdata messages to peers
    const tipDistance = bestHeader.height - (this.state.nextHeightToProcess - 1);
    for (const [peerKey, hashes] of peerQueues) {
      if (hashes.length === 0) {
        continue;
      }

      const peer = peers.find(
        (p) => `${p.host}:${p.port}` === peerKey
      );
      if (peer) {
        const preferCompact =
          this.hasCompletedInitialSync &&
          hashes.length === 1 &&
          tipDistance <= MAX_LOW_BW_CMPCT_TIP_DISTANCE &&
          peer.connType !== "inbound";
        const usedCompact = this.sendGetData(peer, hashes, preferCompact);
        if (usedCompact) {
          const pending = this.state.pendingBlocks.get(hashes[0]!.toString("hex"));
          if (pending) pending.compactRequested = true;
        }
      }
    }
  }

  /**
   * Send a getdata message requesting blocks.
   * When `preferCompact` is true (single post-IBD tip block to a BIP-152 v2
   * outbound peer with a live mempool whose compact fetch has not failed),
   * request MSG_CMPCT_BLOCK so even low-bandwidth peers deliver a ~15 KB
   * compact block instead of a 2–4 MB full block.
   *
   * @returns true if MSG_CMPCT_BLOCK was requested, false if MSG_WITNESS_BLOCK.
   */
  private sendGetData(peer: Peer, hashes: Buffer[], preferCompact: boolean = false): boolean {
    // Register each requested block with the peer's in-flight tracker so
    // PeerManager.evictStaleOutboundPeers() can see this peer is actively
    // serving a download and won't drop it before delivery. Without this,
    // hasBlocksInFlight() always returns false in production (only the
    // BlockSync-local pendingBlocks map was tracking requests), peers got
    // evicted after STALE_TIP_THRESHOLD_MS (30 min) of "no blocks", and
    // pend grew to capacity while dl stayed at 0 — see bug #132.
    for (const hash of hashes) {
      peer.addBlockInFlight(hash.toString("hex"));
    }

    const useCompact =
      preferCompact &&
      this.hasCompletedInitialSync &&
      this.mempool !== null &&
      hashes.length === 1 &&
      peer.connType !== "inbound" &&
      peer.connType !== "feeler" &&
      this.peerSupportsCompactV2(peer) &&
      !this.compactFailedBlocks.has(hashes[0]!.toString("hex"));

    // Batch into multiple messages if needed
    for (let i = 0; i < hashes.length; i += MAX_GETDATA_ITEMS) {
      const batch = hashes.slice(i, i + MAX_GETDATA_ITEMS);
      const inventory: InvVector[] = batch.map((hash) => ({
        type: useCompact ? InvType.MSG_CMPCT_BLOCK : InvType.MSG_WITNESS_BLOCK,
        hash,
      }));

      const msg: NetworkMessage = {
        type: "getdata",
        payload: { inventory },
      };

      if (!peer.send(msg)) {
        // #74: the getdata never reached the wire — revert this batch's
        // in-flight state immediately instead of stranding it against a
        // request that was never sent (the blockbrew-wedge shape; old
        // recovery was the 120s stall timeout).
        const revertKey = `${peer.host}:${peer.port}`;
        const revertInfo = this.peerInFlight.get(revertKey);
        for (const hash of batch) {
          const hex = hash.toString("hex");
          peer.removeBlockInFlight(hex);
          const pending = this.state.pendingBlocks.get(hex);
          if (pending && pending.peer === revertKey) {
            this.state.pendingBlocks.delete(hex);
            if (revertInfo) {
              revertInfo.count = Math.max(0, revertInfo.count - 1);
            }
            if (pending.height < this.state.nextHeightToRequest) {
              this.state.nextHeightToRequest = Math.max(
                pending.height,
                this.state.nextHeightToProcess
              );
            }
          }
        }
        console.warn(
          `blocks: getdata batch of ${batch.length} reverted — send to ${peer.host} dropped`
        );
        return false;
      }
    }
    return useCompact;
  }

  /**
   * Process downloaded blocks in height order.
   */
  /**
   * Pause block-connect for a whole-set UTXO scan. Pair with
   * {@link resumeAfterUTXOScan}.
   */
  pauseForUTXOScan(): void {
    this.utxoScanPause++;
  }

  /** Active exclusive chain operations (see {@link beginExclusiveChainOp}). */
  private chainOpActive = 0;

  /**
   * Take the chain for an operation that rewrites the active chainstate
   * outside this loop (dumptxoutset rollback: rewind -> dump -> replay; also a
   * `latest` dump's flush -> label -> walk). Core holds cs_main and
   * NetworkDisable for this (rpc/blockchain.cpp dumptxoutset,
   * TemporaryRollback); here: block-connect is paused (bodies that arrive are
   * buffered, never validated against the rewound coins and never marked
   * invalid), then we wait for the in-flight connect to finish so the caller
   * owns a quiescent chainstate. Pair with {@link endExclusiveChainOp}.
   */
  async beginExclusiveChainOp(): Promise<void> {
    this.utxoScanPause++;
    this.chainOpActive++;
    while (this.processing) {
      await new Promise<void>((resolve) => setTimeout(resolve, 5));
    }
  }

  /** Release {@link beginExclusiveChainOp}; buffered bodies connect on top of
   *  the restored tip (Core: ReconsiderBlock + ActivateBestChain). */
  endExclusiveChainOp(): void {
    if (this.chainOpActive > 0) this.chainOpActive--;
    this.resumeAfterUTXOScan();
  }

  /** True once stop() has been requested (lets a long chain op interrupt). */
  isStopRequested(): boolean {
    return this.stopRequested;
  }

  /**
   * Resume block-connect after {@link pauseForUTXOScan}. Kicks the connect
   * loop once the last nested pause drops so buffered bodies are not stuck.
   */
  resumeAfterUTXOScan(): void {
    if (this.utxoScanPause > 0) this.utxoScanPause--;
    if (this.utxoScanPause === 0 && this.running && this.syncHalted === null) {
      void this.processOrderedBlocks();
    }
  }

  /**
   * Snapshot boot whose header chain does not yet reach genesis: hold block
   * connection (downloads continue) until the pre-base header backfill links
   * genesis to the snapshot's header island. Core never validates a block
   * without the full header tree behind it (headers-first; loadtxoutset
   * requires the base header in the index), so every ancestor a consensus
   * check reads — BIP-68 coin MTPs, BIP-113 windows, retarget period starts —
   * exists. Logged at most once a minute.
   */
  private preBaseHoldLogMs = 0;
  private holdForPreBaseHeaders(): boolean {
    const st = this.headerSync.getPreBaseBackfillStatus();
    if (!st) return false;
    const now = Date.now();
    if (now - this.preBaseHoldLogMs >= 60_000) {
      this.preBaseHoldLogMs = now;
      console.log(
        `[assumeutxo] holding block connection at height ${this.state.nextHeightToProcess}: ` +
          `pre-base header backfill at ${st.frontierHeight}/${st.rootHeight}`
      );
    }
    return true;
  }

  /**
   * Persist a consensus failure in the block index: BLOCK_FAILED_VALID (32) on
   * the failed block, BLOCK_FAILED_CHILD (64) on every indexed descendant
   * (Core InvalidBlockFound + SetBlockFailureFlags). Best-effort: a write
   * error leaves the in-memory verdict standing, as before.
   */
  private async persistBlockFailure(failedHash: Buffer): Promise<void> {
    try {
      const idx = await this.db.getBlockIndex(failedHash);
      if (idx && !(idx.status & 32)) {
        await this.db.updateBlockStatus(failedHash, idx.status | 32 /* FAILED_VALID */);
      }
      for (const d of this.headerSync.collectDescendants(failedHash)) {
        const dIdx = await this.db.getBlockIndex(d.hash);
        if (dIdx && !(dIdx.status & (32 | 64))) {
          await this.db.updateBlockStatus(d.hash, dIdx.status | 64 /* FAILED_CHILD */);
        }
      }
    } catch (err) {
      console.warn(
        `[invalidate-header] could not persist failure of ${failedHash
          .toString("hex")
          .slice(0, 16)}: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  private async processOrderedBlocks(): Promise<void> {
    // Shutdown requested: never start another block (see stop()).
    if (this.stopRequested) {
      return;
    }
    // Gate 6: AbortNode latched — the chain does not advance any more.
    if (isFatal()) {
      return;
    }
    // Reorg-to-ancestor HALT (crash-recovery / reorg-integrity class): once the
    // sync loop has hard-failed on an impossible reorg it must NOT keep spinning.
    if (this.syncHalted !== null) {
      return;
    }
    if (this.utxoScanPause > 0) {
      return;
    }
    if (this.holdForPreBaseHeaders()) {
      return;
    }
    // Prevent concurrent block processing - multiple handleBlock calls can
    // interleave at await points, causing UTXO cache corruption.
    if (this.processing) {
      return;
    }
    // An RPC chain writer (invalidateblock / reconsiderblock / preciousblock)
    // is waiting for the chain lock: let it in between blocks (Core takes
    // cs_main per ActivateBestChainStep, so a writer gets in between steps).
    if (this.chainLockWaiters > 0) {
      return;
    }
    this.processing = true;

    const heightBefore = this.state.nextHeightToProcess;
    try {
      await this.processOrderedBlocksInner();
    } finally {
      this.processing = false;
    }

    // Always try to request more blocks after processing — this handles the
    // case where a pending request was stolen from a slow peer and needs to
    // be re-assigned.
    this.requestBlocks();

    // Blocks may have arrived while we held the processing lock.  Check if
    // the next block we need is already downloaded and, if so, process it
    // immediately rather than waiting for the next handleBlock call.
    //
    // Re-enter ONLY if Inner advanced the frontier. Without that guard, a
    // call that leaves the next-needed body in `downloadedBlocks` but does
    // not connect it (submitblock/handleBlock before `start()`, or after
    // haltSync sets running=false) re-enters forever: 22 GB RSS in <1 min
    // and the v1.0.2 `bun test` gate never finishes.
    if (this.state.nextHeightToProcess === heightBefore) {
      return;
    }
    const bestHeader = this.headerSync.getBestHeader();
    if (bestHeader && this.state.nextHeightToProcess <= bestHeader.height) {
      const nextEntry = this.headerSync.getHeaderByHeight(this.state.nextHeightToProcess);
      if (nextEntry && this.state.downloadedBlocks.has(nextEntry.hash.toString("hex"))) {
        // Re-enter (the processing flag is now false so this will proceed)
        await this.processOrderedBlocks();
      }
    }
  }

  private async processOrderedBlocksInner(holdsChainLock = false): Promise<void> {
    this.beginBlockConnectCriticalSection();
    try {
      await this.processOrderedBlocksLoop(holdsChainLock);
    } finally {
      this.endBlockConnectCriticalSection();
    }
  }

  private async processOrderedBlocksLoop(holdsChainLock = false): Promise<void> {
    // Re-read the live header tip every iteration. `await connectBlock` yields
    // (script-check workers, LevelDB, the 0-ms yield every 64 blocks), so a
    // snapshot taken at entry can be thousands of headers stale by the time
    // the loop exits. Completing IBD against that stale snapshot was the
    // 227914/265000 range-runner halt: "IBD complete" at 98.5% with headers
    // still ahead, then a fire-and-forget cache-clearing flush racing the
    // next connect → bad-txns-inputs-missingorspent on a valid block.
    while (true) {
      // Core ActivateBestChain: ShutdownRequested() is checked BETWEEN blocks.
      // Buffered bodies must not keep connecting after stop() — the loop used
      // to test `running` only when the next body was missing.
      if (this.stopRequested) {
        return;
      }
      if (this.syncHalted !== null) {
        return;
      }
      if (this.utxoScanPause > 0) {
        return;
      }
      if (this.holdForPreBaseHeaders()) {
        return;
      }
      // Chain lock requested by an RPC chain writer: stop between blocks
      // (unless the caller IS a chain-lock holder: submitblock must connect
      // its own block before the next writer gets in).
      if (this.chainLockWaiters > 0 && !holdsChainLock) {
        return;
      }
      const bestHeader = this.headerSync.getBestHeader();
      if (!bestHeader || this.state.nextHeightToProcess > bestHeader.height) {
        break;
      }
      const height = this.state.nextHeightToProcess;
      const headerEntry = this.headerSync.getHeaderByHeight(height);

      if (!headerEntry) {
        // Missing header - shouldn't happen
        break;
      }

      const hashHex = headerEntry.hash.toString("hex");
      let block = this.state.downloadedBlocks.get(hashHex);

      // Core AcceptBlock / FindMostWorkChain: a block flagged failed
      // (invalidateblock, or a consensus failure, or a failed ancestor) is
      // never connected. invalidateHeader re-seats the by-height index off a
      // failed branch, so this is the belt-and-braces guard.
      if (headerEntry.status === "invalid") {
        if (block) {
          this.state.downloadedBlocks.delete(hashHex);
          this.downloadedBlockPeers.delete(hashHex);
        }
        break;
      }

      // reconsiderblock re-activation (Core ResetBlockFailureFlags +
      // ActivateBestChain): the bodies of the reconsidered branch are already
      // on disk (BLOCK_HAVE_DATA), so connect them from there rather than
      // waiting for a peer to re-serve them.
      if (!block && this.reactivateFromDisk.has(hashHex)) {
        this.reactivateFromDisk.delete(hashHex);
        const raw = await this.db.getBlock(headerEntry.hash);
        if (raw) {
          try {
            block = deserializeBlock(new BufferReader(raw));
            this.state.downloadedBlocks.set(hashHex, block);
          } catch {
            block = undefined;
          }
        }
      }

      if (!block) {
        // P2P fetch path — only while the download loop is running.
        // submitblock/handleBlock still connect bodies already in the
        // buffer when `running` is false (tests never call start();
        // haltSync leaves RPC up for injectBlock).
        if (!this.running) {
          return;
        }
        // Block not yet downloaded.  If it's sitting in the pending map and
        // enough other blocks have arrived in the meantime, the assigned peer
        // is likely slow or dead.  Cancel the pending request and let the
        // next requestBlocks() cycle assign it to a different peer.  This
        // avoids waiting the full stall timeout (30s) while the buffer fills
        // with blocks at higher heights that we can't use yet.
        const pending = this.state.pendingBlocks.get(hashHex);
        // Only steal if the block has been pending for a meaningful amount of
        // time.  The old threshold (downloadedBlocks.size > 4) was too aggressive
        // and caused rapid steal/re-request cycles where the block was constantly
        // yanked from the assigned peer before it had time to deliver a 1 MB
        // block, leading to permanent stalls at the halving boundary.
        const stealAge = pending ? Date.now() - pending.requestedAt : 0;
        // Throttle duplicate requests: don't re-duplicate if we already
        // sent duplicates recently (within BASE_STALL_TIMEOUT/4 = 30s).
        const lastDupAt = pending?.lastDupAt ?? 0;
        const sinceLastDup = Date.now() - lastDupAt;
        // Send duplicates after BASE_STALL_TIMEOUT/2 (60s) from original
        // request, or BASE_STALL_TIMEOUT/4 (30s) from last duplicate send.
        // This gives the assigned peer time to serve its queue (Bitcoin Core
        // serves 1 block per ProcessGetData call, so 16 blocks takes ~16-32s)
        // but ensures we don't wait forever.
        const dupReady = lastDupAt === 0
          ? stealAge > BASE_STALL_TIMEOUT / 2
          : sinceLastDup > BASE_STALL_TIMEOUT / 4;
        if (pending && dupReady && this.state.downloadedBlocks.size > 4) {
          // The assigned peer hasn't delivered while others have.  Instead
          // of stealing (which bounces the request between peers), send a
          // DUPLICATE request to additional peers.  The first response wins.
          // Keep the original pending entry so we don't disrupt the original
          // peer's delivery if it's just slow (queued behind other blocks).
          if (this.peerManager) {
            const connPeers = this.getBlockDownloadPeers();
            // Send duplicate getdata to up to 3 other peers.
            //
            // Two-pass selection: prefer recently-active peers (< 120 s since
            // last response), but if fewer than 3 qualify (the common case
            // during IBD when every peer is busy serving its own queue),
            // fall back to ANY non-original connected peer.
            //
            // Pre-fix the "active peer" filter silently rejected every
            // candidate during a fleet-wide stall — `lastResponse` for ALL
            // peers was > 120 s old because they were all queue-blocked —
            // so `duplicatesSent` stayed 0 and the only racer was the
            // original (already-slow) peer.  Observed on mainnet 2026-05-27
            // as ~5-min stalls at h=76133 with `pend=42 dl=23` and 10
            // connected peers, but the DUP-REQ "sent to N extra peers" log
            // line was missing for the duration (N=0 → not logged).
            let duplicatesSent = 0;
            // Pass 1: recently-active peers (preferred).
            for (const p of connPeers) {
              if (duplicatesSent >= 3) break;
              const pk = `${p.host}:${p.port}`;
              if (pk === pending.peer) continue;
              const pi = this.peerInFlight.get(pk);
              if (pi && pi.lastResponse > 0 && (Date.now() - pi.lastResponse) < 120000) {
                this.sendGetData(p, [headerEntry.hash]);
                duplicatesSent++;
              }
            }
            // Pass 2: fall back to any non-original peer if Pass 1 came up
            // empty (all peers saturated / no recent responses).  Better to
            // ask a "stale" peer than to wait another 30 s for the next
            // DUP-REQ cycle.
            if (duplicatesSent === 0) {
              for (const p of connPeers) {
                if (duplicatesSent >= 3) break;
                const pk = `${p.host}:${p.port}`;
                if (pk === pending.peer) continue;
                this.sendGetData(p, [headerEntry.hash]);
                duplicatesSent++;
              }
            }
            if (duplicatesSent > 0) {
              // DO NOT reset requestedAt — that prevents the stall handler
              // from ever timing out the original pending entry.  Instead,
              // mark when we last sent duplicates so we don't spam them.
              pending.lastDupAt = Date.now();
              console.log(`DUP-REQ: block ${height} sent to ${duplicatesSent} extra peers (orig=${pending.peer}, age=${stealAge}ms)`);
            }
          }
        }
        break;
      }

      // Validate and connect the block. A THROW is a system fault (I/O, OOM,
      // a script check with no result), never a verdict: see
      // handleConnectSystemFault.
      let success: boolean;
      try {
        success = await this.connectBlock(block, height);
      } catch (err) {
        this.handleConnectSystemFault(height, hashHex, err);
        break;
      }

      if (!success) {
        // Core AcceptBlock / ActivateBestChain parity — DEFERRAL, not failure.
        //
        // `connectBlock` reported that a heavier competing fork tip could not be
        // connected yet because a bridging body (fork+1 .. old active tip) is
        // not on disk — the fork tip arrived over P2P ahead of its bridge. This
        // is a transient ordering condition, NOT a validation failure: the block
        // is perfectly valid, the peer is honest, and no view was mutated.
        //
        // Core keeps the block on disk and waits for ActivateBestChainStep to
        // find every block on the most-work path with BLOCK_HAVE_DATA before
        // connecting. We mirror that here: KEEP the fork tip buffered (do NOT
        // discard it), leave the peer alone (NO block-mutated punishment, NO
        // header invalidation, NO consecutive-failure escalation), re-request
        // the still-missing bridging bodies, and stop processing at this height.
        // When the bridge lands (side-branch stored by `maybeStoreForkBody`, which
        // re-enters `processOrderedBlocks`) the fork-tip connect is retried and
        // the reorg completes. Without this, a valid competing block was rejected
        // and the honest peer was banned as "block-mutated" — the reorg wedge.
        if (this.reorgDeferredMissingBodies) {
          this.reorgDeferredMissingBodies = false;
          // Preserve the fact of the deferral for injectBlock (submitblock),
          // which regains control after this flag has already been cleared.
          this.lastConnectDeferred = true;
          console.log(
            `[reorg] fork tip at height ${height} deferred pending bridging bodies; ` +
              `keeping it buffered and re-requesting the bridge (peer NOT punished)`
          );
          this.requestBlocks();
          break;
        }

        // Capture the failure reason BEFORE any retry-recovery work mutates
        // state — the classifier needs the raw error string to pick the
        // right banner.
        const failureMsg = this.lastConnectError;
        // A reorg intermediate (a stored side-branch body below this fork tip)
        // carried the consensus failure; the verdict and the punishment belong
        // to it, not to the tip (Core InvalidBlockFound on the ConnectTip that
        // failed + BlockChecked for that block's mapBlockSource entry).
        const invalidIntermediate = this.reorgInvalidIntermediate;
        this.reorgInvalidIntermediate = null;
        // Survives the clear for injectBlock's BIP-22 answer.
        this.lastConnectFailedIntermediate = invalidIntermediate ? invalidIntermediate.hash : null;

        // ── Reorg-to-ancestor HALT (crash-recovery / reorg-integrity class) ──
        //
        // The block we keep being asked to connect at this height is ALREADY an
        // ancestor of the active validated tip — it is on the active chain, so
        // there is nothing to reorg to and the connect is an IMPOSSIBLE target.
        // Its prevBlock necessarily differs from the (higher) active tip the UTXO
        // view points at, so the `view-out-of-sync` gate rejects it on every
        // attempt; the normal rewind-to-`lastFlushedHeight+1` recovery just
        // re-selects the SAME ancestor and retries forever (174k+ spins observed
        // after a spurious header invalidation: invalidate 255587 → the loop
        // fixated on reconnecting 255556, an already-connected ancestor).
        //
        // Core never reaches this state — ActivateBestChainStep only connects
        // blocks NOT already in m_chain. Here we detect the impossible target and
        // HARD-HALT loudly instead of livelocking. Gated to the view-out-of-sync
        // signal so a genuine reorg (whose target is NOT an active ancestor) is
        // unaffected.
        if (
          /view-out-of-sync/i.test(failureMsg) &&
          this.isAncestorOfActiveTip(headerEntry.hash, height)
        ) {
          const activeTip = this.chainStateManager!.getBestBlock();
          this.haltSync(
            `impossible reorg: block ${hashHex.slice(0, 16)} at height ${height} ` +
              `is already an ancestor of the active tip ` +
              `${activeTip.hash.toString("hex").slice(0, 16)} (height ${activeTip.height}); ` +
              `the reconnect target can never satisfy the view-out-of-sync gate`
          );
          this.state.downloadedBlocks.delete(hashHex);
          this.downloadedBlockPeers.delete(hashHex);
          break;
        }

        // Try to extract failing input/tx coordinates from the error string
        // for faster forensic triage. Mirrors lunarblock d9d9af4.
        const inputMatch = failureMsg.match(/input (\d+)/);
        const txMatch = failureMsg.match(/tx ([0-9a-fA-F]+)/);
        const coords =
          inputMatch || txMatch
            ? ` [tx=${txMatch?.[1] ?? "?"} input=${inputMatch?.[1] ?? "?"}]`
            : "";

        // Bitcoin Core InvalidBlockFound parity (validation.cpp): when a block
        // on the best-header chain fails a genuine CONSENSUS rule, flag its
        // header invalid and re-seat the best-header / by-height index on the
        // active tip we're actually on.  Without this, the invalid block's
        // header stays selected as getHeaderByHeight(height), so a competing
        // VALID sibling at the same height that only TIES it on work can never
        // be adopted (processOrderedBlocks keeps looking up the invalid block's
        // absent body and breaks) — the tip lags Core by one block after an
        // invalid-mid-reorg or an invalid direct child of the active tip.
        //
        // Gated on the CONSENSUS class only: a transient chainstate/undo error
        // must NOT brand a valid header invalid (Core only calls
        // InvalidBlockFound for state.IsInvalid(), never for system errors).
        // In both the reorg-abort and the direct-extension cases the active
        // chain tip is `chainStateManager.getBestBlock()` (the reorg dispatch
        // never advanced it, since the connect failed).
        //
        // Never while shutting down: a connect that fails after stop() began is
        // not evidence the block is invalid (Core never calls InvalidBlockFound
        // for an interrupted connect).
        //
        // Mutation (BLOCK_MUTATED) and non-verdicts are excluded via
        // isInvalidBlockVerdict: Core never marks a mutated block failed (an
        // honest peer may serve the real one), and "cannot decide yet" errors
        // must be retried. For a reorg whose INTERMEDIATE failed, the
        // intermediate is the failed block; invalidateHeader propagates the
        // failure to every known descendant (the fork tip included), so the
        // whole invalid branch leaves best-header selection and is never
        // re-requested.
        if (
          !this.stopRequested &&
          this.chainStateManager &&
          headerEntry &&
          isInvalidBlockVerdict(failureMsg)
        ) {
          const activeTip = this.chainStateManager.getBestBlock();
          const failedHash = invalidIntermediate ? invalidIntermediate.hash : headerEntry.hash;
          this.headerSync.invalidateHeader(failedHash, activeTip.hash);
          // Core InvalidBlockFound marks the index entry BLOCK_FAILED_VALID
          // (and InvalidChainFound / SetBlockFailureFlags its descendants
          // BLOCK_FAILED_CHILD) in m_dirty_blockindex, which is flushed, so
          // the verdict survives a restart. The header-layer flag above is
          // in-memory only: after a restart the block read back as a plain
          // header and a header building on it was indexed instead of being
          // refused "bad-prevblk". loadFromDB already maps these bits back to
          // "invalid"; reconsiderblock already clears them.
          await this.persistBlockFailure(failedHash);
        }

        // Track consecutive failures at the same height to detect permanent
        // UTXO corruption (e.g. a coin was DELETEd from LevelDB during a
        // partial flush but the chain state height was never advanced).
        if (height === this.lastFailedHeight) {
          this.consecutiveFailures++;
        } else {
          this.consecutiveFailures = 1;
          this.lastFailedHeight = height;
        }

        // G16 fix: score the peer that delivered this invalid block — but ONLY
        // for a genuine CONSENSUS violation, mirroring Core's
        // MaybePunishNodeForBlock (net_processing.cpp:1906), which punishes only
        // BLOCK_CONSENSUS / BLOCK_MUTATED (and header/prev-invalid), and NEVER a
        // transient internal condition such as a missing bridging body or the
        // `view-out-of-sync` coordination gate (in Core the latter is an
        // assert that never surfaces from a peer).
        //
        // Pre-fix this ban fired unconditionally on ANY connect-false, so a
        // VALID competing block that merely lost a download race with its own
        // bridge (classified "unknown", not "consensus") got the honest peer
        // disconnected as "block-mutated" — the P2P-robustness bug. The deferral
        // path above already returns early for the specific missing-bridge case;
        // this gate is the defence-in-depth generalisation: a non-consensus
        // connect failure must never punish the delivering peer.
        const blockPeerKey = invalidIntermediate
          ? this.forkBodySource.get(invalidIntermediate.hash.toString("hex"))
          : this.downloadedBlockPeers.get(hashHex);
        if (
          !this.stopRequested &&
          blockPeerKey &&
          this.peerManager &&
          classifyCallbackError(failureMsg) === "consensus"
        ) {
          const deliverer = this.peerManager.getConnectedPeers()
            .find((p) => `${p.host}:${p.port}` === blockPeerKey);
          if (deliverer) {
            // Map the reject reason to Core's block-level punishment token so
            // the log names the real rule, not a blanket "block-mutated".
            const rejectToken = bip22FromConnectError(failureMsg);
            deliverer.misbehaving(100, rejectToken);
          }
        }

        if (invalidIntermediate) {
          this.forkBodySource.delete(invalidIntermediate.hash.toString("hex"));
        }
        console.error(
          `Block validation failed at height ${height} (attempt ${this.consecutiveFailures})${coords}, ` +
            (isInvalidBlockVerdict(failureMsg)
              ? `marked invalid (not re-requested): `
              : `discarding and re-requesting: `) +
            failureMsg
        );
        this.state.downloadedBlocks.delete(hashHex);
        this.downloadedBlockPeers.delete(hashHex);

        // Reset the UTXO cache to avoid corrupt state from partial processing.
        //
        // CRITICAL — view-best-block reconciliation on failure:
        // `coreConnectBlockChecks` advances the UTXO view's best-block
        // pointer (`utxoManager.setBestBlock`) for a block that passes its
        // in-memory checks *before* the chain-state flush.  IBD only flushes
        // at the tip or every FLUSH_INTERVAL blocks, so a block can connect
        // in-memory (view pointer advanced) without the persisted
        // `CHAIN_STATE` record advancing.  If the very next block then fails
        // validation, a bare `clearCache()` discards the cache but leaves
        // `CoinsViewDB.bestBlockHash` pointing AHEAD of the on-disk tip.
        // The retry re-reads that stale pointer through the fresh cache's
        // lazy-load and trips the `view-out-of-sync` gate
        // (validation.cpp:2333) — a permanent wedge, since every retry
        // repeats the same clear.  This was the May 2026 mainnet h=950148
        // stall: block 950149 failed a consensus check, the view pointer
        // was stuck at 950148, and 950148 could never reconnect.
        //
        // Fix: re-point the view at the block the UTXO set on disk actually
        // reflects — the last *flushed* block (`lastFlushedHeight`).  The
        // retry then sees a consistent view and re-processes from
        // `lastFlushedHeight + 1` correctly.  Falls back to a bare clear
        // (old behaviour) only if that header can't be resolved.
        //
        // REORG-ABORT EXCEPTION (Core ActivateBestChainStep parity): if the
        // failed connect was a REORG whose new tip was invalid, connectBlock
        // has ALREADY atomically restored the UTXO view to the original
        // active-chain tip (`reorgAbortRestoredTip`).  We MUST NOT re-run the
        // `getHeaderByHeight(lastFlushed)` clearCache here: mid-reorg, the
        // best-header chain's height entry is the LOSING competing fork (B2),
        // so this clear would re-point the view at the wrong branch and settle
        // the node there — the exact Reorg-wave-3 bug.  Skip + reset the signal.
        let usedPerBlockRollback = false;
        if (this.reorgAbortRestoredTip !== null) {
          console.log(
            `[reorg] connect-fail cleanup skipped — active chain already restored ` +
              `to ${this.reorgAbortRestoredTip.toString("hex").slice(0, 16)} by connectBlock`
          );
          this.reorgAbortRestoredTip = null;
        } else if (this.rolledBackFailedBlockTx) {
          this.rolledBackFailedBlockTx = false;
          usedPerBlockRollback = true;
        } else {
          this.discardUnflushedView();
        }

        if (this.consecutiveFailures >= 3) {
          // 2026-05-02 diagnostic split (mirrors lunarblock d9d9af4): classify
          // the captured error so the bounded-retry banner names the right
          // failure class. The original banner pinned blame on chainstate
          // regardless of cause and burned hours of operator time on
          // tapscript / script-rule mismatches (944,279 MAX_OPS_PER_SCRIPT).
          const cls = classifyCallbackError(failureMsg);

          if (cls === "consensus") {
            // Consensus rule mismatch: the chainstate is recoverable; do NOT
            // exit with EX_CONFIG (which signals the operator to wipe). The
            // bounded retry will keep failing until the rule is fixed in
            // code, but the on-disk UTXO set is fine.
            console.error(
              `\n*** [CONSENSUS-FAILURE] Block ${height} (${hashHex.slice(0, 16)}...) ` +
                `failed validation ${this.consecutiveFailures} consecutive times${coords}. ***\n` +
                `Error: ${failureMsg}\n\n` +
                `This is a consensus rule mismatch with Bitcoin Core, NOT chainstate\n` +
                `corruption — file a bug report against hotbuns. The chainstate is\n` +
                `recoverable; do NOT wipe the data directory. Once the rule is fixed\n` +
                `in code, restart and the bounded retry will resume from this height.\n`
            );
            // Rewind to last flushed height so the next attempt re-processes
            // from a known-good DB state. Do NOT process.exit — keep the node
            // alive so RPC remains queryable for triage.
            const rewindTo = usedPerBlockRollback ? height : this.lastFlushedHeight + 1;
            this.state.nextHeightToProcess = rewindTo;
            this.state.nextHeightToRequest = rewindTo;
          } else if (cls === "chainstate") {
            // Genuine on-disk chainstate corruption: bodies/undo missing.
            // Operator must wipe + re-sync (or restore from a snapshot).
            console.error(
              `\n*** [CHAINSTATE-CORRUPTION] Permanent UTXO corruption detected at height ${height}. ***\n` +
                `Error: ${failureMsg}\n` +
                `The same block has failed validation ${this.consecutiveFailures} consecutive times.\n` +
                `This means the on-disk UTXO set has entries that were partially flushed\n` +
                `during a previous unclean shutdown, or the chainstate is missing\n` +
                `block-body / undo data.\n\n` +
                `To recover, delete the data directory and restart:\n` +
                `  rm -rf <datadir>/blocks.db && restart hotbuns\n`
            );
            // Exit with a distinctive code so monitoring scripts can detect this
            process.exit(78); // EX_CONFIG from sysexits.h
          } else {
            // Unclassified: emit a neutral banner with the raw error so the
            // operator can triage manually. Avoid the misleading
            // "Permanent UTXO corruption" label here.
            console.error(
              `\n*** [CONNECT-FAILURE] Block ${height} (${hashHex.slice(0, 16)}...) ` +
                `failed validation ${this.consecutiveFailures} consecutive times${coords}. ***\n` +
                `Error: ${failureMsg}\n\n` +
                `Triage:\n` +
                `  - If the error looks like a script/tx-validation rule (tapscript,\n` +
                `    SCRIPT_SIZE, MAX_OPS, signature, witness commitment, sigops, etc.),\n` +
                `    treat as a consensus-rule bug and file against hotbuns. Do NOT wipe.\n` +
                `  - If it looks like missing on-disk data (undo data missing, block\n` +
                `    body missing, LEVEL_DATABASE_NOT_OPEN), treat as chainstate\n` +
                `    corruption and wipe + re-sync.\n` +
                `  - Add the new pattern to classifyCallbackError() in sync/blocks.ts\n` +
                `    so future occurrences classify cleanly.\n`
            );
            // Conservative fallback: rewind and let the bounded retry keep
            // running. Don't exit on unknown errors — that's been the most
            // expensive misdiagnosis class.
            const rewindTo = usedPerBlockRollback ? height : this.lastFlushedHeight + 1;
            this.state.nextHeightToProcess = rewindTo;
            this.state.nextHeightToRequest = rewindTo;
          }
        } else {
          // Normal retry: rewind to last flushed height so we re-process
          // from a known-good DB state (or stay at `height` when the single
          // failed block was cleanly rolled back via rollbackBlockTx).
          const rewindTo = usedPerBlockRollback ? height : this.lastFlushedHeight + 1;
          this.state.nextHeightToProcess = rewindTo;
          this.state.nextHeightToRequest = rewindTo;
        }

        // Discard any buffered blocks that are now stale
        this.state.downloadedBlocks.clear();
        this.downloadedBlockPeers.clear();

        break;
      }

      // Remove from downloaded
      this.state.downloadedBlocks.delete(hashHex);
      this.downloadedBlockPeers.delete(hashHex);
      // Help V8 GC by nulling block reference
      block = null as any;

      // Advance to next height
      this.state.nextHeightToProcess++;
      this.blocksProcessed++;
      if (height >= this.systemFaultHeight) this.systemFaultHeight = -1;

      // GAP3 fix (reorg-drop part 2/2): a successful connect at this height may
      // have been the fork tip whose pre-connect reorg dispatch incorporated the
      // bridging side-branch bodies into the active chain. Those bodies are now
      // on the active chain (or, after a frontier advance, no longer competing),
      // so drop their stale on-disk markers — they must not keep suppressing
      // re-requests if a DIFFERENT future fork needs a body at the same height.
      // Bounded, no-op in the common (no recorded fork bodies) case.
      if (this.forkBodiesOnDisk.size > 0) {
        for (const fhex of this.forkBodiesOnDisk) {
          const fEntry = this.headerSync.getHeader(Buffer.from(fhex, "hex"));
          if (!fEntry || fEntry.height < this.state.nextHeightToProcess) {
            this.forkBodiesOnDisk.delete(fhex);
          }
        }
      }

      // Flush dirty UTXO entries to disk on memory pressure.
      // The periodic FLUSH_INTERVAL flush is handled inside connectBlock()
      // which already includes chain state atomically. This flush handles
      // only memory-triggered cases between those periodic points.
      //
      // CRITICAL: chain state (bestHeight) MUST be written atomically with
      // UTXO changes. Otherwise a crash between flush and chain-state write
      // leaves the DB in an unrecoverable state: spent coins deleted but
      // bestHeight pointing before the spend, causing "Missing UTXO" on
      // restart. This was the root cause of the height 380001 corruption.
      //
      // The RSS arm goes through rssFlushGate: a flush under the coins-cache
      // budget frees nothing, so a level trigger on anon RSS refires every
      // block once a flat baseline (the pre-base header index) sits over it.
      const memSnap = snapshotMemory(this.utxoManager, scriptCheckPoolSize());
      const cacheFlush = this.utxoManager.shouldFlush();
      const rssFlush = this.rssFlushGate.shouldFlush(
        memSnap,
        this.utxoManager.getMaxCacheBytes(),
      );
      const periodicPostIbdFlush =
        this.hasCompletedInitialSync &&
        (height - this.lastFlushedHeight >= POST_IBD_FLUSH_BLOCKS ||
          Date.now() - this.lastFlushTime >= POST_IBD_FLUSH_INTERVAL_MS);
      if ((cacheFlush || rssFlush || periodicPostIbdFlush) && this.utxoManager.getDirtyCount() > 0) {
        // Yield once before a heavy LevelDB UTXO flush post-IBD so pending
        // getblockcount/getblockchaininfo RPC probes see the already-advanced
        // tip immediately instead of queueing behind LevelDB I/O.
        if (this.hasCompletedInitialSync) {
          await new Promise<void>((resolve) => setTimeout(resolve, 0));
        }
        const why = cacheFlush ? "cache" : rssFlush ? "rss" : "periodic";
        console.log(
          `UTXO memory flush (${why}) at height ${height}: ${this.utxoManager.getCacheSize()} entries | ${formatMemoryBreakdown(memSnap)}`,
        );

        // Build extraOps with chain state so the flush is crash-safe.
        // Use headerEntry which is already resolved for this height.
        const extraOps: BatchOperation[] = [];
        if (headerEntry) {
          const chainStateValue = this.serializeChainState(
            headerEntry.hash,
            height,
            headerEntry.chainWork
          );
          extraOps.push({
            type: "put",
            prefix: DBPrefix.CHAIN_STATE,
            key: Buffer.alloc(0),
            value: chainStateValue,
          });
        }

        if (!(await this.durableFlushDirty(extraOps, `UTXO memory flush at height ${height}`))) {
          break;
        }
        this.lastFlushedHeight = height;
        this.lastFlushTime = Date.now();
        if (!cacheFlush && rssFlush) this.rssFlushGate.recordFlush(memSnap);

        // Incremental GC only. Full GC (true) while 15 bun:ffi script-check
        // workers are live is the 340890 SIGSEGV class: compacting the
        // isolate next to native secp256k1 pointers. The 10s full-GC ticker
        // was already removed for the same reason (see logProgress).
        if (typeof Bun !== "undefined" && Bun.gc) {
          Bun.gc(false);
        }
      }

      // Yield the event loop periodically to prevent starvation of timers,
      // I/O callbacks, and RPC handlers.  Without this, a long chain of
      // cached UTXO hits can resolve all awaits as microtasks, starving
      // the macrotask queue indefinitely.
      if (this.blocksProcessed % 64 === 0) {
        await new Promise<void>(resolve => setTimeout(resolve, 0));
      }

      // Periodic GC every 50 blocks — use incremental (false) to avoid
      // stop-the-world pauses.  At mainnet heights, each block creates ~10-20MB
      // of JS objects (txns, witnesses, Buffers) that become garbage after
      // connectBlock.  Without frequent nudges, V8/JSC defers collection and
      // RSS grows ~1.7MB/block until OOM.  Every-50 keeps RSS stable with
      // negligible throughput impact (~0.5ms per incremental GC).
      if (this.blocksProcessed % 50 === 0 && typeof Bun !== "undefined" && Bun.gc) {
        Bun.gc(false);
      }
    }

    // Check if IBD is complete against the LIVE header tip, and only when
    // nothing is buffered. A stale captured tip plus pending=0 (downloaded
    // blocks sitting in the Map) used to fire completeIBD mid-range.
    const liveTip = this.headerSync.getBestHeader();
    if (
      liveTip &&
      this.state.nextHeightToProcess > liveTip.height &&
      this.state.pendingBlocks.size === 0 &&
      this.state.downloadedBlocks.size === 0
    ) {
      await this.completeIBD();
    }
  }

  /**
   * Throw away every in-memory UTXO mutation since the last flush and
   * re-point the view at the block the on-disk UTXO set reflects
   * (`lastFlushedHeight`). Shared by the verdict path and the system-fault
   * path of processOrderedBlocksInner.
   */
  /**
   * Throw the live UTXO view away (UTXOManager.clearCache) together with the
   * height index + nTx staged for the blocks it described
   * (ChainDB.stageConnectedBlock): those blocks are no longer reflected by
   * any coins a flush could write, and are connected again. Only BlockSync
   * stages, so only BlockSync discards; ChainStateManager's own view on the
   * same ChainDB must not drop BlockSync's staged entries.
   */
  private discardView(bestBlockAfterClear?: Buffer): void {
    this.utxoManager.clearCache(bestBlockAfterClear);
    this.db.discardStagedConnects(this.utxoManager.getCoinsViewDB());
  }

  private discardUnflushedView(): void {
    const flushedTipEntry = this.headerSync.getHeaderByHeight(
      this.lastFlushedHeight
    );
    if (flushedTipEntry && this.lastFlushedHeight > 0) {
      this.discardView(flushedTipEntry.hash);
      if (
        this.chainStateManager &&
        this.chainStateManager.getBestBlock().height > this.lastFlushedHeight
      ) {
        this.chainStateManager.updateTip(
          flushedTipEntry.hash,
          this.lastFlushedHeight,
          flushedTipEntry.chainWork
        );
      }
    } else if (this.lastFlushedHeight === 0) {
      // Pre-first-flush: the on-disk UTXO set is the genesis state.
      // The all-zero "fresh view" sentinel is correct here. Set it
      // explicitly: a bare clear leaves CoinsViewDB's pointer on the
      // last CONNECTED block, so the fresh cache would lazy-load a tip
      // whose coins were just discarded (and a shutdown flush would
      // then persist CHAIN_STATE for it).
      this.discardView(Buffer.alloc(32));
    } else {
      // lastFlushedHeight > 0 but its header is missing — should not
      // happen (headers are synced before blocks).  Bare clear keeps
      // the old behaviour; the consecutive-failure banner below will
      // still surface the stall to the operator.
      console.warn(
        `[connect-fail] could not resolve header for lastFlushedHeight=` +
          `${this.lastFlushedHeight}; UTXO view best-block left unreconciled`
      );
      this.discardView();
    }
  }

  /**
   * Gate 6 — a connect that THREW (blocks.ts:4886 class: a LevelDB read or
   * write error, OOM, a script check that produced no result twice, a broken
   * invariant). It says nothing about the block:
   *   - no BLOCK_FAILED mark, no header invalidation, no punishment;
   *   - the half-applied in-memory view is DISCARDED (Core throws the
   *     CCoinsViewCache away). Before this, the throw escaped with the cache
   *     torn mid-block, the retry of the SAME valid block found its own inputs
   *     spent -> bad-txns-inputs-missingorspent -> marked invalid + the
   *     deliverer banned, and a shutdown / completeIBD flush could persist
   *     the torn cache;
   *   - the block is retried once from the last durable state; a second fault
   *     at the same height is AbortNode (stop, no flush, exit 1).
   */
  private handleConnectSystemFault(height: number, hashHex: string, err: unknown): void {
    const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    this.lastConnectError = `${FATAL_ERROR_TOKEN}: system fault connecting block: ${msg}`;
    console.error(
      `[SYSTEM-FAULT] connecting block ${hashHex.slice(0, 16)} at height ${height} ` +
        `threw — NOT a block verdict (no mark, no punishment); discarding the ` +
        `unflushed view and retrying from height ${this.lastFlushedHeight + 1}: ${msg}`
    );
    let usedPerBlockRollback = false;
    if (this.reorgAbortRestoredTip !== null) {
      // connectBlock already restored the original active tip (reorg).
      this.reorgAbortRestoredTip = null;
    } else if (this.rolledBackFailedBlockTx) {
      this.rolledBackFailedBlockTx = false;
      usedPerBlockRollback = true;
    } else {
      this.discardUnflushedView();
    }
    this.reorgInvalidIntermediate = null;
    const rewindTo = usedPerBlockRollback ? height : this.lastFlushedHeight + 1;
    this.state.nextHeightToProcess = rewindTo;
    this.state.nextHeightToRequest = rewindTo;
    this.state.downloadedBlocks.clear();
    this.downloadedBlockPeers.clear();

    if (this.systemFaultHeight === height) {
      abortNode(`connecting block at height ${height} failed twice on a system fault: ${msg}`);
      return;
    }
    this.systemFaultHeight = height;
  }

  /**
   * Gate 6: a coins + CHAIN_STATE flush, retried once; a second failure is
   * AbortNode. CoinsViewCache.sync/flush only forget dirty state after the
   * LevelDB batch has returned, so a failed attempt loses nothing and the
   * retry rewrites the same batch. Returns false once the node is latched.
   */
  private async durableFlushDirty(extraOps: BatchOperation[], what: string): Promise<boolean> {
    try {
      await this.utxoManager.flushDirty(extraOps);
      return true;
    } catch (e1) {
      const m1 = e1 instanceof Error ? e1.message : String(e1);
      console.warn(`[flush] ${what} failed; retrying once: ${m1}`);
      try {
        await this.utxoManager.flushDirty(extraOps);
        return true;
      } catch (e2) {
        const m2 = e2 instanceof Error ? e2.message : String(e2);
        abortNode(`${what} failed twice: ${m1} / ${m2}`);
        return false;
      }
    }
  }

  /**
   * Record a connectBlock failure reason so the bounded-retry banner can
   * classify it (consensus vs chainstate vs unknown). Called by every
   * warn/error site inside connectBlock that returns false.
   */
  private recordConnectError(msg: string): void {
    this.lastConnectError = msg;
  }

  /**
   * Write txindex entries for every transaction in a connected block
   * (Pattern C0 connect side).
   *
   * Mirrors the put loop in
   * `bitcoin-core/src/index/txindex.cpp::CustomAppend` — one
   * (txid -> { blockHash, offset=0, length=0 }) entry per tx.  Offset
   * and length are placeholders: the hotbuns read path
   * (rpc/server.ts::findTxInBlock) iterates the block body to locate
   * the matching tx, so the precise byte offset isn't load-bearing.
   * If a future change wants to seek directly into the block body, the
   * fields are already serialized into the on-disk entry by
   * `db.putTxIndex`.
   *
   * Best-effort: a put failure is logged and ignored.  txindex is an
   * optional secondary index in Bitcoin Core (see init.cpp's
   * `-txindex` flag); a missing entry surfaces as
   * `getrawtransaction → "no such tx"`, never as chain-state
   * corruption.
   *
   * Reference:
   *   - CORE-PARITY-AUDIT/_txindex-revert-on-reorg-fleet-result-2026-05-05.md
   *     (Pattern C0, hotbuns row)
   *   - sibling Pattern X commit `29879e5` (BIP-34 ancestor-relative)
   *     and Pattern B commit `4fdbc4f` (mempool refill on reorg) which
   *     established the side-branch storage + mempool-refill scaffolding
   *     this entry stacks on.
   *   - parent commit `153c60c` (BIP-141 witness-commitment audit).
   */
  private async writeTxIndexForBlock(
    block: Block,
    blockHash: Buffer
  ): Promise<void> {
    const ops: BatchOperation[] = [];
    const { getTxId } = await import("../validation/tx.js");
    for (const tx of block.transactions) {
      const txid = getTxId(tx);
      // Serialize entry inline so we don't take a dependency on the
      // private serializeTxIndex helper in database.ts.  Format must
      // match: hash(32) || offset(uint32 LE) || length(uint32 LE).
      const value = Buffer.alloc(40);
      blockHash.copy(value, 0);
      // offset and length default to 0 (placeholder; see helper docstring).
      ops.push({
        type: "put",
        prefix: DBPrefix.TX_INDEX,
        key: txid,
        value,
      });
    }
    if (ops.length === 0) return;
    try {
      await this.db.batchWrite(ops);
    } catch (err) {
      console.warn(
        `[txindex] failed to write entries for block ${blockHash
          .toString("hex")
          .slice(0, 16)}: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  /**
   * Disconnect a single block at `height`, restoring spent UTXOs from
   * undo data and removing UTXOs the block created.  Best-effort:
   * returns false (and logs) if undo data is missing on disk, in
   * which case the caller should fall back to the connect-only path
   * (the block remains connected; chain state advances but UTXO
   * divergence vs. Core results — same behaviour as pre-fix).
   *
   * Mirrors the disconnect loop in chain/state.ts::reorganize but
   * runs inside BlockSync's own UTXOManager.  We can't reuse
   * chain/state.ts because that path has its own UTXOManager
   * instance — see the dual-UTXOManager note in the Pattern B fix
   * commit for details.
   *
   * Multi-block atomicity (Pattern D, post-`9b10550`): if `pendingOps`
   * is provided, the txindex deletes are APPENDED to it instead of
   * being written via a standalone `db.batchWrite`.  The caller
   * (`handleReorgUtxoAndCollect` → `connectBlock`) then funnels the
   * accumulated ops through `UTXOManager.flushDirty(extraOps)` so the
   * full reorg (N disconnects + M reconnects + new-tip connect) lands
   * in a single ClassicLevel batch.  When `pendingOps` is undefined
   * (e.g. unit tests that exercise this path in isolation), falls
   * back to the legacy direct-write behaviour for backwards compat.
   */
  private async disconnectBlockUtxo(
    block: Block,
    height: number,
    blockHash: Buffer,
    pendingOps?: BatchOperation[]
  ): Promise<boolean> {
    const undoData = await this.db.getUndoData(blockHash);
    if (!undoData) {
      console.warn(
        `[reorg-disconnect] undo data missing for block ${blockHash.toString("hex").slice(0, 16)} at height ${height}; cannot disconnect`
      );
      return false;
    }
    let spentOutputs;
    try {
      const { deserializeUndoData } = await import("../chain/utxo.js");
      spentOutputs = deserializeUndoData(undoData);
    } catch (err) {
      console.warn(
        `[reorg-disconnect] undo data deserialize failed: ${
          err instanceof Error ? err.message : String(err)
        }`
      );
      return false;
    }

    // ── W92 Core gate: blockUndo / block size consistency ──
    //
    // Mirrors bitcoin-core/src/validation.cpp:2190-2193.  Aborts the
    // disconnect BEFORE any UTXO mutation when the undo file is
    // truncated/corrupted, so we don't leave the UTXO set half-restored.
    let expectedUndoEntries = 0;
    for (let i = 1; i < block.transactions.length; i++) {
      expectedUndoEntries += block.transactions[i].inputs.length;
    }
    if (spentOutputs.length !== expectedUndoEntries) {
      console.warn(
        `[reorg-disconnect] block and undo data inconsistent for ${blockHash
          .toString("hex")
          .slice(0, 16)} at h=${height}: undo has ${spentOutputs.length} entries, expected ${expectedUndoEntries}`
      );
      return false;
    }

    // Build per-outpoint lookup so the per-input restore can find
    // the matching SpentUTXO without an O(n²) loop.
    const spentByOutpoint = new Map<string, (typeof spentOutputs)[0]>();
    for (const spent of spentOutputs) {
      const key = `${spent.txid.toString("hex")}:${spent.vout}`;
      spentByOutpoint.set(key, spent);
    }

    // ── W92 Core gate: disconnect-side BIP-30 exception ──
    //
    // Mirrors bitcoin-core/src/validation.cpp:2201-2202.  See the
    // disconnect-side BIP30 doc on bip30DisconnectExceptionBlocks in
    // consensus/params.ts.
    const blockHashHex = Buffer.from(blockHash).reverse().toString("hex");
    const fEnforceBIP30 = !this.params.bip30DisconnectExceptionBlocks.some(
      (ex) => ex.height === height && ex.blockHashHex === blockHashHex
    );

    let fClean = true;
    const { DisconnectResult } = await import("../chain/utxo.js");

    // Process transactions in reverse order so intra-block dependencies
    // unwind correctly (mirrors chain/state.ts::disconnectBlock).
    for (let txIndex = block.transactions.length - 1; txIndex >= 0; txIndex--) {
      const tx = block.transactions[txIndex];
      const txid = (await import("../validation/tx.js")).getTxId(tx);
      const txIsCoinbase = isCoinbase(tx);
      const isBIP30ExceptionTx = txIsCoinbase && !fEnforceBIP30;

      // Remove outputs created by this block.  W92 Core gate (4-way
      // match: existence + value/scriptPubKey + height + coinbase).
      // Unspendable outputs are skipped because they were never added
      // in the first place — see CoinsViewCache.addCoin.
      for (let vout = 0; vout < tx.outputs.length; vout++) {
        const outScript = tx.outputs[vout].scriptPubKey;
        const unspendable =
          (outScript.length > 0 && outScript[0] === 0x6a) ||
          outScript.length > 10000;
        if (unspendable) continue;

        const spentCoin = await this.utxoManager.removeUTXO(txid, vout);
        const isSpent = spentCoin !== null;
        const valueMatches = spentCoin && spentCoin.txOut.value === tx.outputs[vout].value;
        const scriptMatches =
          spentCoin && spentCoin.txOut.scriptPubKey.equals(tx.outputs[vout].scriptPubKey);
        const heightMatches = spentCoin && spentCoin.height === height;
        const coinbaseMatches = spentCoin && spentCoin.isCoinbase === txIsCoinbase;
        if (
          !isSpent ||
          !valueMatches ||
          !scriptMatches ||
          !heightMatches ||
          !coinbaseMatches
        ) {
          if (!isBIP30ExceptionTx) {
            fClean = false;
          }
        }
      }

      // Restore spent inputs (coinbase has none).  W92 gates: per-tx undo
      // size check + reverse-iterate inputs + ApplyTxInUndo tristate.
      if (!txIsCoinbase) {
        for (let j = tx.inputs.length - 1; j >= 0; j--) {
          const input = tx.inputs[j];
          const key = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
          const spent = spentByOutpoint.get(key);
          if (!spent) {
            // Missing undo entry: surface as a warning but keep going
            // so we don't half-disconnect.  Other entries may still
            // produce a useful partial-restore.
            console.warn(
              `[reorg-disconnect] missing undo entry for ${key} in block ${blockHash.toString("hex").slice(0, 16)}`
            );
            fClean = false;
            continue;
          }
          const res = await this.utxoManager.applyInputUndo(spent, input.prevOut);
          if (res === DisconnectResult.DISCONNECT_FAILED) {
            console.warn(
              `[reorg-disconnect] applyInputUndo FAILED for ${key} in block ${blockHash
                .toString("hex")
                .slice(0, 16)} (missing metadata + no sibling)`
            );
            return false;
          }
          if (res === DisconnectResult.DISCONNECT_UNCLEAN) {
            fClean = false;
          }
        }
      }
    }

    if (!fClean) {
      console.warn(
        `[reorg-disconnect] block ${blockHash.toString("hex").slice(0, 16)} at h=${height} ` +
          `disconnected with UTXO inconsistencies (DISCONNECT_UNCLEAN)`
      );
    }

    // W92 Core gate: SetBestBlock(pprev) — keep the UTXO view's
    // in-memory hashBlock aligned with the just-rolled-back state.
    this.utxoManager.setBestBlock(block.header.prevBlock);

    // NOTE: txindex entries are intentionally NOT deleted on disconnect.
    // Bitcoin Core's TxIndex has no CustomRemove override — the default
    // BaseIndex::CustomRemove (base.h:136) is a no-op returning true.
    // Core keeps txid->block entries for disconnected blocks so that
    // getrawtransaction can still resolve a tx from an orphaned block.
    // Reference: bitcoin-core/src/index/txindex.{h,cpp} — only CustomAppend
    // is defined; there is no CustomRemove / BlockDisconnected erase.

    // ── BIP-157 Phase 2: filter-chain rewind on disconnect ──
    //
    // Symmetric with the `filterIndex.indexBlock(...)` call in
    // `connectBlock` (line ~2418): the filter-header chain must rewind
    // to the previous block's filter header so that the subsequent
    // intermediate reconnect (in `handleReorgUtxoAndCollect`) and final
    // new-tip connect compute their filter headers against the active
    // chain's prev-header, not the disconnected fork's.
    //
    // Mirrors bitcoin-core/src/index/blockfilterindex.cpp::CustomRemove
    // — the BaseIndex worker's `BlockDisconnected` notification handler.
    //
    // Best-effort: a filter-build/storage failure must NOT roll back
    // the disconnect.  Mirrors Core's IndexFailure handling in
    // BaseIndex which logs + sets m_synced = false rather than killing
    // the chain rewind.  Issued OUTSIDE `pendingOps` because the
    // FILTER_TIP write is small (~36 bytes), idempotent on
    // double-call (guarded by `currentHeight === height`), and the
    // filter index uses its own DB prefix range so cannot conflict
    // with the reorg batch.
    if (this.filterIndex && this.filterIndex.isEnabled()) {
      try {
        await this.filterIndex.removeBlock(block, height);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.warn(
          `[blockfilterindex] failed to remove block ${blockHash
            .toString("hex")
            .slice(0, 16)} at h=${height}: ${msg} (continuing)`
        );
      }
    }

    // ── coinstatsindex rewind on disconnect (reorg) ──
    //
    // Symmetric with the `coinStatsIndex.indexBlock(...)` call in
    // `connectBlock`: drop the per-height snapshot at `height` so the running
    // state for the new tip is the already-persisted height-1 snapshot. No
    // recomputation needed — the per-height snapshots are self-contained.
    // Mirrors bitcoin-core/src/index/coinstatsindex.cpp::CustomRewind.
    //
    // Best-effort: a rewind failure must NOT roll back the disconnect.
    if (this.coinStatsIndex && this.coinStatsIndex.isEnabled()) {
      try {
        await this.coinStatsIndex.removeBlock(height);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.warn(
          `[coinstatsindex] failed to remove block ${blockHash
            .toString("hex")
            .slice(0, 16)} at h=${height}: ${msg} (continuing)`
        );
      }
    }

    // ── txospenderindex rewind on disconnect (LIVE reorg) ──
    //
    // Symmetric with the `txoSpenderIndex.indexBlock(...)` call in
    // `connectBlock`: RE-DERIVE the disconnected block's spend keys from its OWN
    // inputs and erase them (Core CustomRemove). This is the LIVE reorg path
    // (P2P / submitblock heavier-branch reorg) — the heavier branch orphans this
    // block and its spend records are erased here, BEFORE the new branch's
    // blocks are connected (disconnect-before-connect, inherited from this
    // reorg loop). Mirrors bitcoin-core/src/index/txospenderindex.cpp::CustomRemove.
    //
    // Best-effort: a rewind failure must NOT roll back the disconnect.
    if (this.txoSpenderIndex && this.txoSpenderIndex.isEnabled()) {
      try {
        await this.txoSpenderIndex.removeBlock(block, height);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.warn(
          `[txospenderindex] failed to remove block ${blockHash
            .toString("hex")
            .slice(0, 16)} at h=${height}: ${msg} (continuing)`
        );
      }
    }

    // Roll back wallet credits this block created — symmetric with the
    // emitBlockConnected on the connect side. The BlockSync reorg path bypasses
    // chainState.disconnectBlock (state.ts:934, the only other blockDisconnected
    // emitter), so without this a P2P-driven reorg would leave phantom wallet
    // coins from the disconnected fork (reconstructible only by rescan). Core's
    // DisconnectTip fires BlockDisconnected for every disconnected block. The
    // wallet's disconnectBlock removes only outpoints this block created, so a
    // notify for a block whose connect was not credited (deep-IBD, atTip=false)
    // is a harmless no-op. Best-effort: never roll back the UTXO disconnect.
    if (this.chainStateManager) {
      try {
        this.chainStateManager.emitBlockDisconnected(block);
      } catch (err) {
        console.warn(
          `[blockDisconnected notify] non-fatal failure for block ${blockHash
            .toString("hex")
            .slice(0, 16)} at h=${height}: ${err instanceof Error ? err.message : String(err)}`
        );
      }
    }

    return true;
  }

  /**
   * Reorg dispatch: disconnect the old chain back to the fork point,
   * reconnect intermediate new-chain blocks, and collect old-chain
   * non-coinbase txs for mempool refill.  Caller passes a mutable
   * `disconnectedTxsOut` array which is populated in OLD-chain
   * disconnect order (newest first), and an optional `pendingOps`
   * buffer which accumulates every disk write the reorg would
   * otherwise issue piecemeal (txindex deletes, intermediate undo
   * data, intermediate txindex puts).
   *
   * Returns true when the UTXO set has been successfully
   * repositioned at the fork point AND intermediate blocks have
   * been connected — i.e. the next `coreConnectBlockChecks` call
   * will see the correct context.  Returns false on any step that
   * couldn't complete (missing undo, missing intermediate body,
   * intermediate connect failure, MAX_REORG_DEPTH exceeded,
   * MAX_REORG_BATCH_OPS exceeded); caller should fall back to the
   * legacy in-place connect (Pattern Y closure path) and accept the
   * UTXO divergence vs Core.
   *
   * Multi-block atomicity (Pattern D, post-`9b10550`): the
   * `pendingOps` buffer is appended to but not written.  The caller
   * funnels it through `UTXOManager.flushDirty(extraOps)` after the
   * new-tip connect succeeds, so the full reorg (N disconnects + M
   * reconnects + new-tip connect + chain-state) lands in a single
   * ClassicLevel batch.  Mirrors Bitcoin Core's `CDBBatch` pattern
   * in `validation.cpp::ActivateBestChainStep`, where every
   * disconnect/connect inside one chain-activation step rides one
   * batch.
   *
   * Bounded by `MAX_REORG_DEPTH` (depth of the old/new walks) and
   * `MAX_REORG_BATCH_OPS` (size of the accumulated batch buffer)
   * to cap memory growth on a malicious or pathological reorg.
   */
  private async handleReorgUtxoAndCollect(
    newTipBlock: Block,
    newTipHeight: number,
    oldTipHash: Buffer,
    disconnectedTxsOut: Transaction[],
    pendingOps?: BatchOperation[]
  ): Promise<boolean> {
    // Core-parity reorg-depth bound (see `reorgDepthCap`): UNBOUNDED on an
    // archive node (follows the most-work chain to the fork point at any depth,
    // like Core's ActivateBestChainStep), MIN_BLOCKS_TO_KEEP (288) on a pruned
    // node (the retained undo window). Peak memory on a deep archive reorg is
    // still bounded by MAX_REORG_BATCH_OPS below, which aborts cleanly on
    // overflow (legacy-connect fallback) — never a silent wrong-chain settle.
    const MAX_REORG_DEPTH = this.reorgDepthCap();
    // Memory cap on the accumulated batch buffer.  100 reorged blocks
    // × ~hundreds of txindex ops + a handful of undo/chain-state ops
    // tops out near ~250k entries on regtest fixtures; production
    // mainnet blocks (~3-4k txs) would hit the cap on a depth-60
    // reorg.  Aborting the reorg on overflow is the same fail-safe
    // behaviour as missing undo data — caller falls back to the
    // legacy in-place connect.
    const MAX_REORG_BATCH_OPS = 250_000;

    // Snapshot the OLD active-tip height BEFORE any disconnect mutates it, so
    // the post-reorg CChain::SetTip stale-entry sweep (below) knows the top of
    // the range of height->hash entries the old chain may have occupied above
    // the new tip.
    const oldTipHeightAtEntry = this.chainStateManager
      ? this.chainStateManager.getBestBlock().height
      : newTipHeight;

    // Step 1: walk back NEW chain from newTipBlock's prevBlock to
    // find the fork point.  We keep both the hash list (in
    // connect order: fork+1, fork+2, … newTip-1) and the set
    // (for the disconnect-walk stop condition).
    const newAncestorHashes = new Set<string>();
    const newConnectQueue: Array<{ hash: Buffer; height: number }> = [];
    {
      let cursor: Buffer | null = newTipBlock.header.prevBlock;
      let cursorHeight = newTipHeight - 1;
      let depth = 0;
      while (cursor !== null && depth < MAX_REORG_DEPTH) {
        const cursorHex = cursor.toString("hex");
        newAncestorHashes.add(cursorHex);
        // Stop when we reach a block on the OLD chain — that's the
        // fork.  We detect this by checking whether `cursor` is on
        // the path from oldTipHash backwards.  The cheaper proxy:
        // see whether the chainStateManager already has this block
        // in its ancestry by walking it up.  But simpler: just walk
        // both old + new chains in lock-step until they match.
        // For now we record everything and let the disconnect walk
        // do the matching.
        const cursorEntry = this.headerSync.getHeader(cursor);
        if (!cursorEntry) {
          // Header not in memory — can't proceed.
          return false;
        }
        newConnectQueue.unshift({ hash: cursor, height: cursorHeight });
        cursor = cursorEntry.header.prevBlock;
        cursorHeight--;
        depth++;
        // Genesis termination guard.
        if (cursor && cursor.every((b) => b === 0)) break;
      }
    }

    // ── Step 1.5: bridging-body presence pre-flight (Core AcceptBlock /
    //    ActivateBestChain parity) ──
    //
    // The fork-tip block (e.g. B105) can reach `connectBlock` BEFORE its
    // bridging bodies (fork+1 .. old active tip, e.g. B102..B104) have been
    // persisted to disk as side branches — on the live P2P path those bodies
    // are still in flight / being stored by `maybeStoreForkBody`. Step 2 below
    // would disconnect the old chain (mutating the in-memory UTXO view back to
    // the fork point) and step 3 would then find the intermediate bodies
    // missing on disk, leaving the view stranded at the fork point. The
    // fork-tip connect that follows would then fail the `view-out-of-sync` gate
    // — a valid block wrongly rejected, and (pre-fix) the honest peer banned as
    // "block-mutated".
    //
    // Core never does this: AcceptBlock persists every valid block to disk
    // unconditionally, and ActivateBestChainStep only connects a block on the
    // most-work path once EVERY block on that path carries BLOCK_HAVE_DATA —
    // otherwise it simply waits (the missing bodies are (re)requested) and
    // retries later. It never rejects the tip or punishes the peer for a
    // transient "we don't have the bridge yet" condition.
    //
    // So: find the fork point via a read-only HEADER walk of the old chain,
    // filter `newConnectQueue` to the intermediates strictly above it, and
    // verify each intermediate body is already on disk. If ANY is missing, set
    // the deferral signal and return WITHOUT mutating the view. `connectBlock`
    // aborts the connect cleanly and the caller keeps the fork tip buffered,
    // re-requests the bridging bodies, and retries once they land — no
    // consensus error, no peer ban. (The old chain's own bodies are validated
    // in step 2; this pre-flight only guards the NEW branch's bridge.)
    {
      let forkHeight: number | null = null;
      let hcursor: Buffer | null = oldTipHash;
      let hsteps = 0;
      while (hcursor !== null && hsteps < MAX_REORG_DEPTH) {
        if (newAncestorHashes.has(hcursor.toString("hex"))) {
          const forkEntry = this.headerSync.getHeader(hcursor);
          forkHeight = forkEntry ? forkEntry.height : null;
          break;
        }
        const hEntry = this.headerSync.getHeader(hcursor);
        if (!hEntry) break;
        if (hEntry.height === 0) break;
        hcursor = hEntry.header.prevBlock;
        hsteps++;
      }
      if (forkHeight !== null) {
        for (const interm of newConnectQueue) {
          if (interm.height <= forkHeight) continue; // fork + shared prefix
          const body = await this.db.getBlock(interm.hash);
          if (!body) {
            console.log(
              `[reorg] deferring reorg to ${newTipBlock.header.prevBlock
                .toString("hex")
                .slice(0, 16)}… (fork tip height ${newTipHeight}): bridging body ` +
                `for height ${interm.height} (${interm.hash
                  .toString("hex")
                  .slice(0, 16)}) not yet on disk — keeping fork tip buffered, ` +
                `re-requesting the bridge (no view mutation, no peer punishment)`
            );
            this.reorgDeferredMissingBodies = true;
            return false;
          }
        }
      }
    }

    // Step 2: walk back OLD chain from oldTipHash, disconnecting
    // each block (UTXO restore) until we hit a hash already in
    // newAncestorHashes (the fork).  Collect non-coinbase txs along
    // the way for the mempool refill.
    {
      let cursor: Buffer | null = oldTipHash;
      let cursorHeight = this.chainStateManager!.getBestBlock().height;
      let steps = 0;
      while (cursor !== null && steps < MAX_REORG_DEPTH) {
        if (newAncestorHashes.has(cursor.toString("hex"))) {
          // Reached fork point.  Trim newConnectQueue so the
          // intermediates we connect are only those AFTER the fork
          // (and BEFORE newTip).  newConnectQueue currently
          // includes everything walked back, including the fork
          // and possibly older.
          const forkHex = cursor.toString("hex");
          const forkIdx = newConnectQueue.findIndex(
            (n) => n.hash.toString("hex") === forkHex
          );
          if (forkIdx >= 0) {
            // Drop the fork itself + everything older.
            newConnectQueue.splice(0, forkIdx + 1);
          }
          break;
        }
        const rawBlock = await this.db.getBlock(cursor);
        if (!rawBlock) {
          // Old block body missing — can't disconnect properly.
          return false;
        }
        let oldBlock: Block;
        try {
          oldBlock = deserializeBlock(new BufferReader(rawBlock));
        } catch {
          return false;
        }
        // Collect non-coinbase txs (camlcoin lib/sync.ml:2304-2308).
        for (let i = 1; i < oldBlock.transactions.length; i++) {
          const tx = oldBlock.transactions[i];
          if (!isCoinbase(tx)) {
            disconnectedTxsOut.push(tx);
          }
        }
        // Disconnect UTXO (restore from undo data).  Pattern D:
        // `pendingOps` collects the txindex deletes so they land in
        // the same atomic batch as everything else in this reorg.
        const ok = await this.disconnectBlockUtxo(
          oldBlock,
          cursorHeight,
          cursor,
          pendingOps
        );
        if (!ok) {
          // Undo data missing — partial disconnect already happened
          // (best effort).  Caller will see UTXO divergence but
          // chain advances.  Surface as a loud log line.
          console.warn(
            `[reorg] aborting reorg-disconnect at height ${cursorHeight}; UTXO state will diverge from Core`
          );
          return false;
        }
        if (pendingOps && pendingOps.length > MAX_REORG_BATCH_OPS) {
          console.warn(
            `[reorg] batch buffer exceeded ${MAX_REORG_BATCH_OPS} ops at disconnect-height ${cursorHeight}; aborting reorg dispatch`
          );
          return false;
        }
        cursor = oldBlock.header.prevBlock;
        cursorHeight--;
        steps++;
      }
    }

    // DISCONNECT HALF of the reorg complete (old-chain blocks rolled back to
    // the fork).  Pulse the wait-family notifier here in addition to the final
    // connect-half pulse (BlockSync.connectBlock → chainState.updateTip), so a
    // waiter observes the reorg as a tip change even mid-reorg.  Core's
    // KernelNotifications::blockTip fires on disconnect as well as connect.
    // Best-effort: a notifier fault must never abort the reorg.  The waiter
    // re-reads the authoritative tip on wake, so an extra/early pulse is
    // harmless (lost-wakeup-safe generation counter).
    if (this.chainStateManager) {
      try {
        this.chainStateManager.getTipNotifier()?.notify();
      } catch {
        /* best-effort */
      }
    }

    // Step 3: connect intermediate new-chain blocks (those between
    // the fork and the newTip).  Each must be present in the DB as
    // a side-branch body (stored by the side-branch path in
    // injectBlock).  We run coreConnectBlockChecks on each so the
    // UTXO set picks up their outputs.
    for (const intermediate of newConnectQueue) {
      const rawBlock = await this.db.getBlock(intermediate.hash);
      if (!rawBlock) {
        console.warn(
          `[reorg] intermediate block body missing for ${intermediate.hash.toString("hex").slice(0, 16)} at height ${intermediate.height}; cannot connect`
        );
        return false;
      }
      let intermBlock: Block;
      try {
        intermBlock = deserializeBlock(new BufferReader(rawBlock));
      } catch {
        return false;
      }
      // CheckBlock + ContextualCheckBlock at the intermediate's own height
      // (coinbase placement/length, merkle, CheckTransaction incl. duplicate
      // inputs, witness commitment, block weight, nVersion floors, BIP34
      // coinbase height). Core runs both in AcceptBlock before a body is ever
      // stored and re-runs CheckBlock first in ConnectBlock, so every block
      // ConnectTip connects in ActivateBestChainStep has passed them. hotbuns
      // stores side-branch bodies after only the receipt mutation check, so
      // without this a heavier fork whose middle block breaks one of these
      // rules was connected. (IsFinalTx, the MTP half of ContextualCheckBlock,
      // runs inside coreConnectBlockChecks with intermPrevMTP below.)
      const intermCheck = validateBlock(intermBlock, intermediate.height, this.params);
      if (!intermCheck.valid) {
        const error = intermCheck.error ?? "bad-blk";
        console.warn(
          `[reorg] intermediate block ${intermediate.hash.toString("hex").slice(0, 16)} at height ${intermediate.height} failed validation: ${error}`
        );
        // Same verdict rule as a connect failure below: a mutated body is not
        // a verdict on the block (Core BLOCK_MUTATED), anything else is.
        if (isInvalidBlockVerdict(error)) {
          this.reorgInvalidIntermediate = {
            hash: intermediate.hash,
            height: intermediate.height,
            error,
          };
        }
        return false;
      }
      // Get prevMTP for the intermediate block.
      // Core-exact window or a refusal (MissingAncestorHeaderError); never
      // a 0 / truncated-median stand-in (see getMedianTimePastChecked).
      let intermPrevMTP: number;
      try {
        intermPrevMTP = this.headerSync.getMedianTimePastAtHeight(
          intermediate.height - 1,
          "BIP-113 prev-block median-time-past"
        );
      } catch (err) {
        console.warn(
          `[reorg] intermediate block ${intermediate.hash.toString("hex").slice(0, 16)} at height ${intermediate.height}: ${(err as Error).message}`
        );
        return false;
      }
      const intermResult = await coreConnectBlockChecks(
        intermBlock,
        intermediate.height,
        this.utxoManager,
        this.params,
        {
          // Reorg/intermediate side branches always fully verify scripts
          // (skipScripts: false) — safe over-verify default.  Core does
          // apply assumevalid on reorg-reconnect paths but the ancestor
          // check requires the active chain which is mid-transition here;
          // verifying everything is always correct and simpler.
          skipScripts: false,
          prevMTP: intermPrevMTP,
          enforceBIP68: intermediate.height >= this.params.csvHeight,
          scriptThreads: this.scriptThreads,
          // MANDATORY height-gated consensus flags (Core GetBlockScriptFlags).
          // Side-branch blocks are connected through the SAME full-validation
          // connect path the main chain uses, so reorg revalidates scripts
          // under the correct per-height flag set (no under-flag on reorg).
          verifyDERSig: intermediate.height >= this.params.bip66Height,
          verifyCLTV: intermediate.height >= this.params.bip65Height,
          verifyCSV: intermediate.height >= this.params.csvHeight,
          verifyNullDummy: intermediate.height >= this.params.segwitHeight,
          // BIP-68 time locks need each coin's MTP. This path used to omit
          // it, so coreConnectBlockChecks defaulted every coin time to 0 and
          // a reorg's intermediate blocks never enforced a time-based
          // relative lock (fail-open).
          getUTXOMTP: (coinHeight: number) =>
            this.headerSync.getCoinMedianTimePast(coinHeight),
          scriptExecutionCache: this.getScriptExecutionCache(),
        }
      ).catch((err: unknown) => {
        if (err instanceof MissingAncestorHeaderError) {
          return { ok: false as const, error: err.message, noVerdict: true as const };
        }
        throw err;
      });
      if (!intermResult.ok) {
        console.warn(
          `[reorg] intermediate block ${intermediate.hash.toString("hex").slice(0, 16)} at height ${intermediate.height} failed connect: ${intermResult.error}`
        );
        // Core ActivateBestChainStep: a ConnectTip failure with
        // state.IsInvalid() on ANY block of the new branch is a verdict on
        // THAT block (InvalidBlockFound). Record it so the caller marks the
        // intermediate (and so its descendants) invalid instead of retrying the
        // fork tip forever against a view the failed reorg left behind. A
        // "cannot decide yet" refusal (MissingAncestorHeaderError) and a block
        // mutation are not verdicts and stay unmarked.
        if (
          !("noVerdict" in intermResult) &&
          isInvalidBlockVerdict(intermResult.error)
        ) {
          this.reorgInvalidIntermediate = {
            hash: intermediate.hash,
            height: intermediate.height,
            error: intermResult.error,
          };
        }
        return false;
      }
      // Persist undo data for the intermediate so a subsequent
      // reorg in the OTHER direction can also disconnect.  Pattern D
      // (multi-block atomicity): when `pendingOps` is provided, the
      // undo write rides the same atomic batch as every other reorg
      // op.  Falls back to a standalone `db.putUndoData` when called
      // outside the atomic-batch path (defensive, kept for symmetry
      // with `disconnectBlockUtxo`).
      //
      // W109 FIX-33: also OR BLOCK_HAVE_DATA (8) | BLOCK_HAVE_UNDO (16)
      // into the block index for the intermediate.  The body was already
      // on disk (stored as a side-branch) and we just persisted undo, so
      // both bits must be set.  Mirrors Core blockstorage.cpp::WriteBlock
      // + WriteUndoDataForBlock which set nStatus before the dirty-index
      // flush.  Rides the same atomic pendingOps batch so crash-recovery
      // sees a consistent (data+undo present ↔ bits set) invariant.
      try {
        const { serializeUndoData } = await import("../chain/utxo.js");
        const undoData = serializeUndoData(intermResult.spentOutputs);
        if (pendingOps) {
          pendingOps.push(this.db.buildUndoDataPutOp(intermediate.hash, undoData));
          // Set HAVE_DATA (8) | HAVE_UNDO (16) in the block index.
          const statusOp = await this.db.buildBlockIndexOrStatusOp(
            intermediate.hash,
            8 /* HAVE_DATA */ | 16 /* HAVE_UNDO */,
          );
          if (statusOp) {
            pendingOps.push(statusOp);
          }
        } else {
          await this.db.putUndoData(intermediate.hash, undoData);
          // Standalone path: OR the bits directly.
          const intermIdx = await this.db.getBlockIndex(intermediate.hash);
          if (intermIdx) {
            await this.db.updateBlockStatus(
              intermediate.hash,
              intermIdx.status | 8 /* HAVE_DATA */ | 16 /* HAVE_UNDO */,
            );
          }
        }
      } catch {
        // Best-effort; ignore.
      }
      // Pattern C0: write txindex for the now-active intermediate block.
      // The block body must already be in the DB (it was stored as a
      // side-branch via the duplicate path of injectBlock, lines
      // 696-707); we mirror that gate by only writing the index when
      // the body retrieve succeeded above (we already used `rawBlock`).
      //
      // Pattern D: when `pendingOps` is provided, the txindex puts
      // accumulate in the buffer instead of issuing a standalone
      // batch write.  The legacy `writeTxIndexForBlock` path is kept
      // for the standalone call sites (atTip connect outside reorg).
      if (pendingOps) {
        const { getTxId } = await import("../validation/tx.js");
        for (const tx of intermBlock.transactions) {
          const txid = getTxId(tx);
          pendingOps.push(this.db.buildTxIndexPutOp(txid, intermediate.hash));
        }
      } else {
        await this.writeTxIndexForBlock(intermBlock, intermediate.hash);
      }
      // ── BIP-157 Phase 2: extend filter chain on intermediate reconnect ──
      //
      // The new-tip block's filter is appended in `connectBlock` itself
      // (line ~2418, after the reorg dispatch returns). Intermediates
      // (B1, B2, … between fork and new tip) need their own appends here
      // so the filter-header chain stays in lockstep with the chain.
      // Without this, `currentHeader` after the reorg dispatch reflects
      // the disconnected old-tip's prev rather than the latest connected
      // intermediate, and the new-tip filter header would be computed
      // against the wrong prev — chain divergence on every multi-block
      // reorg.
      //
      // Best-effort: failures here log and continue, matching the
      // connect-side gate in `BlockSync.connectBlock`.
      if (this.filterIndex && this.filterIndex.isEnabled()) {
        try {
          await this.filterIndex.indexBlock(
            intermBlock,
            intermediate.height,
            intermResult.spentOutputs
          );
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          console.warn(
            `[blockfilterindex] failed to index intermediate block ${intermediate.hash
              .toString("hex")
              .slice(0, 16)} at h=${intermediate.height}: ${msg} (continuing)`
          );
        }
      }
      if (pendingOps && pendingOps.length > MAX_REORG_BATCH_OPS) {
        console.warn(
          `[reorg] batch buffer exceeded ${MAX_REORG_BATCH_OPS} ops at intermediate-height ${intermediate.height}; aborting reorg dispatch`
        );
        return false;
      }
      this.utxoManager.setBestBlock(intermediate.hash);
      // CChain::SetTip parity — the reconnected intermediate is now on the
      // ACTIVE chain, so update the height->hash active-chain index.  Header
      // reception no longer writes this entry (headers.ts saveHeaderEntry
      // passes writeHeightIndex:false), so the reorg-reconnect path is the
      // sole authority for the [fork+1 .. newTip-1] heights.  Without this,
      // getblockhash(h) for every reconnected intermediate would return the
      // just-disconnected old-chain block (stale) or null.  Rides the same
      // atomic pendingOps batch as the rest of the reorg.
      if (pendingOps) {
        pendingOps.push(
          this.db.buildHeightHashPutOp(intermediate.height, intermediate.hash)
        );
      } else {
        await this.db.putBlockHashByHeight(intermediate.height, intermediate.hash);
      }
      console.log(
        `[reorg] reconnected intermediate block ${intermediate.hash.toString("hex").slice(0, 16)} at height ${intermediate.height}`
      );
    }

    // CChain::SetTip parity — clear stale height->hash entries ABOVE the new
    // tip.  When the new (heavier) chain is SHORTER than the old chain, the
    // disconnected old-chain blocks left active-chain index entries at heights
    // > newTipHeight.  Core's `CChain::SetTip` resizes `vChain` to
    // `newTip.height + 1`, dropping every entry above the new tip; we mirror
    // that by deleting HEADER[newTipHeight+1 .. oldTipHeight].  (The new tip's
    // own HEADER[newTipHeight] entry is written by the outer connectBlock.)
    if (oldTipHeightAtEntry > newTipHeight) {
      for (let h = newTipHeight + 1; h <= oldTipHeightAtEntry; h++) {
        if (pendingOps) {
          pendingOps.push(this.db.buildHeightHashDeleteOp(h));
        } else {
          await this.db.deleteBlockHashByHeight(h);
        }
      }
    }
    return true;
  }

  /**
   * Walk back the OLD chain from `oldTipHash` collecting non-coinbase
   * transactions of every block disconnected by a reorg, stopping when
   * we reach an ancestor of the NEW chain identified by
   * `newChainAncestorHashes` (a hex set walked back from the new tip's
   * parent).  Bounded by `MAX_REORG_DEPTH` to avoid runaway walks on a
   * malicious header tree.
   *
   * Reference: camlcoin lib/sync.ml:2304-2308 (per-block tx collection)
   * + lib/sync.ml:2354-2363 (refill loop).  Bitcoin Core:
   * validation.cpp::DisconnectTip → MaybeUpdateMempoolForReorg.
   *
   * Disconnected blocks may not all be on disk if pruning ever runs;
   * any missing block aborts the collection (we still let the connect
   * succeed — the UTXO state is independent of the refill).
   */
  private async collectDisconnectedTxs(
    oldTipHash: Buffer,
    newChainAncestorHashes: Set<string>
  ): Promise<Transaction[]> {
    // Core-parity bound (see `reorgDepthCap`): matches the dispatch-side cap in
    // handleReorgUtxoAndCollect — unbounded on archive, MIN_BLOCKS_TO_KEEP on a
    // pruned node. This is the best-effort mempool-refill walk; the connect
    // itself defines chain progress, so over-walking here is harmless.
    const MAX_REORG_DEPTH = this.reorgDepthCap();
    const collected: Transaction[] = [];
    let cursor: Buffer | null = oldTipHash;
    let steps = 0;
    while (cursor !== null && steps < MAX_REORG_DEPTH) {
      const cursorHex = cursor.toString("hex");
      // Stop when the old-chain cursor reaches the fork point (a hash
      // shared with the new chain's ancestry).
      if (newChainAncestorHashes.has(cursorHex)) {
        break;
      }
      const rawBlock = await this.db.getBlock(cursor);
      if (!rawBlock) {
        // Old block body missing — pruned or never persisted (deep
        // IBD path skips putBlock).  Stop collecting; return what we
        // have so far.
        break;
      }
      let oldBlock: Block;
      try {
        oldBlock = deserializeBlock(new BufferReader(rawBlock));
      } catch {
        break;
      }
      for (let i = 1; i < oldBlock.transactions.length; i++) {
        // Skip coinbase (i === 0); coinbases are never re-addable to
        // mempool.  Mirrors Mempool.readdTransactions internal guard.
        const tx = oldBlock.transactions[i];
        if (!isCoinbase(tx)) {
          collected.push(tx);
        }
      }
      cursor = oldBlock.header.prevBlock;
      steps++;
    }
    return collected;
  }

  /**
   * Validate and connect a block.
   *
   * Delegates consensus checks + UTXO mutations to coreConnectBlockChecks
   * (src/consensus/consensus/connect_block.ts), which is also used by the
   * chain/state.ts path (rollback re-apply, reorg, generateblock).
   *
   * This method handles the sync-specific pre-checks (block structure
   * validation, header-chain linkage, assumevalid gate via shouldSkipScripts)
   * and post-processing (IBD flush optimisation, tip/peer updates) that do
   * not belong in the shared helper.
   *
   * Error contract: returns false on any failure; stores the error string in
   * this.lastConnectError for classifyCallbackError / bip22FromConnectError.
   */
  async connectBlock(block: Block, height: number): Promise<boolean> {
    // Gate 6 (Core AbortNode): after a fatal system fault nothing connects.
    // fatal-error is a non-verdict in every classifier.
    if (isFatal()) {
      this.lastConnectError = fatalRefusal();
      return false;
    }
    this.connectReorgRestoreTip = null;
    this.beginBlockConnectCriticalSection();
    try {
      return await this.connectBlockInner(block, height);
    } catch (err) {
      // A THROW is never a verdict (verdicts return false with a reason). If
      // the reorg dispatch had already rewritten the in-memory view for this
      // connect, restore the original active tip exactly as abortFailedReorg
      // does on the return-false paths, then let the caller treat the throw
      // as a system fault.
      const restore = this.connectReorgRestoreTip;
      this.connectReorgRestoreTip = null;
      if (restore !== null) {
        this.discardView(restore);
        this.reorgAbortRestoredTip = restore;
      }
      throw err;
    } finally {
      this.endBlockConnectCriticalSection();
    }
  }

  private async connectBlockInner(block: Block, height: number): Promise<boolean> {
    for (const tx of block.transactions) {
      markTxImmutable(tx);
    }
    const blockHash = getBlockHash(block.header);
    const hashHex = blockHash.toString("hex");

    // Reset captured error for this attempt; populated by recordConnectError()
    // at every warn/error → return-false site below.
    this.lastConnectError = "";

    // Core AcceptBlockHeader / AcceptBlock: a block that is itself failed
    // (BLOCK_FAILED_VALID: "duplicate-invalid") or builds on a failed block
    // (BLOCK_FAILED_CHILD: "bad-prevblk") is never connected — the gate that
    // keeps an operator's invalidateblock from being undone by the next
    // connect (audit HB-10). No view mutation has happened yet.
    {
      const selfEntry = this.headerSync.getHeader(blockHash);
      const parentEntry = this.headerSync.getHeader(block.header.prevBlock);
      if (selfEntry?.status === "invalid" || parentEntry?.status === "invalid") {
        const why = parentEntry?.status === "invalid" ? "bad-prevblk" : "duplicate-invalid";
        this.recordConnectError(why);
        console.warn(
          `[connect] refusing block ${hashHex.slice(0, 16)} at height ${height}: ${why} ` +
            `(block or ancestor is marked failed)`
        );
        // No UTXO mutation occurred; preserve any earlier valid unflushed blocks.
        this.rolledBackFailedBlockTx = true;
        return false;
      }
    }
    // Reset the reorg-atomicity restore signal for this attempt (Core
    // ActivateBestChainStep parity — see the field doc + the reorg-abort
    // restore below).
    this.reorgAbortRestoredTip = null;
    this.rolledBackFailedBlockTx = false;
    this.reorgInvalidIntermediate = null;
    // Reset the reorg-deferral signal for this attempt (Core AcceptBlock /
    // ActivateBestChain parity — set by the reorg dispatch when a bridging body
    // is not yet on disk; see the field doc + the deferral handling below).
    this.reorgDeferredMissingBodies = false;

    // Snapshot the OLD tip BEFORE the connect mutates chain state.  Used
    // by the post-connect mempool-refill check (Pattern B): if the
    // newly-connected block's prevBlock is NOT this snapshot, then a
    // reorg has occurred and the old chain's non-coinbase txs need to
    // be re-fed into the mempool (matching Bitcoin Core's
    // MaybeUpdateMempoolForReorg, validation.cpp).  Pre-fix, hotbuns
    // had no refill — see
    // CORE-PARITY-AUDIT/_mempool-refill-on-reorg-fleet-result-2026-05-05.md
    // (Pattern B1 "no refill at all", 9 of 10 impls failing).  Camlcoin
    // lib/sync.ml:2354-2363 is the canonical shape.
    const oldTipBeforeConnect = this.chainStateManager
      ? this.chainStateManager.getBestBlock().hash
      : null;

    // ── Pre-connect reorg dispatch ──
    //
    // If this block's prevBlock differs from the current chain tip,
    // a reorg is needed: disconnect old-chain blocks (back to fork),
    // then reconnect any new-chain blocks BETWEEN the fork and this
    // block (siblings that previously took the "duplicate" return in
    // injectBlock and were stored as side-branch via the side-branch
    // storage path above).
    //
    // The reorg dispatch is a separate code path from the regular
    // tip-extension connect, primarily to:
    //   1. Walk the old chain restoring UTXOs from undo data (so
    //      input lookups for the new chain see the pre-fork state).
    //   2. Connect intermediate new-chain blocks (B1, B2, …) before
    //      this one (B3) so each block's coreConnectBlockChecks has
    //      the right UTXO context.
    //   3. Collect the disconnected old-chain non-coinbase txs for
    //      the post-connect mempool refill.
    //
    // Best-effort: any step that fails (missing undo data, missing
    // intermediate body, intermediate connect failure) falls back to
    // the legacy in-place connect — chain advances, but UTXO
    // diverges from Core (the pre-fix behaviour).  A loud log line
    // surfaces the divergence.
    let reorgDisconnectedTxs: Transaction[] = [];
    let reorgUtxoFixed = false;
    // Pattern D (multi-block atomicity, post-`9b10550`): collect every
    // disk write the reorg dispatch would otherwise issue piecemeal
    // (per-block txindex deletes, per-intermediate undo data, per-
    // intermediate txindex puts) into one buffer.  After the new-tip
    // connect succeeds, this buffer rides the same `flushDirty`
    // ClassicLevel batch as the new-tip block-index + chain-state +
    // UTXO writes — so the entire reorg lands atomically and a crash
    // mid-reorg leaves either the pre or post state, never a partial
    // mix.  Mirrors Bitcoin Core's `CDBBatch` pattern in
    // `validation.cpp::ActivateBestChainStep`.
    const reorgPendingOps: BatchOperation[] = [];
    // `reorgAttempted` records whether the pre-connect reorg dispatch ran and
    // therefore may have MUTATED the in-memory UTXO view (old chain
    // disconnected, competing intermediates B1/B2 reconnected, view best-block
    // advanced to the last intermediate).  Any failure AFTER this point must
    // atomically restore the ORIGINAL active-chain tip, or the node settles on
    // the losing competing branch (Core ActivateBestChainStep: the competing
    // chain is connected against a throwaway view that is DROPPED on any
    // ConnectTip failure, leaving the active chain unchanged).
    let reorgAttempted = false;
    if (
      oldTipBeforeConnect !== null &&
      this.chainStateManager !== null &&
      this.chainStateManager.getBestBlock().height > 0 &&
      !block.header.prevBlock.equals(oldTipBeforeConnect)
    ) {
      // Pattern D safety with deferred post-IBD flushes: before mutating the
      // in-memory UTXO view for a competing-fork reorg, ensure disk matches
      // `oldTipBeforeConnect` so `abortFailedReorg() -> discardView(oldTipBeforeConnect)`
      // always restores the exact active tip even if recent post-IBD tip blocks
      // had not yet been flushed.
      if (this.utxoManager.getDirtyCount() > 0 || this.db.stagedConnectCount() > 0) {
        const preReorgOps = await this.buildViewTipChainStateOps();
        if (
          !(await this.durableFlushDirty(
            preReorgOps,
            `pre-reorg UTXO flush at height ${this.chainStateManager.getBestBlock().height}`
          ))
        ) {
          this.recordConnectError(fatalRefusal());
          return false;
        }
        if (preReorgOps.length > 0 && this.lastViewTipHeight !== null) {
          this.lastFlushedHeight = this.lastViewTipHeight;
          this.lastFlushTime = Date.now();
        }
      }
      reorgAttempted = true;
      this.connectReorgRestoreTip = oldTipBeforeConnect;
      reorgUtxoFixed = await this.handleReorgUtxoAndCollect(
        block,
        height,
        oldTipBeforeConnect,
        reorgDisconnectedTxs,
        reorgPendingOps
      );

      // Core AcceptBlock / ActivateBestChain parity — DEFER, don't reject.
      //
      // The reorg dispatch detected that a bridging body (fork+1 .. old active
      // tip) is not yet on disk, so the competing branch cannot be rebuilt from
      // the fork point RIGHT NOW.  It returned WITHOUT mutating the UTXO view.
      // This is a transient ordering condition on the live P2P path (the fork
      // tip arrived before its bridge), exactly the case Core handles by leaving
      // the block on disk and waiting for the missing path bodies — never by
      // rejecting the tip or punishing the peer.
      //
      // Abort this connect cleanly: no view was touched (return before step 2),
      // so there is nothing to roll back; record no consensus error; return
      // false with `reorgDeferredMissingBodies` still set so the caller keeps the
      // fork tip buffered, re-requests the bridge, and does NOT ban the peer.
      if (this.reorgDeferredMissingBodies) {
        return false;
      }
    }

    // Core ActivateBestChainStep parity — atomic rollback of a failed reorg.
    //
    // The reorg dispatch above mutated the in-memory UTXO view IN PLACE
    // (disconnected the old active chain back to the fork, reconnected the
    // competing intermediates B1/B2, advanced the view best-block).  NOTHING
    // has been flushed to disk yet (`reorgPendingOps` only rides the final
    // success flush), so the on-disk UTXO set still reflects the ORIGINAL
    // active tip (`oldTipBeforeConnect`).  If the new tip (or an intermediate)
    // is invalid — e.g. B3 with bad-cb-amount — every failure return below must
    // FIRST drop the throwaway in-memory mutations and re-point the view at the
    // original active tip, exactly as Core discards the throwaway
    // CCoinsViewCache and leaves `m_chain` on the original branch.
    //
    // Without this, `connectBlock` returned false with the view stranded on the
    // competing branch (B2), and the caller's generic clearCache — keyed on
    // `getHeaderByHeight(lastFlushed)`, which is the BEST-HEADER chain entry =
    // the losing fork B2, not the active-chain tip A2 — cemented the wrong
    // branch (Reorg wave 3: settled at h103 on B2 instead of restoring A2).
    const abortFailedReorg = (): void => {
      if (!reorgAttempted || oldTipBeforeConnect === null) return;
      // Discard the dirty reorg mutations and re-point the view (cache +
      // CoinsViewDB) at the on-disk active tip.  `reorgPendingOps` is dropped
      // on the floor by returning before the flush — no disk write occurred.
      this.discardView(oldTipBeforeConnect);
      // Signal the caller (processOrderedBlocks) to SKIP its own clearCache,
      // which would otherwise re-point to the competing branch.
      this.reorgAbortRestoredTip = oldTipBeforeConnect;
      console.warn(
        `[reorg] failed reorg to ${hashHex.slice(0, 16)} at height ${height}; ` +
          `atomically restored active chain to ${oldTipBeforeConnect
            .toString("hex")
            .slice(0, 16)} (no partial switch)`
      );
    };

    // Structural block validation (CheckBlock equivalent) always runs regardless
    // of assumevalid.  Bitcoin Core's assumevalid optimization ONLY skips
    // per-input script/signature verification (fScriptChecks gate in
    // ConnectBlock).  All structural gates — merkle root, witness commitment,
    // BIP-34 height-in-coinbase, block weight, tx-structure — remain active.
    // Reference: Bitcoin Core validation.cpp::CheckBlock (line 3918+) which is
    // always called, and ConnectBlock where only
    //   bool fScriptChecks = !fJustCheck && !fAssumeValid;
    // is gated on assumevalid.
    // A reorg intermediate failed a consensus rule: the new branch is invalid
    // from that block up, so this fork tip cannot connect. Abort now with the
    // INTERMEDIATE's reject reason (Core ActivateBestChainStep breaks out on
    // the ConnectTip failure). Falling through used to surface only the
    // secondary `view-out-of-sync` gate error, which the caller treats as a
    // non-verdict and retries forever (the B2x hot loop).
    // (Read through a widened alias: TS narrows the field to `null` from the
    // reset at the top of this method and cannot see the await that set it.)
    const bad = this.reorgInvalidIntermediate as ReorgInvalidIntermediate | null;
    if (bad !== null) {
      const m =
        `Block ${hashHex.slice(0, 16)}... at height ${height} not connected: ` +
        `reorg intermediate ${bad.hash.toString("hex").slice(0, 16)} at height ` +
        `${bad.height} is invalid: ${bad.error}`;
      console.warn(m);
      this.recordConnectError(m);
      abortFailedReorg();
      return false;
    }

    const validation = validateBlock(block, height, this.params);
    if (!validation.valid) {
      const m = `Block ${hashHex.slice(0, 16)}... at height ${height} failed validation: ${validation.error}`;
      console.warn(m);
      this.recordConnectError(m);
      if (reorgAttempted) {
        abortFailedReorg();
      } else {
        // UTXO view was not mutated; preserve earlier valid unflushed blocks.
        this.rolledBackFailedBlockTx = true;
      }
      return false;
    }

    // Verify the block connects to the header chain
    const headerEntry = this.headerSync.getHeaderByHeight(height);
    if (!headerEntry || !headerEntry.hash.equals(blockHash)) {
      const m = `Block ${hashHex.slice(0, 16)}... does not match expected header at height ${height}`;
      console.warn(m);
      this.recordConnectError(m);
      if (reorgAttempted) {
        abortFailedReorg();
      } else {
        this.rolledBackFailedBlockTx = true;
      }
      return false;
    }

    // BIP68 (CSV) activation check
    // BIP-68 SequenceLocks are enforced regardless of assumevalid (Core
    // validation.cpp:2552-2561 — only signature/script checks are skipped).
    const enforceBIP68 = height >= this.params.csvHeight;

    // Get the previous block's MTP for BIP-68 time-based locks and IsFinalTx.
    // IsFinalTx always needs MTP when CSV is active (BIP-113), even under assumevalid.
    // Core-exact 11-block window, or fail CLOSED without a verdict: a
    // missing ancestor is missing data, not an invalid block. The old code
    // used 0 when the parent header was absent (every time-locked tx
    // non-final) and a truncated median when an ancestor was.
    let blockPrevMTP: number;
    try {
      blockPrevMTP = this.headerSync.getMedianTimePastAtHeight(
        height - 1,
        "BIP-113 prev-block median-time-past"
      );
    } catch (err) {
      if (!(err instanceof MissingAncestorHeaderError)) throw err;
      const m = `Block ${hashHex.slice(0, 16)}... at height ${height} not connected: ${err.message}`;
      console.warn(m);
      this.recordConnectError(m);
      if (reorgAttempted) {
        abortFailedReorg();
      } else {
        this.rolledBackFailedBlockTx = true;
      }
      return false;
    }

    // ── assumevalid gate for script verification ──
    // Build the context once per block and run the full 5-condition
    // shouldSkipScripts() check (Core validation.cpp:2346-2382).
    // On regtest assumedValid is undefined → every script fires.
    // On mainnet all 5 conditions must hold: AV hash configured, AV in
    // header index, pindex on active chain AND ancestor of AV, best-header
    // chainwork >= minimum, and > 2 weeks of equivalent PoW past pindex.
    const bestHeader = this.headerSync.getBestHeader();
    const currentHeaderEntry = this.headerSync.getHeaderByHeight(height);

    const avCtx: AssumeValidContext = {
      pindex: {
        hash: hashHex,
        height,
        chainWork: currentHeaderEntry?.chainWork ?? 0n,
      },
      assumedValidHash: this.params.assumedValid,
      getBlockByHash: (h) => {
        const entry = this.headerSync.getHeader(Buffer.from(h, "hex"));
        if (!entry) return null;
        return { hash: entry.hash.toString("hex"), height: entry.height, chainWork: entry.chainWork };
      },
      getBlockAtHeight: (h) => {
        const entry = this.headerSync.getHeaderByHeight(h);
        if (!entry) return null;
        return { hash: entry.hash.toString("hex"), height: entry.height, chainWork: entry.chainWork };
      },
      bestHeader: bestHeader
        ? { hash: bestHeader.hash.toString("hex"), height: bestHeader.height, chainWork: bestHeader.chainWork }
        : null,
      minimumChainWork: this.params.nMinimumChainWork,
      // Condition 5 (DoS defense): GetBlockProofEquivalentTime requires
      // GetBlockProof(best_header.bits).  Sourced from the live best header's
      // nBits field; 0 is a safe default (getBitsProof(0)=0 → equivTime=0 →
      // "too recent" → scripts verified, fail-safe).
      bestHeaderBits: bestHeader?.header.bits ?? 0,
      // nPowTargetSpacing for the equivalent-time formula (600 s on mainnet).
      powTargetSpacing: this.params.targetSpacing,
    };

    const skipScriptsResult = shouldSkipScripts(avCtx);
    const skipScripts = skipScriptsResult.skip;

    // ── Delegate consensus checks + UTXO mutations to the shared helper. ──
    //
    // coreConnectBlockChecks handles:
    //   BIP-30, IsFinalTx, bulk-UTXO preload, coinbase maturity, BIP-68/CSV,
    //   script verification, sigops ceiling, coinbase-value check,
    //   spendOutput, addTransaction (in block-order for intra-block chaining).
    //
    // On return ok=true the utxoManager reflects the post-block state.
    // On return ok=false nothing has been flushed; the error is recorded.
    // W93: thread the canonical genesis hash so coreConnectBlockChecks can
    // short-circuit the per-tx loop on genesis (Core validation.cpp:2339-2343).
    const genesisHashHexLE = Buffer.from(this.params.genesisBlockHash)
      .reverse()
      .toString("hex");

    // W93: pass the UTXO view's current best-block hash for the
    // hashPrevBlock == view.GetBestBlock() invariant (Core validation.cpp:2333).
    let utxoBestBlockHashHexLE: string | undefined;
    try {
      const viewBest = await this.utxoManager.getCoinsViewCache().getBestBlock();
      if (viewBest && viewBest.length === 32) {
        utxoBestBlockHashHexLE = Buffer.from(viewBest).reverse().toString("hex");
      }
    } catch {
      utxoBestBlockHashHexLE = undefined;
    }

    // For non-reorg connects, wrap coreConnectBlockChecks in a per-block UTXO
    // rollback journal so a validation failure (e.g. bad-cb-amount, bad script)
    // discards ONLY this block's mutations and leaves earlier valid unflushed
    // post-IBD blocks intact in the UTXO cache.
    const usePerBlockTx = !reorgAttempted;
    if (usePerBlockTx) {
      this.utxoManager.beginBlockTx();
    }

    let coreResult: Awaited<ReturnType<typeof coreConnectBlockChecks>>;
    try {
      coreResult = await coreConnectBlockChecks(
        block,
        height,
        this.utxoManager,
        this.params,
        {
          skipScripts,
          prevMTP: blockPrevMTP,
          enforceBIP68,
          scriptThreads: this.scriptThreads,
          // MANDATORY height-gated consensus flags (Core GetBlockScriptFlags).
          verifyDERSig: height >= this.params.bip66Height,
          verifyCLTV: height >= this.params.bip65Height,
          verifyCSV: height >= this.params.csvHeight,
          verifyNullDummy: height >= this.params.segwitHeight,
          genesisHashHex: genesisHashHexLE,
          utxoBestBlockHashHex: utxoBestBlockHashHexLE,
          // Per-coin MTP for accurate BIP-68 time-based sequence lock enforcement.
          // Uses HeaderSync to look up the MTP at (coinHeight - 1).
          // Core CalculateSequenceLocks: GetAncestor(max(coinHeight-1,0))
          // ->GetMedianTimePast(). Throws MissingAncestorHeaderError (caught
          // below) instead of answering from a partial window — 2026-10-03,
          // valid block 942168 was rejected bad-txns-nonfinal on a
          // snapshot-booted slice because coin 937977's MTP was the median of
          // the 3 indexed headers 937974..937976.
          getUTXOMTP: (coinHeight: number) =>
            this.headerSync.getCoinMedianTimePast(coinHeight),
          scriptExecutionCache: this.getScriptExecutionCache(),
        }
      ).catch((err: unknown) => {
        if (err instanceof MissingAncestorHeaderError) {
          return { ok: false as const, error: `Block ${hashHex.slice(0, 16)}... at height ${height} not connected: ${err.message}` };
        }
        throw err;
      });
    } catch (err) {
      if (usePerBlockTx) {
        this.utxoManager.rollbackBlockTx();
        this.rolledBackFailedBlockTx = true;
      }
      throw err;
    }

    if (!coreResult.ok) {
      if (usePerBlockTx) {
        this.utxoManager.rollbackBlockTx();
        this.rolledBackFailedBlockTx = true;
      }
      const m = coreResult.error;
      console.warn(m);
      this.recordConnectError(m);
      // Core ActivateBestChainStep parity: the competing chain's new tip failed
      // ConnectBlock (e.g. bad-cb-amount).  Drop the throwaway in-memory reorg
      // mutations and restore the original active chain — never settle on the
      // partially-connected competing branch.
      abortFailedReorg();
      return false;
    }
    if (usePerBlockTx) {
      this.utxoManager.commitBlockTx();
    }

    // ── Persist undo data near the tip ──
    //
    // coreConnectBlockChecks returned `spentOutputs` which captures the
    // pre-spend UTXO entries for every input the block consumed.
    // Persisting this enables disconnectBlock (chain/state.ts:347) to
    // restore the UTXO set when a reorg disconnects this block.
    //
    // Without persisted undo data, hotbuns has no way to roll back a
    // confirmed block: the UTXO set entries it deleted (or marked
    // spent) are lost.  Pre-fix, this manifested as Pattern B in the
    // mempool-refill-on-reorg corpus (mempool refill failed because
    // input UTXOs were gone).
    //
    // Optimization: only persist undo data near the tip, mirroring
    // the existing `atTip` gate for `db.putBlock`.  Deep IBD reorgs
    // are vanishingly rare (would require an attacker to build
    // millions of blocks of competing chainwork) and Bitcoin Core's
    // pruning eventually drops old undo data anyway.  Reorg-prone
    // ranges are at the tip, which is where we persist.
    //
    // Reference: Bitcoin Core validation.cpp::ConnectBlock writes
    // `CBlockUndo` to `blocks/rev*.dat` for every connected block.
    // (See bitcoin-core/src/validation.cpp::WriteUndoDataForBlock.)
    //
    // Pattern D (multi-block atomicity, post-`9b10550`): the new-tip
    // undo write rides the same `flushDirty(extraOps)` batch as the
    // chain-state, block-index, header, txindex, and reorg-pending
    // ops.  This was previously a standalone `db.putUndoData`; under
    // a reorg it landed BEFORE the reorg's disconnect-side deletes,
    // so a crash window between the undo write and the final flush
    // could leave the chainstate inconsistent.  Now they ride one
    // ClassicLevel batch.
    // ── Reorg-retention window (Core AcceptBlock + MIN_BLOCKS_TO_KEEP parity) ──
    //
    // Bitcoin Core writes EVERY block's body (AcceptBlock → SaveBlockToDisk) and
    // undo data (ConnectBlock → WriteUndoDataForBlock) to disk unconditionally,
    // and only prunes them once they fall MIN_BLOCKS_TO_KEEP (288) below the tip.
    // hotbuns skips those writes for blocks connected below the best-header tip
    // as an IBD I/O optimization (`atTip`). But headers-first sync means ALL
    // headers arrive before the bodies, so during the final catch-up EVERY block
    // is "below the header tip" and its body+undo were never persisted. A
    // competing chain that then triggers a reorg must disconnect those recent
    // blocks — but `handleReorgUtxoAndCollect`'s `db.getBlock` / the
    // disconnect-side `db.getUndoData` return null, so the reorg aborts partway
    // and strands the UTXO view mid-old-chain → the `view-out-of-sync` wedge that
    // fails EVERY live-P2P reorg (harness height 105).
    //
    // Fix: persist body + undo for any block within MIN_BLOCKS_TO_KEEP of the
    // best header — the exact window a peer could present a reorg for (and the
    // same bound the reorg dispatch itself enforces, MAX_REORG_DEPTH=288). Deep
    // IBD blocks (>288 below the target) are still skipped, so IBD throughput is
    // unchanged; only the ~288-block tail persists per-block, which is where
    // reorgs actually happen. This mirrors Core's retention floor exactly.
    const withinReorgWindow =
      !bestHeader || height > bestHeader.height - MIN_BLOCKS_TO_KEEP;

    let newTipUndoOp: BatchOperation | null = null;
    {
      if (withinReorgWindow) {
        try {
          const { serializeUndoData } = await import("../chain/utxo.js");
          const undoData = serializeUndoData(coreResult.spentOutputs);
          newTipUndoOp = this.db.buildUndoDataPutOp(blockHash, undoData);
        } catch (err) {
          // Undo persistence is best-effort — never fail a block
          // connect because of a serialization hiccup.  A missing
          // undo entry surfaces later as a "disconnect impossible"
          // log line, not a chain-state corruption.
          console.warn(
            `[undo] failed to persist undo data for block ${blockHash.toString("hex").slice(0, 16)}: ${
              err instanceof Error ? err.message : String(err)
            }`
          );
        }
      }
    }

    // During IBD, skip per-block DB writes (block data, undo, index) except
    // near the tip. Only update UTXO set in memory and flush periodically.
    // This eliminates the biggest I/O bottleneck: a LevelDB batch write per block.
    this.utxoManager.setBestBlock(blockHash);
    // bestHeader was already fetched in the preamble for the assumevalid gate.
    const atTip = !bestHeader || height >= bestHeader.height;
    // Once initial sync has completed, do NOT block every single +1 live tip
    // extension on a full LevelDB UTXO flush before updating chainState tip.
    // Raw block body, undo data, and txindex are content-addressed and written
    // promptly; height->hash and block_index status/nTx are staged in ChainDB
    // and flushed atomically with dirty coins + CHAIN_STATE on memory pressure,
    // periodic post-IBD cadence, reorg, RPC flush, or clean shutdown (Pattern D).
    const deferPostIbdFlush =
      this.hasCompletedInitialSync &&
      !reorgAttempted &&
      reorgPendingOps.length === 0 &&
      height % FLUSH_INTERVAL !== 0;
    // Flush whenever we persist reorg-window body/undo during initial sync or
    // reorg so those ops reach disk this call. Deep-IBD blocks fall outside the
    // window, so their flush cadence (FLUSH_INTERVAL) is unchanged.
    const shouldFlush =
      !deferPostIbdFlush &&
      (atTip || withinReorgWindow || height % FLUSH_INTERVAL === 0);

    // When deferring the post-IBD UTXO flush, persist content-addressed undo
    // data directly (like putBlock / Bitcoin Core's rev*.dat) so reorg or
    // invalidateblock can always read it without forcing a full coins flush.
    const hasPersistedUndo = newTipUndoOp !== null;
    if (deferPostIbdFlush && newTipUndoOp) {
      await this.db.putUndoData(blockHash, newTipUndoOp.value!);
      newTipUndoOp = null;
    }

    // Store raw block data when near the tip so we can serve blocks to
    // peers via getdata.  During deep IBD this is skipped for performance.
    //
    // Note: `db.putBlock` is a flat-file/LevelDB write that lives
    // outside the chain-state batch.  Pattern D's atomicity guarantee
    // covers the chainstate (UTXO + chain-state + block-index +
    // header + txindex + undo), not the block body file.  A
    // crash between `putBlock` and the final `flushDirty` leaves the
    // body on disk but no chain-state pointer to it — which the
    // restart path treats as "block missing", same as if it were
    // never written.  Mirrors Bitcoin Core's split between
    // `blocks/blk*.dat` (body, written first) and the LevelDB
    // chainstate batch (validation.cpp:WriteBlockToDisk).
    let newTipTxIndexOps: BatchOperation[] = [];
    if (withinReorgWindow) {
      const rawBlock = serializeBlock(block);
      await this.db.putBlock(blockHash, rawBlock);

      // ── Pattern C0: write txindex on connect ──
      //
      // The audit's reorg-correctness fleet result (2026-05-05) caught
      // hotbuns' txindex helper (`db.putTxIndex` / `TxIndexManager`)
      // existing but never wired into the connect callback, so
      // `getrawtransaction(<txid>, true)` errored out for every
      // confirmed tx — pre AND post reorg.  See
      // CORE-PARITY-AUDIT/_txindex-revert-on-reorg-fleet-result-2026-05-05.md
      // (Pattern C0, hotbuns row).
      //
      // Gated on `atTip` so writes mirror `db.putBlock`: the txindex
      // is pointless without the block body persisted (the read path
      // in rpc/server.ts::findTxInBlock walks the block to locate the
      // tx).  Deep IBD blocks are skipped for the same throughput
      // reasons that skip the body write.
      //
      // The TxIndexEntry's `offset`/`length` fields are unused by the
      // current read path (rpc/server.ts:1515-1521 calls
      // findTxInBlock which walks the block); we still emit canonical
      // zeros so the on-disk format matches `db.putTxIndex`.
      //
      // Reference: bitcoin-core/src/index/txindex.cpp::CustomAppend
      // writes one (txid -> CDiskTxPos) entry per tx in the block.
      //
      // Pattern D: when a flush is going to happen this same call
      // (shouldFlush is true), accumulate the txindex puts so they
      // ride the same batch as chain-state + reorg ops.  Otherwise
      // (deep-IBD non-flush), fall back to a standalone batch write
      // — which already happens to be atomic vs. the on-disk state
      // because no chain-state advance occurs without a flush.
      if (shouldFlush) {
        const { getTxId } = await import("../validation/tx.js");
        for (const tx of block.transactions) {
          const txid = getTxId(tx);
          newTipTxIndexOps.push(this.db.buildTxIndexPutOp(txid, blockHash));
        }
      } else {
        await this.writeTxIndexForBlock(block, blockHash);
      }
    }

    // ── BIP-157/158 compact-block-filter index ──
    //
    // When the operator passed `--blockfilterindex=1`, cli.ts wires a
    // BlockFilterIndex into this BlockSync via setBlockFilterIndex().
    // Each connected block produces a GCS filter (over output
    // scriptPubKeys + spent input scriptPubKeys from undo data) which
    // is stored in the chain DB.  The filter-header chain is
    // monotonically advanced by `currentHeader` inside the index, so
    // we run this on every connect (not gated by atTip) — matching
    // Bitcoin Core's `BlockFilterIndex::CustomAppend` cadence.
    //
    // Best-effort: a filter-build failure must NOT roll back the
    // block connect.  An exception here would otherwise abort IBD on
    // an unrelated subsystem.  Mirrors Core's `IndexFailure` handling
    // in BaseIndex which logs + sets m_synced = false rather than
    // killing the chain advance.
    //
    // Surfaced via REST: `/rest/blockfilter/<filtertype>/<hash>` and
    // `/rest/blockfilterheaders/<filtertype>/<count>/<hash>`
    // (src/rpc/rest.ts handleBlockFilter / handleBlockFilterHeaders).
    if (this.filterIndex && this.filterIndex.isEnabled()) {
      try {
        await this.filterIndex.indexBlock(block, height, coreResult.spentOutputs);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.warn(
          `[blockfilterindex] failed to index block ${blockHash.toString("hex").slice(0, 16)} at h=${height}: ${msg} (continuing)`
        );
      }
    }

    // ── coinstatsindex: per-height UTXO MuHash3072 + counts ──
    //
    // When the operator passed `--coinstatsindex=1`, cli.ts wires a
    // PersistentCoinStatsIndex into this BlockSync via setCoinStatsIndex().
    // Each connected block applies its created-output / spent-prevout delta to
    // the running MuHash3072 + txouts/total_amount/bogosize and persists a
    // self-contained per-height snapshot, so `gettxoutsetinfo <type> <height>`
    // can answer for a HISTORICAL height byte-exactly vs Core's coinstatsindex.
    //
    // Run on the PRIMARY connect path (this method) — the same path that
    // maintains txindex/blockfilterindex above — NOT only the submitblock RPC
    // path, so P2P/IBD sync is indexed too. The undo data (coreResult.
    // spentOutputs) carries each spent coin's original height+coinbase+amount+
    // script, exactly what the TxOutSer REMOVE needs.
    //
    // Best-effort: a coinstats failure must NOT roll back the block connect
    // (mirrors Core's BaseIndex IndexFailure handling).
    // Reference: bitcoin-core/src/index/coinstatsindex.cpp::CustomAppend.
    if (this.coinStatsIndex && this.coinStatsIndex.isEnabled()) {
      try {
        await this.coinStatsIndex.indexBlock(block, height, coreResult.spentOutputs);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.warn(
          `[coinstatsindex] failed to index block ${blockHash.toString("hex").slice(0, 16)} at h=${height}: ${msg} (continuing)`
        );
      }
    }

    // ── txospenderindex: spent-outpoint -> spending-tx ──
    //
    // When the operator passed `--txospenderindex=1`, cli.ts wires a
    // TxoSpenderIndex into this BlockSync via setTxoSpenderIndex(). Each
    // connected block writes, for every non-coinbase input, a record mapping the
    // spent outpoint to the spending tx (txid + confirming block hash + full tx
    // hex), so `gettxspendingprevout` can answer the CONFIRMED-spend path.
    //
    // Run on the PRIMARY connect path (this method) — the same path that
    // maintains txindex/blockfilterindex/coinstatsindex above — NOT only the
    // submitblock RPC path, so P2P/IBD sync is indexed too.
    //
    // Best-effort: a failure must NOT roll back the block connect (mirrors
    // Core's BaseIndex IndexFailure handling).
    // Reference: bitcoin-core/src/index/txospenderindex.cpp::CustomAppend.
    if (this.txoSpenderIndex && this.txoSpenderIndex.isEnabled()) {
      try {
        await this.txoSpenderIndex.indexBlock(block, height);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.warn(
          `[txospenderindex] failed to index block ${blockHash.toString("hex").slice(0, 16)} at h=${height}: ${msg} (continuing)`
        );
      }
    }

    // Non-flush IBD path: record this block's nTx (getblockheader without the
    // body) and its active-chain height->hash entry (CChain::SetTip, so
    // getblockhash(h) resolves every connected height). The full block index
    // is written in the shouldFlush batch below.
    //
    // Staged, not written: both ride the next coins flush batch with the
    // coins and CHAIN_STATE (Core FlushStateToDisk writes the block index and
    // the coins together). They used to be two awaited LevelDB writes per
    // block, 25% of block time at 900k (ARCH-2.5), and they put the height
    // index AHEAD of the durable coins: an unclean stop left heights above
    // CHAIN_STATE that load() had to roll back (cf3b7dd). Readers see staged
    // entries through ChainDB.getBlockHashByHeight / getBlockIndex.
    if (!shouldFlush) {
      const stagedStatusBits = withinReorgWindow
        ? 1 | 2 | 4 | 8 | (hasPersistedUndo ? 16 : 0)
        : undefined;
      const stagedDataPos = withinReorgWindow ? 1 : undefined;
      this.db.stageConnectedBlock(
        this.utxoManager.getCoinsViewDB(),
        height,
        blockHash,
        block.transactions.length,
        stagedStatusBits,
        stagedDataPos
      );
    }

    if (shouldFlush) {
      // On flush, write chain state atomically with UTXO changes.
      // Also write block index + height mapping so we can resume from here.
      // Pattern D: the reorg dispatch's accumulated buffer
      // (`reorgPendingOps`) is folded in here so the entire reorg
      // (N disconnects + M intermediate reconnects + new-tip connect
      //  + chain-state) lands in ONE ClassicLevel batch.
      const extraOps: BatchOperation[] = [];

      // Reorg-side ops first (txindex deletes for disconnected blocks,
      // intermediate undo + txindex puts).  Order doesn't matter for
      // correctness — LevelDB batches are atomic — but writing
      // disconnect-side ops first matches Bitcoin Core's ordering in
      // ActivateBestChainStep (DisconnectTip then ConnectTip).
      if (reorgPendingOps.length > 0) {
        extraOps.push(...reorgPendingOps);
      }

      // New-tip undo + txindex (riding the same batch).
      if (newTipUndoOp) {
        extraOps.push(newTipUndoOp);
      }
      if (newTipTxIndexOps.length > 0) {
        extraOps.push(...newTipTxIndexOps);
      }

      // W93: status bits must include HAVE_UNDO (16) when undo data was
      // persisted on this connect.  Pre-fix, only HEADER_VALID | TXS_KNOWN |
      // TXS_VALID | (atTip ? HAVE_DATA : 0) was set, lying to the block-index
      // about undo availability — pruning + reorg-disconnect both read this
      // bit and would skip rev-data lookup that actually exists on disk.
      // Mirrors Core validation.cpp:2648-2651 RaiseValidity(BLOCK_VALID_SCRIPTS)
      // + WriteBlockUndo's implied HAVE_UNDO marker (Core stores nUndoPos +
      // BLOCK_HAVE_UNDO in CBlockIndex).
      const haveUndo = newTipUndoOp !== null ? 16 : 0;
      const blockRecord: BlockIndexRecord = {
        height,
        header: serializeBlockHeader(block.header),
        nTx: block.transactions.length,
        // 1=HEADER_VALID, 2=TXS_KNOWN, 4=TXS_VALID, 8=HAVE_DATA, 16=HAVE_UNDO.
        // HAVE_DATA / dataPos track the body write above, which now covers the
        // whole reorg-retention window (not just the strict tip), so a
        // reorg-disconnect that reads this bit finds the body actually on disk.
        status: 1 | 2 | 4 | (withinReorgWindow ? 8 : 0) | haveUndo,
        dataPos: withinReorgWindow ? 1 : 0,
      };
      const indexValue = this.serializeBlockIndex(blockRecord);
      extraOps.push(
        {
          type: "put",
          prefix: DBPrefix.BLOCK_INDEX,
          key: blockHash,
          value: indexValue,
        },
        {
          type: "put",
          prefix: DBPrefix.HEADER,
          key: this.encodeHeight(height),
          value: blockHash,
        }
      );

      const headerEntry2 = this.headerSync.getHeaderByHeight(height);
      if (headerEntry2) {
        const chainStateValue = this.serializeChainState(
          blockHash,
          height,
          headerEntry2.chainWork
        );
        extraOps.push({
          type: "put",
          prefix: DBPrefix.CHAIN_STATE,
          key: Buffer.alloc(0),
          value: chainStateValue,
        });
      }

      // Single atomic flush: UTXO + (reorg ops) + new-tip undo + new-tip
      // txindex + block-index + header + chain-state.
      await this.utxoManager.flushDirty(extraOps);
      this.lastFlushedHeight = height;
      this.lastFlushTime = Date.now();
    } else {
      // No flush this iteration — but if a reorg accumulated ops we
      // MUST commit them somewhere atomic.  Force a flush in that
      // case (rare: reorg-during-deep-IBD); the alternative is
      // dropping reorg ops on the floor, which would leave the
      // txindex out of sync with the chain.
      if (reorgPendingOps.length > 0 || newTipUndoOp || newTipTxIndexOps.length > 0) {
        const extraOps: BatchOperation[] = [];
        if (reorgPendingOps.length > 0) extraOps.push(...reorgPendingOps);
        if (newTipUndoOp) extraOps.push(newTipUndoOp);
        if (newTipTxIndexOps.length > 0) extraOps.push(...newTipTxIndexOps);
        // Coins never reach disk without CHAIN_STATE for the same block: a
        // crash after a coins-only flush would boot from an older tip whose
        // spent coins are already gone.
        extraOps.push(...(await this.buildViewTipChainStateOps()));
        await this.utxoManager.flushDirty(extraOps);
        this.lastFlushedHeight = height;
        this.lastFlushTime = Date.now();
      }
    }

    // Update peer manager's best height
    if (this.peerManager) {
      this.peerManager.updateBestHeight(height);
    }

    // Update the in-memory chain state so RPC (getblockcount, getbestblockhash)
    // reflects the latest connected block without waiting for a restart.
    if (this.chainStateManager) {
      const headerEntry3 = this.headerSync.getHeaderByHeight(height);
      if (headerEntry3) {
        this.chainStateManager.updateTip(blockHash, height, headerEntry3.chainWork);
      }
    }

    // Post-IBD tip extension: yield one macrotask tick immediately after
    // updating chainState tip so any queued RPC probe (getblockcount /
    // getblockchaininfo) observes the new height before mempool removal,
    // blockConnected listeners, or any memory-triggered flush run.
    if (this.hasCompletedInitialSync && atTip) {
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
    }

    // Keep the mempool's notion of the current tip height in sync with
    // the just-connected block.  The mempool uses tipHeight for
    // coinbase-maturity checks (UTXO confirmations = tipHeight - utxo.height)
    // and BIP-113 IsFinalTx (next block height = tipHeight + 1).  Pre-fix,
    // mempool.tipHeight was set once at startup (cli.ts:1142) from the
    // persisted chain state and never updated, so any post-IBD reorg-refill
    // calculated `confirmations = 0 - <utxo_height>` < 0 and rejected every
    // refilled tx with "Coinbase maturity not met" — surfaced by the
    // mempool-refill-on-reorg corpus entry as Pattern B1 (mempool=EMPTY).
    if (this.mempool) {
      this.mempool.setTipHeight(height);
    }

    // ── W93 Gate: ConnectTip — mempool.removeForBlock ──
    //
    // Bitcoin Core ConnectTip (validation.cpp:3073-3076) calls
    // mempool->removeForBlock(block.vtx, height) immediately after the
    // ConnectBlock + flush completes.  This evicts confirmed txs from the
    // mempool so they don't linger and get re-served via getrawmempool /
    // sendrawtransaction (which would otherwise stall or return spurious
    // "already in chain" errors).
    //
    // Gated on `atTip` because deep-IBD blocks (during the IBD fast path)
    // are unlikely to overlap with mempool contents — there's no peer feed
    // until we're synced — so skipping the iteration saves a tiny per-block
    // overhead.  Tip-extension and reorg-reconnect both run the removal.
    //
    // Best-effort: a removeForBlock failure must NOT roll back the connect.
    if (this.mempool && atTip) {
      try {
        this.mempool.removeForBlock(block);
      } catch (err) {
        console.warn(
          `[mempool.removeForBlock] non-fatal failure for block ${blockHash
            .toString("hex")
            .slice(0, 16)} at h=${height}: ${err instanceof Error ? err.message : String(err)}`
        );
      }
    }

    // Relay new tip blocks to peers so they learn about the chain extension.
    if (atTip && this.peerManager) {
      const invMsg: NetworkMessage = {
        type: "inv",
        payload: {
          inventory: [{ type: InvType.MSG_BLOCK, hash: blockHash }],
        },
      };
      this.peerManager.broadcast(invMsg);
    }

    // ── Feed the wallet / fee-estimator on block-connect ──
    //
    // generatetoaddress + submitblock route through injectBlock (server.ts
    // generateSingleBlock B3 fix) and P2P tip-extension lands here too — all
    // BYPASS chainState.connectBlock, which is the only other place that fires
    // the shared `blockConnected` notification (state.ts:595). Without this, the
    // wallet's block-connect credit hook (cli.ts: chainEvents.on blockConnected
    // -> walletManager.processBlock) never runs for mined/synced tip blocks, so
    // getbalance stays 0 after generatetoaddress even though the coinbase pays a
    // wallet address (the spend/history/import regression FAIL). Emit here so
    // BOTH connect paths converge on the same listeners — Core's ConnectTip
    // fires BlockConnected for every connected block.
    //
    // Every connected block, not only the one that lands on the header tip.
    // Headers-first catch-up connects the earlier blocks of a batch while
    // bestHeader is still ahead, so an atTip gate drops them. The regtest
    // wallet lane mines its funding transactions into the first of several
    // confirmation blocks; only the last block is atTip, and the wallet then
    // reports txcount 0 / no UTXOs. Core's ConnectTip fires BlockConnected
    // for every connected block. With no wallet loaded the listener iterates
    // an empty set, so deep IBD stays cheap. A block still connects through
    // exactly one of connectBlock / BlockSync. Best-effort: a notify failure
    // must never roll back the connect.
    if (this.chainStateManager) {
      try {
        this.chainStateManager.emitBlockConnected(block);
      } catch (err) {
        console.warn(
          `[blockConnected notify] non-fatal failure for block ${blockHash
            .toString("hex")
            .slice(0, 16)} at h=${height}: ${err instanceof Error ? err.message : String(err)}`
        );
      }
    }

    // ── Pattern B: mempool refill on reorg ──
    //
    // If the pre-connect reorg dispatch (handleReorgUtxoAndCollect)
    // ran successfully, `reorgDisconnectedTxs` holds the non-coinbase
    // txs from blocks that were disconnected.  Feed them back to the
    // mempool now that the connect of the new tip is complete.
    //
    // Two refill paths are wired:
    //   • reorgUtxoFixed=true → use the FULL-CHECK readdTransactions
    //     path: input UTXOs were properly restored by the
    //     disconnect, so the mempool's policy validation succeeds
    //     normally and we get accurate fee/feeRate/sigOpCost data
    //     in each entry.  Mirrors camlcoin lib/sync.ml:2354-2363.
    //   • reorgUtxoFixed=false → fall back to reorgRefillUnchecked
    //     (no UTXO disconnect happened, so the FULL-CHECK path would
    //     drop every refill candidate with "Missing input").  This
    //     keeps the mempool dimension of the corpus passing even
    //     when undo data is missing on disk, accepting the
    //     UTXO-divergence vs. Core that occurs as a result.
    //
    // Cross-impl audit:
    // CORE-PARITY-AUDIT/_mempool-refill-on-reorg-fleet-result-2026-05-05.md
    // Reference shape: camlcoin lib/sync.ml:2304-2363.
    if (this.mempool && reorgDisconnectedTxs.length > 0) {
      try {
        if (reorgUtxoFixed) {
          await this.mempool.readdTransactions(reorgDisconnectedTxs);
        } else {
          this.mempool.reorgRefillUnchecked(reorgDisconnectedTxs);
        }
        console.log(
          `[mempool-refill] reorg refilled ${reorgDisconnectedTxs.length} txs (path=${reorgUtxoFixed ? "checked" : "unchecked"}, oldTip=${oldTipBeforeConnect!.toString("hex").slice(0, 16)}..., newTip=${blockHash.toString("hex").slice(0, 16)}...)`
        );
      } catch (err) {
        // Refill is best-effort; never fail a successful connect because
        // a tx couldn't be re-added.  The connect itself is what defines
        // chain progress.
        console.warn(
          `[mempool-refill] non-fatal failure during reorg refill: ${
            err instanceof Error ? err.message : String(err)
          }`
        );
      }
    }

    // ── Auto-prune hook ──
    //
    // Mirrors Bitcoin Core's `m_blockman.FindFilesToPrune` call in
    // `validation.cpp::FlushStateToDisk` (invoked from `ConnectTip`):
    // after every accepted block, ask the prune manager whether the
    // current usage has crossed the target.  No-op when:
    //   • pruneManager is unwired (operator did NOT pass `--prune=N`)
    //   • manual mode (`--prune=1`) — `findFilesToPrune` short-circuits
    //     on `isAutomaticPruning()`, leaving the only entry point as the
    //     `pruneblockchain` RPC.
    //
    // Throttled to once per PRUNE_CHECK_INTERVAL blocks so the
    // O(file_count) usage scan doesn't run on every IBD block.  Errors
    // are swallowed: pruning is opportunistic, never block-validation
    // critical, and a bad unlink (e.g. EBUSY on Windows) must not
    // strand the chain.
    if (this.pruneManager && this.pruneManager.isAutomaticPruning()) {
      this.blocksSincePruneCheck++;
      if (this.blocksSincePruneCheck >= PRUNE_CHECK_INTERVAL) {
        this.blocksSincePruneCheck = 0;
        try {
          await this.pruneManager.maybePrune(height);
        } catch (err) {
          console.warn(
            `[prune] non-fatal failure during auto-prune at height ${height}: ${
              err instanceof Error ? err.message : String(err)
            }`
          );
        }
      }
    }

    return true;
  }

  /**
   * Handle stalled downloads (re-request after timeout).
   */
  handleStalled(): void {
    if (!this.running || !this.peerManager) {
      return;
    }

    const now = Date.now();
    const stalledBlocks: string[] = [];
    const peerStalls: Map<string, number> = new Map();

    // Determine the hash of the most critical block (the one at
    // nextHeightToProcess).  This is the bottleneck — no other block can
    // be processed until it arrives.  Previously we gave it 5x the normal
    // timeout, but that caused a death spiral: the long timeout prevented
    // stall detection, the peer never delivered, the buffer filled with
    // higher blocks, the deadlock handler evicted them, and the cycle
    // repeated forever (observed stuck at block 420,017).
    //
    // Now the critical block gets the SAME timeout as other blocks.
    // The DUP-REQ mechanism in processOrderedBlocksInner handles slow-
    // but-progressing peers by sending parallel requests without cancelling
    // the original.
    const criticalEntry = this.headerSync.getHeaderByHeight(
      this.state.nextHeightToProcess
    );
    const criticalHashHex = criticalEntry?.hash.toString("hex") ?? "";

    const stalledPeerLookup = new Map<string, Peer>();
    if (this.peerManager) {
      for (const p of this.peerManager.getConnectedPeers()) {
        stalledPeerLookup.set(`${p.host}:${p.port}`, p);
      }
    }

    // Check for stalled requests (and prompt getblocktxn fallback before full stall timeout)
    for (const [hashHex, pending] of this.state.pendingBlocks) {
      const elapsed = now - pending.requestedAt;

      // All blocks use the same timeout.  The critical block no longer
      // gets special treatment — the 5x multiplier caused permanent
      // stalls when the assigned peer was unresponsive.
      const effectiveTimeout = pending.timeout;

      if (elapsed > effectiveTimeout) {
        stalledBlocks.push(hashHex);

        // Track stalls per peer
        const count = peerStalls.get(pending.peer) ?? 0;
        peerStalls.set(pending.peer, count + 1);
      } else if (
        pending.blockTxnRequestedAt !== undefined &&
        now - pending.blockTxnRequestedAt >= BLOCKTXN_FALLBACK_TIMEOUT_MS
      ) {
        const stalledPeer = stalledPeerLookup.get(pending.peer);
        const blockHash = Buffer.from(hashHex, "hex");
        const entry = this.headerSync.getHeader(blockHash);
        if (stalledPeer && entry) {
          this.fallbackFullBlockFromCompact(stalledPeer, entry.hash, hashHex, pending.height);
        }
      }
    }

    // Handle stalled peers
    for (const [peerKey, stallCount] of peerStalls) {
      const peerInfo = this.peerInFlight.get(peerKey);
      if (peerInfo) {
        // Double timeout for stalling peer (adaptive)
        peerInfo.stallTimeout = Math.min(
          MAX_STALL_TIMEOUT,
          peerInfo.stallTimeout * 2
        );
        // Put peer in cooldown: don't assign new blocks for a while.
        // Peers that have never delivered blocks get a longer cooldown.
        const cooldownMs = peerInfo.blocksDelivered > 0 ? 60000 : 300000;
        peerInfo.cooldownUntil = Math.max(
          peerInfo.cooldownUntil,
          Date.now() + cooldownMs
        );

        // During IBD, never ban peers for slow delivery — just disconnect.
        // Banning during IBD causes the node to run out of peers and die.
        // After IBD, apply ban scores normally.
        const isIBD = this.headerSync.getBestHeader() &&
          this.state.nextHeightToProcess < this.headerSync.getBestHeader()!.height - 1000;

        if (stallCount >= 20 && this.peerManager) {
          const peers = this.peerManager.getConnectedPeers();
          const peer = peers.find((p) => `${p.host}:${p.port}` === peerKey);
          if (peer && !isIBD) {
            // Only ban outside IBD
            this.peerManager.increaseBanScore(
              peer,
              BanScores.BLOCK_DOWNLOAD_STALL,
              `Stalled ${stallCount} blocks`
            );
          }
          // Log but don't ban during IBD
          if (isIBD) {
            console.log(`IBD: peer ${peerKey} stalled ${stallCount} blocks (not banning)`);
          }
        }
      }
    }

    // Re-request stalled blocks
    for (const hashHex of stalledBlocks) {
      const pending = this.state.pendingBlocks.get(hashHex);
      if (!pending) continue;

      // Remove from pending (both local map and peer's in-flight tracker)
      this.state.pendingBlocks.delete(hashHex);
      this.compactBlockManager.clearPendingBlockTxn(pending.peer, hashHex);
      if (pending.compactRequested || pending.blockTxnRequestedAt !== undefined) {
        this.markCompactFailed(hashHex);
      }
      const stalledPeer = stalledPeerLookup.get(pending.peer);
      if (stalledPeer) {
        stalledPeer.removeBlockInFlight(hashHex);
      }

      // Decrease peer in-flight count
      const peerInfo = this.peerInFlight.get(pending.peer);
      if (peerInfo) {
        peerInfo.count = Math.max(0, peerInfo.count - 1);
      }

      // Reset nextHeightToRequest if this was lower
      if (pending.height < this.state.nextHeightToRequest) {
        this.state.nextHeightToRequest = pending.height;
      }
    }

    // Request more blocks if any were cleared
    if (stalledBlocks.length > 0) {
      this.requestBlocks();
    }

    // Clean up pending requests for peers that have disconnected.
    // Without this, requests to dead peers linger for the full stall
    // timeout, blocking progress when the buffer fills.
    //
    // The `__disconnect__` handler in registerWithPeerManager normally
    // does this synchronously; this loop is the safety net for the rare
    // case where a peer is dropped before the message handler can run
    // (e.g. a hard socket error path that bypasses the disconnect event).
    // Also decrements peerInfo.count and purges the stale peerInFlight
    // entry — same leak-fix rationale as the disconnect handler.
    if (this.peerManager && this.state.pendingBlocks.size > 0) {
      const connectedPeers = new Set(
        this.peerManager
          .getConnectedPeers()
          .map((p) => `${p.host}:${p.port}`)
      );
      let cleaned = 0;
      const deadPeers = new Set<string>();
      for (const [hashHex, pending] of this.state.pendingBlocks) {
        if (!connectedPeers.has(pending.peer)) {
          this.state.pendingBlocks.delete(hashHex);
          // Decrement the per-peer in-flight count so a reconnect doesn't
          // inherit a stuck value above MAX_IN_FLIGHT_PER_PEER.
          const peerInfo = this.peerInFlight.get(pending.peer);
          if (peerInfo) {
            peerInfo.count = Math.max(0, peerInfo.count - 1);
          }
          if (pending.height < this.state.nextHeightToRequest) {
            this.state.nextHeightToRequest = pending.height;
          }
          deadPeers.add(pending.peer);
          cleaned++;
        }
      }
      // Purge stale peerInFlight entries for the peers we just cleaned.
      // Same rationale as the __disconnect__ handler: a reconnect at the
      // same host:port should start fresh.
      for (const dead of deadPeers) {
        this.peerInFlight.delete(dead);
      }
      if (cleaned > 0) {
        this.requestBlocks();
      }
    }

    // Detect processing deadlock: downloaded buffer is full (or near-full)
    // but the next block we need isn't in it.  This happens when the buffer
    // fills with blocks at heights we can't process yet (e.g. blocks arrived
    // out of order with gaps, or a peer failed to deliver a specific block).
    // Without this check, processing stalls permanently because
    // requestBlocks() refuses to fetch more while the buffer is full.
    if (this.state.downloadedBlocks.size >= MAX_DOWNLOADED_BUFFER) {
      const bestHeader = this.headerSync.getBestHeader();
      if (bestHeader && this.state.nextHeightToProcess <= bestHeader.height) {
        const nextEntry = this.headerSync.getHeaderByHeight(
          this.state.nextHeightToProcess
        );
        if (
          nextEntry &&
          !this.state.downloadedBlocks.has(nextEntry.hash.toString("hex"))
        ) {
          // The block we need is NOT in the buffer. Evict blocks that are
          // far ahead of the processing frontier to make room for the blocks
          // we actually need. Keep blocks that are within a small window of
          // the processing height since we'll need them soon.
          const keepWindow = MAX_DOWNLOADED_BUFFER / 2;
          const maxKeepHeight = this.state.nextHeightToProcess + keepWindow;
          let evicted = 0;
          for (const [hashHex] of this.state.downloadedBlocks) {
            const entry = this.headerSync.getHeader(
              Buffer.from(hashHex, "hex")
            );
            if (!entry || entry.height > maxKeepHeight || entry.height < this.state.nextHeightToProcess) {
              this.state.downloadedBlocks.delete(hashHex);
              this.downloadedBlockPeers.delete(hashHex);
              evicted++;
            }
          }

          // Also clear pending requests beyond the keep window,
          // AND clear the critical block's pending entry if it's been
          // pending too long.  This is the key fix for the 420,017 stall:
          // the buffer filling is proof that the critical block's peer is
          // not delivering, so we must forcibly cancel and re-request.
          let pendingCleared = 0;
          const criticalHashHex = nextEntry.hash.toString("hex");
          for (const [hashHex, pending] of this.state.pendingBlocks) {
            const shouldClear = pending.height > maxKeepHeight ||
              (hashHex === criticalHashHex &&
               (Date.now() - pending.requestedAt) > BASE_STALL_TIMEOUT / 2);
            if (shouldClear) {
              this.state.pendingBlocks.delete(hashHex);
              const peerInfo = this.peerInFlight.get(pending.peer);
              if (peerInfo) {
                peerInfo.count = Math.max(0, peerInfo.count - 1);
              }
              if (hashHex === criticalHashHex) {
                console.log(`DEADLOCK-FIX: cleared pending critical block ${pending.height} from ${pending.peer} (age=${Date.now() - pending.requestedAt}ms)`);
              }
              pendingCleared++;
            }
          }

          if (evicted > 0 || pendingCleared > 0) {
            // Reset request pointer to fill the gap
            this.state.nextHeightToRequest = this.state.nextHeightToProcess;
            this.requestBlocks();
          }
        }
      }
    }

    // ── Catch-all: idle-with-headroom recovery ──
    //
    // The block-download pipeline must never go idle while there are headers
    // ahead of the processing frontier.  Every other path in this function
    // calls `requestBlocks()` only conditionally (cleared stalls, cleared
    // disconnects, evicted deadlock).  An adversarial timing window slips
    // through all of them:
    //
    //   1. We previously assigned N requests, advancing
    //      `nextHeightToRequest` to N + previously-processed.
    //   2. All N pendings either delivered (advancing nextHeightToProcess by
    //      M < N) or got cleared by the disconnect cleanup above (which
    //      rolls nextHeightToRequest back only to the lowest cleared
    //      pending.height — which can still leave it above
    //      `nextHeightToProcess + MAX_DOWNLOADED_BUFFER * 2`).
    //   3. One out-of-order future block ends up in `downloadedBlocks`
    //      (e.g. a cmpctblock-fallback fetch, or a delivery from an old
    //      assignment that races a cleanup), so `dl > 0` but `pend == 0`.
    //   4. `requestBlocks()` is called but the inner while-loop bails
    //      immediately because `nextHeightToRequest > maxRequestHeight`
    //      (the cap is nextHeightToProcess + 64, which the request pointer
    //      already overshot in step 1).  No assignment happens.
    //   5. No further trigger fires: handleBlock isn't called (nothing
    //      arrives), the in-band stall path skips (pend == 0), the
    //      disconnect path skips (no new disconnect), and the deadlock-fix
    //      skips (dl < MAX_DOWNLOADED_BUFFER).  Stuck.
    //
    // Observed live on mainnet 2026-05-27 at h=76051 — `pend=0 dl=1 hdrs=
    // 250783` for 14 hours, 10 healthy peers, 0 blocks in flight per
    // `getpeerinfo`.  The dl=1 was a future block from a cmpctblock fetch.
    //
    // Fix: if we have headroom (process pointer < best-header AND
    // outstanding work < window) AND no pendings, roll the request pointer
    // back to nextHeightToProcess and retry.  This is the safety net for
    // the entire request pipeline.  Cheap (one comparison + one Map.size
    // read + at most one requestBlocks call per second), and guaranteed to
    // be a no-op in the steady-state happy path because requestBlocks
    // returns immediately when there's nothing to do.
    let bestHeader = this.headerSync.getBestHeader();
    // 1 Hz heal for the 09-07 shape: IBD already complete, pointer frozen
    // at the validated tip, so the idle-with-headroom predicate below
    // (`nextHeightToProcess <= bestHeader.height`) is false and would never
    // call requestBlocks. promoteMostWorkHeader is O(1) when the pointer
    // already matches the index.
    if (bestHeader && this.headerSync.promoteMostWorkHeader()) {
      bestHeader = this.headerSync.getBestHeader();
      if (this.ibdComplete) {
        this.ibdComplete = false;
      }
      this.requestBlocks();
    }
    const critHeaderEntry =
      bestHeader && this.state.nextHeightToProcess <= bestHeader.height
        ? this.headerSync.getHeaderByHeight(this.state.nextHeightToProcess)
        : undefined;
    const critMissingFromPipeline =
      critHeaderEntry !== undefined &&
      critHeaderEntry.status !== "invalid" &&
      !this.state.pendingBlocks.has(critHeaderEntry.hash.toString("hex")) &&
      !this.state.downloadedBlocks.has(critHeaderEntry.hash.toString("hex")) &&
      !this.forkBodiesOnDisk.has(critHeaderEntry.hash.toString("hex"));

    if (
      bestHeader &&
      this.state.nextHeightToProcess <= bestHeader.height &&
      (this.state.pendingBlocks.size === 0 || critMissingFromPipeline) &&
      this.state.downloadedBlocks.size < MAX_DOWNLOADED_BUFFER
    ) {
      if (this.state.nextHeightToRequest > this.state.nextHeightToProcess) {
        this.state.nextHeightToRequest = this.state.nextHeightToProcess;
      }
      this.requestBlocks();
    }

    // ── Header-sync idle catch-all ──
    //
    // `headers.ts:requestHeaders` gates the normal getheaders on
    // `needsMoreHeaders(peerBestHeight)`, where `peerBestHeight` is the peer's
    // version-handshake `startHeight` — a value captured ONCE at connect and
    // never refreshed.  A peer can legitimately have more headers than it
    // advertised: it appended blocks after the handshake, or (as in the
    // Track-B forward-replay feeder) it under-reports its height on purpose.
    // Bitcoin Core keeps discovering such headers because peers proactively
    // announce new blocks (inv / unsolicited headers), which drives a forced
    // getheaders (block-sync's inv-for-unknown-header path).  A feeder that
    // only answers requests and never announces gives no such trigger — so
    // once our header tip passes the stale advertised height, header sync
    // stops, and because block forward-sync can only chase known headers, the
    // whole pipeline wedges (symptom: `height=N/N (100%) 0 blk/s pend=0 dl=0`
    // with the feeder able to serve far past N).
    //
    // Fix: when the block frontier has DRAINED every known header
    // (`nextHeightToProcess > bestHeader.height`, nothing left to download)
    // and no block requests are outstanding, force a fresh getheaders from
    // every peer (bypassing the stale-height gate).  On a node genuinely at
    // the chain tip the peer returns an empty batch — a no-op.  If the peer
    // has more, header sync resumes and block download follows.  Rate-limited
    // so a truly-at-tip node only re-polls every HEADER_DRAIN_POLL_MS.
    if (
      bestHeader &&
      this.state.nextHeightToProcess > bestHeader.height &&
      this.state.pendingBlocks.size === 0 &&
      now - this.lastHeaderDrainPoll > HEADER_DRAIN_POLL_MS
    ) {
      this.lastHeaderDrainPoll = now;
      for (const peer of this.peerManager.getConnectedPeers()) {
        this.headerSync.requestHeaders(peer, true);
      }
    }

    // ── Critical-block parallel-blast trigger ──
    //
    // `requestBlocks()` contains a "blast the critical block to ALL peers
    // after 30 s" path (lines ~1158-1174).  Pre-fix that path only ran when
    // requestBlocks() itself was invoked — which during a slow-peer cascade
    // (pend > 0 but no new arrivals) NEVER happened: handleBlock didn't
    // fire (nothing arriving), the other handleStalled triggers all
    // require either a stall-timeout firing or a disconnect, and the
    // idle-with-headroom catch-all above requires `pendingBlocks.size == 0`.
    //
    // Result: a peer stalled for the full 120 s BASE_STALL_TIMEOUT before
    // the critical block was re-requested, even when there were 9 other
    // peers idle and ready to serve.  Symptom on mainnet 2026-05-27:
    // bursty 2-5 blocks zip through, then 5 min stuck, then repeat —
    // ~0.35 blk/min effective IBD rate.
    //
    // Fix: call requestBlocks() unconditionally on every poll tick (1 Hz).
    // It's cheap (early-return if the downloaded buffer is full or there
    // are no peers), and it gives the critical-block blast a chance to run
    // every second instead of only when something else triggers a request
    // cycle.  Combined with the lower MAX_IN_FLIGHT_PER_PEER (4) and the
    // DUP-REQ fall-back-to-any-peer fix above, this should restore IBD
    // throughput to the ~10+ blk/min range observed at smaller heights.
    if (
      bestHeader &&
      this.state.nextHeightToProcess <= bestHeader.height &&
      this.state.pendingBlocks.size > 0
    ) {
      if (this.hasCompletedInitialSync) {
        this.maybeHedgeTipBlock();
      }
      this.requestBlocks();
    }
  }

  /**
   * Mark IBD as complete.
   *
   * MUST be awaited from `processOrderedBlocksInner` while `processing` is
   * still held. A fire-and-forget `flush()` here used to drop the lock, then
   * CLEAR the UTXO cache while the next connect was already in preload —
   * FRESH coins vanished and a valid block failed `bad-txns-inputs-missingorspent`.
   * Persist with `flushDirty` (sync, keep unspent cache entries) and wait.
   */
  private async completeIBD(): Promise<void> {
    if (this.ibdComplete) {
      return;
    }
    // Last-chance live-tip gate: a caller that raced with onHeadersProcessed
    // must not latch IBD-complete while there is still header work.
    const liveTip = this.headerSync.getBestHeader();
    if (liveTip && this.state.nextHeightToProcess <= liveTip.height) {
      return;
    }
    if (this.state.pendingBlocks.size > 0 || this.state.downloadedBlocks.size > 0) {
      return;
    }

    // Core CChainState::IsInitialBlockDownload (validation.cpp): chainwork
    // below nMinimumChainWork means we are still in IBD. Snapshot-boot
    // start() sets nextHeight = base+1 with bestHeader still at the loaded
    // assumeutxo base, so the caught-up-to-headers checks above are true
    // before the replay peer has sent any headers. Latched
    // hasCompletedInitialSync then enabled post-IBD fork-body handling and
    // a cache-clearing flush; the next valid block failed
    // bad-txns-inputs-missingorspent and the range SYNC-HALTED
    // (315000@315251, 340000@355644, 900000@900514).
    if (liveTip && liveTip.chainWork < this.params.nMinimumChainWork) {
      return;
    }

    const alreadyCompletedInitialSync = this.hasCompletedInitialSync;
    this.ibdComplete = true;
    this.hasCompletedInitialSync = true;

    if (alreadyCompletedInitialSync) {
      // Steady-state post-IBD tip extension: we already transitioned out of
      // initial sync. Do not re-log "IBD complete!" or trigger a redundant
      // full-cache LevelDB UTXO flush on every +1 tip block (periodic /
      // memory-threshold / reorg / clean-shutdown flushes persist coins +
      // CHAIN_STATE atomically together).
      return;
    }

    this.logProgress();
    console.log("IBD complete! Switching to normal operation.");
    this.maybePromoteHighBandwidthPeers();

    if (isFatal()) return;
    // Coins + CHAIN_STATE in one batch (never coins alone). Gate 6: retried
    // once, then AbortNode (it used to log and carry on).
    let ops: BatchOperation[];
    try {
      ops = await this.buildViewTipChainStateOps();
    } catch (err) {
      console.error("Error building chain-state ops for the IBD-complete flush:", err);
      return;
    }
    if (await this.durableFlushDirty(ops, "IBD-complete UTXO flush")) {
      const flushedAt = this.state.nextHeightToProcess - 1;
      if (flushedAt > this.lastFlushedHeight) {
        this.lastFlushedHeight = flushedAt;
      }
      this.lastFlushTime = Date.now();
    }
  }

  /**
   * Check if IBD is complete.
   */
  isIBDComplete(): boolean {
    return this.ibdComplete;
  }

  /**
   * The AUTHORITATIVE UTXO view — the one this BlockSync mutates on every
   * connectBlock (spendOutput / addTransaction) and flushes to the coins DB.
   *
   * NOTE: ChainStateManager constructs a SEPARATE UTXOManager over the same
   * LevelDB (chain/state.ts), but its in-memory CoinsViewCache is NOT updated
   * by block connect — so a coin spent by a freshly-connected block can linger
   * (stale-cached) in ChainStateManager's view while it is correctly gone from
   * THIS view + the DB. RPC reads of the live UTXO set (gettxout) must therefore
   * consult THIS manager to see the post-connect state. Exposed read-only.
   */
  getUTXOManager(): UTXOManager {
    return this.utxoManager;
  }

  /**
   * Get sync progress as a percentage.
   */
  getProgress(): number {
    const bestHeader = this.headerSync.getBestHeader();
    if (!bestHeader || bestHeader.height === 0) {
      return 0;
    }

    const processed = this.state.nextHeightToProcess - 1;
    return (processed / bestHeader.height) * 100;
  }

  /**
   * Log sync progress.
   */
  private logProgress(): void {
    const bestHeader = this.headerSync.getBestHeader();
    if (!bestHeader) {
      return;
    }

    const processed = this.state.nextHeightToProcess - 1;
    const total = bestHeader.height;
    const percent = total > 0 ? (processed / total) * 100 : 0;

    // Calculate blocks per second
    const elapsed = (Date.now() - this.startTime) / 1000;
    const blocksPerSec = elapsed > 0 ? this.blocksProcessed / elapsed : 0;

    const peerCount = this.peerManager?.getConnectedPeers().length ?? 0;

    const mem = snapshotMemory(this.utxoManager, scriptCheckPoolSize());
    const pendingCount = this.state.pendingBlocks.size;
    const downloadedCount = this.state.downloadedBlocks.size;
    const headerCount = this.headerSync.getHeaderCount();

    // Note: removed Bun.gc(true) - full GC every 10s is too expensive during IBD.
    // Let the runtime manage GC naturally.

    console.log(
      `IBD: height=${processed}/${total} (${percent.toFixed(1)}%) | ${blocksPerSec.toFixed(0)} blk/s | ${peerCount} peers | ${formatMemoryBreakdown(mem)} | pend=${pendingCount} dl=${downloadedCount} hdrs=${headerCount}`
    );
  }

  /**
   * Get current download state (for testing/debugging).
   */
  getState(): BlockDownloadState {
    return this.state;
  }

  /**
   * Prune downloaded blocks that are too far ahead of nextHeightToProcess.
   * Keeps only blocks within MAX_DOWNLOADED_BUFFER heights ahead of
   * processing to avoid memory bloat from out-of-order arrivals.
   */
  private pruneDownloadedBlocks(): void {
    const maxAhead = MAX_DOWNLOADED_BUFFER * 2;
    const pruneThreshold = this.state.nextHeightToProcess + maxAhead;

    for (const [hashHex] of this.state.downloadedBlocks) {
      // Look up the header by the map key directly — avoids re-hashing the
      // block (expensive) and keeps no reference to the Block object so it
      // can be collected immediately after deletion.
      const headerEntry = this.headerSync.getHeader(Buffer.from(hashHex, "hex"));
      if (headerEntry && headerEntry.height > pruneThreshold) {
        this.state.downloadedBlocks.delete(hashHex);
        this.downloadedBlockPeers.delete(hashHex);
        // Allow this height to be re-requested later
        if (headerEntry.height < this.state.nextHeightToRequest) {
          this.state.nextHeightToRequest = headerEntry.height;
        }
      }
      // Stop pruning once we're under the limit
      if (this.state.downloadedBlocks.size < MAX_DOWNLOADED_BUFFER) {
        break;
      }
    }
  }

  // Helper methods

  private encodeHeight(height: number): Buffer {
    const buf = Buffer.alloc(4);
    buf.writeUInt32BE(height, 0);
    return buf;
  }

  private serializeBlockIndex(record: BlockIndexRecord): Buffer {
    const writer = new BufferWriter();
    writer.writeUInt32LE(record.height);
    writer.writeBytes(record.header);
    writer.writeUInt32LE(record.nTx);
    writer.writeUInt32LE(record.status);
    writer.writeUInt32LE(record.dataPos);
    return writer.toBuffer();
  }

  /**
   * Serialize chain state for atomic batch writes.
   * Must match the format used by ChainDB.putChainState / serializeChainState.
   */
  private serializeChainState(
    bestBlockHash: Buffer,
    bestHeight: number,
    totalWork: bigint
  ): Buffer {
    const writer = new BufferWriter();
    writer.writeHash(bestBlockHash);
    writer.writeUInt32LE(bestHeight);
    // totalWork as variable-length big-endian integer with varint length prefix
    let hex = totalWork === 0n ? "" : totalWork.toString(16);
    if (hex.length % 2 !== 0) {
      hex = "0" + hex;
    }
    const workBytes = hex.length > 0 ? Buffer.from(hex, "hex") : Buffer.alloc(0);
    writer.writeVarBytes(workBytes);
    return writer.toBuffer();
  }
}
