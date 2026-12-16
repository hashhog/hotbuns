/**
 * Header synchronization from peers.
 *
 * Implements headers-first synchronization: download all block headers from peers
 * using getheaders messages, validate the header chain (proof-of-work, timestamps,
 * difficulty adjustments), and store the validated header chain in the database.
 *
 * Includes anti-DoS protection via PRESYNC/REDOWNLOAD mechanism:
 * - PRESYNC: Accept headers without storing, track cumulative work
 * - REDOWNLOAD: Once sufficient work is demonstrated, re-fetch and store permanently
 */

import type { ChainDB, BlockIndexRecord, BatchOperation } from "../storage/database.js";
import { DBPrefix } from "../storage/database.js";
import {
  ConsensusParams,
  compactToBigInt,
  bigIntToCompact,
} from "../consensus/params.js";
import {
  verifyCheckpoint,
  checkForkBelowCheckpoint,
  getLastCheckpointHeight,
} from "../chain/state.js";
import {
  getNextWorkRequired,
  MissingAncestorHeaderError,
  MissingRetargetAncestorError,
  type BlockInfo,
  type BlockLookup,
} from "../consensus/pow.js";
import type { Peer } from "../p2p/peer.js";
import type { PeerManager } from "../p2p/manager.js";
import { BanScores } from "../p2p/manager.js";
import type { NetworkMessage } from "../p2p/messages.js";
import {
  BlockHeader,
  serializeBlockHeader,
  getBlockHash,
} from "../validation/block.js";
import {
  HeadersSyncState,
  HeadersSyncStateEnum,
  MAX_HEADERS_RESULTS,
  DEFAULT_HEADERS_SYNC_PARAMS,
  type HeadersSyncParams,
} from "./header-sync-state.js";

/** Status of a header chain entry. */
export type HeaderStatus = "valid-header" | "valid-fork" | "invalid";

/**
 * Entry in the header chain tracking a validated header and its position.
 */
export interface HeaderChainEntry {
  hash: Buffer;
  header: BlockHeader;
  height: number;
  chainWork: bigint;
  status: HeaderStatus;
}

/** Database key for storing the header chain tip (separate from validated chain tip). */
const HEADER_TIP_KEY = "header_tip";

/**
 * The hole below a snapshot-booted header island: heights
 * [0 .. rootHeight-1] are not (all) linked to the island root.
 */
export interface PreBaseHeaderGap {
  /** Lowest header of the island (its parent is not indexed). */
  rootHash: Buffer;
  rootHeight: number;
  /** Hash the header at rootHeight-1 must have (root.prevBlock). */
  linkHash: Buffer;
}

/** Re-send a pre-base backfill getheaders that has not been answered. */
const PRE_BASE_BACKFILL_TIMEOUT_MS = 60_000;

/**
 * How long to wait for a peer to respond to a getheaders request before
 * allowing another getheaders to go out to the same peer.
 * Mirrors Bitcoin Core's HEADERS_RESPONSE_TIME (net_processing.cpp:100, 2min).
 */
const HEADERS_RESPONSE_TIME_MS = 2 * 60 * 1000;

/**
 * Bitcoin Core's MAX_NUM_UNCONNECTING_HEADERS_MSGS (net_processing.cpp).
 *
 * A peer is allowed up to this many successive unconnecting-headers
 * messages before being disconnected (banned via the misbehavior
 * pipeline).  Pre-fix, hotbuns dropped the peer on the FIRST anti-DoS
 * failure inside `handleHeadersMessage` via
 * `peer.misbehaving(HEADERS_DONT_CONNECT, …)` — see the 2026-05-06
 * audit's Pattern B
 * (CORE-PARITY-AUDIT/_header-sync-dos-cross-impl-audit-2026-05-06-part1.md).
 * Tolerating up to 10 transient failures matches Core and avoids
 * banning honest peers caught in a brief reorg.
 */
export const MAX_NUM_UNCONNECTING_HEADERS_MSGS = 10;

/**
 * Per-peer anti-DoS sync state.
 */
interface PeerSyncState {
  /** The anti-DoS state machine for this peer. */
  syncState: HeadersSyncState;

  /** When we started syncing with this peer. */
  startTime: number;
}

/**
 * Header synchronization manager.
 *
 * Downloads and validates block headers from peers, maintaining the best
 * header chain (by cumulative work). Headers can be far ahead of fully
 * validated blocks.
 *
 * Uses PRESYNC/REDOWNLOAD anti-DoS mechanism for new connections to prevent
 * memory exhaustion attacks from low-work header chains.
 */
export class HeaderSync {
  private db: ChainDB;
  private params: ConsensusParams;
  private bestHeader: HeaderChainEntry | null;
  /**
   * Most-work *valid* header in `headerChain`, independent of `bestHeader`.
   * Bitcoin Core's `m_best_header` is updated in `AddToBlockIndex`
   * (blockstorage.cpp:249) whenever a new TREE-valid header out-works it, so
   * the pointer and the index cannot diverge. hotbuns can reseat `bestHeader`
   * onto the validated tip (`invalidateHeader`) while heavier valid headers
   * stay in the map; `requestBlocks` then treats `getBestHeader().height` as
   * the download ceiling and idles (receipt 2026-09-07: pointer 965848,
   * `headerChain.size` 967863, dl=0 for 15h). This field is the index side of
   * that split: always the max-work valid entry, used to re-seat the pointer.
   */
  private mostWorkValid: HeaderChainEntry | null;
  private headerChain: Map<string, HeaderChainEntry>; // hash hex -> entry
  private headersByHeight: Map<number, HeaderChainEntry>; // height -> entry on best chain
  private peerManager: PeerManager | null;
  private syncingPeers: Set<string>; // peer keys currently syncing
  /**
   * Per-peer timestamp (ms) of the last getheaders sent to that peer,
   * mirroring Bitcoin Core's `Peer::m_last_getheaders_timestamp`
   * (net_processing.cpp:397, MaybeSendGetHeaders :2823-2835).
   * Cleared when a valid/connecting or empty headers reply is processed, or on
   * disconnect.
   */
  private lastGetHeadersTimestamp: Map<string, number>;

  /** Per-peer anti-DoS sync state machines. */
  private peerSyncStates: Map<string, PeerSyncState>;

  /**
   * Per-peer counter of consecutive unconnecting-headers messages.
   * Mirrors Bitcoin Core's `nUnconnectingHeaders` accounting in
   * net_processing.cpp::ProcessHeadersMessage.  Keyed by peer host:port.
   * Incremented when an unconnecting batch arrives; reset to zero on
   * any successful direct (non-anti-DoS) headers processing pass; the
   * peer is `peer.misbehaving(HEADERS_DONT_CONNECT)`'d only when the
   * counter would exceed MAX_NUM_UNCONNECTING_HEADERS_MSGS.
   */
  private unconnectingHeadersCount: Map<string, number>;

  /** Anti-DoS sync parameters. */
  private syncParams: HeadersSyncParams;

  /** Callbacks invoked after headers are successfully processed. */
  private headersProcessedCallbacks: Array<(newTipHeight: number) => void>;

  /** Callbacks invoked when a peer announces an already-known header (for prompt tip hedging). */
  private peerHeaderAnnouncedCallbacks: Array<(peer: Peer, height: number) => void> = [];

  /**
   * Source of the ACTIVE (fully validated) chain tip, used by
   * {@link getAntiDoSWorkThreshold}. Core measures the near-tip buffer from
   * `ActiveChain().Tip()`, not from m_best_header. Wired by the node to
   * `ChainStateManager.getBestBlock`; when unset (unit tests) the best
   * header stands in for the tip.
   */
  private activeTipProvider: (() => { hash: Buffer; chainWork: bigint } | null) | null = null;

  /**
   * Snapshot pre-base header backfill state (see {@link refreshPreBaseGap}).
   * `preBaseGap` non-null means the active header chain does not reach
   * genesis; `preBaseFrontier` is the highest header linked to genesis
   * below the gap, which the next backfill getheaders continues from.
   */
  private preBaseGap: PreBaseHeaderGap | null = null;
  private preBaseFrontier: HeaderChainEntry | null = null;
  private preBaseInFlight: { peerKey: string; sentAt: number } | null = null;
  private preBaseFailedPeers: Set<string> = new Set();
  private preBaseLastLogMs = 0;
  private preBaseCompleteCallbacks: Array<() => void> = [];

  constructor(db: ChainDB, params: ConsensusParams, syncParams?: HeadersSyncParams) {
    this.db = db;
    this.params = params;
    this.bestHeader = null;
    this.mostWorkValid = null;
    this.headerChain = new Map();
    this.headersByHeight = new Map();
    this.peerManager = null;
    this.syncingPeers = new Set();
    this.lastGetHeadersTimestamp = new Map();
    this.peerSyncStates = new Map();
    this.unconnectingHeadersCount = new Map();
    this.syncParams = syncParams ?? DEFAULT_HEADERS_SYNC_PARAMS;
    this.headersProcessedCallbacks = [];
  }

  /**
   * Increment the unconnecting-headers counter for `peerKey` and return
   * `true` if the counter has exceeded MAX_NUM_UNCONNECTING_HEADERS_MSGS
   * (caller MUST disconnect/misbehavior-score the peer).  Returns
   * `false` to indicate the counter is still under the bound — caller
   * should re-issue getheaders to drive the FindForkInGlobalIndex
   * behavior instead of banning.  Mirrors Bitcoin Core's
   * `nUnconnectingHeaders` increment in
   * net_processing.cpp::ProcessHeadersMessage.
   */
  noteUnconnectingHeaders(peerKey: string): boolean {
    const next = (this.unconnectingHeadersCount.get(peerKey) ?? 0) + 1;
    this.unconnectingHeadersCount.set(peerKey, next);
    return next > MAX_NUM_UNCONNECTING_HEADERS_MSGS;
  }

  /**
   * Reset the unconnecting-headers counter for `peerKey` (typically on
   * any successful connecting headers batch from this peer).  Mirrors
   * Core's `nUnconnectingHeaders = 0` in the success path.
   */
  resetUnconnectingHeaders(peerKey: string): void {
    this.unconnectingHeadersCount.delete(peerKey);
  }

  /** Read the current unconnecting-headers count (used by tests). */
  getUnconnectingHeadersCount(peerKey: string): number {
    return this.unconnectingHeadersCount.get(peerKey) ?? 0;
  }

  /**
   * Register a callback to be invoked after new headers are processed.
   * The callback receives the new best header height.
   */
  onHeadersProcessed(callback: (newTipHeight: number) => void): void {
    this.headersProcessedCallbacks.push(callback);
  }

  /**
   * Register a callback invoked when a peer announces an already-known header
   * (updating its bestKnownHeight without moving our bestHeader).
   */
  onPeerHeaderAnnounced(callback: (peer: Peer, height: number) => void): void {
    this.peerHeaderAnnouncedCallbacks.push(callback);
  }

  /**
   * Initialize the header chain with the genesis block.
   */
  initGenesis(): void {
    const genesisHeader = this.parseGenesisHeader();
    const genesisHash = this.params.genesisBlockHash;
    const genesisWork = this.getHeaderWork(genesisHeader.bits);

    const genesisEntry: HeaderChainEntry = {
      hash: genesisHash,
      header: genesisHeader,
      height: 0,
      chainWork: genesisWork,
      status: "valid-header",
    };

    const hashHex = genesisHash.toString("hex");
    this.headerChain.set(hashHex, genesisEntry);
    this.headersByHeight.set(0, genesisEntry);
    this.bestHeader = genesisEntry;
    this.mostWorkValid = genesisEntry;
  }

  /**
   * Parse the genesis block header from the consensus params.
   */
  private parseGenesisHeader(): BlockHeader {
    const block = this.params.genesisBlock;
    // Header is the first 80 bytes
    return this.headerFromBytes(block.subarray(0, 80));
  }

  /** Decode an 80-byte header buffer. */
  private headerFromBytes(headerBuf: Buffer): BlockHeader {
    return {
      version: headerBuf.readInt32LE(0),
      prevBlock: Buffer.from(headerBuf.subarray(4, 36)),
      merkleRoot: Buffer.from(headerBuf.subarray(36, 68)),
      timestamp: headerBuf.readUInt32LE(68),
      bits: headerBuf.readUInt32LE(72),
      nonce: headerBuf.readUInt32LE(76),
    };
  }

  /**
   * Snapshot-base chainwork must strictly exceed genesis work or
   * `noteCandidateWork` will leave `bestHeader` on height 0 (regtest
   * nMinimumChainWork is 0).
   */
  private heavierThanGenesis(work: bigint): bigint {
    const genesis = this.headerChain.get(this.params.genesisBlockHash.toString("hex"));
    const gw = genesis?.chainWork ?? 0n;
    return work > gw ? work : gw + 1n;
  }

  /**
   * Integrate with PeerManager: register handlers for headers messages
   * and send getheaders on handshake complete.
   */
  registerWithPeerManager(peerManager: PeerManager): void {
    this.peerManager = peerManager;

    // Handle incoming headers messages
    peerManager.onMessage("headers", (peer, msg) => {
      if (msg.type === "headers") {
        this.handleHeadersMessage(peer, msg.payload.headers).catch((err) => {
          console.error(`Error handling headers from ${peer.host}:${peer.port}:`, err);
        });
      }
    });

    // On handshake complete, request headers
    peerManager.onMessage("__connect__", (peer) => {
      this.requestHeaders(peer);
      this.maybeRequestPreBaseHeaders(peer);
    });

    // On peer disconnect, clear per-peer header-sync state so a future peer
    // reusing the same `host:port` (which happens constantly for mainnet
    // peers since outbound dest port is always 8333) can re-enter sync.
    //
    // BUG #139: without this, `syncingPeers` accumulates stale entries.
    // When the peer at h:p disconnects mid-getheaders, the entry persists,
    // and the next peer that connects at h:p hits the early-out at
    // requestHeaders():766 — `if (this.syncingPeers.has(peerKey)) return;` —
    // and never sends a getheaders. With high peer churn (mainnet) the
    // entire fleet eventually winds up in this stale set, header sync
    // wedges, bestHeader stops advancing, and requestBlocks() bails at
    // blocks.ts:1101 because `nextHeightToRequest > bestHeader.height`.
    // Symptom: `pend=0 dl=0 hdrs=<frozen>` for hours despite N peers.
    //
    // We also drop `peerSyncStates` (stale PRESYNC/REDOWNLOAD machine
    // anchored at the OLD bestHeader) and `unconnectingHeadersCount`
    // (stale ban-score against an IP that is now a fresh peer) so the
    // fresh peer gets a fresh state machine.
    peerManager.onMessage("__disconnect__", (peer) => {
      const peerKey = `${peer.host}:${peer.port}`;
      this.syncingPeers.delete(peerKey);
      this.lastGetHeadersTimestamp.delete(peerKey);
      this.peerSyncStates.delete(peerKey);
      this.unconnectingHeadersCount.delete(peerKey);
    });

    // Handle incoming getheaders requests from peers (serve headers)
    peerManager.onMessage("getheaders", (peer, msg) => {
      if (msg.type === "getheaders") {
        this.handleGetHeaders(peer, msg.payload).catch((err) => {
          console.error(`Error handling getheaders from ${peer.host}:${peer.port}:`, err);
        });
      }
    });
  }

  /**
   * Handle incoming getheaders request from a peer.
   * Respond with up to 2000 headers starting from the best match
   * in the locator, up to hashStop (or tip if hashStop is zero).
   */
  private async handleGetHeaders(
    peer: Peer,
    payload: { version: number; locatorHashes: Buffer[]; hashStop: Buffer }
  ): Promise<void> {
    // Find the best matching locator hash in our chain
    let startHeight = 0;

    for (const locatorHash of payload.locatorHashes) {
      const entry = this.headerChain.get(locatorHash.toString("hex"));
      if (entry) {
        startHeight = entry.height + 1;
        break;
      }
    }

    // If no locator matched, start from genesis (height 1)
    // (The peer might be at genesis and asking for the chain)

    const hashStopHex = payload.hashStop.toString("hex");
    const isHashStopZero = hashStopHex === "0".repeat(64);

    const headers: BlockHeader[] = [];
    const maxHeaders = 2000; // MAX_HEADERS_RESULTS

    for (let h = startHeight; h <= (this.bestHeader?.height ?? 0) && headers.length < maxHeaders; h++) {
      const entry = this.headersByHeight.get(h);
      if (!entry) break;

      headers.push(entry.header);

      // Stop if we reached hashStop
      if (!isHashStopZero && entry.hash.toString("hex") === hashStopHex) {
        break;
      }
    }

    // Always answer, with an EMPTY headers message when the peer already has
    // our tip. Core's GETHEADERS handler (net_processing.cpp) always pushes a
    // HEADERS reply. Staying silent is not neutral: the requester only clears
    // m_last_getheaders_timestamp on a HEADERS reply, so MaybeSendGetHeaders
    // then refuses to send another getheaders for HEADERS_RESPONSE_TIME
    // (2 min), and every inv we announce in that window is ignored (regtest
    // relay test 2026-09-26: Core B stayed at genesis through 101 blocks).
    peer.send({ type: "headers", payload: { headers } });
  }

  /**
   * Build a block locator from our best header chain for getheaders.
   *
   * Start from tip, go back 10 hashes one-by-one, then double the step size
   * with each subsequent hash. Always include genesis hash at the end.
   */
  getBlockLocator(): Buffer[] {
    const locator: Buffer[] = [];

    if (!this.bestHeader) {
      // Just return genesis
      locator.push(this.params.genesisBlockHash);
      return locator;
    }

    let height = this.bestHeader.height;
    let step = 1;
    let count = 0;

    while (height >= 0) {
      const entry = this.headersByHeight.get(height);
      if (entry) {
        locator.push(entry.hash);
      }

      if (height === 0) {
        break;
      }

      // First 10 entries: step by 1
      // After that: double the step each time
      count++;
      if (count > 10) {
        step *= 2;
      }

      height = Math.max(0, height - step);
    }

    // Ensure genesis is included at the end (if not already)
    const genesisHashHex = this.params.genesisBlockHash.toString("hex");
    const lastHashHex = locator[locator.length - 1]?.toString("hex");
    if (lastHashHex !== genesisHashHex) {
      locator.push(this.params.genesisBlockHash);
    }

    return locator;
  }

  /**
   * Rate-limited "Orphan header received" line: at most one per
   * ORPHAN_LOG_INTERVAL_MS, carrying the count suppressed since the last.
   *
   * A peer re-delivering a 2,000-header batch whose first header we reject
   * makes the other 1,999 orphans on every delivery. Logged per header
   * synchronously, that was ~6.8M lines / ~495 MB in an hour on the
   * 2026-10-02 rung-900000 wedge, and ~100 ms/block of console time.
   */
  private orphanLogLastMs = 0;
  private orphanLogSuppressed = 0;
  private static readonly ORPHAN_LOG_INTERVAL_MS = 10_000;
  private logOrphanHeader(hashHex: string): void {
    const now = Date.now();
    if (now - this.orphanLogLastMs < HeaderSync.ORPHAN_LOG_INTERVAL_MS) {
      this.orphanLogSuppressed++;
      return;
    }
    const more =
      this.orphanLogSuppressed > 0
        ? ` (+${this.orphanLogSuppressed} more since last line)`
        : "";
    console.warn(`Orphan header received: ${hashHex.slice(0, 16)}...${more}`);
    this.orphanLogLastMs = now;
    this.orphanLogSuppressed = 0;
  }

  /**
   * Process incoming headers message. Validate and store each header.
   * Returns new valid headers count.
   */
  async processHeaders(headers: BlockHeader[], fromPeer?: Peer | null, minPowChecked: boolean = true): Promise<number> {
    let validCount = 0;
    let pointerMoved = false;

    for (const header of headers) {
      const hash = getBlockHash(header);
      const hashHex = hash.toString("hex");

      // Already known. Core's AddToBlockIndex still compares nChainWork against
      // m_best_header on every insert (and the already-in-index path is a no-op
      // only because the pointer was updated on the first insert). If our
      // pointer has been reseated *below* this header, a re-delivered batch
      // (the drain-poll getheaders) must be allowed to promote it again —
      // otherwise the scheduler keeps seeing a frozen ceiling.
      const existing = this.headerChain.get(hashHex);
      if (existing) {
        if (this.noteCandidateWork(existing)) pointerMoved = true;
        // Already-known header this peer announced: Core UpdateBlockAvailability
        // still sets pindexBestKnownBlock (nSyncHeight / synced_headers).
        if (fromPeer) {
          fromPeer.updateSyncedHeaders?.(existing.height);
          for (const cb of this.peerHeaderAnnouncedCallbacks) {
            try {
              cb(fromPeer, existing.height);
            } catch {
              // Ignore callback errors
            }
          }
        }
        continue;
      }

      // Find parent
      const parentHashHex = header.prevBlock.toString("hex");
      const parent = this.headerChain.get(parentHashHex);

      if (!parent) {
        // Orphan header - we don't have the parent
        // In a full implementation, we'd track orphans and try to connect later
        this.logOrphanHeader(hashHex);
        continue;
      }

      // Core AcceptBlockHeader (validation.cpp:4219-4223): a header whose
      // parent is marked failed is refused with "bad-prevblk" and never enters
      // the block index. Storing it flagged "invalid" was not equivalent:
      // reconsiderblock of the parent cleared it like any other descendant,
      // and a header Core never indexed became a body-less best-header
      // candidate that kept a valid sibling block from connecting.
      if (parent.status === "invalid") {
        console.warn(
          `Invalid header from ${fromPeer?.host ?? "local"}: bad-prevblk (parent ${parentHashHex.slice(0, 16)} is marked invalid)`
        );
        continue;
      }

      // Validate header
      const validation = this.validateHeader(header, parent);
      if (!validation.valid) {
        console.warn(
          `Invalid header from ${fromPeer?.host ?? "local"}: ${validation.error}`
        );
        // Could increase peer's ban score here
        continue;
      }

      // Calculate chain work
      const headerWork = this.getHeaderWork(header.bits);
      const chainWork = parent.chainWork + headerWork;

      // AcceptBlockHeader low-work gate (Core validation.cpp
      // ChainstateManager::AcceptBlockHeader):
      //   if (!min_pow_checked)
      //     return state.Invalid(BLOCK_HEADER_LOW_WORK, "too-little-chainwork");
      //
      // UNCONDITIONAL in Core: the caller has already decided whether this
      // header's chain clears the anti-DoS threshold (PRESYNC/REDOWNLOAD for
      // headers messages, the net_processing "block" handler's
      // GetAntiDoSWorkThreshold comparison for an unrequested block). A
      // `false` from that decision means the header is never indexed — not
      // "compare against nMinimumChainWork". Gating only on nMinimumChainWork
      // let a node past minimum chain work store an unrequested low-work
      // header, and handleBlock then wrote its body to disk as a fork body
      // (cffix-hotbuns-lowwork-block-header). submitblock passes true, as
      // Core's rpc/mining.cpp does.
      if (!minPowChecked) {
        console.warn(
          `Rejected low-work header from ${fromPeer?.host ?? "local"}: ` +
          `chainWork=${chainWork} below the caller's anti-DoS threshold (too-little-chainwork)`
        );
        continue;
      }

      // Height of this header
      const headerHeight = parent.height + 1;

      // Verify checkpoint if this height has one
      const checkpointResult = verifyCheckpoint(hash, headerHeight, this.params);
      if (!checkpointResult.valid) {
        console.warn(
          `Checkpoint verification failed from ${fromPeer?.host ?? "local"}: ${checkpointResult.error}`
        );
        // This is a consensus violation - could increase ban score significantly
        continue;
      }

      // Check for forks below the last checkpoint
      const forkCheck = checkForkBelowCheckpoint(
        headerHeight,
        hash,
        header.prevBlock,
        this.params,
        (height: number) => this.headersByHeight.get(height)?.hash
      );
      if (!forkCheck.valid) {
        console.warn(
          `Fork below checkpoint rejected from ${fromPeer?.host ?? "local"}: ${forkCheck.error}`
        );
        continue;
      }

      // Determine status
      let status: HeaderStatus = "valid-header";
      if (this.bestHeader && chainWork < this.bestHeader.chainWork) {
        status = "valid-fork";
      }
      // Create entry
      const entry: HeaderChainEntry = {
        hash,
        header,
        height: parent.height + 1,
        chainWork,
        status,
      };

      // Store in memory
      this.headerChain.set(hashHex, entry);
      this.sequenceIds.set(hashHex, this.nextSequenceId++);

      // Update best header if this chain has more work.  Never promote an
      // invalid header (Core FindMostWorkChain skips BLOCK_FAILED_MASK).
      if (this.noteCandidateWork(entry)) pointerMoved = true;

      // Persist to database
      await this.saveHeaderEntry(entry);

      // Header we accepted from this peer is now in common (Core
      // pindexBestKnownBlock / getpeerinfo.synced_headers).
      fromPeer?.updateSyncedHeaders?.(entry.height);

      validCount++;
    }

    // Update header tip in database. Also persist + notify when a re-delivered
    // already-known batch healed a stale pointer (validCount == 0).
    if ((validCount > 0 || pointerMoved) && this.bestHeader) {
      await this.saveHeaderTip(this.bestHeader);

      // Notify listeners that new headers were processed
      const tipHeight = this.bestHeader.height;
      for (const cb of this.headersProcessedCallbacks) {
        try {
          cb(tipHeight);
        } catch {
          // Ignore callback errors
        }
      }
    }

    return validCount;
  }

  /**
   * Update the headersByHeight map after a chain reorganization or extension.
   */
  private updateBestChain(newTip: HeaderChainEntry): void {
    // Walk back from new tip, updating headersByHeight
    let entry: HeaderChainEntry | undefined = newTip;

    while (entry) {
      const existing = this.headersByHeight.get(entry.height);
      if (existing && existing.hash.equals(entry.hash)) {
        // Same entry already on best chain - we can stop
        break;
      }

      this.headersByHeight.set(entry.height, entry);

      // Find parent
      const parentHashHex = entry.header.prevBlock.toString("hex");
      entry = this.headerChain.get(parentHashHex);
    }
  }

  /**
   * Record `entry` as a most-work candidate. If it out-works the current
   * best-header pointer, re-seat the pointer and rebuild `headersByHeight`.
   * Returns true when the pointer moved.
   *
   * Bitcoin Core: `AddToBlockIndex` (blockstorage.cpp:249)
   *   if (best_header == nullptr || best_header->nChainWork < pindexNew->nChainWork)
   *       best_header = pindexNew;
   * FindNextBlocksToDownload then walks that chain. A pointer that lags the
   * index makes `requestBlocks` think it has caught up.
   */
  private noteCandidateWork(entry: HeaderChainEntry): boolean {
    if (entry.status === "invalid") return false;
    if (!this.mostWorkValid || entry.chainWork > this.mostWorkValid.chainWork) {
      this.mostWorkValid = entry;
    }
    if (!this.bestHeader || entry.chainWork > this.bestHeader.chainWork) {
      this.bestHeader = entry;
      this.updateBestChain(entry);
      return true;
    }
    return false;
  }

  /**
   * Core CBlockIndex::nSequenceId: the order a header entered the index in
   * this process. Headers loaded from disk have none (0, Core
   * SEQ_ID_*_FROM_DISK), so a restart erases the order, as in Core. Used only
   * to break an equal-work tie when reconsiderblock re-adds a branch
   * (CBlockIndexWorkComparator: equal work -> lower sequence id wins).
   */
  private sequenceIds = new Map<string, number>();
  private nextSequenceId = 1;

  private sequenceIdOf(entry: HeaderChainEntry): number {
    return this.sequenceIds.get(entry.hash.toString("hex")) ?? 0;
  }

  /**
   * Scan the header index for the TREE-valid header of greatest chainwork.
   * Core LoadBlockIndex (validation.cpp:4919) does the same pass.
   */
  private findMostWorkValidHeader(): HeaderChainEntry | null {
    let best: HeaderChainEntry | null = null;
    for (const entry of this.headerChain.values()) {
      if (entry.status === "invalid") continue;
      if (!best || entry.chainWork > best.chainWork) {
        best = entry;
      }
    }
    return best;
  }

  /**
   * Re-seat `bestHeader` on the most-work valid header in the index if the
   * pointer has lagged it. O(1) when `mostWorkValid` is live; scans only if
   * that cache is missing or itself invalid.
   *
   * Called from the download scheduler before it treats `bestHeader.height`
   * as "nothing left to request". Returns true if the pointer moved.
   */
  promoteMostWorkHeader(): boolean {
    if (!this.mostWorkValid || this.mostWorkValid.status === "invalid") {
      this.mostWorkValid = this.findMostWorkValidHeader();
    }
    if (!this.mostWorkValid) return false;
    if (this.bestHeader && this.mostWorkValid.hash.equals(this.bestHeader.hash)) {
      return false;
    }
    if (this.bestHeader && this.mostWorkValid.chainWork <= this.bestHeader.chainWork) {
      return false;
    }
    const oldHeight = this.bestHeader ? this.bestHeader.height : this.mostWorkValid.height;
    const oldWork = this.bestHeader ? this.bestHeader.chainWork : 0n;
    this.bestHeader = this.mostWorkValid;
    if (this.mostWorkValid.height < oldHeight) {
      for (let h = this.mostWorkValid.height + 1; h <= oldHeight; h++) {
        this.headersByHeight.delete(h);
      }
    }
    this.updateBestChain(this.mostWorkValid);
    console.log(
      `[best-header] pointer lagged the index (height ${oldHeight} work ${oldWork}); ` +
        `re-seated on most-work header height ${this.mostWorkValid.height} ` +
        `work ${this.mostWorkValid.chainWork}`
    );
    return true;
  }

  /**
   * Mark a header invalid after its block failed CONSENSUS validation, then
   * re-seat the best-header chain on `newBestHash` (the active-chain tip the
   * caller has validated / restored to).
   *
   * Bitcoin Core parity — InvalidBlockFound + FindMostWorkChain
   * (validation.cpp): when ConnectBlock rejects a block, Core sets
   * BLOCK_FAILED_VALID on its index and thereafter FindMostWorkChain skips any
   * candidate carrying BLOCK_FAILED_MASK, so a competing valid branch can be
   * adopted.  hotbuns models "the best chain" with `bestHeader` plus the
   * `headersByHeight` active index.  Without this, a consensus-invalid
   * best-header block (e.g. a reorg tip that failed `bad-cb-amount`, or an
   * invalid direct child of the active tip) stays selected as
   * `getHeaderByHeight(h)`; a competing VALID sibling at the same height that
   * only TIES it on work (regtest / equal difficulty — a new sibling is not
   * strictly heavier, so it never displaces the tip) can then never be
   * adopted, and the connect loop keeps looking up the invalid block's absent
   * body — the tip lags Core by one block (the invalid-mid-reorg follow-up
   * bug).
   *
   * We flag the failed header "invalid" (BLOCK_FAILED_CHILD then propagates to
   * any extension via processHeaders), re-seat `bestHeader` on `newBestHash`,
   * and rebuild the by-height index down that chain — dropping the stale
   * entries the invalid fork occupied ABOVE the restored tip.  A later valid
   * extension that out-works the restored tip is promoted normally.
   *
   * In-memory only: the persisted block index is maintained by the
   * connect/reorg paths (`writeHeightIndex`), and the reorg re-evaluates on
   * restart, so the runtime selection state is the load-bearing surface.
   */
  invalidateHeader(badHash: Buffer, newBestHash: Buffer): HeaderChainEntry[] {
    const badEntry = this.headerChain.get(badHash.toString("hex"));
    if (!badEntry) return [];

    badEntry.status = "invalid";
    // Core SetBlockFailureFlags / BLOCK_FAILED_CHILD: every header already in
    // the index that descends from the failed block is invalid too. Only
    // propagating at insert time (processHeaders) left an already-known
    // heavier descendant (a fork tip B2x on the failed B1) "valid", so it
    // stayed selectable and its body was requested again and again.
    const flaggedList = this.markDescendantsInvalid(badEntry);
    const descendants = flaggedList.length;

    const newBest = this.headerChain.get(newBestHash.toString("hex"));
    if (!newBest) {
      // Can't resolve the restored active tip — leave the by-height index
      // untouched rather than corrupt it; the failed header is at least
      // flagged invalid so it won't be re-promoted.
      console.warn(
        `[invalidate-header] flagged ${badHash
          .toString("hex")
          .slice(0, 16)} invalid but restored tip ${newBestHash
          .toString("hex")
          .slice(0, 16)} is unknown; by-height index left as-is`
      );
      return flaggedList;
    }

    const oldBestHeight = this.bestHeader
      ? this.bestHeader.height
      : newBest.height;
    this.bestHeader = newBest;

    // Drop by-height entries the invalid fork occupied ABOVE the restored tip.
    // updateBestChain only rewrites heights <= newBest.height as it walks down,
    // so the stale higher entries (the invalid chain's tip) must be cleared
    // explicitly or `getHeaderByHeight` would keep returning them.
    for (let h = newBest.height + 1; h <= oldBestHeight; h++) {
      this.headersByHeight.delete(h);
    }
    this.updateBestChain(newBest);

    // The pointer just moved onto the validated tip, which may have LESS work
    // than another still-valid header in the index. Keep `mostWorkValid` on
    // the true max-work valid entry so the download scheduler can re-seat
    // (Core InvalidBlockFound then scans highpow_outofchain_headers to
    // refresh m_best_header — validation.cpp:3606-3636).
    if (!this.mostWorkValid || this.mostWorkValid.status === "invalid") {
      this.mostWorkValid = this.findMostWorkValidHeader() ?? newBest;
    }

    console.log(
      `[invalidate-header] ${badHash
        .toString("hex")
        .slice(0, 16)} (height ${badEntry.height}) marked invalid` +
        (descendants > 0 ? ` (+${descendants} descendant(s) failed-child)` : ``) +
        `; ` +
        `best header re-seated on ${newBestHash
          .toString("hex")
          .slice(0, 16)} (height ${newBest.height})`
    );
    return flaggedList;
  }

  /**
   * Every indexed header that descends from `hash` (not including `hash`),
   * whatever its status.  One in-memory pass over the index with a memoised
   * ancestor walk (entries at or below `hash`'s height are skipped in O(1)),
   * the same shape as Core's single m_block_index pass in
   * InvalidateBlock / ResetBlockFailureFlags (validation.cpp) — never a DB
   * walk.  Returned in ascending height order.
   */
  collectDescendants(hash: Buffer): HeaderChainEntry[] {
    const root = this.headerChain.get(hash.toString("hex"));
    if (!root) return [];
    const rootHex = root.hash.toString("hex");
    const memo = new Map<string, boolean>();
    memo.set(rootHex, true);
    const out: HeaderChainEntry[] = [];
    for (const [hex, entry] of this.headerChain) {
      if (entry.height <= root.height) continue;
      const path: string[] = [];
      let cur: HeaderChainEntry | undefined = entry;
      let curHex = hex;
      let verdict = false;
      while (cur) {
        const known = memo.get(curHex);
        if (known !== undefined) {
          verdict = known;
          break;
        }
        if (cur.height <= root.height) {
          verdict = false;
          break;
        }
        path.push(curHex);
        curHex = cur.header.prevBlock.toString("hex");
        cur = this.headerChain.get(curHex);
      }
      for (const p of path) memo.set(p, verdict);
      if (verdict) out.push(entry);
    }
    out.sort((a, b) => a.height - b.height);
    return out;
  }

  /**
   * reconsiderblock, header layer — Core ResetBlockFailureFlags
   * (validation.cpp): clear the failure flag on the block, every descendant
   * AND every ancestor, then re-derive the best header (Core: the cleared
   * blocks re-enter setBlockIndexCandidates and ActivateBestChain runs).
   * Returns the entries whose status was cleared.
   */
  reconsiderHeader(hash: Buffer): HeaderChainEntry[] {
    const root = this.headerChain.get(hash.toString("hex"));
    if (!root) return [];
    const cleared: HeaderChainEntry[] = [];
    // Ancestors: walk down while flagged (a valid ancestor has only valid
    // ancestors, so the walk is bounded by the failed stretch).
    let cur: HeaderChainEntry | undefined = root;
    while (cur && cur.status === "invalid") {
      cur.status = "valid-header";
      cleared.push(cur);
      if (cur.height === 0) break;
      cur = this.headerChain.get(cur.header.prevBlock.toString("hex"));
    }
    for (const d of this.collectDescendants(hash)) {
      if (d.status === "invalid") {
        d.status = "valid-header";
        cleared.push(d);
      }
    }
    if (cleared.length > 0) {
      this.mostWorkValid = this.findMostWorkValidHeader();
      if (!this.promoteMostWorkHeader()) this.preferEarlierEqualWorkHeader(cleared);
    }
    return cleared;
  }

  /**
   * Core ActivateBestChain after ResetBlockFailureFlags: the cleared blocks
   * re-enter setBlockIndexCandidates, whose order is chainwork, then
   * nSequenceId (lower = received first wins). So a reconsidered tip with the
   * SAME work as the best header, received before it in this process, takes
   * over (failed_reorg scenario C). Loaded-from-disk headers carry no
   * sequence id, so after a restart the tie stays with the current tip
   * (scenario E).
   */
  private preferEarlierEqualWorkHeader(cleared: HeaderChainEntry[]): void {
    const best = this.bestHeader;
    if (!best) return;
    let pick: HeaderChainEntry | null = null;
    // Only the cleared blocks are new candidates: any other equal-work block
    // received earlier than the tip would already be the tip.
    for (const e of cleared) {
      if (e.status === "invalid" || e.chainWork !== best.chainWork) continue;
      if (this.sequenceIdOf(e) >= this.sequenceIdOf(pick ?? best)) continue;
      pick = e;
    }
    if (!pick) return;
    this.bestHeader = pick;
    this.mostWorkValid = pick;
    for (let h = pick.height + 1; h <= best.height; h++) {
      this.headersByHeight.delete(h);
    }
    this.updateBestChain(pick);
    console.log(
      `[best-header] equal-work tie after reconsiderblock: re-seated on ` +
        `${pick.hash.toString("hex").slice(0, 16)} (height ${pick.height}), received before ` +
        `${best.hash.toString("hex").slice(0, 16)}`
    );
  }

  /**
   * Flag every indexed header that descends from `bad` as "invalid" (Core
   * BLOCK_FAILED_CHILD). Only entries ABOVE `bad.height` can descend from it;
   * each is resolved by walking its parents down to `bad.height`, memoising
   * the verdict per hash so shared ancestry is walked once. Returns the number
   * of headers newly flagged. Invalidation is rare, so one pass over the index
   * is acceptable.
   */
  private markDescendantsInvalid(bad: HeaderChainEntry): HeaderChainEntry[] {
    const flagged: HeaderChainEntry[] = [];
    for (const entry of this.collectDescendants(bad.hash)) {
      if (entry.status !== "invalid") {
        entry.status = "invalid";
        flagged.push(entry);
      }
    }
    if (flagged.length > 0 && this.mostWorkValid && this.mostWorkValid.status === "invalid") {
      this.mostWorkValid = null;
    }
    return flagged;
  }

  /**
   * Validate a single header against its parent.
   *
   * Mirrors Bitcoin Core's ContextualCheckBlockHeader (validation.cpp:4080-4121)
   * plus CheckBlockHeader's CheckProofOfWork (validation.cpp:3831).
   *
   * `opts` is OPTIONAL and DEFAULT-PRESERVING — production callers pass no opts
   * and get byte-identical behavior:
   *   - opts.now: override the wall-clock used for the time-too-new gate
   *     (Core's NodeClock::now()).  When omitted, `Date.now()` is used exactly
   *     as before.  This exists ONLY so a deterministic differential harness can
   *     inject a fixed "now" — no production path sets it.
   *   - opts.skipPow: bypass the CheckProofOfWork (high-hash) gate, mirroring
   *     Core's fCheckPOW=false in CheckBlockHeader.  Defaults to false (PoW is
   *     always checked) so production behavior is unchanged.
   */
  validateHeader(
    header: BlockHeader,
    parent: HeaderChainEntry,
    opts?: { now?: number; skipPow?: boolean }
  ): { valid: boolean; error?: string } {
    const height = parent.height + 1;

    // 1. Proof-of-work: bits must exactly match GetNextWorkRequired.
    // Core validation.cpp:4088-4089:
    //   if (block.nBits != GetNextWorkRequired(pindexPrev, &block, consensusParams))
    //     return state.Invalid(..., "bad-diffbits", ...);
    // NOTE: this check is deliberately placed BEFORE timestamp checks to match
    // Core's ordering (bad-diffbits fires before time-too-old in Core).
    // However we preserve the existing ordering (version → MTP → future → PoW → diffbits)
    // for backward compatibility with tests that rely on that order.

    // 1a. Version checks (Reject outdated version blocks).
    // Core validation.cpp:4113-4118.  Error format: "bad-version(0x%08x)".
    // DeploymentActiveAfter(pindexPrev, ...) ≡ (parent.height + 1) >= deploymentHeight
    // which is equivalent to height >= deploymentHeight.
    if (height >= this.params.bip34Height && header.version < 2) {
      return {
        valid: false,
        error: `bad-version(0x${(header.version >>> 0).toString(16).padStart(8, "0")}): rejected nVersion=0x${(header.version >>> 0).toString(16).padStart(8, "0")} block`,
      };
    }
    if (height >= this.params.bip66Height && header.version < 3) {
      return {
        valid: false,
        error: `bad-version(0x${(header.version >>> 0).toString(16).padStart(8, "0")}): rejected nVersion=0x${(header.version >>> 0).toString(16).padStart(8, "0")} block`,
      };
    }
    if (height >= this.params.bip65Height && header.version < 4) {
      return {
        valid: false,
        error: `bad-version(0x${(header.version >>> 0).toString(16).padStart(8, "0")}): rejected nVersion=0x${(header.version >>> 0).toString(16).padStart(8, "0")} block`,
      };
    }

    // 2. Timestamp > median of last 11 blocks (BIP-113 / Median Time Past).
    // Core validation.cpp:4092-4093:
    //   if (block.GetBlockTime() <= pindexPrev->GetMedianTimePast())
    //     return state.Invalid(..., "time-too-old", ...);
    let mtp: number;
    try {
      mtp = this.getMedianTimePastChecked(parent, "time-too-old median-time-past");
    } catch (err) {
      if (err instanceof MissingAncestorHeaderError) {
        return { valid: false, error: err.message };
      }
      throw err;
    }
    if (header.timestamp <= mtp) {
      return {
        valid: false,
        error: `time-too-old: block's timestamp ${header.timestamp} <= MTP ${mtp}`,
      };
    }

    // 3. BIP-94 timewarp attack prevention (testnet4 and regtest with enforce_BIP94).
    // Core validation.cpp:4097-4105:
    //   if (consensusParams.enforce_BIP94) {
    //     if (nHeight % consensusParams.DifficultyAdjustmentInterval() == 0) {
    //       if (block.GetBlockTime() < pindexPrev->GetBlockTime() - MAX_TIMEWARP)
    //         return state.Invalid(..., "time-timewarp-attack", ...);
    //     }
    //   }
    // MAX_TIMEWARP = 600 (consensus/consensus.h:35).
    // nHeight = parent.height + 1.  pindexPrev->GetBlockTime() = parent.header.timestamp.
    if (this.params.enforce_BIP94) {
      const diffAdjInterval = this.params.difficultyAdjustmentInterval;
      if (height % diffAdjInterval === 0) {
        const MAX_TIMEWARP = 600;
        if (header.timestamp < parent.header.timestamp - MAX_TIMEWARP) {
          return {
            valid: false,
            error: `time-timewarp-attack: block's timestamp is too early on diff adjustment block`,
          };
        }
      }
    }

    // 4. Timestamp < current time + 2 hours (MAX_FUTURE_BLOCK_TIME = 7200).
    // Core validation.cpp:4108-4110:
    //   if (block.Time() > NodeClock::now() + std::chrono::seconds{MAX_FUTURE_BLOCK_TIME})
    //     return state.Invalid(..., "time-too-new", ...);
    const MAX_FUTURE_BLOCK_TIME = 2 * 60 * 60;
    // Core uses NodeClock::now() (wall clock).  `opts.now` (seconds) lets a
    // deterministic differential harness pin it; absent it, Date.now() is used
    // exactly as before (production behavior unchanged).
    const nowSeconds = opts?.now ?? Math.floor(Date.now() / 1000);
    const maxFutureTime = nowSeconds + MAX_FUTURE_BLOCK_TIME;
    if (header.timestamp > maxFutureTime) {
      return { valid: false, error: "time-too-new: block timestamp too far in the future" };
    }

    // 5. Proof-of-work: CheckProofOfWork (pow.cpp:161 CheckProofOfWorkImpl).
    // Core derives the target from nBits and rejects with the SINGLE high-hash
    // token if EITHER the target is malformed / out of range (DeriveTarget:
    // fNegative || bnTarget==0 || fOverflow || bnTarget > powLimit, pow.cpp:155)
    // OR the hash exceeds the target (pow.cpp:167).  CheckBlockHeader
    // (validation.cpp:3831) maps this one CheckProofOfWork failure to
    // "high-hash".  We therefore fold the powLimit-range check INTO the
    // high-hash gate and run it BEFORE the hash comparison, matching Core's
    // ordering and token (previously the range check was a separate step 6 that
    // reported "bad-diffbits", diverging from Core — a header encoding a target
    // above powLimit was rejected either way, so this is a token/ordering
    // Core-parity fix, NOT a change to the accept/reject decision).
    // Gated by opts.skipPow (Core fCheckPOW=false); default false => always run.
    const target = compactToBigInt(header.bits);
    if (!opts?.skipPow) {
      // DeriveTarget range check: target must be in (0, powLimit].
      // compactToBigInt returns 0 for a malformed/negative compact; treat
      // target==0 or target>powLimit as the high-hash range failure.
      if (target === 0n || target > this.params.powLimit) {
        return { valid: false, error: "high-hash: proof of work failed (target out of range)" };
      }

      const blockHash = getBlockHash(header);
      // Convert hash to big-endian number for comparison
      const hashReversed = Buffer.from(blockHash).reverse();
      const hashValue = BigInt("0x" + hashReversed.toString("hex"));

      if (hashValue > target) {
        return { valid: false, error: "high-hash: proof of work failed" };
      }
    }

    // 7. Difficulty (nBits) must exactly match GetNextWorkRequired.
    // Core validation.cpp:4088-4089:
    //   if (block.nBits != GetNextWorkRequired(pindexPrev, &block, consensusParams))
    //     return state.Invalid(..., "bad-diffbits", ...);
    // Pass the block's timestamp for testnet min-difficulty check.
    let expectedTarget: bigint;
    try {
      expectedTarget = this.getNextTarget(parent, header.timestamp);
    } catch (err) {
      if (err instanceof MissingRetargetAncestorError) {
        return {
          valid: false,
          error: `bad-diffbits: ${err.message}`,
        };
      }
      throw err;
    }
    const expectedBits = bigIntToCompact(expectedTarget);
    if (header.bits !== expectedBits) {
      return {
        valid: false,
        error: `bad-diffbits: expected bits ${expectedBits.toString(16)}, got ${header.bits.toString(16)}`,
      };
    }

    return { valid: true };
  }

  /**
   * Calculate the Median Time Past (MTP) for a header.
   * Sort timestamps of last 11 blocks, take the median.
   */
  getMedianTimePast(entry: HeaderChainEntry): number {
    const timestamps: number[] = [];
    let current: HeaderChainEntry | undefined = entry;

    // Collect up to 11 timestamps
    for (let i = 0; i < 11 && current; i++) {
      timestamps.push(current.header.timestamp);
      const parentHashHex = current.header.prevBlock.toString("hex");
      current = this.headerChain.get(parentHashHex);
    }

    if (timestamps.length === 0) {
      return 0;
    }

    // Sort timestamps
    timestamps.sort((a, b) => a - b);

    // Return median (middle element)
    return timestamps[Math.floor(timestamps.length / 2)];
  }

  /**
   * Median Time Past with Core's exact window, or a refusal.
   *
   * Core `CBlockIndex::GetMedianTimePast` (chain.h) walks `pprev` up to 11
   * times and stops early ONLY at genesis, because every index entry's
   * ancestors are present. {@link getMedianTimePast} instead returns the
   * median of however many ancestors happen to be indexed, which on a
   * snapshot-booted island is a different (later) number. Consensus callers
   * use this variant: it throws {@link MissingAncestorHeaderError} when the
   * walk stops short of 11 entries anywhere but genesis.
   */
  getMedianTimePastChecked(
    entry: HeaderChainEntry,
    what: string = "median-time-past",
  ): number {
    const timestamps: number[] = [];
    let current: HeaderChainEntry | undefined = entry;
    let last: HeaderChainEntry = entry;
    for (let i = 0; i < 11 && current; i++) {
      timestamps.push(current.header.timestamp);
      last = current;
      current = this.headerChain.get(current.header.prevBlock.toString("hex"));
    }
    if (timestamps.length < 11 && last.height !== 0) {
      throw new MissingAncestorHeaderError(what, entry.height, last.height - 1);
    }
    timestamps.sort((a, b) => a - b);
    return timestamps[Math.floor(timestamps.length / 2)];
  }

  /**
   * MTP of the best-chain header at `height`, or a refusal when that header
   * or any of its 10 predecessors is not indexed.
   */
  getMedianTimePastAtHeight(
    height: number,
    what: string = "median-time-past",
  ): number {
    const entry = this.headersByHeight.get(height);
    if (!entry) {
      throw new MissingAncestorHeaderError(what, height, height);
    }
    return this.getMedianTimePastChecked(entry, what);
  }

  /**
   * BIP-68 coin time: Core `CalculateSequenceLocks` (consensus/tx_verify.cpp)
   *   nCoinTime = block.GetAncestor(std::max(nCoinHeight - 1, 0))->GetMedianTimePast();
   * Throws {@link MissingAncestorHeaderError} rather than returning 0 (which
   * made every time lock trivially satisfied — fail-OPEN) or a truncated
   * median (fail-closed on a VALID block — the 942168 rejection).
   */
  getCoinMedianTimePast(coinHeight: number): number {
    return this.getMedianTimePastAtHeight(
      Math.max(coinHeight - 1, 0),
      "BIP-68 coin median-time-past",
    );
  }

  /**
   * Checked MTP of the header with this hash — Core
   * `CBlockIndex::GetMedianTimePast` on a block named by HASH, so the answer
   * follows that block's own ancestry rather than whichever chain
   * `headersByHeight` currently describes (the best HEADER chain, which can
   * differ from the active chain). Throws {@link MissingAncestorHeaderError}
   * when the header or its 11-block window is not indexed.
   */
  getMedianTimePastOfHash(
    hash: Buffer,
    what: string = "median-time-past",
  ): number {
    const entry = this.headerChain.get(hash.toString("hex"));
    if (!entry) {
      throw new MissingAncestorHeaderError(what, -1, -1);
    }
    return this.getMedianTimePastChecked(entry, what);
  }

  /**
   * BIP-68 coin time on the chain ending at `tipHash`:
   * Core `CalculateSequenceLocks` with `block.pprev == tip`, i.e.
   *   tip->GetAncestor(max(coinHeight - 1, 0))->GetMedianTimePast().
   * When `tipHash` is on the best header chain the height index answers in
   * O(1); otherwise (headers ahead on a fork) walk the tip's own ancestry.
   */
  getCoinMedianTimePastOnChain(tipHash: Buffer, coinHeight: number): number {
    const what = "BIP-68 coin median-time-past";
    const tip = this.headerChain.get(tipHash.toString("hex"));
    if (!tip) {
      throw new MissingAncestorHeaderError(what, coinHeight, -1);
    }
    const target = Math.max(coinHeight - 1, 0);
    if (target > tip.height) {
      throw new MissingAncestorHeaderError(what, coinHeight, target);
    }
    const onBest = this.headersByHeight.get(tip.height);
    if (onBest && onBest.hash.equals(tip.hash)) {
      return this.getMedianTimePastAtHeight(target, what);
    }
    let cur: HeaderChainEntry | undefined = tip;
    while (cur && cur.height > target) {
      cur = this.headerChain.get(cur.header.prevBlock.toString("hex"));
    }
    if (!cur || cur.height !== target) {
      throw new MissingAncestorHeaderError(what, coinHeight, target);
    }
    return this.getMedianTimePastChecked(cur, what);
  }

  /**
   * Calculate the expected difficulty target for a given height.
  /**
   * Calculate the expected difficulty target for a given height.
   *
   * Delegates to the pow module which handles all network-specific rules:
   * - Mainnet: standard 2016-block retargeting
   * - Testnet3: 20-minute min-difficulty rule with walk-back
   * - Testnet4/BIP94: improved retargeting using first block of period
   * - Regtest: always minimum difficulty
   *
   * @param parent - The parent block entry
   * @param blockTimestamp - Timestamp of the new block (for testnet min-diff check)
   */
  getNextTarget(parent: HeaderChainEntry, blockTimestamp?: number): bigint {
    // Resolve blocks by height via a hash-linked ancestor walk from parent.
    //
    // Pre-fix this closure used this.headersByHeight.get(height) — the
    // best-chain height index written only for the ACTIVE tip — so fork
    // headers resolved ancestors from the wrong (best) chain.  Bitcoin Core
    // always uses pindexLast->GetAncestor(nHeightFirst) (pow.cpp:44,72),
    // which follows the validated block's own pprev links regardless of
    // which chain is currently active.  We mirror that by walking
    // parent.header.prevBlock backwards through this.headerChain (which
    // holds ALL known headers, not just the best chain).
    //
    // This fixes both call-sites inside getNextWorkRequired / calculateNextWorkRequired:
    //   1. The retarget first-block timestamp lookup (pow.cpp:44):
    //        const firstBlock = getBlockByHeight(firstHeight)  →  firstBlockTime
    //   2. The BIP94 base-bits lookup (pow.cpp:72):
    //        const firstBlock = getBlockByHeight(firstHeight)  →  firstBlock.nBits
    //   3. The testnet min-diff walk-back (pow.cpp:32-34):
    //        prevBlock = getBlockByHeight(walkHeight - 1)  →  pprev.nBits
    //
    // Reference: bitcoin-core/src/pow.cpp:32-47, 67-76.
    const getBlockByHeight: BlockLookup = (height: number): BlockInfo | undefined => {
      if (height > parent.height) {
        // Can't look forward from parent's ancestry.
        return undefined;
      }
      // Walk backwards from parent via prevBlock hash links.
      // Maximum depth is one difficulty period (≤ 2015 hops), same as Core.
      let current: HeaderChainEntry | undefined = parent;
      while (current !== undefined) {
        if (current.height === height) {
          return {
            height: current.height,
            header: {
              timestamp: current.header.timestamp,
              bits: current.header.bits,
            },
          };
        }
        if (current.height < height) {
          // Shouldn't happen when height ≤ parent.height, but be safe.
          return undefined;
        }
        const parentHashHex = current.header.prevBlock.toString("hex");
        current = this.headerChain.get(parentHashHex);
      }
      return undefined;
    };

    // Create parent block info
    const parentInfo: BlockInfo = {
      height: parent.height,
      header: {
        timestamp: parent.header.timestamp,
        bits: parent.header.bits,
      },
    };

    // Use current time if no block timestamp provided (for non-testnet validation)
    const timestamp = blockTimestamp ?? Math.floor(Date.now() / 1000);

    return getNextWorkRequired(parentInfo, timestamp, this.params, getBlockByHeight);
  }

  /**
   * Calculate chain work added by a header with given target bits.
   * Work = 2^256 / (target + 1)
   */
  getHeaderWork(bits: number): bigint {
    const target = compactToBigInt(bits);
    if (target <= 0n) {
      return 0n;
    }
    // Work = 2^256 / (target + 1)
    const TWO_256 = 2n ** 256n;
    return TWO_256 / (target + 1n);
  }

  /**
   * Get the best (most-work) header chain tip.
   */
  getBestHeader(): HeaderChainEntry | null {
    return this.bestHeader;
  }

  /**
   * Insert a header into the index without requiring its parent, and
   * update `bestHeader` if it out-works the current pointer.
   *
   * Bitcoin Core: `AddToBlockIndex` (blockstorage.cpp:224-256) sets
   * `m_best_header` on every TREE-valid insert. Snapshot activation
   * must leave that pointer on the loaded base before any peer headers
   * arrive — otherwise `getblockchaininfo.headers` stays 0 and
   * `requestBlocks` treats height 0 as the download ceiling.
   */
  async seedHeader(opts: {
    hash: Buffer;
    header: BlockHeader;
    height: number;
    chainWork: bigint;
  }): Promise<HeaderChainEntry> {
    if (!this.headerChain.has(this.params.genesisBlockHash.toString("hex"))) {
      this.initGenesis();
    }
    const chainWork = this.heavierThanGenesis(opts.chainWork);
    const hashHex = opts.hash.toString("hex");
    const existing = this.headerChain.get(hashHex);
    const entry: HeaderChainEntry = existing ?? {
      hash: opts.hash,
      header: opts.header,
      height: opts.height,
      chainWork,
      status: "valid-header",
    };
    if (existing) {
      entry.header = opts.header;
      entry.height = opts.height;
      entry.chainWork = chainWork;
      if (entry.status === "invalid") {
        entry.status = "valid-header";
      }
    } else {
      this.headerChain.set(hashHex, entry);
    }
    this.noteCandidateWork(entry);
    // Equal-work (or a pointer already on this hash): still pin the
    // by-height index so locators and requestBlocks can see the base.
    if (!this.headersByHeight.get(opts.height)?.hash.equals(opts.hash)) {
      this.headersByHeight.set(opts.height, entry);
    }
    await this.saveHeaderEntry(entry);
    if (this.bestHeader) {
      await this.saveHeaderTip(this.bestHeader);
    }
    await this.db.putChainWork(opts.hash, chainWork);
    return entry;
  }

  /**
   * Insert an ascending band of 80-byte headers ending at `baseHeight`.
   *
   * Used for campaign `base_tail_headers`: the last header is the snapshot
   * base, and earlier entries are its real ancestors so GetNextWorkRequired
   * can resolve the next period-start (Core pow.cpp:45 `assert(pindexFirst)`).
   */
  async seedTailHeaders(
    rawHeaders: Buffer[],
    baseHeight: number,
    baseChainWork: bigint,
  ): Promise<void> {
    if (rawHeaders.length === 0) return;
    const n = rawHeaders.length;
    if (n - 1 > baseHeight) {
      throw new Error(
        `seedTailHeaders: ${n} headers at base height ${baseHeight} would start below genesis`,
      );
    }
    const startHeight = baseHeight - (n - 1);
    const decoded = rawHeaders.map((buf) => {
      const header = this.headerFromBytes(buf);
      return { header, hash: getBlockHash(header) };
    });
    // Seed the base first so noteCandidateWork pins bestHeader there.
    // Ancestors only need bits/time for GetNextWorkRequired; their
    // chainwork is a lower bound so they cannot displace the base
    // (seedHeader's heavierThanGenesis would otherwise collapse a tiny
    // synthetic chainWork onto genesis+1 for every entry and leave the
    // pointer on the oldest tail).
    for (let i = n - 1; i >= 0; i--) {
      await this.seedHeader({
        hash: decoded[i].hash,
        header: decoded[i].header,
        height: startHeight + i,
        chainWork: i === n - 1 ? baseChainWork : 1n + BigInt(i),
      });
    }
    console.log(
      `[assumeutxo] seeded ${n} base_tail_headers heights ${startHeight}..${baseHeight}`,
    );
  }

  /**
   * After snapshot load, make the chain-state tip the best-header pointer.
   *
   * Reads the persisted block-index / assumeutxo header (campaign
   * `base_header` overlays a dummy 80-zero record) and calls
   * {@link seedHeader}. When `base_tail_headers` is present, seeds the
   * whole pre-base band so the first retarget above the base can resolve
   * its period-start ancestor. Idempotent when the pointer is already the
   * tip *and* the oldest tail is already indexed.
   */
  async adoptChainTipAsBestHeader(hash: Buffer, height: number): Promise<void> {
    await this.adoptChainTipAsBestHeaderInner(hash, height);
    // Snapshot base adopted: if the header chain below it is an island,
    // arm the pre-base header backfill (Core holds the full header tree
    // before any snapshot is activated).
    this.refreshPreBaseGap();
    this.maybeRequestPreBaseHeaders();
  }

  private async adoptChainTipAsBestHeaderInner(hash: Buffer, height: number): Promise<void> {
    const au = this.params.assumeutxo?.get(hash.toString("hex"));
    const storedWork = await this.db.getChainWork(hash);
    const chainState = await this.db.getChainState();
    const work =
      storedWork ??
      au?.chainWork ??
      chainState?.totalWork ??
      this.params.nMinimumChainWork;

    const tails = au?.baseTailHeaders;
    if (tails && tails.length > 0) {
      const startHeight = height - (tails.length - 1);
      const haveStart = this.headersByHeight.get(startHeight);
      const haveTip =
        this.bestHeader &&
        this.bestHeader.hash.equals(hash) &&
        this.bestHeader.height === height &&
        this.headersByHeight.get(height)?.hash.equals(hash);
      if (haveTip && haveStart) {
        await this.saveHeaderTip(this.bestHeader!);
        return;
      }
      await this.seedTailHeaders(tails, height, work);
      return;
    }

    const have = this.getHeader(hash);
    if (
      have &&
      this.bestHeader &&
      this.bestHeader.hash.equals(hash) &&
      this.bestHeader.height === height &&
      this.headersByHeight.get(height)?.hash.equals(hash)
    ) {
      await this.saveHeaderTip(this.bestHeader);
      return;
    }
    const rec = await this.db.getBlockIndex(hash);
    let headerBuf = rec?.header && rec.header.length >= 80 ? rec.header : Buffer.alloc(80);
    if (au?.baseHeader && au.baseHeader.length >= 80) {
      headerBuf = au.baseHeader;
    }
    await this.seedHeader({
      hash,
      header: this.headerFromBytes(headerBuf),
      height,
      chainWork: work,
    });
  }

  /**
   * Get a header entry by its hash.
   */
  getHeader(hash: Buffer): HeaderChainEntry | undefined {
    return this.headerChain.get(hash.toString("hex"));
  }

  /**
   * Every entry of the header index (Core m_block_index), whatever its
   * status. Read-only: callers must not mutate the entries.
   */
  allHeaders(): IterableIterator<HeaderChainEntry> {
    return this.headerChain.values();
  }

  /**
   * Get a header entry by height (on the best chain).
   */
  getHeaderByHeight(height: number): HeaderChainEntry | undefined {
    return this.headersByHeight.get(height);
  }

  // ── Snapshot pre-base header backfill ────────────────────────────────────
  //
  // Bitcoin Core only ever activates a UTXO snapshot on top of a header tree
  // that reaches genesis: headers-first sync runs before `loadtxoutset`, which
  // refuses a base whose header is not already indexed. Every consensus walk
  // (GetMedianTimePast, GetAncestor for BIP-68 coin heights, the retarget
  // period start) therefore finds its data. A hotbuns snapshot boot instead
  // seeds the base plus a fixed `base_tail_headers` band and nothing below
  // it — an island. Any lookup that runs off the island's bottom used to be
  // answered from partial data. The backfill below fetches the missing
  // headers [1 .. rootHeight] from peers, linking them to the island by
  // HASH, and {@link hasPreBaseHeaderGap} lets block connection wait for it
  // the way Core's validation never starts without the header chain.

  /** True while the active header chain does not reach genesis. */
  hasPreBaseHeaderGap(): boolean {
    return this.preBaseGap !== null;
  }

  /** Gap + backfill frontier, for logging / tests (null when complete). */
  getPreBaseBackfillStatus(): {
    rootHeight: number;
    frontierHeight: number;
  } | null {
    if (!this.preBaseGap) return null;
    return {
      rootHeight: this.preBaseGap.rootHeight,
      frontierHeight: this.preBaseFrontier?.height ?? 0,
    };
  }

  /** Invoked once when the backfill links genesis to the island root. */
  onPreBaseBackfillComplete(cb: () => void): void {
    this.preBaseCompleteCallbacks.push(cb);
  }

  /**
   * Detect an island below the best header: walk `prevBlock` from the best
   * header; if the walk stops anywhere but genesis, that entry is the
   * island root. Also recovers the backfill frontier a previous run
   * persisted (loadFromDB re-links those records to genesis).
   *
   * O(chain) — called at boot (loadFromDB, snapshot adoption), not per
   * block.
   */
  refreshPreBaseGap(): PreBaseHeaderGap | null {
    this.preBaseGap = null;
    this.preBaseFrontier = null;
    this.preBaseInFlight = null;
    const genesis = this.headerChain.get(
      this.params.genesisBlockHash.toString("hex"),
    );
    let cur = this.bestHeader;
    if (!cur || !genesis || cur.height === 0) return null;
    for (;;) {
      if (cur.height === 0) return null; // reaches genesis: no gap
      const parent = this.headerChain.get(cur.header.prevBlock.toString("hex"));
      if (!parent) break;
      cur = parent;
    }
    const root = cur;
    this.preBaseGap = {
      rootHash: root.hash,
      rootHeight: root.height,
      linkHash: Buffer.from(root.header.prevBlock),
    };

    // Frontier: the highest genesis-linked header below the root. A backfill
    // interrupted by a restart persisted its batches; loadFromDB linked them
    // back to genesis, so resume from the top of that run.
    let best: HeaderChainEntry = genesis;
    for (const e of this.headerChain.values()) {
      if (e.status === "invalid") continue;
      if (e.height > best.height && e.height < root.height) best = e;
    }
    // Confirm it really descends from genesis (a stray low header that does
    // not would make every backfill reply unroutable).
    let walk: HeaderChainEntry | undefined = best;
    while (walk && walk.height > 0) {
      walk = this.headerChain.get(walk.header.prevBlock.toString("hex"));
    }
    this.preBaseFrontier = walk === genesis ? best : genesis;

    console.log(
      `[assumeutxo] header chain does not reach genesis: island root at ` +
        `height ${root.height} (${Buffer.from(root.hash).reverse().toString("hex").slice(0, 16)}...); ` +
        `pre-base header backfill will fetch heights ` +
        `${this.preBaseFrontier.height + 1}..${root.height} before blocks above the base are connected`,
    );
    return this.preBaseGap;
  }

  /**
   * Send the next pre-base backfill getheaders, if one is due.
   *
   * Locator is the frontier (then genesis); hashStop is the island root, so
   * a Core-like peer stops exactly at the header we link on. One request in
   * flight at a time; an unanswered one is re-sent to another peer after
   * PRE_BASE_BACKFILL_TIMEOUT_MS.
   */
  maybeRequestPreBaseHeaders(preferred?: Peer): void {
    const gap = this.preBaseGap;
    const frontier = this.preBaseFrontier;
    if (!gap || !frontier) return;
    const now = Date.now();
    if (this.preBaseInFlight) {
      if (now - this.preBaseInFlight.sentAt < PRE_BASE_BACKFILL_TIMEOUT_MS) return;
      console.warn(
        `[assumeutxo] pre-base header backfill request to ${this.preBaseInFlight.peerKey} ` +
          `unanswered for ${PRE_BASE_BACKFILL_TIMEOUT_MS / 1000}s — trying another peer`,
      );
      this.preBaseFailedPeers.add(this.preBaseInFlight.peerKey);
      this.preBaseInFlight = null;
    }
    const candidates: Peer[] = [];
    if (preferred) candidates.push(preferred);
    const pm = this.peerManager as unknown as { getConnectedPeers?: () => Peer[] } | null;
    if (pm?.getConnectedPeers) candidates.push(...pm.getConnectedPeers());
    if (candidates.length === 0) return;
    const key = (p: Peer) => `${p.host}:${p.port}`;
    let peer = candidates.find((p) => !this.preBaseFailedPeers.has(key(p)));
    if (!peer) {
      // Every connected peer failed once: start over rather than stall.
      this.preBaseFailedPeers.clear();
      peer = candidates[0];
    }
    const locator = [frontier.hash];
    if (!frontier.hash.equals(this.params.genesisBlockHash)) {
      locator.push(this.params.genesisBlockHash);
    }
    const msg: NetworkMessage = {
      type: "getheaders",
      payload: {
        version: this.params.protocolVersion,
        locatorHashes: locator,
        hashStop: gap.rootHash,
      },
    };
    if (peer.send(msg)) {
      this.preBaseInFlight = { peerKey: key(peer), sentAt: now };
    }
  }

  /**
   * Store one backfill `headers` reply. Every header must extend the
   * frontier and pass the full contextual header check (PoW, exact nBits,
   * time-too-old over a COMPLETE 11-block window, checkpoints).
   *
   * Anti-DoS: these headers bypass the low-work PRESYNC gate because their
   * acceptance is anchored by hash, not by claimed work — they are kept only
   * as a chain that must arrive at the island root's own hash at
   * `rootHeight`, a header whose PoW we already trust (assumeutxo base or
   * its committed tail). Memory is bounded by `rootHeight` headers, the same
   * index a Core node holds. A chain that reaches `rootHeight` with another
   * hash is discarded from the frontier and its peer skipped.
   */
  private async processPreBaseHeaders(
    peer: Peer,
    headers: BlockHeader[],
    start?: HeaderChainEntry,
  ): Promise<void> {
    const gap = this.preBaseGap;
    let parent: HeaderChainEntry | null = start ?? this.preBaseFrontier;
    if (!gap || !parent) return;
    const peerKey = `${peer.host}:${peer.port}`;
    this.preBaseInFlight = null;
    const ops: BatchOperation[] = [];
    const flush = async () => {
      if (ops.length > 0 && !this.db.isClosing()) {
        await this.db.batch(ops.splice(0));
      }
    };
    const reject = (why: string) => {
      console.warn(`[assumeutxo] pre-base header backfill from ${peerKey} rejected: ${why}`);
      this.preBaseFailedPeers.add(peerKey);
    };

    for (const header of headers) {
      if (!header.prevBlock.equals(parent.hash)) {
        await flush();
        this.preBaseFrontier = parent;
        reject(`non-contiguous header after height ${parent.height}`);
        return;
      }
      const height: number = parent.height + 1;
      if (height > gap.rootHeight) break;
      const hash = getBlockHash(header);
      const v = this.validateHeader(header, parent);
      if (!v.valid) {
        await flush();
        this.preBaseFrontier = parent;
        reject(`invalid header at height ${height}: ${v.error}`);
        return;
      }
      const cp = verifyCheckpoint(hash, height, this.params);
      if (!cp.valid) {
        await flush();
        this.preBaseFrontier = parent;
        reject(`checkpoint mismatch at height ${height}: ${cp.error}`);
        return;
      }

      if (height === gap.rootHeight) {
        await flush();
        if (!hash.equals(gap.rootHash)) {
          // A valid-PoW chain that is not ours. Drop the frontier back to
          // genesis so the next peer is asked from scratch.
          this.preBaseFrontier = this.headerChain.get(
            this.params.genesisBlockHash.toString("hex"),
          )!;
          reject(
            `header at island-root height ${height} is ` +
              `${Buffer.from(hash).reverse().toString("hex").slice(0, 16)}..., ` +
              `not the snapshot chain's ${Buffer.from(gap.rootHash).reverse().toString("hex").slice(0, 16)}...`,
          );
          return;
        }
        await this.linkPreBaseBackfill(header, parent);
        return;
      }

      const hashHex = hash.toString("hex");
      let entry: HeaderChainEntry | undefined = this.headerChain.get(hashHex);
      if (!entry) {
        entry = {
          hash,
          header,
          height,
          chainWork: parent.chainWork + this.getHeaderWork(header.bits),
          status: "valid-header",
        };
        this.headerChain.set(hashHex, entry);
        ops.push(
          this.db.buildBlockIndexPutOp(hash, {
            height,
            header: serializeBlockHeader(header),
            nTx: 0,
            status: 1,
            dataPos: 0,
          }),
        );
      }
      parent = entry;
    }
    await flush();
    this.preBaseFrontier = parent;

    const now = Date.now();
    if (now - this.preBaseLastLogMs >= 10_000) {
      this.preBaseLastLogMs = now;
      console.log(
        `[assumeutxo] pre-base header backfill: ${parent.height}/${gap.rootHeight} headers`,
      );
    }
    this.maybeRequestPreBaseHeaders(peer);
  }

  /**
   * Where a solicited backfill reply attaches: the frontier, or one of its
   * ancestors. A reply that forks below the frontier is how an honest peer
   * answers after a previous peer moved the frontier onto a chain the peer
   * does not have (Core's getheaders answers from the last locator entry it
   * knows, here genesis). Re-attaching there lets the true chain replace the
   * frontier instead of being unroutable. Anything else (not on the
   * frontier's genesis-linked path) is not a backfill reply.
   */
  private findPreBaseParent(prevHash: Buffer): HeaderChainEntry | null {
    const frontier = this.preBaseFrontier;
    if (!frontier) return null;
    if (prevHash.equals(frontier.hash)) return frontier;
    const target = this.headerChain.get(prevHash.toString("hex"));
    if (!target || target.height >= frontier.height) return null;
    let walk: HeaderChainEntry | undefined = frontier;
    while (walk && walk.height > target.height) {
      walk = this.headerChain.get(walk.header.prevBlock.toString("hex"));
    }
    return walk && walk.hash.equals(target.hash) ? target : null;
  }

  /**
   * The backfill reached the island root by hash: make the header chain one
   * tree from genesis (Core's invariant) and release block connection.
   */
  private async linkPreBaseBackfill(
    rootHeader: BlockHeader,
    rootParent: HeaderChainEntry,
  ): Promise<void> {
    const gap = this.preBaseGap!;
    const root = this.headerChain.get(gap.rootHash.toString("hex"));
    if (!root) return;

    // A snapshot base stored without its real header (a zero-prevBlock
    // placeholder) gets the real one: its hash already matched.
    if (!root.header.prevBlock.equals(rootParent.hash)) {
      root.header = rootHeader;
      await this.saveHeaderEntry(root);
    }

    // By-height index for [0 .. rootHeight-1].
    let e: HeaderChainEntry | undefined = rootParent;
    while (e) {
      const at = this.headersByHeight.get(e.height);
      if (at && at.hash.equals(e.hash)) break;
      this.headersByHeight.set(e.height, e);
      e = this.headerChain.get(e.header.prevBlock.toString("hex"));
    }

    // Real cumulative work up the best chain (Core: nChainWork is always
    // parent + GetBlockProof). The band carried synthetic work and the
    // base the snapshot's claimed work; derive both from headers now.
    let parent = rootParent;
    let h = gap.rootHeight;
    let baseWorkNote = "";
    for (;;) {
      const cur = this.headersByHeight.get(h);
      if (!cur || !cur.header.prevBlock.equals(parent.hash)) break;
      const derived = parent.chainWork + this.getHeaderWork(cur.header.bits);
      const au = this.params.assumeutxo?.get(cur.hash.toString("hex"));
      if (au?.chainWork && au.chainWork > 0n && au.chainWork !== derived) {
        baseWorkNote =
          ` WARNING: snapshot base ${cur.height} claimed chainwork ${au.chainWork.toString(16)} ` +
          `but its headers sum to ${derived.toString(16)}; using the header-derived value`;
      }
      cur.chainWork = derived;
      parent = cur;
      h++;
    }
    if (this.bestHeader) {
      const tipWork = this.headerChain.get(this.bestHeader.hash.toString("hex"))?.chainWork;
      if (tipWork !== undefined) this.bestHeader.chainWork = tipWork;
    }

    console.log(
      `[assumeutxo] pre-base header backfill COMPLETE: genesis..${gap.rootHeight - 1} ` +
        `linked to the snapshot header chain at height ${gap.rootHeight} by hash; ` +
        `header chain now reaches genesis (${this.headerChain.size} headers)${baseWorkNote}`,
    );
    this.preBaseGap = null;
    this.preBaseFrontier = null;
    this.preBaseInFlight = null;
    this.preBaseFailedPeers.clear();
    for (const cb of this.preBaseCompleteCallbacks) {
      try {
        cb();
      } catch {
        // Ignore callback errors
      }
    }
  }

  /**
   * Check if we need more headers (peer's best height > our header height).
   */
  needsMoreHeaders(peerBestHeight: number): boolean {
    if (!this.bestHeader) {
      return peerBestHeight > 0;
    }
    return peerBestHeight > this.bestHeader.height;
  }

  /**
   * Request headers from a peer.
   *
   * For peers where we're already past the minimum chain work, we use direct
   * header sync. For new peers during initial sync, we use the PRESYNC/REDOWNLOAD
   * anti-DoS mechanism.
   */
  requestHeaders(peer: Peer, force?: boolean): void {
    const peerKey = `${peer.host}:${peer.port}`;
    // Piggy-back: a pre-base backfill request that timed out is re-sent here
    // (this runs on every inv/headers round, so no separate timer is needed).
    if (this.preBaseGap && this.preBaseInFlight) this.maybeRequestPreBaseHeaders();

    // Get peer's best height from version message
    const peerBestHeight = peer.versionPayload?.startHeight ?? 0;

    // Check if we need more headers from this peer.
    // When force=true (e.g. we received an inv for an unknown block, or the
    // header-drain poll is checking an under-reporting feeder), skip this
    // check because the peer's startHeight from the version handshake is stale.
    if (!force && !this.needsMoreHeaders(peerBestHeight)) {
      return;
    }

    // Core PeerManagerImpl::MaybeSendGetHeaders (net_processing.cpp:2823-2835):
    // only allow a new getheaders message to go out if we do not have a recent
    // one already in flight (within HEADERS_RESPONSE_TIME = 2 min). Every
    // getheaders path — including force=true callers (the 5s header-drain poll
    // in blocks.ts, inv-for-unknown-block, follow-up continuations) — goes
    // through this gate so we never put two getheaders in flight to one peer
    // and elicit a duplicate reply that breaks PRESYNC/REDOWNLOAD continuity.
    const now = Date.now();
    const lastSent = this.lastGetHeadersTimestamp.get(peerKey);
    if (lastSent !== undefined && now - lastSent <= HEADERS_RESPONSE_TIME_MS) {
      return;
    }
    if (!force && this.syncingPeers.has(peerKey)) {
      // Unanswered past HEADERS_RESPONSE_TIME_MS: release the stale latch so
      // non-force callers can also retry.
      this.syncingPeers.delete(peerKey);
    }

    this.syncingPeers.add(peerKey);

    // Check if we need anti-DoS protection for this peer
    const existingState = this.peerSyncStates.get(peerKey);
    let locator: Buffer[];

    if (this.needsAntiDoS() && !existingState) {
      // Create new anti-DoS state for this peer
      const chainStart = this.bestHeader;
      if (!chainStart) {
        // No headers yet, use genesis
        this.syncingPeers.delete(peerKey);
        return;
      }

      // Compute the chain start's Median Time Past so HeadersSyncState can
      // correctly bound maxCommitments to elapsed time since chain start
      // (not since Unix epoch 0). Reference: headerssync.cpp:41-43.
      const chainStartMTP = this.getMedianTimePast(chainStart);

      const syncState = new HeadersSyncState(
        this.params,
        this.syncParams,
        chainStart.hash,
        chainStart.height,
        chainStart.header.bits,
        chainStart.chainWork,
        undefined, // use params.nMinimumChainWork
        chainStartMTP
      );

      this.peerSyncStates.set(peerKey, {
        syncState,
        startTime: now,
      });

      locator = syncState.getNextHeadersRequestLocator(
        (height) => this.headersByHeight.get(height)?.hash ?? null
      );
    } else if (existingState && existingState.syncState.getState() !== HeadersSyncStateEnum.FINAL) {
      // Continue with existing anti-DoS state
      locator = existingState.syncState.getNextHeadersRequestLocator(
        (height) => this.headersByHeight.get(height)?.hash ?? null
      );
    } else {
      // No anti-DoS needed, use normal locator
      locator = this.getBlockLocator();
    }

    const msg: NetworkMessage = {
      type: "getheaders",
      payload: {
        version: this.params.protocolVersion,
        locatorHashes: locator,
        hashStop: Buffer.alloc(32, 0), // Request all headers after locator
      },
    };

    if (!peer.send(msg)) {
      // #74: the getheaders never reached the wire. Release the
      // syncingPeers latch and do not arm lastGetHeadersTimestamp — leaving it
      // set makes requestHeaders early-return for this peer until timeout.
      this.syncingPeers.delete(peerKey);
      this.lastGetHeadersTimestamp.delete(peerKey);
      console.warn(`headers: getheaders to ${peer.host} dropped — sync latch released`);
    } else {
      this.lastGetHeadersTimestamp.set(peerKey, now);
    }
  }

  /**
   * Check if we need anti-DoS protection (haven't reached minimum chain work).
   */
  private needsAntiDoS(): boolean {
    // Skip anti-DoS if minimum chain work is 0 (regtest)
    if (this.params.nMinimumChainWork === 0n) {
      return false;
    }

    // Need anti-DoS if we haven't reached minimum chain work yet
    if (!this.bestHeader) {
      return true;
    }

    return this.bestHeader.chainWork < this.params.nMinimumChainWork;
  }

  /** Wire the active-chain tip source for the anti-DoS work threshold. */
  setActiveTipProvider(fn: () => { hash: Buffer; chainWork: bigint } | null): void {
    this.activeTipProvider = fn;
  }

  /**
   * Minimum work a received headers chain must claim before we store any of
   * it. Bitcoin Core `PeerManagerImpl::GetAntiDoSWorkThreshold`
   * (net_processing.cpp:2633):
   *
   *   near_chaintip_work = tip->nChainWork - min(144 * GetBlockProof(*tip), tip->nChainWork);
   *   return max(near_chaintip_work, MinimumChainWork());
   *
   * The 144-block buffer lets honest forks from near our tip through; anything
   * that forks deeper must bring (claimed) work to match.
   */
  getAntiDoSWorkThreshold(): bigint {
    let nearTipWork = 0n;
    const tip = this.activeTipProvider?.() ?? this.bestHeader;
    if (tip) {
      const tipEntry = this.headerChain.get(tip.hash.toString("hex"));
      if (tipEntry) {
        const buffer = 144n * this.getHeaderWork(tipEntry.header.bits);
        nearTipWork = tip.chainWork - (buffer < tip.chainWork ? buffer : tip.chainWork);
      }
    }
    const minWork = this.params.nMinimumChainWork;
    return nearTipWork > minWork ? nearTipWork : minWork;
  }

  /**
   * Low-work headers gate for a peer with no PRESYNC/REDOWNLOAD in progress.
   * Bitcoin Core `ProcessHeadersMessage` → `TryLowWorkHeadersSync`
   * (net_processing.cpp:2765-2808, called at :3066):
   *
   *   total_work = chain_start->nChainWork + CalculateClaimedHeadersWork(headers)
   *   if (total_work < GetAntiDoSWorkThreshold()) {
   *     if (headers.size() == MAX_HEADERS_RESULTS) start a HeadersSyncState
   *     else "Ignoring low-work chain"
   *     headers = {};   // nothing from this message is stored
   *   }
   *
   * Skipped (Core `already_validated_work`) when the last header is already
   * on our best-header chain.
   *
   * Returns "proceed" (enough work — store as usual), "ignore" (drop the
   * message), "unconnecting" (headers[0]'s parent is unknown — Core
   * HandleUnconnectingHeaders, net_processing.cpp:3034, stores nothing), or
   * the newly created PRESYNC state to run the message through.
   *
   * The claimed work is only meaningful because the caller has already run
   * checkHeadersPoW: every header's PoW matches its own nBits and the batch is
   * one continuous chain from headers[0].
   */
  private checkLowWorkHeaders(
    peerKey: string,
    headers: BlockHeader[],
    fullMessage: boolean
  ): "proceed" | "ignore" | "unconnecting" | PeerSyncState {
    const chainStart = this.headerChain.get(headers[0].prevBlock.toString("hex"));
    if (!chainStart) return "unconnecting";

    // Core IsAncestorOfBestHeaderOrTip: already-known best-chain headers use
    // no new memory, so they skip the work check.
    if (this.isOnBestHeaderChain(getBlockHash(headers[headers.length - 1]))) return "proceed";

    let totalWork = chainStart.chainWork;
    for (const h of headers) totalWork += this.getHeaderWork(h.bits);
    const threshold = this.getAntiDoSWorkThreshold();
    if (totalWork >= threshold) return "proceed";

    if (!fullMessage) {
      console.warn(
        `Ignoring low-work chain (height=${chainStart.height + headers.length}) from ${peerKey}: ` +
          `claimed work ${totalWork} < anti-DoS threshold ${threshold}`
      );
      return "ignore";
    }

    const state: PeerSyncState = {
      syncState: new HeadersSyncState(
        this.params,
        this.syncParams,
        chainStart.hash,
        chainStart.height,
        chainStart.header.bits,
        chainStart.chainWork,
        threshold,
        this.getMedianTimePast(chainStart)
      ),
      startTime: Date.now(),
    };
    this.peerSyncStates.set(peerKey, state);
    return state;
  }

  /**
   * Bitcoin Core `PeerManagerImpl::CheckHeadersPoW` (net_processing.cpp:2617):
   * every header's hash must meet the target of its OWN nBits
   * (`HasValidProofOfWork` → `CheckProofOfWork`, validation.cpp:4021), and
   * each header must build on the one before it (`CheckHeadersAreContinuous`).
   * Returns the Misbehaving reason on failure, or null.
   *
   * Without this the low-work gate summed claimed work over a batch that need
   * not be a chain: one junk header with bits=0x03000001 (target 1) claims
   * ~2^255 work and unlocked every other header for storage (audit C2).
   */
  private checkHeadersPoW(headers: BlockHeader[]): string | null {
    for (const h of headers) {
      const target = compactToBigInt(h.bits);
      if (target === 0n || target > this.params.powLimit) {
        return "header with invalid proof of work";
      }
      const hashValue = BigInt("0x" + Buffer.from(getBlockHash(h)).reverse().toString("hex"));
      if (hashValue > target) return "header with invalid proof of work";
    }
    for (let i = 1; i < headers.length; i++) {
      if (!headers[i].prevBlock.equals(getBlockHash(headers[i - 1]))) {
        return "non-continuous headers sequence";
      }
    }
    return null;
  }

  /**
   * Handle incoming headers message.
   *
   * Processes headers through anti-DoS state machine if active for this peer,
   * otherwise processes them directly.
   */
  private async handleHeadersMessage(
    peer: Peer,
    headers: BlockHeader[]
  ): Promise<void> {
    const peerKey = `${peer.host}:${peer.port}`;

    // Snapshot pre-base backfill reply: it extends the backfill frontier,
    // not our best chain. Routed before the normal-sync latch so it does not
    // release a getheaders that is still in flight.
    //
    // Only the peer the backfill getheaders went to may move the frontier.
    // Core never stores a header chain it cannot connect to the snapshot
    // base (ActivateSnapshot needs the base already in m_block_index, and
    // headers only arrive through ProcessHeadersMessage's anti-DoS gate);
    // these headers skip the low-work gate, so the request is their
    // anchor. An unsolicited batch extending the frontier is dropped: near
    // genesis one difficulty-1 fork header would otherwise move the single
    // linear frontier off the snapshot chain, and every honest reply after
    // it would be unroutable.
    if (this.preBaseGap && this.preBaseFrontier && headers.length > 0) {
      const solicited =
        this.preBaseInFlight !== null && this.preBaseInFlight.peerKey === peerKey;
      if (solicited) {
        const parent = this.findPreBaseParent(headers[0].prevBlock);
        if (parent) {
          await this.processPreBaseHeaders(peer, headers, parent);
          return;
        }
      } else if (headers[0].prevBlock.equals(this.preBaseFrontier.hash)) {
        const now = Date.now();
        if (now - this.preBaseLastLogMs >= 10_000) {
          this.preBaseLastLogMs = now;
          console.warn(
            `[assumeutxo] ignoring unsolicited pre-base headers from ${peerKey} ` +
              `(backfill request is ${this.preBaseInFlight ? `with ${this.preBaseInFlight.peerKey}` : "not in flight"})`,
          );
        }
        return;
      }
    }

    if (headers.length === 0) {
      // Peer has no more headers - sync complete with this peer.
      // Core ProcessHeadersMessage (net_processing.cpp:2964-2978): an empty
      // headers message cannot be an announcement, so treat it as the response
      // to our last getheaders request and clear m_last_getheaders_timestamp.
      this.syncingPeers.delete(peerKey);
      this.lastGetHeadersTimestamp.delete(peerKey);
      this.cleanupPeerSyncState(peerKey);
      return;
    }

    // Core ProcessHeadersMessage (net_processing.cpp:2985) runs CheckHeadersPoW
    // before the headers reach the sync state or the low-work gate, and
    // Misbehaving() on failure; nothing in the message is stored. (The pre-base
    // backfill route above is bounded to heights below the snapshot root and
    // checks each header itself, keeping the valid prefix of a batch.)
    const powError = this.checkHeadersPoW(headers);
    if (powError) {
      console.warn(`Rejected headers from ${peerKey}: ${powError}`);
      peer.misbehaving(BanScores.INVALID_BLOCK_HEADER, powError);
      return;
    }

    let peerState = this.peerSyncStates.get(peerKey);
    const fullMessage = headers.length >= MAX_HEADERS_RESULTS;

    if (!peerState || peerState.syncState.getState() === HeadersSyncStateEnum.FINAL) {
      const gate = this.checkLowWorkHeaders(peerKey, headers, fullMessage);
      if (gate === "ignore") {
        // Core ProcessHeadersMessage (:3041, :3064): headers connected to our
        // block index, so clear m_last_getheaders_timestamp even though the
        // short low-work chain is ignored.
        this.syncingPeers.delete(peerKey);
        this.lastGetHeadersTimestamp.delete(peerKey);
        return;
      }
      if (gate === "unconnecting") {
        // Core HandleUnconnectingHeaders (:2657, :3030-3041): non-connecting
        // headers cannot be a response to our getheaders, so leave
        // lastGetHeadersTimestamp intact; requestHeaders sends one only when
        // none is already in flight.
        this.requestHeaders(peer);
        return;
      }
      if (gate !== "proceed") peerState = gate;
    }

    if (peerState && peerState.syncState.getState() !== HeadersSyncStateEnum.FINAL) {
      // Process through anti-DoS state machine
      const result = peerState.syncState.processNextHeaders(headers, fullMessage);

      if (!result.success) {
        // Anti-DoS check failed — could be a genuine attack (bad PoW,
        // wrong commitment) or an honest peer caught in a transient
        // reorg whose first header doesn't connect to our last.  Use
        // the per-peer unconnecting-headers counter (Core parity) so
        // honest peers are tolerated up to 10 misses before banning.
        // See CORE-PARITY-AUDIT/_header-sync-dos-cross-impl-audit-2026-05-06-part1.md
        // (Pattern B) — pre-fix this was an unconditional misbehaving call.
        console.warn(`Anti-DoS check failed for peer ${peerKey}`);
        this.cleanupPeerSyncState(peerKey);
        // Core IsContinuationOfLowWorkHeadersSync (:2688, :3027-3041): only a
        // valid continuation clears m_last_getheaders_timestamp immediately;
        // on failure Core clears it only if headers[0] connects to the index.
        if (this.headerChain.has(headers[0].prevBlock.toString("hex"))) {
          this.syncingPeers.delete(peerKey);
          this.lastGetHeadersTimestamp.delete(peerKey);
        }
        const exceeded = this.noteUnconnectingHeaders(peerKey);
        if (exceeded && peer) {
          console.warn(
            `Peer ${peerKey} exceeded MAX_NUM_UNCONNECTING_HEADERS_MSGS=${MAX_NUM_UNCONNECTING_HEADERS_MSGS}, banning`
          );
          peer.misbehaving(
            BanScores.HEADERS_DONT_CONNECT,
            "too many unconnecting / failed-anti-DoS headers"
          );
          this.resetUnconnectingHeaders(peerKey);
        }
        return;
      }

      // Process any headers that were released by the anti-DoS mechanism.
      // Keep lastGetHeadersTimestamp set across the async DB writes so a timer
      // tick (HEADER_DRAIN_POLL_MS) or inv mid-flush cannot send an extra
      // getheaders before this handler finishes and issues result.requestMore.
      if (result.powValidatedHeaders.length > 0) {
        await this.processHeaders(result.powValidatedHeaders, peer);
      }

      // Core IsContinuationOfLowWorkHeadersSync (net_processing.cpp:2688):
      // valid continuation — treat the existing getheaders request as
      // responded to before issuing the next one (if any).
      this.syncingPeers.delete(peerKey);
      this.lastGetHeadersTimestamp.delete(peerKey);

      // Successful anti-DoS pass — reset the unconnecting counter for
      // this peer (Core's nUnconnectingHeaders = 0 in the success path).
      this.resetUnconnectingHeaders(peerKey);

      if (result.requestMore) {
        // Anti-DoS state needs more headers. force: a low-work sync started
        // post-IBD (checkLowWorkHeaders) may be for a peer whose handshake
        // startHeight is below our header tip, which would otherwise gate the
        // follow-up getheaders off and leave the state machine hanging.
        this.requestHeaders(peer, true);
      } else {
        // Sync complete (either finished or aborted)
        this.cleanupPeerSyncState(peerKey);
      }
    } else {
      // No anti-DoS state - process directly. Keep lastGetHeadersTimestamp set
      // across the async DB writes, then clear it (Core ProcessHeadersMessage
      // net_processing.cpp:3041) before the full-batch follow-up request.
      await this.processHeaders(headers, peer);
      this.syncingPeers.delete(peerKey);
      this.lastGetHeadersTimestamp.delete(peerKey);

      // Successful direct processing also resets the per-peer counter
      // (mirrors Core's nUnconnectingHeaders = 0 path).
      this.resetUnconnectingHeaders(peerKey);

      // If we received max headers, request more
      if (fullMessage) {
        this.requestHeaders(peer);
      }
    }

    // Update peer manager's best height if needed
    if (this.peerManager && this.bestHeader) {
      this.peerManager.updateBestHeight(this.bestHeader.height);
    }
  }

  /**
   * Clean up anti-DoS state for a peer.
   */
  private cleanupPeerSyncState(peerKey: string): void {
    this.peerSyncStates.delete(peerKey);
  }

  /**
   * Get the anti-DoS sync state for a peer (for testing/monitoring).
   */
  getPeerSyncState(peer: Peer): PeerSyncState | undefined {
    const peerKey = `${peer.host}:${peer.port}`;
    return this.peerSyncStates.get(peerKey);
  }

  /**
   * Current PRESYNC/REDOWNLOAD height for this peer, or -1 if no low-work
   * header sync is in progress. Core rpc/net.cpp:270
   * `presynced_headers` ← `statestats.presync_height`, which is
   * `m_headers_sync->GetPresyncHeight()` while that object exists and
   * defaults to -1.
   */
  getPresyncHeightForPeer(peer: Peer): number {
    const peerState = this.getPeerSyncState(peer);
    if (!peerState) return -1;
    if (peerState.syncState.getState() === HeadersSyncStateEnum.FINAL) {
      return -1;
    }
    return peerState.syncState.getPresyncHeight();
  }

  /**
   * Load header chain from database on startup.
   *
   * Performance: this used to walk the DB chain by prev-hash links via N
   * serial async `getBlockIndex` calls (one round-trip per header on the
   * back-walk *and* the forward-walk — ~2N round-trips total). At ~944k
   * mainnet headers that pinned a single core at 100% CPU, ~1.5 KB/s
   * LevelDB read rate, and made hotbuns effectively un-bootable post-IBD.
   *
   * The fast path uses a single LevelDB iterator pass over the
   * `BLOCK_INDEX` keyspace to materialize every stored header record into
   * an in-memory map (no async per-record), then walks the chain from
   * genesis forward in pure-JS using the prevBlock pointers in each
   * deserialized header. This is the same pattern used by
   * `chain/snapshot.ts` for the UTXO set scan.
   */
  async loadFromDB(): Promise<void> {
    // Initialize genesis first
    this.initGenesis();

    // Load header tip from database. Snapshot-first boot writes the
    // assumeUTXO base into BLOCK_INDEX + CHAIN_STATE without HEADER_TIP
    // (historical persist) — still scan so AddToBlockIndex can land
    // m_best_header on that base.
    const headerTip = await this.loadHeaderTip();
    const chainState = await this.db.getChainState();
    if (!headerTip && (!chainState || chainState.bestHeight <= 0)) {
      return;
    }

    // ------------------------------------------------------------------
    // Single-pass iterator: stream every BLOCK_INDEX record into RAM.
    // Key   = [0x62] || hash(32)              -> 33 bytes
    // Value = serialized BlockIndexRecord     -> 96 bytes
    // ------------------------------------------------------------------
    const blockIndexPrefix = Buffer.from([DBPrefix.BLOCK_INDEX]);
    const blockIndexEnd = Buffer.from([DBPrefix.BLOCK_INDEX + 1]);
    const iterator = (this.db as any).db.iterator({
      gte: blockIndexPrefix,
      lt: blockIndexEnd,
    });

    /** hashHex -> { record, hash } */
    const records = new Map<
      string,
      { record: BlockIndexRecord; hash: Buffer }
    >();

    try {
      for await (const [key, value] of iterator) {
        // Defensive: only consume well-formed [prefix(1) || hash(32)] keys.
        if (key.length !== 33) continue;

        // The iterator's key/value buffers may be reused on the next
        // iteration in classic-level — copy what we keep.
        const hash = Buffer.from(key.subarray(1, 33));
        const hashHex = hash.toString("hex");

        // Skip genesis: we already inserted a fully-formed entry via
        // initGenesis() and it has no parent.
        if (hashHex === this.params.genesisBlockHash.toString("hex")) {
          continue;
        }

        // Deserialize the 96-byte fixed-layout BlockIndexRecord inline so
        // we copy the header bytes once (the iterator buffer is volatile).
        if (value.length < 96) continue;
        const record: BlockIndexRecord = {
          height: value.readUInt32LE(0),
          header: Buffer.from(value.subarray(4, 84)),
          nTx: value.readUInt32LE(84),
          status: value.readUInt32LE(88),
          dataPos: value.readUInt32LE(92),
        };

        records.set(hashHex, { record, hash });
      }
    } finally {
      await iterator.close();
    }

    if (records.size === 0) {
      // Header tip was set but no records exist — degenerate state, nothing
      // to load beyond genesis.
      return;
    }

    // ------------------------------------------------------------------
    // Build the chain in height order. Each record carries its height,
    // so we can sort once and walk forward, computing chainWork from the
    // parent already in `headerChain` (genesis is pre-seeded).
    // ------------------------------------------------------------------
    const sorted = Array.from(records.values()).sort(
      (a, b) => a.record.height - b.record.height,
    );

    // Roots of anchored islands (hashHex -> chainWork), computed lazily on
    // the first parentless record so a normal genesis-linked index never
    // pays for the walk. See computeIslandRoots.
    let islandRoots: Map<string, bigint> | null = null;
    let missingParentCount = 0;

    for (const { record, hash } of sorted) {
      const headerBuf = record.header;
      const header: BlockHeader = {
        version: headerBuf.readInt32LE(0),
        prevBlock: Buffer.from(headerBuf.subarray(4, 36)),
        merkleRoot: Buffer.from(headerBuf.subarray(36, 68)),
        timestamp: headerBuf.readUInt32LE(68),
        bits: headerBuf.readUInt32LE(72),
        nonce: headerBuf.readUInt32LE(76),
      };

      const parentHashHex = header.prevBlock.toString("hex");
      const parent = this.headerChain.get(parentHashHex);
      if (!parent) {
        // Snapshot-base / disconnected index entry: Core LoadBlockIndex
        // still considers every TREE-valid pindex for m_best_header
        // (validation.cpp:4919). A dummy prevBlock (zeros) must not
        // leave the pointer at genesis.
        const hashHex = hash.toString("hex");
        islandRoots ??= await this.computeIslandRoots(
          records,
          chainState?.bestBlockHash ?? null,
          chainState?.totalWork ?? null,
        );
        const rootWork = islandRoots.get(hashHex);
        const au = this.params.assumeutxo?.get(hashHex);
        const isChainTip =
          chainState !== null && chainState.bestBlockHash.equals(hash);
        const isHeaderTip = headerTip !== null && headerTip.equals(hash);
        if (rootWork === undefined && !isChainTip && !isHeaderTip && !au) {
          // One line per boot, not per record: a dropped band of N headers
          // used to print N lines.
          if (missingParentCount++ < 3) {
            console.warn(
              `Missing parent for header at height ${record.height} ` +
                `(${hash.toString("hex").slice(0, 16)}...)`,
            );
          }
          continue;
        }
        let hdr = header;
        if (au?.baseHeader && au.baseHeader.length >= 80) {
          hdr = this.headerFromBytes(au.baseHeader);
        }
        let chainWork: bigint;
        if (rootWork !== undefined) {
          chainWork = this.heavierThanGenesis(rootWork);
        } else {
          const storedWork = await this.db.getChainWork(hash);
          chainWork = this.heavierThanGenesis(
            storedWork ??
              au?.chainWork ??
              chainState?.totalWork ??
              this.params.nMinimumChainWork,
          );
        }
        let status: HeaderStatus = "valid-header";
        // BLOCK_FAILED_VALID (32) | BLOCK_FAILED_CHILD (64): a block that
        // invalidateblock (or a consensus failure) marked failed stays failed
        // across a restart (Core LoadBlockIndex keeps BLOCK_FAILED_MASK).
        if ((record.status & 1) === 0 || (record.status & (32 | 64)) !== 0) {
          status = "invalid";
        }
        const entry: HeaderChainEntry = {
          hash,
          header: hdr,
          height: record.height,
          chainWork,
          status,
        };
        this.headerChain.set(hashHex, entry);
        this.noteCandidateWork(entry);
        continue;
      }

      const headerWork = this.getHeaderWork(header.bits);
      const chainWork = parent.chainWork + headerWork;

      let status: HeaderStatus = "valid-header";
      // BLOCK_FAILED_VALID | BLOCK_FAILED_CHILD persist across a restart.
      if ((record.status & 1) === 0 || (record.status & (32 | 64)) !== 0) {
        status = "invalid";
      }
      // BLOCK_FAILED_CHILD for a child loaded after its failed parent.
      if (parent.status === "invalid") {
        status = "invalid";
      }

      const entry: HeaderChainEntry = {
        hash,
        header,
        height: record.height,
        chainWork,
        status,
      };

      this.headerChain.set(hash.toString("hex"), entry);

      if (status !== "invalid") {
        if (!this.mostWorkValid || chainWork > this.mostWorkValid.chainWork) {
          this.mostWorkValid = entry;
        }
      }
      // Never seat the best header on a failed block (Core LoadBlockIndex /
      // RecalculateBestHeader skip BLOCK_FAILED_VALID).
      if (status !== "invalid" && (!this.bestHeader || chainWork > this.bestHeader.chainWork)) {
        this.bestHeader = entry;
      }
    }

    if (missingParentCount > 3) {
      console.warn(
        `Missing parent for ${missingParentCount} header(s) in total ` +
          `(first 3 logged); they are not part of any anchored chain`,
      );
    }

    // Rebuild headersByHeight for best chain
    if (this.bestHeader) {
      this.updateBestChain(this.bestHeader);
    }

    // A snapshot-booted datadir whose pre-base header backfill has not
    // completed is still an island: re-arm it (resuming from the persisted
    // frontier) before any block above the base is connected.
    this.refreshPreBaseGap();
  }

  /**
   * Find the parentless roots of index islands that a work reference
   * descends from, and the chainwork each root must carry.
   *
   * A snapshot-booted datadir holds an island: the `base_tail_headers`
   * band persisted below the base (persistAssumeutxoTailHeaders), whose
   * lowest header's parent was never indexed. loadFromDB walks in height
   * order and connects each record to its parent, so without an anchor at
   * the band's root it dropped the root, then every later band entry (no
   * parent), and only the base survived via the assumeutxo/tip special
   * case. GetNextWorkRequired for the first retarget above the base then
   * could not reach its period-start ancestor, and the node wedged one
   * header short of it (2026-10-02, rung 900000: 901,151).
   *
   * References are records whose cumulative work is authoritative: every
   * assumeutxo base present in the index (au.chainWork, else its stored
   * work) and the active chain tip (CHAIN_STATE.totalWork). Walking back by
   * prevBlock from a reference to the first record whose parent is not
   * indexed gives the island's root; the root's work is the reference's
   * work minus the per-header work of every record above it, so the
   * forward pass reproduces the reference's work exactly and every band
   * header carries its real cumulative work (Core: nChainWork). A walk that
   * reaches genesis means the reference is not on an island.
   */
  private async computeIslandRoots(
    records: Map<string, { record: BlockIndexRecord; hash: Buffer }>,
    chainTip: Buffer | null,
    chainTipWork: bigint | null,
  ): Promise<Map<string, bigint>> {
    const roots = new Map<string, bigint>();
    const genesisHex = this.params.genesisBlockHash.toString("hex");

    const refs: { hex: string; work: bigint }[] = [];
    if (this.params.assumeutxo) {
      for (const [hex, au] of this.params.assumeutxo) {
        if (!records.has(hex)) continue;
        const work =
          au.chainWork && au.chainWork > 0n
            ? au.chainWork
            : await this.db.getChainWork(au.blockHash);
        if (work !== null && work > 0n) refs.push({ hex, work });
      }
    }
    if (chainTip && chainTipWork !== null && chainTipWork > 0n) {
      const hex = chainTip.toString("hex");
      if (records.has(hex)) refs.push({ hex, work: chainTipWork });
    }

    for (const ref of refs) {
      let curHex = ref.hex;
      let work = ref.work;
      // Bounded by the record count: hashes cannot cycle, but a corrupt
      // index must not spin forever.
      for (let steps = 0; steps <= records.size; steps++) {
        const cur = records.get(curHex)!;
        const parentHex = cur.record.header.subarray(4, 36).toString("hex");
        if (parentHex === genesisHex) break; // connected; not an island
        const parent = records.get(parentHex);
        if (!parent) {
          // First reference wins: an assumeutxo base outranks the tip.
          if (!roots.has(curHex)) roots.set(curHex, work);
          break;
        }
        work -= this.getHeaderWork(cur.record.header.readUInt32LE(72));
        curHex = parentHex;
      }
    }
    return roots;
  }

  /**
   * Save a header entry to the database.
   */
  private async saveHeaderEntry(entry: HeaderChainEntry): Promise<void> {
    // Skip header persistence once shutdown has begun.  Without this guard,
    // P2P-driven async header processing (handleHeadersMessage → processHeaders
    // → saveHeaderEntry) racing with db.close() surfaces as noisy
    // LEVEL_DATABASE_NOT_OPEN errors during graceful shutdown.  Any header we
    // drop here will be re-fetched on the next startup; the in-memory chain
    // is already updated.
    if (this.db.isClosing()) {
      return;
    }

    const headerBuf = serializeBlockHeader(entry.header);

    // Status bitmask: 1 = header-valid
    let status = 0;
    if (entry.status === "valid-header" || entry.status === "valid-fork") {
      status |= 1;
    }

    // Preserve nTx, dataPos and status if connectBlock already stored them.
    // saveHeaderEntry is called during header sync (before we have block data),
    // but connectBlock may have already written nTx > 0 for this block.
    // Overwriting with nTx: 0 would lose that info. Gate on nTx alone: blocks
    // outside the reorg-retention window are connected with dataPos 0 (no body
    // kept), and zeroing those made getblockheader report nTx 0 for old blocks
    // that Core reports (chain.h CBlockIndex::nTx stays set after pruning).
    let nTx = 0;
    let dataPos = 0;
    const existing = await this.db.getBlockIndex(entry.hash);
    if (existing !== null && existing.nTx > 0) {
      nTx = existing.nTx;
      dataPos = existing.dataPos;
      // Merge in any existing status bits (e.g. TXS_VALID, HAVE_DATA)
      status |= existing.status;
    }

    const record: BlockIndexRecord = {
      height: entry.height,
      header: headerBuf,
      nTx,
      status,
      dataPos,
    };

    // Header reception updates only the per-hash block index (Core's
    // `mapBlockIndex`), NEVER the height->hash active-chain index (Core's
    // `CChain m_chain`).  Passing `writeHeightIndex: false` prevents a
    // competing-fork header — which arrives here as readily as an
    // active-chain header (P2P `headers` message OR the submitblock
    // `processHeaders` call) — from overwriting the active tip's height->hash
    // entry.  Before this guard, submitting/receiving an equal-work sibling
    // at the active tip height left getblockhash(h) pointing at the abandoned
    // branch while getbestblockhash stayed on the active tip.  The active
    // height->hash index is maintained exclusively by the block-connect /
    // reorg-reconnect paths (Core `CChain::SetTip`).
    await this.db.putBlockIndex(entry.hash, record, { writeHeightIndex: false });
  }

  /**
   * Save the current header chain tip to the database.
   * Uses a separate key to avoid confusion with the validated chain tip.
   */
  private async saveHeaderTip(entry: HeaderChainEntry): Promise<void> {
    // Same shutdown guard as saveHeaderEntry — see comment there.
    if (this.db.isClosing()) {
      return;
    }
    // Store header tip separately using a custom key
    // We use the CHAIN_STATE prefix with a special key suffix
    const key = Buffer.from(HEADER_TIP_KEY);
    await this.db.putUndoData(key, entry.hash);
  }

  /**
   * Load the header chain tip from the database.
   */
  private async loadHeaderTip(): Promise<Buffer | null> {
    const key = Buffer.from(HEADER_TIP_KEY);
    return await this.db.getUndoData(key);
  }

  /**
   * Get the total number of headers in the chain.
   */
  getHeaderCount(): number {
    return this.headerChain.size;
  }

  /** Look up a header entry by block hash (null if unknown). */
  getHeaderEntryByHash(hash: Buffer): HeaderChainEntry | null {
    return this.headerChain.get(hash.toString("hex")) ?? null;
  }

  /**
   * True when `hash` is the block on the BEST header chain at its height —
   * i.e. active-chain membership (Core chainActive.Contains analogue).
   * Used by verifytxoutproof's "Block not found in chain" gate.
   */
  isOnBestHeaderChain(hash: Buffer): boolean {
    const entry = this.headerChain.get(hash.toString("hex"));
    if (!entry || entry.status === "invalid") return false;
    const atHeight = this.headersByHeight.get(entry.height);
    return atHeight !== undefined && atHeight.hash.equals(hash);
  }
}

export { MissingAncestorHeaderError } from "../consensus/pow.js";

// Re-export anti-DoS types for convenience
export {
  HeadersSyncState,
  HeadersSyncStateEnum,
  MAX_HEADERS_RESULTS,
  DEFAULT_HEADERS_SYNC_PARAMS,
  type HeadersSyncParams,
  type ProcessingResult,
} from "./header-sync-state.js";
