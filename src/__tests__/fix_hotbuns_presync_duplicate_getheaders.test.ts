/**
 * Regression and Core-parity tests for per-peer in-flight getheaders gating
 * (Bitcoin Core PeerManagerImpl::MaybeSendGetHeaders, net_processing.cpp:2823).
 *
 * Bug (fix-hotbuns-presync-duplicate-getheaders):
 *   1. A fresh node below nMinimumChainWork enters PRESYNC in requestHeaders()
 *      and sends an initial getheaders from genesis.
 *   2. Before PRESYNC finishes (~940k headers on mainnet), the BlockSync
 *      header-drain poll (blocks.ts handleStalled, every HEADER_DRAIN_POLL_MS =
 *      5 s) sees nextHeightToProcess (1) > bestHeader.height (0) and
 *      pendingBlocks.size === 0 — both stay true throughout PRESYNC because no
 *      header is indexed until REDOWNLOAD — and calls
 *      headerSync.requestHeaders(peer, true). Likewise, an inv for a newly
 *      mined unknown block calls headerSync.requestHeaders(peer, true).
 *   3. Because force=true bypassed syncingPeers, a second getheaders went out
 *      while the PRESYNC request was already in flight.
 *   4. An honest Core peer answered both. The first reply advanced PRESYNC;
 *      the duplicate reply had headers[0].prevBlock equal to the *previous*
 *      batch start, failing HeadersSyncState continuity ("Anti-DoS check
 *      failed"), tearing down peerSyncStates, and restarting PRESYNC from
 *      genesis forever.
 *
 * Core v31.1: MaybeSendGetHeaders sends getheaders only when none went out to
 * that peer within HEADERS_RESPONSE_TIME (2 min), and clears
 * m_last_getheaders_timestamp when a valid/connecting or empty headers reply
 * is processed (net_processing.cpp:100, :2688, :2823, :2977, :3041).
 */

import { describe, test, expect, beforeEach, afterEach } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ChainDB } from "../storage/database.js";
import { REGTEST, compactToBigInt, type ConsensusParams } from "../consensus/params.js";
import { type BlockHeader, getBlockHash } from "../validation/block.js";
import { getBlockWork } from "../consensus/pow.js";
import { HeaderSync } from "../sync/headers.js";
import {
  HeadersSyncStateEnum,
  MAX_HEADERS_RESULTS,
  type HeadersSyncParams,
} from "../sync/header-sync-state.js";
import { BlockSync } from "../sync/blocks.js";
import { InvType, type NetworkMessage } from "../p2p/messages.js";

const TEST_SYNC_PARAMS: HeadersSyncParams = {
  commitmentPeriod: 50,
  redownloadBufferSize: 100,
};

/** Mine a regtest-difficulty header deterministically. */
function mineHeader(prevBlock: Buffer, timestamp: number, tag: number): BlockHeader {
  const bits = REGTEST.powLimitBits;
  const target = compactToBigInt(bits);
  const merkleRoot = Buffer.alloc(32, 0);
  merkleRoot.writeUInt32LE(tag >>> 0, 0);
  for (let nonce = 0; nonce < 1_000_000; nonce++) {
    const header: BlockHeader = {
      version: 4,
      prevBlock,
      merkleRoot,
      timestamp,
      bits,
      nonce,
    };
    const hashValue = BigInt(
      "0x" + Buffer.from(getBlockHash(header)).reverse().toString("hex")
    );
    if (hashValue <= target) return header;
  }
  throw new Error("failed to mine regtest header");
}

/** Build a continuous chain of `count` valid headers after `startHash`. */
function buildHeaderChain(
  startHash: Buffer,
  startTimestamp: number,
  count: number,
  tagBase = 1
): BlockHeader[] {
  const headers: BlockHeader[] = [];
  let prev = startHash;
  let ts = startTimestamp;
  for (let i = 0; i < count; i++) {
    ts += 600;
    const h = mineHeader(prev, ts, tagBase + i);
    headers.push(h);
    prev = getBlockHash(h);
  }
  return headers;
}

/**
 * Honest Core-like peer simulator: records every outbound message, and queues
 * a `headers` response for each `getheaders` received using its locator against
 * `peerChain` (index 0 = height 1). Tests control exact network arrival order
 * by flushing queued replies one at a time.
 */
function createCoreLikePeer(
  genesisHash: Buffer,
  peerChain: BlockHeader[],
  opts: { host?: string; port?: number; startHeight?: number } = {}
) {
  const hashToHeight = new Map<string, number>();
  hashToHeight.set(genesisHash.toString("hex"), 0);
  for (let i = 0; i < peerChain.length; i++) {
    hashToHeight.set(getBlockHash(peerChain[i]!).toString("hex"), i + 1);
  }

  const sent: NetworkMessage[] = [];
  const getheadersSent: Array<{ locatorHashes: Buffer[]; hashStop: Buffer }> = [];
  const inFlightReplies: BlockHeader[][] = [];

  const peer: any = {
    host: opts.host ?? "127.0.0.1",
    port: opts.port ?? 8333,
    state: "connected",
    wtxidRelay: true,
    versionPayload: {
      startHeight: opts.startHeight ?? peerChain.length,
      services: 0x409n,
    },
    send(msg: NetworkMessage): boolean {
      sent.push(msg);
      if (msg.type === "getheaders") {
        getheadersSent.push(msg.payload);
        let forkHeight = 0;
        for (const loc of msg.payload.locatorHashes) {
          const h = hashToHeight.get(loc.toString("hex"));
          if (h !== undefined) {
            forkHeight = h;
            break;
          }
        }
        const reply = peerChain.slice(forkHeight, forkHeight + MAX_HEADERS_RESULTS);
        inFlightReplies.push(reply);
      }
      return true;
    },
    addBlockInFlight() {},
    removeBlockInFlight() {},
    misbehaving() {},
    updateSyncedHeaders() {},
  };

  return { peer, sent, getheadersSent, inFlightReplies };
}

function createMockPeerManager(peers: any[]) {
  const handlers = new Map<string, Array<(peer: any, msg: any) => void>>();
  return {
    getConnectedPeers: () => peers,
    onMessage(type: string, handler: (peer: any, msg: any) => void) {
      const list = handlers.get(type) ?? [];
      list.push(handler);
      handlers.set(type, list);
    },
    broadcast() {},
    increaseBanScore() {},
    updateBestHeight() {},
    emit(type: string, peer: any, msg: any = null) {
      for (const h of handlers.get(type) ?? []) {
        h(peer, msg);
      }
    },
  };
}

// Build one 4,500-header chain once for the file (2 full 2000-header batches +
// a 500-header tail) so every test runs in milliseconds.
const CHAIN_LEN = 4500;
const GENESIS_TS = REGTEST.genesisBlock.readUInt32LE(68);
const SHARED_CHAIN = buildHeaderChain(REGTEST.genesisBlockHash, GENESIS_TS, CHAIN_LEN);
const ONE_HEADER_WORK = getBlockWork(REGTEST.powLimitBits);

describe("fix-hotbuns-presync-duplicate-getheaders", () => {
  let dbPath: string;
  let db: ChainDB;
  let origDateNow: () => number;
  let fakeNow: number;

  beforeEach(async () => {
    dbPath = await mkdtemp(join(tmpdir(), "hotbuns-presync-dup-gh-"));
    db = new ChainDB(dbPath);
    await db.open();
    origDateNow = Date.now;
    fakeNow = 1_700_000_000_000;
    Date.now = () => fakeNow;
  });

  afterEach(async () => {
    Date.now = origDateNow;
    await db.close();
    await rm(dbPath, { recursive: true, force: true });
  });

  test("requestHeaders(peer, true) between two full PRESYNC batches sends no duplicate getheaders and does not reset PRESYNC", async () => {
    // Require > 4000 headers of work so two full 2000-header batches stay in PRESYNC.
    const params: ConsensusParams = {
      ...REGTEST,
      nMinimumChainWork: ONE_HEADER_WORK * 4200n,
    };
    const headerSync = new HeaderSync(db, params, TEST_SYNC_PARAMS);
    headerSync.initGenesis();

    const { peer, getheadersSent, inFlightReplies } = createCoreLikePeer(
      REGTEST.genesisBlockHash,
      SHARED_CHAIN
    );

    // 1. Initial sync starts PRESYNC from genesis and puts 1 getheaders in flight.
    const antiDosWarnings: string[] = [];
    const origWarn = console.warn;
    console.warn = (...args: any[]) => {
      const line = args.map(String).join(" ");
      if (line.includes("Anti-DoS check failed")) antiDosWarnings.push(line);
      origWarn(...args);
    };

    try {
      headerSync.requestHeaders(peer);
      expect(getheadersSent.length).toBe(1);
      expect(headerSync.getPeerSyncState(peer)?.syncState.getState()).toBe(
        HeadersSyncStateEnum.PRESYNC
      );

      // 2. 5+ seconds pass while batch 1 is still in flight; a forced caller
      //    (the header-drain poll) asks for headers again. On master this puts
      //    a duplicate getheaders in flight from genesis.
      fakeNow += 6_000;
      headerSync.requestHeaders(peer, true);
      const sentBeforeFirstReply = getheadersSent.length;

      // 3. Peer's reply #1 (heights 1..2000) arrives -> PRESYNC advances to 2000
      //    and sends the follow-up getheaders for 2001..4000.
      const batch1 = inFlightReplies.shift()!;
      await (headerSync as any).handleHeadersMessage(peer, batch1);

      // 4. Another forced poll while batch 2 is in flight, then deliver the
      //    next reply from the wire (on master: the duplicate 1..2000 reply,
      //    which fails continuity with "Anti-DoS check failed" and resets
      //    PRESYNC; on fix: batch 2 for 2001..4000).
      fakeNow += 6_000;
      headerSync.requestHeaders(peer, true);

      const secondWireReply = inFlightReplies.shift()!;
      await (headerSync as any).handleHeadersMessage(peer, secondWireReply);

      expect(sentBeforeFirstReply).toBe(1);
      expect(antiDosWarnings).toEqual([]);
      expect(headerSync.getUnconnectingHeadersCount("127.0.0.1:8333")).toBe(0);
      expect(headerSync.getPeerSyncState(peer)?.syncState.getState()).toBe(
        HeadersSyncStateEnum.PRESYNC
      );
      expect(headerSync.getPresyncHeightForPeer(peer)).toBe(4000);
      // Initial + follow-up after batch 1 + follow-up after batch 2 = 3 total.
      expect(getheadersSent.length).toBe(3);
    } finally {
      console.warn = origWarn;
    }
  });

  test("BlockSync.handleStalled() drain poll during multi-batch PRESYNC and REDOWNLOAD never sends duplicate getheaders or resets sync", async () => {
    // Part A: Multi-batch PRESYNC (two full 2000-header batches, 4000 headers)
    // with BlockSync.handleStalled() firing every 6s (> HEADER_DRAIN_POLL_MS = 5s)
    // while each batch is in flight.
    const presyncParams: ConsensusParams = {
      ...REGTEST,
      nMinimumChainWork: ONE_HEADER_WORK * 4200n,
    };
    const headerSyncA = new HeaderSync(db, presyncParams, TEST_SYNC_PARAMS);
    headerSyncA.initGenesis();
    const blockSyncA = new BlockSync(db, presyncParams, headerSyncA);

    const peerA = createCoreLikePeer(REGTEST.genesisBlockHash, SHARED_CHAIN);
    const pmA = createMockPeerManager([peerA.peer]);
    headerSyncA.registerWithPeerManager(pmA as any);
    blockSyncA.registerWithPeerManager(pmA as any);
    (blockSyncA as any).running = true;

    pmA.emit("__connect__", peerA.peer);
    expect(peerA.getheadersSent.length).toBe(1);

    // Batch 1 in flight -> drain poll fires -> Batch 1 arrives (height 2000)
    fakeNow += 6_000;
    blockSyncA.handleStalled();
    expect(peerA.inFlightReplies.length).toBe(1);
    await (headerSyncA as any).handleHeadersMessage(
      peerA.peer,
      peerA.inFlightReplies.shift()!
    );
    expect(headerSyncA.getPresyncHeightForPeer(peerA.peer)).toBe(2000);

    // Batch 2 in flight -> drain poll fires -> Batch 2 arrives (height 4000)
    fakeNow += 6_000;
    blockSyncA.handleStalled();
    expect(peerA.inFlightReplies.length).toBe(1);
    await (headerSyncA as any).handleHeadersMessage(
      peerA.peer,
      peerA.inFlightReplies.shift()!
    );
    expect(headerSyncA.getPresyncHeightForPeer(peerA.peer)).toBe(4000);
    expect(headerSyncA.getUnconnectingHeadersCount("127.0.0.1:8333")).toBe(0);
    expect(peerA.getheadersSent.length).toBe(3);

    // Part B: Full PRESYNC -> REDOWNLOAD -> FINAL transition to indexed tip (80
    // headers, above nMinimumChainWork = 50 headers) with handleStalled() firing
    // while both the PRESYNC and REDOWNLOAD requests are in flight.
    const e2eLen = 80;
    const e2eParams: ConsensusParams = {
      ...REGTEST,
      nMinimumChainWork: ONE_HEADER_WORK * 50n,
    };
    const headerSyncB = new HeaderSync(db, e2eParams, {
      commitmentPeriod: 10,
      redownloadBufferSize: 15,
    });
    headerSyncB.initGenesis();
    const blockSyncB = new BlockSync(db, e2eParams, headerSyncB);

    const peerB = createCoreLikePeer(
      REGTEST.genesisBlockHash,
      SHARED_CHAIN.slice(0, e2eLen),
      { port: 8334 }
    );
    const pmB = createMockPeerManager([peerB.peer]);
    headerSyncB.registerWithPeerManager(pmB as any);
    blockSyncB.registerWithPeerManager(pmB as any);
    (blockSyncB as any).running = true;

    pmB.emit("__connect__", peerB.peer);
    expect(peerB.getheadersSent.length).toBe(1);

    while (peerB.inFlightReplies.length > 0) {
      fakeNow += 6_000;
      blockSyncB.handleStalled();
      expect(peerB.inFlightReplies.length).toBe(1);
      await (headerSyncB as any).handleHeadersMessage(
        peerB.peer,
        peerB.inFlightReplies.shift()!
      );
    }

    // 1 PRESYNC getheaders + 1 REDOWNLOAD getheaders = 2 total, 0 resets.
    expect(peerB.getheadersSent.length).toBe(2);
    expect(headerSyncB.getUnconnectingHeadersCount("127.0.0.1:8334")).toBe(0);
    expect(headerSyncB.getPeerSyncState(peerB.peer)).toBeUndefined();
    expect(headerSyncB.getBestHeader()!.height).toBe(e2eLen);
  });

  test("inv for unknown block while low-work PRESYNC is in flight does not send duplicate getheaders", async () => {
    const params: ConsensusParams = {
      ...REGTEST,
      nMinimumChainWork: ONE_HEADER_WORK * 4200n,
    };
    const headerSync = new HeaderSync(db, params, TEST_SYNC_PARAMS);
    headerSync.initGenesis();
    const blockSync = new BlockSync(db, params, headerSync);

    const { peer, getheadersSent, inFlightReplies } = createCoreLikePeer(
      REGTEST.genesisBlockHash,
      SHARED_CHAIN
    );
    const pm = createMockPeerManager([peer]);
    headerSync.registerWithPeerManager(pm as any);
    blockSync.registerWithPeerManager(pm as any);
    (blockSync as any).running = true;
    // Post-IBD (or once ibdComplete is latched), handleInv processes block invs
    // and calls headerSync.requestHeaders(peer, true) for unknown hashes.
    (blockSync as any).ibdComplete = true;

    pm.emit("__connect__", peer);
    expect(getheadersSent.length).toBe(1);

    // Peer announces an unknown block via inv while PRESYNC batch 1 is in flight.
    fakeNow += 1_000;
    await (blockSync as any).handleInv(peer, [
      { type: InvType.MSG_BLOCK, hash: Buffer.alloc(32, 0xdd) },
    ]);
    expect(getheadersSent.length).toBe(1);
    expect(inFlightReplies.length).toBe(1);

    // Batch 1 still connects cleanly.
    await (headerSync as any).handleHeadersMessage(peer, inFlightReplies.shift()!);
    expect(headerSync.getPresyncHeightForPeer(peer)).toBe(2000);
    expect(headerSync.getUnconnectingHeadersCount("127.0.0.1:8333")).toBe(0);
  });

  test("unconnecting headers announcement while getheaders is in flight does not send duplicate getheaders", async () => {
    const params: ConsensusParams = {
      ...REGTEST,
      nMinimumChainWork: ONE_HEADER_WORK * 5n,
    };
    const headerSync = new HeaderSync(db, params, TEST_SYNC_PARAMS);
    headerSync.initGenesis();
    // Already past nMinimumChainWork with 10 headers indexed.
    await headerSync.processHeaders(SHARED_CHAIN.slice(0, 10), null);
    expect(headerSync.getBestHeader()!.height).toBe(10);

    const { peer, getheadersSent } = createCoreLikePeer(
      REGTEST.genesisBlockHash,
      SHARED_CHAIN.slice(0, 50),
      { startHeight: 50 }
    );

    // Put 1 getheaders in flight.
    headerSync.requestHeaders(peer);
    expect(getheadersSent.length).toBe(1);

    // Peer sends a 1-header BIP-130 announcement at height 50 (parent 49 unknown).
    // Core ProcessHeadersMessage (:3030-3041): non-connecting headers cannot be
    // a response to our getheaders, so m_last_getheaders_timestamp stays set and
    // HandleUnconnectingHeaders -> MaybeSendGetHeaders does not send a second one.
    fakeNow += 500;
    await (headerSync as any).handleHeadersMessage(peer, [SHARED_CHAIN[49]!]);
    expect(getheadersSent.length).toBe(1);
  });

  test("after HEADERS_RESPONSE_TIME (2 min) without a reply, a fresh getheaders is allowed", () => {
    const headerSync = new HeaderSync(db, REGTEST, TEST_SYNC_PARAMS);
    headerSync.initGenesis();

    const { peer, getheadersSent } = createCoreLikePeer(
      REGTEST.genesisBlockHash,
      SHARED_CHAIN.slice(0, 20),
      { startHeight: 20 }
    );

    headerSync.requestHeaders(peer);
    expect(getheadersSent.length).toBe(1);

    // Still within 2-minute HEADERS_RESPONSE_TIME: suppressed even with force=true.
    fakeNow += 119_000;
    headerSync.requestHeaders(peer, true);
    expect(getheadersSent.length).toBe(1);

    // Past 2 minutes (120,001 ms total): unanswered request may be re-sent.
    fakeNow += 1_001;
    headerSync.requestHeaders(peer);
    expect(getheadersSent.length).toBe(2);
  });

  test("control: drain poll still fires once out of PRESYNC with no request in flight (under-reporting feeder)", async () => {
    // Feeder initially has 80 headers (above nMinimumChainWork = 50 headers, so
    // initial sync runs PRESYNC -> REDOWNLOAD -> FINAL), while advertising
    // startHeight = 0 on purpose.
    const initialLen = 80;
    const params: ConsensusParams = {
      ...REGTEST,
      nMinimumChainWork: ONE_HEADER_WORK * 50n,
    };
    const headerSync = new HeaderSync(db, params, {
      commitmentPeriod: 10,
      redownloadBufferSize: 15,
    });
    headerSync.initGenesis();
    const blockSync = new BlockSync(db, params, headerSync);

    const dynamicPeerSetup = createCoreLikePeer(
      REGTEST.genesisBlockHash,
      SHARED_CHAIN.slice(0, initialLen),
      { startHeight: 0 } // Feeder under-reports startHeight = 0 on purpose!
    );

    const feeder = dynamicPeerSetup.peer;
    const pm = createMockPeerManager([feeder]);
    headerSync.registerWithPeerManager(pm as any);
    blockSync.registerWithPeerManager(pm as any);
    (blockSync as any).running = true;

    // Handshake with startHeight = 0 sends nothing via normal needsMoreHeaders(0),
    // so the 5s drain poll is the ONLY thing that starts and sustains sync!
    pm.emit("__connect__", feeder);
    expect(dynamicPeerSetup.getheadersSent.length).toBe(0);

    // First drain poll kicks off PRESYNC despite startHeight = 0.
    fakeNow += 6_000;
    blockSync.handleStalled();
    expect(dynamicPeerSetup.getheadersSent.length).toBe(1);

    // Complete PRESYNC (80 headers >= 50 work -> REDOWNLOAD) and REDOWNLOAD
    // (80 non-full batch -> FINAL at height 80, no request in flight).
    while (dynamicPeerSetup.inFlightReplies.length > 0) {
      const reply = dynamicPeerSetup.inFlightReplies.shift()!;
      await (headerSync as any).handleHeadersMessage(feeder, reply);
    }
    expect(headerSync.getPeerSyncState(feeder)).toBeUndefined();
    expect(headerSync.getBestHeader()!.height).toBe(initialLen);

    // Simulate block sync having drained all 80 blocks (nextHeightToProcess = 81,
    // pendingBlocks = 0). Feeder is temporarily at 80 so next poll gets empty headers [].
    (blockSync as any).state.nextHeightToProcess = initialLen + 1;
    (blockSync as any).state.nextHeightToRequest = initialLen + 1;
    (blockSync as any).state.pendingBlocks.clear();

    const beforeAtTipPoll = dynamicPeerSetup.getheadersSent.length;
    fakeNow += 6_000;
    blockSync.handleStalled();
    expect(dynamicPeerSetup.getheadersSent.length).toBe(beforeAtTipPoll + 1);
    const emptyReply = dynamicPeerSetup.inFlightReplies.shift()!;
    expect(emptyReply.length).toBe(0);
    await (headerSync as any).handleHeadersMessage(feeder, emptyReply);

    // Now feeder exposes 15 more headers (81..95) while startHeight is STILL 0.
    // Because the empty headers reply cleared lastGetHeadersTimestamp, the very
    // next 5s drain poll fires immediately (no 2-minute wait) and fetches them!
    let customPolled = 0;
    const origSend = feeder.send.bind(feeder);
    feeder.send = (msg: NetworkMessage): boolean => {
      if (msg.type === "getheaders") {
        customPolled++;
        dynamicPeerSetup.inFlightReplies.push(
          SHARED_CHAIN.slice(initialLen, initialLen + 15)
        );
        dynamicPeerSetup.getheadersSent.push(msg.payload);
        return true;
      }
      return origSend(msg);
    };

    fakeNow += 6_000;
    blockSync.handleStalled();
    expect(customPolled).toBe(1);

    await (headerSync as any).handleHeadersMessage(
      feeder,
      dynamicPeerSetup.inFlightReplies.shift()!
    );
    expect(headerSync.getBestHeader()!.height).toBe(initialLen + 15);
  });

  test("control: dropped getheaders (peer.send returns false) does not arm the cooldown", () => {
    const headerSync = new HeaderSync(db, REGTEST, TEST_SYNC_PARAMS);
    headerSync.initGenesis();

    let allowSend = false;
    let sentCount = 0;
    const flakyPeer: any = {
      host: "127.0.0.1",
      port: 8334,
      state: "connected",
      versionPayload: { startHeight: 50 },
      send(msg: NetworkMessage): boolean {
        if (!allowSend) return false;
        if (msg.type === "getheaders") sentCount++;
        return true;
      },
    };

    // First attempt drops on the socket; must NOT block retries for 2 minutes.
    headerSync.requestHeaders(flakyPeer);
    expect(sentCount).toBe(0);

    fakeNow += 100;
    allowSend = true;
    headerSync.requestHeaders(flakyPeer);
    expect(sentCount).toBe(1);
  });

  test("control: peer disconnect clears in-flight timestamp for reconnect at same host:port", () => {
    const headerSync = new HeaderSync(db, REGTEST, TEST_SYNC_PARAMS);
    headerSync.initGenesis();

    const { peer, getheadersSent } = createCoreLikePeer(
      REGTEST.genesisBlockHash,
      SHARED_CHAIN.slice(0, 20),
      { startHeight: 20 }
    );
    const pm = createMockPeerManager([peer]);
    headerSync.registerWithPeerManager(pm as any);

    pm.emit("__connect__", peer);
    expect(getheadersSent.length).toBe(1);

    // Disconnect and immediate reconnect at same host:port within 100 ms.
    fakeNow += 100;
    pm.emit("__disconnect__", peer);
    pm.emit("__connect__", peer);
    expect(getheadersSent.length).toBe(2);
  });
});
