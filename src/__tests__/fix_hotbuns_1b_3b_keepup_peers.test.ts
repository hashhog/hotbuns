/**
 * Regression tests for DONE Cells 1b(a) and 3b:
 *   - Cell 1b(a): >120s tip-follow block stalls (up to 1745s on mainnet block 979780).
 *   - Cell 3b: maintaining >= 8 full-relay outbound peers across peer churn without
 *     waiting for the 30s maintain() timer or losing budget to feeler/block-relay dials.
 */

import { describe, test, expect, beforeEach, afterEach } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ChainDB } from "../storage/database.js";
import { REGTEST, compactToBigInt } from "../consensus/params.js";
import {
  type Block,
  type BlockHeader,
  getBlockHash,
  computeMerkleRoot,
  encodeBip34Height,
} from "../validation/block.js";
import { HeaderSync } from "../sync/headers.js";
import { BlockSync } from "../sync/blocks.js";
import { InvType, type NetworkMessage } from "../p2p/messages.js";
import {
  PeerManager,
  ServiceFlags,
  type ConnectionType,
} from "../p2p/manager.js";
import { Peer } from "../p2p/peer.js";
import { hash256 } from "../crypto/primitives.js";
import { serializeTx, type Transaction } from "../validation/tx.js";

function createCoinbaseTx(height: number): Transaction {
  const heightScript = encodeBip34Height(height);
  return {
    version: 1,
    inputs: [
      {
        prevOut: { txid: Buffer.alloc(32, 0), vout: 0xffffffff },
        scriptSig: Buffer.concat([heightScript, Buffer.from([0xff, 0x00])]),
        sequence: 0xffffffff,
        witness: [],
      },
    ],
    outputs: [
      {
        value: 50_0000_0000n,
        scriptPubKey: Buffer.from([0x51]),
      },
    ],
    lockTime: 0,
  };
}

function mineRegtestBlock(prevBlock: Buffer, timestamp: number, height: number): Block {
  const coinbase = createCoinbaseTx(height);
  const txid = hash256(serializeTx(coinbase, false));
  const merkleRoot = computeMerkleRoot([txid]);
  const bits = REGTEST.powLimitBits;
  const target = compactToBigInt(bits);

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
    if (hashValue <= target) {
      return { header, transactions: [coinbase] };
    }
  }
  throw new Error(`failed to mine regtest block at height ${height}`);
}

interface MockSyncPeer {
  host: string;
  port: number;
  state: "connected" | "disconnected";
  connType: string;
  wtxidRelay: boolean;
  bestKnownHeight: number;
  syncedHeaders: number;
  syncedBlocks: number;
  blocksInFlight: Map<string, number>;
  sentMessages: NetworkMessage[];
  sendReturnValue: boolean;
  versionPayload: {
    version: number;
    services: bigint;
    startHeight: number;
  };
  send(msg: NetworkMessage): boolean;
  addBlockInFlight(hashHex: string): void;
  removeBlockInFlight(hashHex: string): void;
  updateSyncedHeaders(h: number): void;
  updateSyncedBlocks(h: number): void;
  misbehaving(score: number, reason: string): void;
  shouldDisconnect: boolean;
}

function createMockSyncPeer(
  host: string,
  port: number,
  bestKnownHeight: number
): MockSyncPeer {
  const peer: MockSyncPeer = {
    host,
    port,
    state: "connected",
    connType: "full_relay",
    wtxidRelay: true,
    bestKnownHeight,
    syncedHeaders: bestKnownHeight,
    syncedBlocks: 0,
    blocksInFlight: new Map(),
    sentMessages: [],
    sendReturnValue: true,
    versionPayload: {
      version: 70016,
      services: ServiceFlags.NODE_NETWORK | ServiceFlags.NODE_WITNESS,
      startHeight: bestKnownHeight,
    },
    send(msg: NetworkMessage): boolean {
      if (!peer.sendReturnValue) return false;
      peer.sentMessages.push(msg);
      return true;
    },
    addBlockInFlight(hashHex: string): void {
      peer.blocksInFlight.set(hashHex, Date.now());
    },
    removeBlockInFlight(hashHex: string): void {
      peer.blocksInFlight.delete(hashHex);
    },
    updateSyncedHeaders(h: number): void {
      if (h > peer.syncedHeaders) peer.syncedHeaders = h;
      if (h > peer.bestKnownHeight) peer.bestKnownHeight = h;
    },
    updateSyncedBlocks(h: number): void {
      if (h > peer.syncedBlocks) peer.syncedBlocks = h;
      peer.updateSyncedHeaders(h);
    },
    misbehaving(): void {},
    shouldDisconnect: false,
  };
  return peer;
}

function createMockSyncPeerManager(peers: MockSyncPeer[]) {
  const handlers = new Map<string, Array<(peer: any, msg: any) => void>>();
  const activePeers = [...peers];
  return {
    activePeers,
    onMessage(type: string, handler: (peer: any, msg: any) => void) {
      let list = handlers.get(type);
      if (!list) {
        list = [];
        handlers.set(type, list);
      }
      list.push(handler);
    },
    emit(type: string, peer: MockSyncPeer, msg: any) {
      for (const h of handlers.get(type) ?? []) {
        h(peer, msg);
      }
    },
    removePeer(peer: MockSyncPeer) {
      const idx = activePeers.indexOf(peer);
      if (idx >= 0) activePeers.splice(idx, 1);
      peer.state = "disconnected";
      this.emit("__disconnect__", peer, { type: "verack", payload: null });
    },
    getConnectedPeers() {
      return activePeers.filter((p) => p.state === "connected");
    },
    updateBestHeight() {},
    increaseBanScore() {},
    broadcast() {},
  };
}

function getdataBlockHashes(peer: MockSyncPeer): string[] {
  const out: string[] = [];
  for (const m of peer.sentMessages) {
    if (m.type === "getdata") {
      for (const inv of m.payload.inventory) {
        if (
          inv.type === InvType.MSG_BLOCK ||
          inv.type === InvType.MSG_WITNESS_BLOCK
        ) {
          out.push(inv.hash.toString("hex"));
        }
      }
    }
  }
  return out;
}

describe("Cell 1b(a): live tip-block stall timeout and reassignment", () => {
  let tempDir: string;
  let db: ChainDB;
  let headerSync: HeaderSync;

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "hotbuns-1b-test-"));
    db = new ChainDB(join(tempDir, "blocks.db"));
    await db.open();
    headerSync = new HeaderSync(db, REGTEST);
    headerSync.initGenesis();
  });

  afterEach(async () => {
    await db.close();
    await rm(tempDir, { recursive: true, force: true });
  });

  async function buildChain(count: number): Promise<Block[]> {
    const genesis = headerSync.getBestHeader()!;
    const blocks: Block[] = [];
    let prev = genesis.hash;
    let ts = genesis.header.timestamp + 600;
    for (let h = 1; h <= count; h++) {
      const b = mineRegtestBlock(prev, ts, h);
      blocks.push(b);
      prev = getBlockHash(b.header);
      ts += 600;
    }
    return blocks;
  }

  test("1b(a): tip block times out within 15s (not 120s) and reassigns to another peer", async () => {
    const blocks = await buildChain(3);
    const peerA = createMockSyncPeer("10.0.0.1", 8333, 3);
    const peerB = createMockSyncPeer("10.0.0.2", 8333, 3);
    const pm = createMockSyncPeerManager([peerA, peerB]);

    const bs = new BlockSync(db, REGTEST, headerSync, pm as any);
    await bs.start();

    // Sync heights 1..2 so initial sync completes and node is following tip.
    await headerSync.processHeaders([blocks[0]!.header, blocks[1]!.header], peerA as any);
    await bs.handleBlock(peerA as any, blocks[0]!);
    await bs.handleBlock(peerA as any, blocks[1]!);
    expect(bs.isIBDComplete()).toBe(true);

    peerA.sentMessages = [];
    peerB.sentMessages = [];

    // New tip header 3 arrives -> requested from peerA.
    await headerSync.processHeaders([blocks[2]!.header], peerA as any);
    const hash3Hex = getBlockHash(blocks[2]!.header).toString("hex");
    const pendingBefore = bs.getState().pendingBlocks.get(hash3Hex);
    expect(pendingBefore).toBeDefined();
    expect(pendingBefore!.peer).toBe("10.0.0.1:8333");
    // Tip block must use a prompt timeout (<= 15s), not the 120s IBD timeout.
    expect(pendingBefore!.timeout).toBeLessThanOrEqual(15_000);

    // Simulate 16 seconds elapsed without response from peerA.
    pendingBefore!.requestedAt = Date.now() - 16_000;
    bs.handleStalled();

    // Must have been cleared from peerA and reassigned to peerB.
    const pendingAfter = bs.getState().pendingBlocks.get(hash3Hex);
    expect(pendingAfter).toBeDefined();
    expect(pendingAfter!.peer).toBe("10.0.0.2:8333");
    expect(peerA.blocksInFlight.has(hash3Hex)).toBe(false);
    expect(getdataBlockHashes(peerB)).toContain(hash3Hex);

    await bs.stop();
  });

  test("1b(a): stalled sole announcer reassigns tip block to healthy peer with lagging bestKnownHeight", async () => {
    const blocks = await buildChain(3);
    // peerA announces height 3; peerB still has bestKnownHeight = 2.
    const peerA = createMockSyncPeer("10.0.0.1", 8333, 3);
    const peerB = createMockSyncPeer("10.0.0.2", 8333, 2);
    const pm = createMockSyncPeerManager([peerA, peerB]);

    const bs = new BlockSync(db, REGTEST, headerSync, pm as any);
    await bs.start();

    await headerSync.processHeaders([blocks[0]!.header, blocks[1]!.header], peerA as any);
    await bs.handleBlock(peerA as any, blocks[0]!);
    await bs.handleBlock(peerA as any, blocks[1]!);
    expect(bs.isIBDComplete()).toBe(true);

    peerA.sentMessages = [];
    peerB.sentMessages = [];

    // Header 3 arrives from peerA only.
    await headerSync.processHeaders([blocks[2]!.header], peerA as any);
    const hash3Hex = getBlockHash(blocks[2]!.header).toString("hex");
    // Initial request respects announcer preference (peerA only, no premature NOTFOUND).
    expect(bs.getState().pendingBlocks.get(hash3Hex)?.peer).toBe("10.0.0.1:8333");
    expect(getdataBlockHashes(peerB)).not.toContain(hash3Hex);

    // peerA stalls past timeout -> must reassign to healthy peerB rather than
    // looping back to stalled peerA for 240s/300s (the 1745s stall trap).
    const pending = bs.getState().pendingBlocks.get(hash3Hex)!;
    pending.requestedAt = Date.now() - (pending.timeout + 1_000);
    bs.handleStalled();

    expect(bs.getState().pendingBlocks.get(hash3Hex)?.peer).toBe("10.0.0.2:8333");
    expect(getdataBlockHashes(peerB)).toContain(hash3Hex);

    await bs.stop();
  });

  test("1b(a): notfound from preferred peer puts it in cooldown and immediately reassigns to another peer", async () => {
    const blocks = await buildChain(3);
    const peerA = createMockSyncPeer("10.0.0.1", 8333, 3);
    const peerB = createMockSyncPeer("10.0.0.2", 8333, 3);
    const pm = createMockSyncPeerManager([peerA, peerB]);

    const bs = new BlockSync(db, REGTEST, headerSync, pm as any);
    await bs.start();

    // Give peerA delivery history so it sorts first in peerList.
    await headerSync.processHeaders([blocks[0]!.header, blocks[1]!.header], peerA as any);
    await bs.handleBlock(peerA as any, blocks[0]!);
    await bs.handleBlock(peerA as any, blocks[1]!);
    expect(bs.isIBDComplete()).toBe(true);

    peerA.sentMessages = [];
    peerB.sentMessages = [];

    const hash3 = getBlockHash(blocks[2]!.header);
    const hash3Hex = hash3.toString("hex");
    await headerSync.processHeaders([blocks[2]!.header], peerA as any);
    expect(bs.getState().pendingBlocks.get(hash3Hex)?.peer).toBe("10.0.0.1:8333");

    // peerA responds NOTFOUND for block 3.
    pm.emit("notfound", peerA, {
      type: "notfound",
      payload: {
        inventory: [{ type: InvType.MSG_WITNESS_BLOCK, hash: hash3 }],
      },
    });

    // Must immediately reassign to peerB, NOT re-request from peerA.
    expect(bs.getState().pendingBlocks.get(hash3Hex)?.peer).toBe("10.0.0.2:8333");
    expect(getdataBlockHashes(peerB)).toContain(hash3Hex);

    await bs.stop();
  });

  test("1b(a): post-IBD handleInv still updates peer bestKnownHeight while tip block is in flight", async () => {
    const blocks = await buildChain(3);
    const peerA = createMockSyncPeer("10.0.0.1", 8333, 3);
    const peerB = createMockSyncPeer("10.0.0.2", 8333, 2);
    const pm = createMockSyncPeerManager([peerA, peerB]);

    const bs = new BlockSync(db, REGTEST, headerSync, pm as any);
    await bs.start();

    await headerSync.processHeaders([blocks[0]!.header, blocks[1]!.header], peerA as any);
    await bs.handleBlock(peerA as any, blocks[0]!);
    await bs.handleBlock(peerA as any, blocks[1]!);
    expect(bs.isIBDComplete()).toBe(true);

    // Header 3 arrives from peerA -> transiently flips ibdComplete = false while fetching block 3.
    const hash3 = getBlockHash(blocks[2]!.header);
    await headerSync.processHeaders([blocks[2]!.header], peerA as any);
    expect(bs.isIBDComplete()).toBe(false);

    // peerB announces block 3 via inv while block 3 is in flight.
    await (bs as any).handleInv(peerB, [
      { type: InvType.MSG_BLOCK, hash: hash3 },
    ]);

    // peerB's bestKnownHeight must advance to 3 instead of being dropped.
    expect(peerB.bestKnownHeight).toBe(3);

    await bs.stop();
  });

  test("1b(a): block delivered by a second peer decrements original pending peer in-flight count and clears blocksInFlight", async () => {
    const blocks = await buildChain(3);
    const peerA = createMockSyncPeer("10.0.0.1", 8333, 3);
    const peerB = createMockSyncPeer("10.0.0.2", 8333, 3);
    const pm = createMockSyncPeerManager([peerA, peerB]);

    const bs = new BlockSync(db, REGTEST, headerSync, pm as any);
    await bs.start();

    await headerSync.processHeaders([blocks[0]!.header, blocks[1]!.header], peerA as any);
    await bs.handleBlock(peerA as any, blocks[0]!);
    await bs.handleBlock(peerA as any, blocks[1]!);

    const hash3Hex = getBlockHash(blocks[2]!.header).toString("hex");
    await headerSync.processHeaders([blocks[2]!.header], peerA as any);
    expect(bs.getState().pendingBlocks.get(hash3Hex)?.peer).toBe("10.0.0.1:8333");
    expect((bs as any).peerInFlight.get("10.0.0.1:8333").count).toBe(1);
    expect(peerA.blocksInFlight.has(hash3Hex)).toBe(true);

    // peerB delivers block 3 (e.g. from duplicate/raced request).
    await bs.handleBlock(peerB as any, blocks[2]!);

    expect((bs as any).peerInFlight.get("10.0.0.1:8333").count).toBe(0);
    expect(peerA.blocksInFlight.has(hash3Hex)).toBe(false);
    expect(bs.getState().nextHeightToProcess).toBe(4);

    await bs.stop();
  });

  test("1b(a): dropped getdata send reverts peerInFlight.count and nextHeightToRequest so critical block is re-requested", async () => {
    const blocks = await buildChain(4);
    const peerA = createMockSyncPeer("10.0.0.1", 8333, 4);
    const peerB = createMockSyncPeer("10.0.0.2", 8333, 4);
    const pm = createMockSyncPeerManager([peerA, peerB]);

    const bs = new BlockSync(db, REGTEST, headerSync, pm as any);
    await bs.start();

    await headerSync.processHeaders([blocks[0]!.header, blocks[1]!.header], peerA as any);
    await bs.handleBlock(peerA as any, blocks[0]!);
    await bs.handleBlock(peerA as any, blocks[1]!);

    // peerA's socket send drops; peerB's succeeds.
    peerA.sendReturnValue = false;
    await headerSync.processHeaders([blocks[2]!.header, blocks[3]!.header], peerA as any);

    const hash3Hex = getBlockHash(blocks[2]!.header).toString("hex");
    // peerA's in-flight count must not leak after dropped send.
    expect((bs as any).peerInFlight.get("10.0.0.1:8333").count).toBe(0);
    // And nextHeightToRequest must not stay stranded past missing block 3.
    expect(bs.getState().nextHeightToRequest).toBeLessThanOrEqual(3);

    // On next stall tick (with peerA recovered or peerB available), block 3 must be requested.
    peerA.sendReturnValue = true;
    bs.handleStalled();
    expect(bs.getState().pendingBlocks.has(hash3Hex)).toBe(true);

    await bs.stop();
  });

  test("1b(a): inv-requested tip block is tracked in pendingBlocks and reassigned immediately on peer disconnect", async () => {
    const blocks = await buildChain(3);
    const peerA = createMockSyncPeer("10.0.0.1", 8333, 3);
    const peerB = createMockSyncPeer("10.0.0.2", 8333, 3);
    const pm = createMockSyncPeerManager([peerA, peerB]);

    const bs = new BlockSync(db, REGTEST, headerSync, pm as any);
    await bs.start();

    await headerSync.processHeaders([blocks[0]!.header, blocks[1]!.header], peerA as any);
    await bs.handleBlock(peerA as any, blocks[0]!);
    await bs.handleBlock(peerA as any, blocks[1]!);
    expect(bs.isIBDComplete()).toBe(true);

    // Header 3 is known, but simulate a state where it was not yet pending (e.g.
    // ibdComplete=true and peerA announces it via inv).
    await headerSync.processHeaders([blocks[2]!.header], peerA as any);
    const hash3 = getBlockHash(blocks[2]!.header);
    const hash3Hex = hash3.toString("hex");
    bs.getState().pendingBlocks.delete(hash3Hex);
    (bs as any).peerInFlight.delete("10.0.0.1:8333");
    (bs as any).ibdComplete = true;
    peerA.sentMessages = [];
    peerB.sentMessages = [];

    await (bs as any).handleInv(peerA, [
      { type: InvType.MSG_BLOCK, hash: hash3 },
    ]);

    // Must be tracked in pendingBlocks with tip-block timeout so disconnect/stall recovers it.
    const pending = bs.getState().pendingBlocks.get(hash3Hex);
    expect(pending).toBeDefined();
    expect(pending!.peer).toBe("10.0.0.1:8333");
    expect(pending!.timeout).toBeLessThanOrEqual(15_000);

    // peerA disconnects -> must immediately clear and reassign to peerB even though ibdComplete was true.
    pm.removePeer(peerA);
    expect(bs.getState().pendingBlocks.get(hash3Hex)?.peer).toBe("10.0.0.2:8333");
    expect(getdataBlockHashes(peerB)).toContain(hash3Hex);

    await bs.stop();
  });

  test("1b(a): disconnected peer in-flight tip block is immediately reassigned", async () => {
    const blocks = await buildChain(3);
    const peerA = createMockSyncPeer("10.0.0.1", 8333, 3);
    const peerB = createMockSyncPeer("10.0.0.2", 8333, 2);
    const pm = createMockSyncPeerManager([peerA, peerB]);

    const bs = new BlockSync(db, REGTEST, headerSync, pm as any);
    await bs.start();

    await headerSync.processHeaders([blocks[0]!.header, blocks[1]!.header], peerA as any);
    await bs.handleBlock(peerA as any, blocks[0]!);
    await bs.handleBlock(peerA as any, blocks[1]!);
    peerB.sentMessages = [];

    const hash3Hex = getBlockHash(blocks[2]!.header).toString("hex");
    await headerSync.processHeaders([blocks[2]!.header], peerA as any);
    expect(bs.getState().pendingBlocks.get(hash3Hex)?.peer).toBe("10.0.0.1:8333");

    // peerA disconnects -> block 3 must immediately reassign to surviving peerB.
    pm.removePeer(peerA);

    expect(bs.getState().pendingBlocks.get(hash3Hex)?.peer).toBe("10.0.0.2:8333");
    expect(getdataBlockHashes(peerB)).toContain(hash3Hex);

    await bs.stop();
  });

  test("1b(a) control: busy healthy announcer at capacity does not spill requests onto a lagging peer", async () => {
    const blocks = await buildChain(6);
    // peerA announced height 6 (healthy); peerB only knows height 2.
    const peerA = createMockSyncPeer("10.0.0.1", 8333, 6);
    const peerB = createMockSyncPeer("10.0.0.2", 8333, 2);
    const pm = createMockSyncPeerManager([peerA, peerB]);

    await headerSync.processHeaders(blocks.map((b) => b.header), peerA as any);
    const bs = new BlockSync(db, REGTEST, headerSync, pm as any);
    await bs.start();

    // peerA holds MAX_IN_FLIGHT_PER_PEER=4 (heights 1..4). Heights 5..6 must
    // wait for peerA rather than spilling onto lagging peerB (which only knows 2).
    const peerBHashes = getdataBlockHashes(peerB);
    expect(peerBHashes).not.toContain(getBlockHash(blocks[4]!.header).toString("hex"));
    expect(peerBHashes).not.toContain(getBlockHash(blocks[5]!.header).toString("hex"));

    await bs.stop();
  });

  test("1b(a): NOTFOUND when all peers are in NOTFOUND cooldown does not spin getdata back to the same peer", async () => {
    const blocks = await buildChain(3);
    const peerA = createMockSyncPeer("10.0.0.1", 8333, 3);
    const peerB = createMockSyncPeer("10.0.0.2", 8333, 3);
    const pm = createMockSyncPeerManager([peerA, peerB]);

    const bs = new BlockSync(db, REGTEST, headerSync, pm as any);
    await bs.start();

    await headerSync.processHeaders([blocks[0]!.header, blocks[1]!.header], peerA as any);
    await bs.handleBlock(peerA as any, blocks[0]!);
    await bs.handleBlock(peerA as any, blocks[1]!);

    peerA.sentMessages = [];
    peerB.sentMessages = [];

    const hash3 = getBlockHash(blocks[2]!.header);
    const hash3Hex = hash3.toString("hex");
    await headerSync.processHeaders([blocks[2]!.header], peerA as any);
    expect(bs.getState().pendingBlocks.get(hash3Hex)?.peer).toBe("10.0.0.1:8333");

    // Both peerA and peerB reply NOTFOUND for block 3.
    pm.emit("notfound", peerA, {
      type: "notfound",
      payload: { inventory: [{ type: InvType.MSG_WITNESS_BLOCK, hash: hash3 }] },
    });
    expect(bs.getState().pendingBlocks.get(hash3Hex)?.peer).toBe("10.0.0.2:8333");
    const sendsAfterFirstNotFound = getdataBlockHashes(peerA).length + getdataBlockHashes(peerB).length;

    pm.emit("notfound", peerB, {
      type: "notfound",
      payload: { inventory: [{ type: InvType.MSG_WITNESS_BLOCK, hash: hash3 }] },
    });

    // Neither peer should be synchronously re-requested while both are in NOTFOUND cooldown.
    expect(bs.getState().pendingBlocks.has(hash3Hex)).toBe(false);
    expect(getdataBlockHashes(peerA).length + getdataBlockHashes(peerB).length).toBe(
      sendsAfterFirstNotFound
    );

    await bs.stop();
  });

  test("1b(a) control: deep IBD blocks still use BASE_STALL_TIMEOUT (120s)", async () => {
    const blocks = await buildChain(12);
    const peerA = createMockSyncPeer("10.0.0.1", 8333, 12);
    const pm = createMockSyncPeerManager([peerA]);

    // Process 12 headers before start() so the node starts in genuine IBD
    // (hasCompletedInitialSync=false) with height 1 far below bestHeader (12).
    await headerSync.processHeaders(blocks.map((b) => b.header), peerA as any);
    const bs = new BlockSync(db, REGTEST, headerSync, pm as any);
    await bs.start();

    const hash1Hex = getBlockHash(blocks[0]!.header).toString("hex");
    const pending1 = bs.getState().pendingBlocks.get(hash1Hex);
    expect(pending1).toBeDefined();
    expect(pending1!.timeout).toBe(120_000);

    await bs.stop();
  });
});

describe("Cell 3b: outbound full-relay immediate refill on disconnect", () => {
  let tempDir: string;
  let manager: PeerManager;

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "hotbuns-3b-test-"));
  });

  afterEach(async () => {
    if (manager) {
      await manager.stop();
    }
    await rm(tempDir, { recursive: true, force: true });
  });

  function makeFakeConnectedPeer(host: string, port: number): Peer {
    const p = {
      host,
      port,
      state: "connected",
      handshakeComplete: true,
      bytesRecv: 0,
      bytesSent: 0,
      bestKnownHeight: 0,
      lastBlockTime: 0,
      connectedTime: Date.now(),
      disconnect: () => {
        (p as any).state = "disconnected";
        (manager as any).handlePeerDisconnect(p);
      },
      send: () => true,
      hasBlocksInFlight: () => false,
      hasPingTimedOut: () => false,
      needsPing: () => false,
      hasHeadersTimedOut: () => false,
      getTimedOutBlock: () => null,
    } as unknown as Peer;
    return p;
  }

  function installStubConnectPeer(
    mgr: PeerManager,
    opts?: { failFirstN?: number }
  ): string[] {
    const dialed: string[] = [];
    let remainingFailures = opts?.failFirstN ?? 0;
    (mgr as any).connectPeer = async (
      host: string,
      port: number,
      connectionType: ConnectionType = "full_relay"
    ): Promise<Peer> => {
      const key = `${host}:${port}`;
      dialed.push(key);
      (mgr as any).connectingPeers.add(key);
      if ((mgr as any).connectingPeerTypes) {
        (mgr as any).connectingPeerTypes.set(key, connectionType);
      }
      try {
        if (remainingFailures > 0) {
          remainingFailures--;
          throw new Error(`simulated dial failure for ${key}`);
        }
        const peer = makeFakeConnectedPeer(host, port);
        (mgr as any).peers.set(key, peer);
        (mgr as any).peerConnectionType.set(key, connectionType);
        if (connectionType !== "inbound" && connectionType !== "feeler") {
          const ng = (mgr as any).getNetGroupForAddr(host);
          (mgr as any).outboundNetGroups.add(ng);
        }
        const info = (mgr as any).knownAddresses.get(key);
        if (info) info.lastConnected = Date.now();
        return peer;
      } finally {
        (mgr as any).connectingPeers.delete(key);
        if ((mgr as any).connectingPeerTypes) {
          (mgr as any).connectingPeerTypes.delete(key);
        }
      }
    };
    return dialed;
  }

  function seedRoutableCandidates(mgr: PeerManager, count: number, octet1 = 11): string[] {
    const keys: string[] = [];
    const now = Date.now();
    for (let i = 1; i <= count; i++) {
      const host = `${octet1}.${i}.0.1`;
      const port = 8333;
      const key = `${host}:${port}`;
      mgr.injectKnownAddress(
        host,
        port,
        ServiceFlags.NODE_NETWORK | ServiceFlags.NODE_WITNESS,
        now
      );
      keys.push(key);
    }
    return keys;
  }

  test("3b: disconnecting a full-relay outbound peer immediately dials a replacement back to 8 without waiting 30s", async () => {
    manager = new PeerManager({
      params: REGTEST,
      maxOutbound: 10,
      maxInbound: 0,
      maxOutboundFullRelay: 8,
      maxOutboundBlockRelay: 0,
      datadir: tempDir,
      bestHeight: 0,
      dnsSeed: false,
      listen: false,
    });
    const dialed = installStubConnectPeer(manager);
    seedRoutableCandidates(manager, 10, 12);

    await manager.start();
    expect(manager.getFullRelayCount()).toBe(8);

    const victims = [...(manager as any).peers.values()] as Peer[];
    const victim = victims[0]!;
    const dialedBefore = dialed.length;

    // Simulate remote disconnect of one full-relay outbound peer.
    victim.disconnect("remote closed");

    // Wait briefly (<< 30s maintainInterval) for immediate replacement dial.
    await new Promise((r) => setTimeout(r, 80));

    expect(dialed.length).toBeGreaterThan(dialedBefore);
    expect(manager.getFullRelayCount()).toBe(8);
  });

  test("3b: an in-flight feeler or block-relay dial does not steal full-relay slot budget", async () => {
    manager = new PeerManager({
      params: REGTEST,
      maxOutbound: 10,
      maxInbound: 0,
      maxOutboundFullRelay: 8,
      maxOutboundBlockRelay: 2,
      datadir: tempDir,
      bestHeight: 0,
      dnsSeed: false,
      listen: false,
    });
    installStubConnectPeer(manager);
    seedRoutableCandidates(manager, 12, 13);

    (manager as any).running = true;

    // Establish 7 full-relay outbound peers.
    for (let i = 1; i <= 7; i++) {
      await manager.connectPeer(`13.${i}.0.1`, 8333, "full_relay");
    }
    expect(manager.getFullRelayCount()).toBe(7);

    // Simulate a slow in-flight feeler dial holding a slot in connectingPeers.
    (manager as any).connectingPeers.add("198.51.100.99:8333");
    if ((manager as any).connectingPeerTypes) {
      (manager as any).connectingPeerTypes.set("198.51.100.99:8333", "feeler");
    }

    await (manager as any).fillConnections();

    // Must still fill the 8th full-relay slot despite the feeler being in flight.
    expect(manager.getFullRelayCount()).toBe(8);
  });

  test("3b: single-slot full-relay refill survives more than 3 failing candidates in one pass", async () => {
    manager = new PeerManager({
      params: REGTEST,
      maxOutbound: 10,
      maxInbound: 0,
      maxOutboundFullRelay: 8,
      maxOutboundBlockRelay: 0,
      datadir: tempDir,
      bestHeight: 0,
      dnsSeed: false,
      listen: false,
    });

    // Seed 14 routable candidates across distinct /16s.
    const keys = seedRoutableCandidates(manager, 14, 14);
    installStubConnectPeer(manager);

    (manager as any).running = true;
    for (let i = 0; i < 7; i++) {
      const [host, portStr] = keys[i]!.split(":");
      await manager.connectPeer(host!, Number(portStr), "full_relay");
    }
    expect(manager.getFullRelayCount()).toBe(7);

    // Deterministically fail the first 4 replacement dials; the 5th succeeds.
    // On base master, fillConnections() only draws neededFullRelay * 3 = 3 candidates
    // so it gives up at 7 full-relay peers until the next 30s maintain() tick.
    installStubConnectPeer(manager, { failFirstN: 4 });
    await (manager as any).fillConnections();

    expect(manager.getFullRelayCount()).toBe(8);
  });

  test("3b control: disconnect does not trigger replacement dial when networkActive=false or after stop()", async () => {
    manager = new PeerManager({
      params: REGTEST,
      maxOutbound: 10,
      maxInbound: 0,
      maxOutboundFullRelay: 8,
      maxOutboundBlockRelay: 0,
      datadir: tempDir,
      bestHeight: 0,
      dnsSeed: false,
      listen: false,
    });
    const dialed = installStubConnectPeer(manager);
    seedRoutableCandidates(manager, 10, 15);

    await manager.start();
    expect(manager.getFullRelayCount()).toBe(8);

    manager.setNetworkActive(false);
    const dialedBefore = dialed.length;
    const victim = [...(manager as any).peers.values()][0] as Peer;
    victim.disconnect("remote closed");
    await new Promise((r) => setTimeout(r, 80));

    expect(dialed.length).toBe(dialedBefore);
    expect(manager.getFullRelayCount()).toBe(7);
  });
});
