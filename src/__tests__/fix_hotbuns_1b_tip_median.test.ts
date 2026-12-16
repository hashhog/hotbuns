/**
 * Regression tests for DONE Cell 1b(a) live mainnet tip-follow median delay:
 *   1. BIP-152 high-bandwidth negotiation (sendcmpct(true, 2)) with up to 3
 *      outbound peers after initial sync completes, plus refill on disconnect.
 *   2. Fast BIP-152 cmpctblock reconstruction from Mempool (and getblocktxn /
 *      blocktxn fallback for missing txs) dispatching connect immediately
 *      without falling back to full-block getdata.
 *   3. Prompt post-IBD tip-block hedging (~1.5s) to a second announcing peer
 *      instead of waiting for the 15s stall timeout / 30s blast.
 *   4. No repeated "IBD complete! Switching to normal operation." or per-block
 *      full LevelDB UTXO flush on every post-IBD +1 tip extension, while
 *      advancing in-memory tip BEFORE any memory-threshold flush and
 *      preserving Pattern D crash-consistency (CHAIN_STATE + UTXOs + staged
 *      heights move atomically, clean shutdown flushes, failed reorg intact).
 */

import { describe, test, expect, beforeEach, afterEach } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ChainDB, DBPrefix } from "../storage/database.js";
import { ChainStateManager } from "../chain/state.js";
import { REGTEST, compactToBigInt } from "../consensus/params.js";
import {
  type Block,
  type BlockHeader,
  getBlockHash,
  computeMerkleRoot,
  computeWitnessMerkleRoot,
  encodeBip34Height,
} from "../validation/block.js";
import { HeaderSync } from "../sync/headers.js";
import { BlockSync } from "../sync/blocks.js";
import { InvType, type NetworkMessage } from "../p2p/messages.js";
import { ServiceFlags } from "../p2p/manager.js";
import {
  createCompactBlockFromBlock,
  createBlockTxnResponse,
  COMPACT_BLOCK_VERSION_2,
  MAX_HIGH_BANDWIDTH_PEERS,
} from "../p2p/compact_blocks.js";
import { Mempool } from "../mempool/mempool.js";
import { hash256, sha256Hash } from "../crypto/primitives.js";
import { getTxId, getWTxId, type Transaction } from "../validation/tx.js";

const OP_TRUE_SCRIPT = Buffer.from([0x51]);
// Standard P2WSH(OP_TRUE): OP_0 <32-byte sha256(OP_TRUE)>
const P2WSH_OP_TRUE_SPK = Buffer.concat([
  Buffer.from([0x00, 0x20]),
  sha256Hash(OP_TRUE_SCRIPT),
]);
const REGTEST_SUBSIDY = 50_0000_0000n;

function createCoinbaseTx(
  height: number,
  extraNonce: number = 0,
  value: bigint = REGTEST_SUBSIDY
): Transaction {
  const heightScript = encodeBip34Height(height);
  return {
    version: 1,
    inputs: [
      {
        prevOut: { txid: Buffer.alloc(32, 0), vout: 0xffffffff },
        scriptSig: Buffer.concat([heightScript, Buffer.from([0xff, extraNonce & 0xff])]),
        sequence: 0xffffffff,
        witness: [],
      },
    ],
    outputs: [
      {
        value,
        scriptPubKey: P2WSH_OP_TRUE_SPK,
      },
    ],
    lockTime: 0,
  };
}

function createSpendTx(
  parentTxid: Buffer,
  vout: number,
  outputValue: bigint,
  tag: number = 0
): Transaction {
  // Standard P2WPKH output with unique 20-byte hash per tag (non-witness size >= 82 bytes)
  const spk = Buffer.alloc(22);
  spk[0] = 0x00;
  spk[1] = 0x14;
  spk[2] = tag & 0xff;
  spk[3] = 0x42;
  return {
    version: 2,
    inputs: [
      {
        prevOut: { txid: parentTxid, vout },
        scriptSig: Buffer.alloc(0),
        sequence: 0xffffffff,
        witness: [OP_TRUE_SCRIPT],
      },
    ],
    outputs: [
      {
        value: outputValue,
        scriptPubKey: spk,
      },
    ],
    lockTime: 0,
  };
}

function mineRegtestBlock(
  prevBlock: Buffer,
  timestamp: number,
  height: number,
  extraTxs: Transaction[] = [],
  extraNonce: number = 0,
  coinbaseValue: bigint = REGTEST_SUBSIDY
): Block {
  const coinbase = createCoinbaseTx(height, extraNonce, coinbaseValue);
  if (extraTxs.some((tx) => tx.inputs.some((inp) => inp.witness.length > 0))) {
    const witnessNonce = Buffer.alloc(32, 0);
    coinbase.inputs[0]!.witness = [witnessNonce];
    const wtxids = [Buffer.alloc(32, 0), ...extraTxs.map((tx) => getWTxId(tx))];
    const witnessRoot = computeWitnessMerkleRoot(wtxids);
    const commitment = hash256(Buffer.concat([witnessRoot, witnessNonce]));
    coinbase.outputs.push({
      value: 0n,
      scriptPubKey: Buffer.concat([
        Buffer.from([0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]),
        commitment,
      ]),
    });
  }
  const transactions = [coinbase, ...extraTxs];
  const txids = transactions.map((tx) => getTxId(tx));
  const merkleRoot = computeMerkleRoot(txids);
  const bits = REGTEST.powLimitBits;
  const target = compactToBigInt(bits);

  for (let nonce = 0; nonce < 2_000_000; nonce++) {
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
      return { header, transactions };
    }
  }
  throw new Error(`failed to mine regtest block at height ${height}`);
}

interface MockPeer {
  host: string;
  port: number;
  state: "connected" | "disconnected";
  connType: string;
  wtxidRelay: boolean;
  prefersHeaders: boolean;
  providesCmpctBlocks: boolean;
  requestedHbCmpctBlocks: boolean;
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

function createMockPeer(
  host: string,
  port: number,
  bestKnownHeight: number,
  opts: { connType?: string; providesCmpctBlocks?: boolean } = {}
): MockPeer {
  const peer: MockPeer = {
    host,
    port,
    state: "connected",
    connType: opts.connType ?? "full_relay",
    wtxidRelay: true,
    prefersHeaders: true,
    providesCmpctBlocks: opts.providesCmpctBlocks ?? false,
    requestedHbCmpctBlocks: false,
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

function createMockPeerManager(peers: MockPeer[]) {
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
    emit(type: string, peer: MockPeer, msg: any) {
      for (const h of handlers.get(type) ?? []) {
        h(peer, msg);
      }
    },
    removePeer(peer: MockPeer) {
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

async function waitUntil(
  cond: () => boolean,
  timeoutMs: number = 4000,
  stepMs: number = 20
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (cond()) return true;
    await new Promise((r) => setTimeout(r, stepMs));
  }
  return cond();
}

function getSentHighBandwidthSendCmpct(peer: MockPeer): NetworkMessage[] {
  return peer.sentMessages.filter(
    (m) =>
      m.type === "sendcmpct" &&
      m.payload.enabled === true &&
      m.payload.version === COMPACT_BLOCK_VERSION_2
  );
}

function getSentFullBlockGetDataHashes(peer: MockPeer): string[] {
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

describe("Cell 1b(a): post-IBD tip-follow latency (BIP-152, 1.5s hedge, non-blocking flush)", () => {
  let tempDir: string;
  let db: ChainDB;
  let headerSync: HeaderSync;
  let chainState: ChainStateManager;

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "hotbuns-1b-median-test-"));
    db = new ChainDB(join(tempDir, "blocks.db"));
    await db.open();
    headerSync = new HeaderSync(db, REGTEST);
    headerSync.initGenesis();
    chainState = new ChainStateManager(db, REGTEST);
    await chainState.load();
  });

  afterEach(async () => {
    await db.close();
    await rm(tempDir, { recursive: true, force: true });
  });

  function buildChain(count: number): Block[] {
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

  test("BIP-152 HB negotiation: promotes up to 3 outbound peers with sendcmpct(true, 2) after IBD and refills on disconnect", async () => {
    const blocks = buildChain(2);
    const out1 = createMockPeer("10.0.1.1", 8333, 2, { providesCmpctBlocks: true });
    const out2 = createMockPeer("10.0.1.2", 8333, 2, { providesCmpctBlocks: true });
    const out3 = createMockPeer("10.0.1.3", 8333, 2, { providesCmpctBlocks: true });
    const out4 = createMockPeer("10.0.1.4", 8333, 2, { providesCmpctBlocks: true });
    const in1 = createMockPeer("10.0.2.1", 51000, 2, {
      connType: "inbound",
      providesCmpctBlocks: true,
    });
    const pm = createMockPeerManager([out1, out2, out3, out4, in1]);

    // Seed initial headers BEFORE start() so initial IBD completes at height 2 (not height 0).
    await headerSync.processHeaders(
      blocks.map((b) => b.header),
      out1 as any
    );

    const bs = new BlockSync(db, REGTEST, headerSync, pm as any, chainState);
    await bs.start();

    // Peers announce BIP-152 v2 support (low-bandwidth default, like Bitcoin Core).
    for (const p of [out1, out2, out3, out4, in1]) {
      pm.emit("sendcmpct", p, {
        type: "sendcmpct",
        payload: { enabled: false, version: COMPACT_BLOCK_VERSION_2 },
      });
    }

    // Complete initial sync.
    await bs.handleBlock(out1 as any, blocks[0]!);
    await bs.handleBlock(out1 as any, blocks[1]!);
    expect(bs.isIBDComplete()).toBe(true);

    // Exactly MAX_HIGH_BANDWIDTH_PEERS (3) outbound peers must receive sendcmpct(true, 2).
    const promotedOutbound = [out1, out2, out3, out4].filter(
      (p) => getSentHighBandwidthSendCmpct(p).length > 0
    );
    expect(promotedOutbound.length).toBe(MAX_HIGH_BANDWIDTH_PEERS);
    // Inbound peer must not consume outbound HB slots while outbound peers are available.
    expect(getSentHighBandwidthSendCmpct(in1).length).toBe(0);

    // Disconnect one HB peer -> the 4th outbound peer is promoted to keep 3 HB peers.
    const toDrop = promotedOutbound[0]!;
    const remaining = [out1, out2, out3, out4].find(
      (p) => !promotedOutbound.includes(p)
    )!;
    pm.removePeer(toDrop);
    expect(getSentHighBandwidthSendCmpct(remaining).length).toBe(1);

    await bs.stop();
  });

  test("BIP-152 cmpctblock: reconstructs tip+1 directly from Mempool and connects immediately without full-block getdata", async () => {
    const blocks = buildChain(102);
    const peerA = createMockPeer("10.0.3.1", 8333, 102, { providesCmpctBlocks: true });
    const pm = createMockPeerManager([peerA]);

    await headerSync.processHeaders(
      blocks.map((b) => b.header),
      peerA as any
    );
    const bs = new BlockSync(db, REGTEST, headerSync, pm as any, chainState);
    const mempool = new Mempool(bs.getUTXOManager(), REGTEST, 1_000_000);
    bs.setMempool(mempool);
    await bs.start();

    for (const b of blocks) {
      await bs.handleBlock(peerA as any, b);
    }
    expect(bs.isIBDComplete()).toBe(true);
    expect(chainState.getBestBlock().height).toBe(102);

    // Build two valid spending transactions from mature coinbases (heights 1 and 2)
    // and insert them into the mempool.
    const tx1 = createSpendTx(getTxId(blocks[0]!.transactions[0]!), 0, REGTEST_SUBSIDY - 10_000n, 1);
    const tx2 = createSpendTx(getTxId(blocks[1]!.transactions[0]!), 0, REGTEST_SUBSIDY - 10_000n, 2);
    const r1 = await mempool.addTransaction(tx1);
    const r2 = await mempool.addTransaction(tx2);
    expect(r1.accepted).toBe(true);
    expect(r2.accepted).toBe(true);

    // Verify Mempool exposes getAllEntries() with cached wtxid for fast compact reconstruction.
    const allEntries = Array.from((mempool as any).getAllEntries?.() ?? []);
    expect(allEntries.length).toBe(2);
    for (const e of allEntries as any[]) {
      expect(Buffer.isBuffer(e.wtxid)).toBe(true);
      expect(e.wtxid.equals(getWTxId(e.tx))).toBe(true);
    }

    // Build block 103 containing coinbase + tx1 + tx2, and construct a BIP-152 cmpctblock
    // (only coinbase prefilled; tx1 and tx2 carried as 6-byte short IDs).
    const tip102 = blocks[101]!;
    const block103 = mineRegtestBlock(
      getBlockHash(tip102.header),
      tip102.header.timestamp + 600,
      103,
      [tx1, tx2],
      0,
      REGTEST_SUBSIDY + 20_000n
    );
    const cmpct = createCompactBlockFromBlock(block103, 12345n);
    expect(cmpct.prefilledTxns.length).toBe(1);
    expect(cmpct.shortIds.length).toBe(2);

    peerA.sentMessages = [];

    // Push cmpctblock directly WITHOUT prior headers (high-bandwidth push).
    pm.emit("cmpctblock", peerA, { type: "cmpctblock", payload: cmpct });

    const connected = await waitUntil(
      () => chainState.getBestBlock().height === 103,
      3000
    );
    expect(connected).toBe(true);
    // Must reconstruct directly from mempool — zero full-block getdata, zero getblocktxn!
    expect(getSentFullBlockGetDataHashes(peerA).length).toBe(0);
    expect(peerA.sentMessages.filter((m) => m.type === "getblocktxn").length).toBe(0);

    await bs.stop();
  });

  test("BIP-152 blocktxn: requests only missing tx via getblocktxn and connects immediately on blocktxn reply", async () => {
    const blocks = buildChain(102);
    const peerA = createMockPeer("10.0.4.1", 8333, 102, { providesCmpctBlocks: true });
    const pm = createMockPeerManager([peerA]);

    await headerSync.processHeaders(
      blocks.map((b) => b.header),
      peerA as any
    );
    const bs = new BlockSync(db, REGTEST, headerSync, pm as any, chainState);
    const mempool = new Mempool(bs.getUTXOManager(), REGTEST, 1_000_000);
    bs.setMempool(mempool);
    await bs.start();

    for (const b of blocks) {
      await bs.handleBlock(peerA as any, b);
    }
    expect(bs.isIBDComplete()).toBe(true);

    // Put ONLY tx1 in mempool; leave tx2 missing.
    const tx1 = createSpendTx(getTxId(blocks[0]!.transactions[0]!), 0, REGTEST_SUBSIDY - 10_000n, 3);
    const tx2 = createSpendTx(getTxId(blocks[1]!.transactions[0]!), 0, REGTEST_SUBSIDY - 10_000n, 4);
    expect((await mempool.addTransaction(tx1)).accepted).toBe(true);

    const tip102 = blocks[101]!;
    const block103 = mineRegtestBlock(
      getBlockHash(tip102.header),
      tip102.header.timestamp + 600,
      103,
      [tx1, tx2],
      0,
      REGTEST_SUBSIDY + 20_000n
    );
    const cmpct = createCompactBlockFromBlock(block103, 67890n);
    peerA.sentMessages = [];

    pm.emit("cmpctblock", peerA, { type: "cmpctblock", payload: cmpct });

    // Must request ONLY missing index [2] via getblocktxn (NOT full-block getdata).
    const gotGetBlockTxn = await waitUntil(
      () => peerA.sentMessages.some((m) => m.type === "getblocktxn"),
      2000
    );
    expect(gotGetBlockTxn).toBe(true);
    expect(getSentFullBlockGetDataHashes(peerA).length).toBe(0);

    const req = peerA.sentMessages.find((m) => m.type === "getblocktxn")!;
    expect(req.type).toBe("getblocktxn");
    if (req.type === "getblocktxn") {
      expect(req.payload.indexes).toEqual([2]);
      const resp = createBlockTxnResponse(block103, req.payload);
      expect(resp).not.toBeNull();
      pm.emit("blocktxn", peerA, { type: "blocktxn", payload: resp! });
    }

    const connected = await waitUntil(
      () => chainState.getBestBlock().height === 103,
      3000
    );
    expect(connected).toBe(true);

    await bs.stop();
  });

  test("tip-block hedging: hedges undelivered post-IBD tip+1 to a second announcing peer within ~1.5s", async () => {
    const blocks = buildChain(3);
    const peerA = createMockPeer("10.0.5.1", 8333, 2);
    const peerB = createMockPeer("10.0.5.2", 8333, 2);
    const pm = createMockPeerManager([peerA, peerB]);

    await headerSync.processHeaders(
      [blocks[0]!.header, blocks[1]!.header],
      peerA as any
    );
    const bs = new BlockSync(db, REGTEST, headerSync, pm as any, chainState);
    await bs.start();

    await bs.handleBlock(peerA as any, blocks[0]!);
    await bs.handleBlock(peerA as any, blocks[1]!);
    expect(bs.isIBDComplete()).toBe(true);

    peerA.sentMessages = [];
    peerB.sentMessages = [];

    // Peer A announces height 3 first -> immediately requested from peer A.
    const hash3Hex = getBlockHash(blocks[2]!.header).toString("hex");
    await headerSync.processHeaders([blocks[2]!.header], peerA as any);
    expect(getSentFullBlockGetDataHashes(peerA)).toContain(hash3Hex);
    expect(getSentFullBlockGetDataHashes(peerB).length).toBe(0);

    // Peer B also announces height 3 shortly afterward.
    await headerSync.processHeaders([blocks[2]!.header], peerB as any);
    expect(peerB.bestKnownHeight).toBe(3);

    // Wait for the ~1.5s hedge timer (well below the 15s stall timeout).
    const hedged = await waitUntil(
      () => getSentFullBlockGetDataHashes(peerB).includes(hash3Hex),
      2500
    );
    expect(hedged).toBe(true);

    // Peer B delivers block 3 -> tip advances immediately and peerA's in-flight count clears.
    await bs.handleBlock(peerB as any, blocks[2]!);
    expect(chainState.getBestBlock().height).toBe(3);
    expect(bs.getState().pendingBlocks.size).toBe(0);
    expect((bs as any).peerInFlight.get("10.0.5.1:8333")?.count ?? 0).toBe(0);

    await bs.stop();
  });

  test("post-IBD +1 tip extensions: no repeated 'IBD complete!' or per-block UTXO flush, immediate tip visibility, crash-safe atomic flush on shutdown", async () => {
    const blocks = buildChain(5);
    const peerA = createMockPeer("10.0.6.1", 8333, 2);
    const pm = createMockPeerManager([peerA]);

    await headerSync.processHeaders([blocks[0]!.header, blocks[1]!.header], peerA as any);
    const bs = new BlockSync(db, REGTEST, headerSync, pm as any, chainState);

    const origLog = console.log;
    let ibdCompleteLogs = 0;
    console.log = (...args: unknown[]) => {
      if (args.some((a) => typeof a === "string" && a.includes("IBD complete! Switching to normal operation."))) {
        ibdCompleteLogs++;
      }
      origLog(...args);
    };

    try {
      await bs.start();
      // Initial sync completes at height 2: logs once and flushes height 2 durably.
      await bs.handleBlock(peerA as any, blocks[0]!);
      await bs.handleBlock(peerA as any, blocks[1]!);
      expect(bs.isIBDComplete()).toBe(true);
      expect(ibdCompleteLogs).toBe(1);
      expect((await db.getChainState())?.bestHeight).toBe(2);

      // Instrument flushDirty to count flushes across 3 consecutive post-IBD +1 tip blocks.
      const utxoMgr = bs.getUTXOManager();
      const origFlushDirty = utxoMgr.flushDirty.bind(utxoMgr);
      let postIbdFlushCalls = 0;
      utxoMgr.flushDirty = async (extraOps) => {
        postIbdFlushCalls++;
        return origFlushDirty(extraOps);
      };

      for (const h of [3, 4, 5]) {
        const blk = blocks[h - 1]!;
        await headerSync.processHeaders([blk.header], peerA as any);
        await bs.handleBlock(peerA as any, blk);

        // Live in-memory tip and readers immediately reflect height h.
        expect(chainState.getBestBlock().height).toBe(h);
        expect(bs.isIBDComplete()).toBe(true);
        const hashH = getBlockHash(blk.header);
        expect((await db.getBlockHashByHeight(h))?.equals(hashH)).toBe(true);
        expect(await db.getBlock(hashH)).not.toBeNull();
        expect(await db.getUndoData(hashH)).not.toBeNull();
        expect(utxoMgr.hasUTXO({ txid: getTxId(blk.transactions[0]!), vout: 0 })).toBe(true);
      }

      // Neither "IBD complete!" nor full LevelDB flushDirty fired on these 3 +1 tip extensions.
      expect(ibdCompleteLogs).toBe(1);
      expect(postIbdFlushCalls).toBe(0);

      // Crash-consistency (Pattern D): on-disk CHAIN_STATE must NOT advance ahead of unflushed coins.
      expect((await db.getChainState())?.bestHeight).toBe(2);

      // Clean shutdown flushes dirty coins + staged heights + CHAIN_STATE atomically at height 5.
      await bs.stop();
      expect((await db.getChainState())?.bestHeight).toBe(5);
      const cb5Txid = getTxId(blocks[4]!.transactions[0]!);
      expect(await db.getUTXO(cb5Txid, 0)).not.toBeNull();
    } finally {
      console.log = origLog;
    }
  });

  test("post-IBD tip-advance latency: chainState.getBestBlock() advances BEFORE a memory-threshold LevelDB UTXO flush finishes", async () => {
    const blocks = buildChain(3);
    const peerA = createMockPeer("10.0.7.1", 8333, 2);
    const pm = createMockPeerManager([peerA]);

    await headerSync.processHeaders([blocks[0]!.header, blocks[1]!.header], peerA as any);
    // Tiny dbcache so block 3 triggers a memory-threshold flush.
    const bs = new BlockSync(db, REGTEST, headerSync, pm as any, chainState, 1, 1);
    await bs.start();

    await bs.handleBlock(peerA as any, blocks[0]!);
    await bs.handleBlock(peerA as any, blocks[1]!);
    expect(bs.isIBDComplete()).toBe(true);
    expect(chainState.getBestBlock().height).toBe(2);

    // Pause flushDirty to simulate a slow LevelDB write/compaction.
    const utxoMgr = bs.getUTXOManager();
    const origFlushDirty = utxoMgr.flushDirty.bind(utxoMgr);
    let flushEntered = false;
    let releaseFlush!: () => void;
    const flushGate = new Promise<void>((r) => {
      releaseFlush = r;
    });
    utxoMgr.flushDirty = async (extraOps) => {
      flushEntered = true;
      await flushGate;
      return origFlushDirty(extraOps);
    };

    await headerSync.processHeaders([blocks[2]!.header], peerA as any);
    const handlePromise = bs.handleBlock(peerA as any, blocks[2]!);

    const entered = await waitUntil(() => flushEntered, 3000);
    expect(entered).toBe(true);

    // Even WHILE LevelDB flush is still blocked, getblockcount/getblockchaininfo
    // (chainState.getBestBlock().height) must ALREADY see height 3!
    expect(chainState.getBestBlock().height).toBe(3);

    releaseFlush();
    await handlePromise;
    expect((await db.getChainState())?.bestHeight).toBe(3);

    await bs.stop();
  });

  test("post-IBD deferred flush + failed reorg safety (Pattern D): failed competing reorg restores unflushed active tip intact", async () => {
    const blocksA = buildChain(5);
    const peerA = createMockPeer("10.0.8.1", 8333, 2);
    const pm = createMockPeerManager([peerA]);

    await headerSync.processHeaders([blocksA[0]!.header, blocksA[1]!.header], peerA as any);
    const bs = new BlockSync(db, REGTEST, headerSync, pm as any, chainState);
    await bs.start();

    // Complete initial sync at height 2, then connect A3 and A4 with deferred flush.
    await bs.handleBlock(peerA as any, blocksA[0]!);
    await bs.handleBlock(peerA as any, blocksA[1]!);
    expect(bs.isIBDComplete()).toBe(true);

    for (const h of [3, 4]) {
      await headerSync.processHeaders([blocksA[h - 1]!.header], peerA as any);
      await bs.handleBlock(peerA as any, blocksA[h - 1]!);
    }
    expect(chainState.getBestBlock().height).toBe(4);
    expect((await db.getChainState())?.bestHeight).toBe(2);

    // Build competing fork B3, B4, B5 (heavier) where B5 has bad-cb-amount.
    const a2 = blocksA[1]!;
    const b3 = mineRegtestBlock(getBlockHash(a2.header), a2.header.timestamp + 601, 3, [], 7);
    const b4 = mineRegtestBlock(getBlockHash(b3.header), b3.header.timestamp + 601, 4, [], 7);
    const b5Bad = mineRegtestBlock(
      getBlockHash(b4.header),
      b4.header.timestamp + 601,
      5,
      [],
      7,
      REGTEST_SUBSIDY + 1_000_000n
    );

    const peerB = createMockPeer("10.0.8.2", 8333, 5);
    pm.activePeers.push(peerB);
    await headerSync.processHeaders([b3.header, b4.header, b5Bad.header], peerB as any);
    await bs.handleBlock(peerB as any, b3);
    await bs.handleBlock(peerB as any, b4);
    await bs.handleBlock(peerB as any, b5Bad);

    // Active tip must remain A4 with A4's coin still present and B3's coin absent.
    expect(chainState.getBestBlock().height).toBe(4);
    expect(chainState.getBestBlock().hash.equals(getBlockHash(blocksA[3]!.header))).toBe(true);
    expect(
      await bs.getUTXOManager().hasUTXOAsync({ txid: getTxId(blocksA[3]!.transactions[0]!), vout: 0 })
    ).toBe(true);
    expect(
      await bs.getUTXOManager().hasUTXOAsync({ txid: getTxId(b3.transactions[0]!), vout: 0 })
    ).toBe(false);

    // Extending A4 -> A5 must still connect cleanly!
    await headerSync.processHeaders([blocksA[4]!.header], peerA as any);
    await bs.handleBlock(peerA as any, blocksA[4]!);
    expect(chainState.getBestBlock().height).toBe(5);
    expect(chainState.getBestBlock().hash.equals(getBlockHash(blocksA[4]!.header))).toBe(true);

    await bs.stop();
  });

  test("post-IBD deferred flush + invalid direct extension: per-block UTXO rollback preserves unflushed valid blocks and CoinsViewCache invariants", async () => {
    const blocks = buildChain(102);
    const peerA = createMockPeer("10.0.9.1", 8333, 102);
    const pm = createMockPeerManager([peerA]);

    await headerSync.processHeaders(
      blocks.map((b) => b.header),
      peerA as any
    );
    const bs = new BlockSync(db, REGTEST, headerSync, pm as any, chainState);
    await bs.start();

    for (const b of blocks) {
      await bs.handleBlock(peerA as any, b);
    }
    expect(bs.isIBDComplete()).toBe(true);
    expect((await db.getChainState())?.bestHeight).toBe(102);

    // Connect valid post-IBD tip block 103 with deferred flush (in-memory only).
    const tip102 = blocks[101]!;
    const blk103 = mineRegtestBlock(getBlockHash(tip102.header), tip102.header.timestamp + 600, 103);
    await headerSync.processHeaders([blk103.header], peerA as any);
    await bs.handleBlock(peerA as any, blk103);
    expect(chainState.getBestBlock().height).toBe(103);
    expect((await db.getChainState())?.bestHeight).toBe(102);

    // Deliver an INVALID block 104 that spends mature coinbase 1 AND overpays coinbase (bad-cb-amount).
    // coreConnectBlockChecks mutates UTXOs during the tx loop before rejecting at step 6 (bad-cb-amount).
    const spendCb1 = createSpendTx(getTxId(blocks[0]!.transactions[0]!), 0, REGTEST_SUBSIDY - 10_000n, 9);
    const blk104Bad = mineRegtestBlock(
      getBlockHash(blk103.header),
      blk103.header.timestamp + 600,
      104,
      [spendCb1],
      1,
      REGTEST_SUBSIDY + 99_000_000n
    );
    await headerSync.processHeaders([blk104Bad.header], peerA as any);
    await bs.handleBlock(peerA as any, blk104Bad);

    // Per-block rollback must restore exact pre-104 UTXO state without discarding valid unflushed 103!
    const utxoMgr = bs.getUTXOManager();
    utxoMgr.getCoinsViewCache().debugCheckInvariants();
    expect(chainState.getBestBlock().height).toBe(103);
    expect(await utxoMgr.hasUTXOAsync({ txid: getTxId(blk103.transactions[0]!), vout: 0 })).toBe(true);
    expect(await utxoMgr.hasUTXOAsync({ txid: getTxId(blocks[0]!.transactions[0]!), vout: 0 })).toBe(true);
    expect(await utxoMgr.hasUTXOAsync({ txid: getTxId(spendCb1), vout: 0 })).toBe(false);

    // A valid block 104 spending coinbase 1 must now connect cleanly on top of 103!
    const blk104Good = mineRegtestBlock(
      getBlockHash(blk103.header),
      blk103.header.timestamp + 601,
      104,
      [spendCb1],
      2,
      REGTEST_SUBSIDY + 10_000n
    );
    await headerSync.processHeaders([blk104Good.header], peerA as any);
    await bs.handleBlock(peerA as any, blk104Good);
    expect(chainState.getBestBlock().height).toBe(104);
    utxoMgr.getCoinsViewCache().debugCheckInvariants();
    expect(await utxoMgr.hasUTXOAsync({ txid: getTxId(spendCb1), vout: 0 })).toBe(true);

    await bs.stop();
    expect((await db.getChainState())?.bestHeight).toBe(104);
  });

  test("post-IBD deferred flush + pre-connect validateBlock failure: preserves unflushed tip coins, staged height, and chainState", async () => {
    const blocks = buildChain(2);
    const peerA = createMockPeer("10.0.10.1", 8333, 2);
    const pm = createMockPeerManager([peerA]);

    await headerSync.processHeaders(blocks.map((b) => b.header), peerA as any);
    const bs = new BlockSync(db, REGTEST, headerSync, pm as any, chainState);
    await bs.start();
    await bs.handleBlock(peerA as any, blocks[0]!);
    await bs.handleBlock(peerA as any, blocks[1]!);
    expect(bs.isIBDComplete()).toBe(true);
    expect((await db.getChainState())?.bestHeight).toBe(2);

    // Connect valid post-IBD tip block 3 with deferred flush.
    const tip2 = blocks[1]!;
    const blk3 = mineRegtestBlock(getBlockHash(tip2.header), tip2.header.timestamp + 600, 3);
    const hash3 = getBlockHash(blk3.header);
    await headerSync.processHeaders([blk3.header], peerA as any);
    await bs.handleBlock(peerA as any, blk3);
    expect(chainState.getBestBlock().height).toBe(3);
    expect((await db.getChainState())?.bestHeight).toBe(2);

    // Craft block 4 with wrong BIP-34 coinbase height (999 instead of 4) so
    // validateBlock rejects it BEFORE beginBlockTx() / coreConnectBlockChecks.
    const badCb4 = createCoinbaseTx(999, 1);
    const badMerkle = computeMerkleRoot([getTxId(badCb4)]);
    const target = compactToBigInt(REGTEST.powLimitBits);
    let badHeader4!: BlockHeader;
    for (let nonce = 0; nonce < 2_000_000; nonce++) {
      const h: BlockHeader = {
        version: 4,
        prevBlock: hash3,
        merkleRoot: badMerkle,
        timestamp: blk3.header.timestamp + 600,
        bits: REGTEST.powLimitBits,
        nonce,
      };
      if (BigInt("0x" + Buffer.from(getBlockHash(h)).reverse().toString("hex")) <= target) {
        badHeader4 = h;
        break;
      }
    }
    const blk4Bad: Block = { header: badHeader4, transactions: [badCb4] };
    await headerSync.processHeaders([blk4Bad.header], peerA as any);
    await bs.handleBlock(peerA as any, blk4Bad);

    // Unflushed block 3 must remain completely intact (UTXO, staged height, chainState).
    expect(chainState.getBestBlock().height).toBe(3);
    expect(chainState.getBestBlock().hash.equals(hash3)).toBe(true);
    expect((await db.getBlockHashByHeight(3))?.equals(hash3)).toBe(true);
    expect(
      await bs.getUTXOManager().hasUTXOAsync({ txid: getTxId(blk3.transactions[0]!), vout: 0 })
    ).toBe(true);

    // Subsequent valid block 4 must connect cleanly on top of 3 without triggering a bogus reorg.
    const blk4Good = mineRegtestBlock(hash3, blk3.header.timestamp + 601, 4);
    await headerSync.processHeaders([blk4Good.header], peerA as any);
    await bs.handleBlock(peerA as any, blk4Good);
    expect(chainState.getBestBlock().height).toBe(4);

    await bs.stop();
    expect((await db.getChainState())?.bestHeight).toBe(4);
  });

  test("Pattern D staged metadata: non-flush putBlockIndex does not leak staged statusBits or dataPos ahead of coins flush", async () => {
    const blocks = buildChain(3);
    const peerA = createMockPeer("10.0.11.1", 8333, 2);
    const pm = createMockPeerManager([peerA]);

    await headerSync.processHeaders([blocks[0]!.header, blocks[1]!.header], peerA as any);
    const bs = new BlockSync(db, REGTEST, headerSync, pm as any, chainState);
    await bs.start();
    await bs.handleBlock(peerA as any, blocks[0]!);
    await bs.handleBlock(peerA as any, blocks[1]!);
    expect(bs.isIBDComplete()).toBe(true);

    // Connect post-IBD tip block 3 with deferred flush (staged in ChainDB).
    const blk3 = blocks[2]!;
    const hash3 = getBlockHash(blk3.header);
    await headerSync.processHeaders([blk3.header], peerA as any);
    await bs.handleBlock(peerA as any, blk3);
    expect((await db.getChainState())?.bestHeight).toBe(2);

    // getBlockIndex overlays staged TXS_VALID (4) | HAVE_DATA (8) | HAVE_UNDO (16) and dataPos=1.
    const overlaid = await db.getBlockIndex(hash3);
    expect(overlaid).not.toBeNull();
    expect((overlaid!.status & (4 | 8 | 16)) === (4 | 8 | 16)).toBe(true);
    expect(overlaid!.dataPos).toBe(1);

    // Simulate a non-flush read-modify-write via putBlockIndex.
    await db.putBlockIndex(hash3, overlaid!);

    // Raw LevelDB record on disk must NOT have persisted staged TXS_VALID/HAVE_DATA/HAVE_UNDO or dataPos=1!
    const rawKey = Buffer.concat([Buffer.from([DBPrefix.BLOCK_INDEX]), hash3]);
    const rawVal: Buffer = await (db as any).db.get(rawKey);
    // BlockIndex layout: height(4) + header(80) + nTx(4) + status(4) + dataPos(4)
    const rawNTx = rawVal.readUInt32LE(84);
    const rawStatus = rawVal.readUInt32LE(88);
    const rawDataPos = rawVal.readUInt32LE(92);
    expect(rawNTx).toBe(0);
    expect(rawStatus & (4 | 8 | 16)).toBe(0);
    expect(rawDataPos).toBe(0);

    // Clean shutdown flushes coins + staged metadata + CHAIN_STATE atomically.
    await bs.stop();
    const durableVal: Buffer = await (db as any).db.get(rawKey);
    expect(durableVal.readUInt32LE(84)).toBe(blk3.transactions.length);
    expect(durableVal.readUInt32LE(88) & (4 | 8 | 16)).toBe(4 | 8 | 16);
    expect(durableVal.readUInt32LE(92)).toBe(1);
  });

  test("BIP-152 unsolicited blocktxn: ignores unsolicited or duplicate blocktxn without issuing full-block getdata", async () => {
    const blocks = buildChain(3);
    const peerA = createMockPeer("10.0.12.1", 8333, 3, { providesCmpctBlocks: true });
    const pm = createMockPeerManager([peerA]);

    await headerSync.processHeaders([blocks[0]!.header, blocks[1]!.header], peerA as any);
    const bs = new BlockSync(db, REGTEST, headerSync, pm as any, chainState);
    await bs.start();
    await bs.handleBlock(peerA as any, blocks[0]!);
    await bs.handleBlock(peerA as any, blocks[1]!);
    expect(bs.isIBDComplete()).toBe(true);

    peerA.sentMessages = [];

    // Emit unsolicited blocktxn for already-connected block 2 (no getblocktxn was ever sent).
    pm.emit("blocktxn", peerA, {
      type: "blocktxn",
      payload: {
        blockHash: getBlockHash(blocks[1]!.header),
        transactions: [],
      },
    });
    await new Promise((r) => setTimeout(r, 30));

    expect(getSentFullBlockGetDataHashes(peerA).length).toBe(0);
    expect(bs.getState().pendingBlocks.size).toBe(0);

    await bs.stop();
  });
});
