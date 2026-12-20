/**
 * Deterministic 50-peer load-replay & regression tests for:
 *   1. TxIngressQueue pause/resume & BlockSync cs_main parity under 50-peer 500-tx load
 *      (including rejected block connect recovery and cli.ts wiring)
 *   2. UnionFind implicit singletons & O(|non_singletons|) Mempool.rebuildClusters()
 *      (<25ms rebuild, <80ms removeForBlock on 100,000-tx RBF-dirtied mempool +
 *      Warden split-cluster & eviction invariants)
 *   3. Chunked UTXOManager.preloadUTXOs responsiveness (>=4 macrotask ticks on 2,500 cold UTXOs)
 *   4. Safe WeakMap memoization of getTxId/getWTxId on immutable wire transactions
 *      with isolated Buffer copies and zero stale-cache risk on mutable txs
 */
import { describe, expect, test } from "bun:test";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ChainStateManager } from "../chain/state.js";
import { UTXOManager } from "../chain/utxo.js";
import { compactToBigInt, getBlockSubsidy, REGTEST } from "../consensus/params.js";
import { hash256 } from "../crypto/primitives.js";
import { Mempool, UnionFind, type MempoolEntry } from "../mempool/mempool.js";
import { decodeMempoolDump, encodeMempoolDump } from "../mempool/persist.js";
import { createCompactBlockFromBlock } from "../p2p/compact_blocks.js";
import {
  deserializeMessage,
  serializeMessage,
  type NetworkMessage,
} from "../p2p/messages.js";
import { TxIngressQueue } from "../p2p/tx_ingress.js";
import { ChainDB, type UTXOEntry } from "../storage/database.js";
import { BlockSync } from "../sync/blocks.js";
import { HeaderSync } from "../sync/headers.js";
import {
  computeMerkleRoot,
  deserializeBlock,
  getBlockHash,
  serializeBlock,
  type Block,
} from "../validation/block.js";
import * as txMod from "../validation/tx.js";
import {
  getTxId,
  getTxVSize,
  getTxWeight,
  getWTxId,
  serializeTx,
  type OutPoint,
  type Transaction,
} from "../validation/tx.js";
import { BufferReader } from "../wire/serialization.js";

const OP_TRUE_SPK = Buffer.from([0x51]); // OP_1

function makeIdBuf(index: number, salt = 0x42): Buffer {
  const buf = Buffer.alloc(32, 0);
  buf.writeUInt32LE(index >>> 0, 0);
  buf.writeUInt32LE(salt >>> 0, 28);
  return buf;
}

function makeSimpleTx(
  prevTxid: Buffer,
  vout: number,
  outValue: bigint,
  lockTime = 0,
  witness?: Buffer[],
): Transaction {
  return {
    version: 2,
    inputs: [
      {
        prevOut: { txid: prevTxid, vout },
        scriptSig: Buffer.alloc(0),
        sequence: 0xfffffffd,
        witness: witness ?? [],
      },
    ],
    outputs: [{ value: outValue, scriptPubKey: OP_TRUE_SPK }],
    lockTime,
  };
}

function makeMultiInputTx(
  prevOuts: Array<{ txid: Buffer; vout: number }>,
  outValue: bigint,
  lockTime = 0,
): Transaction {
  return {
    version: 2,
    inputs: prevOuts.map((prevOut) => ({
      prevOut,
      scriptSig: Buffer.alloc(0),
      sequence: 0xfffffffd,
      witness: [],
    })),
    outputs: [{ value: outValue, scriptPubKey: OP_TRUE_SPK }],
    lockTime,
  };
}

function encodeBip34ScriptSig(height: number): Buffer {
  if (height === 0) return Buffer.from([0x00, 0x51]);
  if (height >= 1 && height <= 16) return Buffer.from([0x50 + height, 0x51]);
  const bytes: number[] = [];
  let n = height;
  while (n > 0) {
    bytes.push(n & 0xff);
    n >>= 8;
  }
  if (bytes[bytes.length - 1]! & 0x80) bytes.push(0x00);
  return Buffer.from([bytes.length, ...bytes, 0x51]);
}

function makeCoinbase(height: number, value: bigint): Transaction {
  return {
    version: 1,
    inputs: [
      {
        prevOut: { txid: Buffer.alloc(32, 0), vout: 0xffffffff },
        scriptSig: encodeBip34ScriptSig(height),
        sequence: 0xffffffff,
        witness: [],
      },
    ],
    outputs: [{ value, scriptPubKey: OP_TRUE_SPK }],
    lockTime: 0,
  };
}

function mineRegtestBlock(
  txs: Transaction[],
  prevBlock: Buffer,
  timestamp: number,
  bits = REGTEST.powLimitBits,
): Block {
  const merkleRoot = computeMerkleRoot(txs.map((tx) => getTxId(tx)));
  const block: Block = {
    header: {
      version: 0x20000000,
      prevBlock,
      merkleRoot,
      timestamp,
      bits,
      nonce: 0,
    },
    transactions: txs,
  };
  const target = compactToBigInt(bits);
  while (
    BigInt("0x" + Buffer.from(getBlockHash(block.header)).reverse().toString("hex")) >
    target
  ) {
    block.header.nonce++;
  }
  return block;
}

function busySpin(ms: number): void {
  const end = performance.now() + ms;
  while (performance.now() < end) {
    // deterministic synchronous CPU work
  }
}

type PausableTxIngress<P, M> = TxIngressQueue<P, M> & {
  pause?: () => void;
  resume?: () => void;
  isPaused?: () => boolean;
};

type BlockSyncWithIngress = BlockSync & {
  setTxIngressQueue?: (q: { pause(): void; resume(): void } | null) => void;
};

describe("Test 1: TxIngressQueue pause/resume & BlockSync cs_main parity under 50-peer load", () => {
  test("TxIngressQueue pause()/resume() halts draining with 0 drops and preserves peer backpressure", async () => {
    const pausedPeers: string[] = [];
    const resumedPeers: string[] = [];
    const processed: string[] = [];

    const q = new TxIngressQueue<string, number>({
      process: async (peer, msg) => {
        processed.push(`${peer}:${msg}`);
      },
      sizeOf: () => 1_000,
      maxPeerBytes: 2_500,
      onPeerPause: (peer) => pausedPeers.push(peer),
      onPeerResume: (peer) => resumedPeers.push(peer),
    }) as PausableTxIngress<string, number>;

    expect(typeof q.pause).toBe("function");
    expect(typeof q.resume).toBe("function");
    expect(typeof q.isPaused).toBe("function");

    expect(q.isPaused!()).toBe(false);
    q.pause!();
    expect(q.isPaused!()).toBe(true);

    // Enqueue 4 txs for peerA (4000B > 2500B -> triggers onPeerPause) and 2 for peerB
    for (let i = 0; i < 4; i++) expect(q.enqueue("peerA", i)).toBe(true);
    for (let i = 0; i < 2; i++) expect(q.enqueue("peerB", i)).toBe(true);

    expect(q.size()).toBe(6);
    expect(q.stats.dropped).toBe(0);
    expect(pausedPeers).toEqual(["peerA"]);
    expect(q.isPeerPaused("peerA")).toBe(true);

    // Yield several macrotasks: zero items may drain while paused
    for (let i = 0; i < 5; i++) {
      await new Promise((r) => setTimeout(r, 5));
    }
    expect(processed.length).toBe(0);
    expect(q.size()).toBe(6);
    expect(q.isDraining()).toBe(false);

    // Resume: all 6 items drain cleanly and peerA is resumed
    q.resume!();
    expect(q.isPaused!()).toBe(false);
    await q.idle();

    expect(processed.length).toBe(6);
    expect(q.size()).toBe(0);
    expect(q.stats.processed).toBe(6);
    expect(q.stats.dropped).toBe(0);
    expect(resumedPeers).toEqual(["peerA"]);
    expect(q.isPeerPaused("peerA")).toBe(false);

    // Mid-drain pause: pausing while drain() is active must halt further items until resume()
    let midProcessed = 0;
    let pausedMidDrain = false;
    const midQ = new TxIngressQueue<string, number>({
      process: async () => {
        midProcessed++;
        if (midProcessed === 2) {
          midQ.pause!();
          pausedMidDrain = true;
        }
      },
    }) as PausableTxIngress<string, number>;
    for (let i = 0; i < 20; i++) midQ.enqueue(`p-${i % 4}`, i);
    await midQ.idle();
    expect(pausedMidDrain).toBe(true);
    expect(midProcessed).toBe(2);
    expect(midQ.size()).toBe(18);
    expect(midQ.isPaused!()).toBe(true);
    midQ.resume!();
    await midQ.idle();
    expect(midProcessed).toBe(20);
    expect(midQ.size()).toBe(0);

    // Predicate-only pause: flipping isPausedPredicate to false + resume() must wake queued items
    let predPaused = true;
    const predProcessed: number[] = [];
    const predQ = new TxIngressQueue<string, number>({
      process: async (_p, m) => {
        predProcessed.push(m);
      },
      isPausedPredicate: () => predPaused,
    } as ConstructorParameters<typeof TxIngressQueue<string, number>>[0] & {
      isPausedPredicate?: () => boolean;
    }) as PausableTxIngress<string, number>;
    for (let i = 0; i < 5; i++) predQ.enqueue("peerPred", i);
    await new Promise((r) => setTimeout(r, 10));
    expect(predProcessed.length).toBe(0);
    expect(predQ.size()).toBe(5);
    predPaused = false;
    predQ.resume!();
    await predQ.idle();
    expect(predProcessed).toEqual([0, 1, 2, 3, 4]);
    expect(predQ.size()).toBe(0);
  });

  test("BlockSync pauses TxIngressQueue during multi-chunk block connect under 50-peer 500-tx load and keeps timers responsive", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "hotbuns-1b-connect-starve-"));
    const db = new ChainDB(tempDir);
    await db.open();
    try {
      const chainState = new ChainStateManager(db, REGTEST);
      await chainState.load();
      const headerSync = new HeaderSync(db, REGTEST);
      headerSync.initGenesis();

      const blockSync = new BlockSync(db, REGTEST, headerSync, undefined, chainState, 1) as BlockSyncWithIngress;

      // Fund 1,100 non-coinbase UTXOs in LevelDB so block 1 exercises BOTH:
      //  - preloadUTXOs chunking (1,100 > 512 -> 3 chunks, 2 chunk yields)
      //  - coreConnectBlockChecks 512-tx yields (txIndex 512 & 1024)
      const TX_COUNT = 1_100;
      const utxoValue = 50_000n;
      const feePerTx = 1_000n;
      const txs: Transaction[] = [];
      const utxoEntry: UTXOEntry = {
        height: 0,
        coinbase: false,
        amount: utxoValue,
        scriptPubKey: OP_TRUE_SPK,
      };
      for (let i = 0; i < TX_COUNT; i++) {
        const prevTxid = makeIdBuf(i + 1, 0x91);
        await db.putUTXO(prevTxid, 0, utxoEntry);
        txs.push(makeSimpleTx(prevTxid, 0, utxoValue - feePerTx, 0));
      }

      const coinbase = makeCoinbase(
        1,
        getBlockSubsidy(1, REGTEST) + feePerTx * BigInt(TX_COUNT),
      );
      const genesis = headerSync.getBestHeader()!;
      const block1 = mineRegtestBlock(
        [coinbase, ...txs],
        Buffer.from(genesis.hash),
        genesis.header.timestamp + 600,
      );

      // Prepare 50-peer x 10-tx = 500-tx flood in TxIngressQueue
      let connectInProgress = false;
      let processedDuringConnect = 0;
      const txIngress = new TxIngressQueue<string, number>({
        process: async () => {
          if (connectInProgress) {
            processedDuringConnect++;
          }
          // Simulate brief validation work so an unpaused queue would starve setTimeout(0)
          busySpin(0.5);
        },
        yieldEveryMs: 5,
      }) as PausableTxIngress<string, number>;

      blockSync.setTxIngressQueue?.(txIngress as { pause(): void; resume(): void });

      // Enqueue 500 txs across 50 peers right as block connect starts
      for (let p = 0; p < 50; p++) {
        for (let t = 0; t < 10; t++) {
          txIngress.enqueue(`peer-${p}`, t);
        }
      }
      expect(txIngress.size()).toBe(500);

      // Measure macrotask/RPC responsiveness while connecting block1
      let probeTicks = 0;
      let lastProbe = performance.now();
      let maxProbeGapMs = 0;
      let probing = true;
      const scheduleProbe = () => {
        if (!probing) return;
        setTimeout(() => {
          const now = performance.now();
          maxProbeGapMs = Math.max(maxProbeGapMs, now - lastProbe);
          lastProbe = now;
          probeTicks++;
          scheduleProbe();
        }, 0);
      };
      scheduleProbe();

      connectInProgress = true;
      const injectErr = await blockSync.injectBlock(block1);
      connectInProgress = false;
      probing = false;

      expect(injectErr).toBeNull();
      expect(chainState.getBestBlock().height).toBe(1);
      // cs_main parity: ZERO TxIngressQueue validations may run while block connect is active
      expect(processedDuringConnect).toBe(0);
      expect(typeof blockSync.setTxIngressQueue).toBe("function");
      // Event loop remained responsive during chunked preload + 512-tx yields
      expect(probeTicks).toBeGreaterThanOrEqual(2);
      expect(maxProbeGapMs).toBeLessThan(200);

      // TxIngressQueue must automatically resume and drain all 500 queued transactions
      expect(txIngress.isPaused?.()).toBe(false);
      await txIngress.idle();
      expect(txIngress.stats.processed).toBe(500);
      expect(txIngress.size()).toBe(0);
      expect(txIngress.stats.dropped).toBe(0);
    } finally {
      await db.close();
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("BlockSync resumes TxIngressQueue even after a rejected block connect", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "hotbuns-1b-connect-reject-"));
    const db = new ChainDB(tempDir);
    await db.open();
    try {
      const chainState = new ChainStateManager(db, REGTEST);
      await chainState.load();
      const headerSync = new HeaderSync(db, REGTEST);
      headerSync.initGenesis();

      const blockSync = new BlockSync(db, REGTEST, headerSync, undefined, chainState, 1) as BlockSyncWithIngress;

      // Invalid block: coinbase inflates subsidy by +1,000,000 sats
      const genesis = headerSync.getBestHeader()!;
      const badCoinbase = makeCoinbase(1, getBlockSubsidy(1, REGTEST) + 1_000_000n);
      const badBlock = mineRegtestBlock(
        [badCoinbase],
        Buffer.from(genesis.hash),
        genesis.header.timestamp + 600,
      );

      let connectInProgress = false;
      let processedDuringConnect = 0;
      const txIngress = new TxIngressQueue<string, number>({
        process: async () => {
          if (connectInProgress) processedDuringConnect++;
        },
      }) as PausableTxIngress<string, number>;

      blockSync.setTxIngressQueue?.(txIngress as { pause(): void; resume(): void });
      for (let p = 0; p < 10; p++) {
        for (let t = 0; t < 5; t++) {
          txIngress.enqueue(`peer-${p}`, t);
        }
      }

      connectInProgress = true;
      const injectErr = await blockSync.injectBlock(badBlock);
      connectInProgress = false;

      expect(injectErr).not.toBeNull();
      expect(chainState.getBestBlock().height).toBe(0);
      expect(processedDuringConnect).toBe(0);
      expect(typeof blockSync.setTxIngressQueue).toBe("function");
      expect(txIngress.isPaused?.()).toBe(false);

      await txIngress.idle();
      expect(txIngress.stats.processed).toBe(50);
      expect(txIngress.size()).toBe(0);
    } finally {
      await db.close();
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("cli.ts wires blockSync.setTxIngressQueue(txIngress) at node startup", async () => {
    const cliSource = await readFile(join(import.meta.dir, "../cli/cli.ts"), "utf8");
    expect(cliSource).toContain("blockSync.setTxIngressQueue(txIngress)");
  });
});

describe("Test 2: UnionFind implicit singletons & O(|non_singletons|) Mempool.rebuildClusters()", () => {
  function injectEntry(
    mempool: Mempool,
    tx: Transaction,
    fee: bigint,
    dependsOnIds: string[] = [],
  ): { txid: Buffer; txidHex: string } {
    const txid = getTxId(tx);
    const txidHex = txid.toString("hex");
    const wtxid = getWTxId(tx);
    const weight = getTxWeight(tx);
    const vsize = getTxVSize(tx);
    const internal = mempool as unknown as {
      entries: Map<string, MempoolEntry>;
      outpointIndex: Map<string, string>;
      wtxidIndex: Map<string, string>;
      txidToWtxid: Map<string, string>;
      currentSize: number;
      trackEntryAdded(t: Transaction, vs: number): void;
      recordEntryOrder(id: string, e: MempoolEntry): void;
    };

    const wtxidHex = wtxid.toString("hex");
    const feeRate = Number(fee) / vsize;
    const entry: MempoolEntry = {
      tx,
      txid,
      wtxid,
      fee,
      vsize,
      weight,
      sigOpCost: 0,
      feeRate,
      addedTime: 1_700_000_000,
      height: 1_000,
      spentBy: new Set<string>(),
      dependsOn: new Set<string>(dependsOnIds),
      ancestorCount: 1,
      ancestorSize: vsize,
      descendantCount: 1,
      descendantSize: vsize,
      clusterId: txidHex,
      miningScore: feeRate,
      ephemeralDustParents: new Set<string>(),
      hasEphemeralDust: false,
    };

    internal.recordEntryOrder(txidHex, entry);
    internal.entries.set(txidHex, entry);
    internal.wtxidIndex.set(wtxidHex, txidHex);
    internal.txidToWtxid.set(txidHex, wtxidHex);
    internal.currentSize += vsize;
    internal.trackEntryAdded(tx, vsize);

    for (const inp of tx.inputs) {
      internal.outpointIndex.set(`${inp.prevOut.txid.toString("hex")}:${inp.prevOut.vout}`, txidHex);
    }
    for (const parentHex of dependsOnIds) {
      internal.entries.get(parentHex)?.spentBy.add(txidHex);
    }
    return { txid, txidHex };
  }

  test("UnionFind keeps un-unioned singletons implicit without allocating Map entries", () => {
    const uf = new UnionFind();
    const internal = uf as unknown as {
      parent: Map<string, string>;
    };

    expect(uf.find("solo-a")).toBe("solo-a");
    expect(uf.find("solo-b")).toBe("solo-b");
    expect(uf.getSize("solo-a")).toBe(1);
    expect(uf.membersOfRoot("solo-a")).toEqual(["solo-a"]);
    expect(uf.connected("solo-a", "solo-b")).toBe(false);
    expect(uf.connected("solo-a", "solo-a")).toBe(true);
    // Implicit singletons must not populate the parent map
    expect(internal.parent.size).toBe(0);

    // Unioning two elements materializes only those two
    uf.union("m1", "m2");
    expect(internal.parent.size).toBe(2);
    expect(uf.connected("m1", "m2")).toBe(true);
    expect(uf.getSize("m1")).toBe(2);
    expect(uf.getSize("solo-a")).toBe(1);
  });

  test("rebuildClusters() on 100,000-tx RBF-dirtied mempool completes <25ms, removeForBlock <80ms, with exact split clusters", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "hotbuns-1b-lazy-uf-"));
    const db = new ChainDB(tempDir);
    await db.open();
    try {
      const utxo = new UTXOManager(db);
      const mempool = new Mempool(utxo, REGTEST, 300_000_000);
      mempool.setTipHeight(1_000);

      const internal = mempool as unknown as {
        entries: Map<string, MempoolEntry>;
        clusters: { parent: Map<string, string> };
        clustersDirty: boolean;
        clusterCacheDirty: boolean;
        recalculateAllStats(): void;
        rebuildClusters(): void;
        rebuildClusterCache(): void;
        removeTransactionInternal(txid: Buffer): void;
      };

      // 1. Populate 98,500 singletons
      const SINGLETON_COUNT = 98_500;
      const blockTxs: Transaction[] = [makeCoinbase(1_001, getBlockSubsidy(1_001, REGTEST))];
      for (let i = 0; i < SINGLETON_COUNT; i++) {
        const tx = makeSimpleTx(makeIdBuf(i + 1, 0x11), 0, 10_000n, i + 1);
        injectEntry(mempool, tx, BigInt(500 + (i % 400)));
        if (i < 1_900) {
          blockTxs.push(tx);
        }
      }

      // 2. Populate ~1,500 non-singleton chained/diamond entries (300 x 5-tx chains = 1,500)
      const chainTails: Array<{ txidHex: string; parentHex: string }> = [];
      for (let c = 0; c < 300; c++) {
        let prev = injectEntry(
          mempool,
          makeSimpleTx(makeIdBuf(c + 1, 0x22), 0, 50_000n, c + 1),
          1_000n,
        );
        if (c < 100) {
          // Confirm the root of the first 100 chains in the block
          blockTxs.push(internal.entries.get(prev.txidHex)!.tx);
        }
        for (let step = 1; step < 5; step++) {
          const next = injectEntry(
            mempool,
            makeSimpleTx(prev.txid, 0, 50_000n - BigInt(step) * 2_000n, c * 10 + step),
            BigInt(1_000 + step * 500),
            [prev.txidHex],
          );
          if (step === 4) {
            chainTails.push({ txidHex: next.txidHex, parentHex: prev.txidHex });
          }
          prev = next;
        }
      }

      // 3. Explicit Warden split-cluster topologies:
      //    (a) Bridge child C spends A and B; RBF removes C -> A and B MUST split into size-1 clusters
      const aTx = makeSimpleTx(makeIdBuf(1, 0x33), 0, 50_000n, 1);
      const bTx = makeSimpleTx(makeIdBuf(2, 0x33), 0, 50_000n, 2);
      const a = injectEntry(mempool, aTx, 1_100n);
      const b = injectEntry(mempool, bTx, 1_300n);
      const cTx = makeMultiInputTx(
        [
          { txid: a.txid, vout: 0 },
          { txid: b.txid, vout: 0 },
        ],
        95_000n,
        3,
      );
      const c = injectEntry(mempool, cTx, 5_000n, [a.txidHex, b.txidHex]);

      //    (b) Parent X has two children X1, X2; removal of X -> X1 and X2 MUST split into size-1 clusters
      const xTx: Transaction = {
        version: 2,
        inputs: [
          {
            prevOut: { txid: makeIdBuf(3, 0x33), vout: 0 },
            scriptSig: Buffer.alloc(0),
            sequence: 0xfffffffd,
            witness: [],
          },
        ],
        outputs: [
          { value: 40_000n, scriptPubKey: OP_TRUE_SPK },
          { value: 40_000n, scriptPubKey: OP_TRUE_SPK },
        ],
        lockTime: 4,
      };
      const x = injectEntry(mempool, xTx, 2_000n);
      const x1 = injectEntry(mempool, makeSimpleTx(x.txid, 0, 38_000n, 5), 1_500n, [x.txidHex]);
      const x2 = injectEntry(mempool, makeSimpleTx(x.txid, 1, 37_000n, 6), 2_500n, [x.txidHex]);

      expect(internal.entries.size).toBeGreaterThanOrEqual(100_000);

      // Build clean initial state
      internal.recalculateAllStats();
      internal.rebuildClusters();
      expect(mempool.getClusterSize(a.txidHex)).toBe(3);
      expect(mempool.getClusterId(a.txidHex)).toBe(mempool.getClusterId(b.txidHex));
      expect(mempool.getClusterSize(x1.txidHex)).toBe(3);
      expect(mempool.getClusterId(x1.txidHex)).toBe(mempool.getClusterId(x2.txidHex));

      // Simulate mainnet RBF removals between blocks: leaves clustersDirty === true!
      internal.removeTransactionInternal(c.txid);
      internal.removeTransactionInternal(x.txid);
      expect(internal.clustersDirty).toBe(true);

      // Build 2,000-tx block (coinbase + 1,900 singletons + 100 chain roots)
      const block = {
        header: {
          version: 0x20000000,
          prevBlock: Buffer.alloc(32, 0),
          merkleRoot: Buffer.alloc(32, 0),
          timestamp: 1_700_000_600,
          bits: 0x207fffff,
          nonce: 0,
        },
        transactions: blockTxs,
      };

      // Measure removeForBlock on 100,000-tx RBF-dirtied mempool (hits rebuildClusters())
      const t0 = performance.now();
      mempool.removeForBlock(block);
      const removeForBlockMs = performance.now() - t0;

      expect(internal.clustersDirty).toBe(false);
      // Fails on origin/master where rebuildClusters() does 98k makeSet calls (~200-2000ms)
      expect(removeForBlockMs).toBeLessThan(80);

      // Also directly measure rebuildClusters() latency on the ~98k remaining entries
      const tRebuild0 = performance.now();
      internal.rebuildClusters();
      const rebuildMs = performance.now() - tRebuild0;
      expect(rebuildMs).toBeLessThan(25);

      // Implicit-singleton invariant: UnionFind parent map only holds non-singleton members!
      expect(internal.clusters.parent.size).toBeLessThan(5_000);

      // Warden split-cluster invariants: A, B, X1, X2 are distinct size-1 clusters
      expect(mempool.getClusterSize(a.txidHex)).toBe(1);
      expect(mempool.getClusterSize(b.txidHex)).toBe(1);
      expect(mempool.getClusterId(a.txidHex)).not.toBe(mempool.getClusterId(b.txidHex));
      expect(mempool.getClusterSize(x1.txidHex)).toBe(1);
      expect(mempool.getClusterSize(x2.txidHex)).toBe(1);
      expect(mempool.getClusterId(x1.txidHex)).not.toBe(mempool.getClusterId(x2.txidHex));

      // Verify surviving chain stats & cluster sizes:
      // Chains 0..99 had their root confirmed -> 4 surviving txs in cluster;
      // Chains 100..299 untouched -> 5 surviving txs in cluster.
      const confirmedChainTail = chainTails[0]!;
      expect(mempool.getClusterSize(confirmedChainTail.txidHex)).toBe(4);
      expect(internal.entries.get(confirmedChainTail.txidHex)!.ancestorCount).toBe(4);
      expect(internal.entries.get(confirmedChainTail.txidHex)!.descendantCount).toBe(1);

      const untouchedChainTail = chainTails[150]!;
      expect(mempool.getClusterSize(untouchedChainTail.txidHex)).toBe(5);
      expect(internal.entries.get(untouchedChainTail.txidHex)!.ancestorCount).toBe(5);
      expect(internal.entries.get(untouchedChainTail.txidHex)!.descendantCount).toBe(1);

      // Verify exact mining score & eviction order on a focused copy with the same split topologies:
      // lowest-feerate singleton (A: 1100 sat) must be evicted before higher-feerate singletons (B: 1300, X1: 1500, X2: 2500).
      const smallMp = new Mempool(utxo, REGTEST, 300_000_000);
      smallMp.setTipHeight(1_000);
      const smallInt = smallMp as unknown as {
        entries: Map<string, MempoolEntry>;
        maxSize: number;
        clustersDirty: boolean;
        recalculateAllStats(): void;
        rebuildClusters(): void;
        rebuildClusterCache(): void;
        removeTransactionInternal(txid: Buffer): void;
        evict(): void;
      };
      const sa = injectEntry(smallMp, aTx, 1_100n);
      const sb = injectEntry(smallMp, bTx, 1_300n);
      const sc = injectEntry(smallMp, cTx, 5_000n, [sa.txidHex, sb.txidHex]);
      const sx = injectEntry(smallMp, xTx, 2_000n);
      const sx1 = injectEntry(smallMp, makeSimpleTx(sx.txid, 0, 38_000n, 5), 1_500n, [sx.txidHex]);
      const sx2 = injectEntry(smallMp, makeSimpleTx(sx.txid, 1, 37_000n, 6), 2_500n, [sx.txidHex]);
      smallInt.recalculateAllStats();
      smallInt.rebuildClusters();
      smallInt.rebuildClusterCache();
      smallInt.removeTransactionInternal(sc.txid);
      smallInt.removeTransactionInternal(sx.txid);
      expect(smallInt.clustersDirty).toBe(true);
      // Unrelated coinbase-only block triggers dirty rebuildClusters()
      smallMp.removeForBlock({
        header: block.header,
        transactions: [makeCoinbase(1_002, getBlockSubsidy(1_002, REGTEST))],
      });
      expect(smallMp.getClusterSize(sa.txidHex)).toBe(1);
      expect(smallMp.getClusterSize(sb.txidHex)).toBe(1);
      expect(smallMp.getClusterSize(sx1.txidHex)).toBe(1);
      expect(smallMp.getClusterSize(sx2.txidHex)).toBe(1);
      // Evict down until 1 entry is evicted: A (lowest fee = 1100 sat) must be evicted first,
      // NOT B/X1/X2 (which would only happen if A & B were still falsely merged).
      const beforeUsage = smallMp.dynamicMemoryUsage();
      smallInt.maxSize = Math.max(1, beforeUsage - 1);
      smallInt.evict();
      expect(smallInt.entries.has(sa.txidHex)).toBe(false);
      expect(smallInt.entries.has(sb.txidHex)).toBe(true);
      expect(smallInt.entries.has(sx1.txidHex)).toBe(true);
      expect(smallInt.entries.has(sx2.txidHex)).toBe(true);
    } finally {
      await db.close();
      await rm(tempDir, { recursive: true, force: true });
    }
  });
});

describe("Test 3: Chunked UTXOManager.preloadUTXOs responsiveness", () => {
  test("preloadUTXOs loads 2,500 cold UTXOs in chunks and yields >=4 macrotask ticks", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "hotbuns-1b-preload-chunk-"));
    const db = new ChainDB(tempDir);
    await db.open();
    try {
      const COUNT = 2_500;
      const outpoints: OutPoint[] = [];
      for (let i = 0; i < COUNT; i++) {
        const txid = makeIdBuf(i + 1, 0x77);
        const amount = BigInt(10_000 + i);
        await db.putUTXO(txid, 0, {
          height: 100,
          coinbase: false,
          amount,
          scriptPubKey: OP_TRUE_SPK,
        });
        outpoints.push({ txid, vout: 0 });
      }

      // Fresh UTXOManager with cold empty cache
      const utxo = new UTXOManager(db);

      let macrotaskTicks = 0;
      let running = true;
      const tick = () => {
        if (!running) return;
        setTimeout(() => {
          if (!running) return;
          macrotaskTicks++;
          tick();
        }, 0);
      };
      tick();

      const loaded = await utxo.preloadUTXOs(outpoints);
      running = false;

      expect(loaded).toBe(COUNT);
      // 2,500 / 512 = 5 chunks -> 4 yields between chunks -> >= 4 macrotask ticks
      expect(macrotaskTicks).toBeGreaterThanOrEqual(4);

      // Verify exact coins loaded into cache
      for (let i = 0; i < COUNT; i += 250) {
        const coin = utxo.getUTXO(outpoints[i]!);
        expect(coin).not.toBeNull();
        expect(coin!.amount).toBe(BigInt(10_000 + i));
        expect(coin!.scriptPubKey.equals(OP_TRUE_SPK)).toBe(true);
      }
    } finally {
      await db.close();
      await rm(tempDir, { recursive: true, force: true });
    }
  });
});

describe("Test 4: Safe getTxId / getWTxId WeakMap memoization", () => {
  test("deserialized txs memoize getTxId/getWTxId with isolated copies while mutable txs recompute", () => {
    const witnessItem = Buffer.alloc(72, 0xaa);
    const pubkeyItem = Buffer.alloc(33, 0xbb);
    const rawTxs: Transaction[] = [makeCoinbase(1, getBlockSubsidy(1, REGTEST))];
    for (let i = 0; i < 1_000; i++) {
      rawTxs.push(
        makeSimpleTx(makeIdBuf(i + 1, 0x55), 0, 25_000n, i + 1, [witnessItem, pubkeyItem]),
      );
    }

    const block = mineRegtestBlock(
      rawTxs,
      Buffer.alloc(32, 0),
      1_700_000_000,
    );
    const wireBytes = serializeBlock(block);
    const deserializedBlock = deserializeBlock(new BufferReader(wireBytes));

    // Also test P2P tx message deserialization
    const txWire = serializeMessage(REGTEST.networkMagic, {
      type: "tx",
      payload: { tx: rawTxs[1]! },
    });
    const txMsg = deserializeMessage(
      {
        magic: txWire.readUInt32LE(0),
        command: txWire.subarray(4, 16).toString("ascii").replace(/\0+$/, ""),
        length: txWire.readUInt32LE(16),
        checksum: txWire.subarray(20, 24),
      },
      txWire.subarray(24),
    );
    expect(txMsg.type).toBe("tx");
    const wireTx = (txMsg as Extract<NetworkMessage, { type: "tx" }>).payload.tx;

    // 1. Caller mutating returned Buffer (.reverse() / .fill()) MUST NOT corrupt cached digest
    const tx0 = deserializedBlock.transactions[1]!;
    const expectedTxId = hash256(serializeTx(tx0, false));
    const expectedWTxId = hash256(serializeTx(tx0, true));

    const firstTxId = getTxId(tx0);
    const firstWTxId = getWTxId(tx0);
    expect(firstTxId.equals(expectedTxId)).toBe(true);
    expect(firstWTxId.equals(expectedWTxId)).toBe(true);

    // Mutate returned buffers in-place (simulates unsafe caller doing .reverse())
    firstTxId.reverse();
    firstTxId.fill(0x00);
    firstWTxId.reverse();
    firstWTxId.fill(0xff);

    // Subsequent calls MUST still return the exact original digests
    expect(getTxId(tx0).equals(expectedTxId)).toBe(true);
    expect(getWTxId(tx0).equals(expectedWTxId)).toBe(true);

    // Same isolation for P2P tx message
    const wireTxId = getTxId(wireTx);
    wireTxId.reverse();
    expect(getTxId(wireTx).equals(expectedTxId)).toBe(true);

    // 2. Mutable (non-deserialized) builder Transaction objects MUST recompute on in-place mutation
    const mutableTx = makeSimpleTx(makeIdBuf(999, 0x56), 0, 50_000n, 1, [
      Buffer.from([0x01, 0x02, 0x03]),
    ]);
    const origTxId = getTxId(mutableTx);
    const origWTxId = getWTxId(mutableTx);

    mutableTx.inputs[0]!.witness = [Buffer.from([0x04, 0x05, 0x06])];
    expect(getTxId(mutableTx).equals(origTxId)).toBe(true);
    expect(getWTxId(mutableTx).equals(origWTxId)).toBe(false);

    mutableTx.outputs[0]!.value = 49_000n;
    expect(getTxId(mutableTx).equals(origTxId)).toBe(false);

    // 3. Repeated getWTxId/getTxId passes over 1,000 deserialized segwit txs must be memoized
    // Prime cache on pass 1
    for (const tx of deserializedBlock.transactions) {
      getTxId(tx);
      getWTxId(tx);
    }
    const tUncached0 = performance.now();
    for (let pass = 0; pass < 10; pass++) {
      for (const tx of rawTxs) {
        getWTxId(tx);
      }
    }
    const uncachedWtxidMs = performance.now() - tUncached0;

    const tCached0 = performance.now();
    for (let pass = 0; pass < 10; pass++) {
      for (const tx of deserializedBlock.transactions) {
        getWTxId(tx);
      }
    }
    const cachedWtxidMs = performance.now() - tCached0;
    // 10,000 memoized getWTxId calls must be >=3x faster than 10,000 uncached calls
    expect(cachedWtxidMs * 3).toBeLessThan(uncachedWtxidMs);
    expect(cachedWtxidMs).toBeLessThan(20);

    // Also verify cmpctblock prefilled tx deserialization returns exact wtxid
    const cmpct = createCompactBlockFromBlock(block, 42n);
    const cmpctWire = serializeMessage(REGTEST.networkMagic, {
      type: "cmpctblock",
      payload: cmpct,
    });
    const cmpctMsg = deserializeMessage(
      {
        magic: cmpctWire.readUInt32LE(0),
        command: cmpctWire.subarray(4, 16).toString("ascii").replace(/\0+$/, ""),
        length: cmpctWire.readUInt32LE(16),
        checksum: cmpctWire.subarray(20, 24),
      },
      cmpctWire.subarray(24),
    );
    expect(cmpctMsg.type).toBe("cmpctblock");
    const prefilled0 = (cmpctMsg as Extract<NetworkMessage, { type: "cmpctblock" }>).payload
      .prefilledTxns[0]!.tx;
    const prefilledId = getTxId(prefilled0);
    prefilledId.fill(0xee);
    expect(getTxId(prefilled0).equals(hash256(serializeTx(prefilled0, false)))).toBe(true);

    // Verify wire-deserialized block, tx, cmpctblock, blocktxn, and mempool.dat entries are marked immutable
    const isTxImmutable = (txMod as { isTxImmutable?: (t: Transaction) => boolean }).isTxImmutable;
    expect(typeof isTxImmutable).toBe("function");
    expect(isTxImmutable!(tx0)).toBe(true);
    expect(isTxImmutable!(wireTx)).toBe(true);
    expect(isTxImmutable!(prefilled0)).toBe(true);
    expect(isTxImmutable!(mutableTx)).toBe(false);

    const blockTxnWire = serializeMessage(REGTEST.networkMagic, {
      type: "blocktxn",
      payload: { blockHash: getBlockHash(block.header), transactions: [rawTxs[1]!] },
    });
    const blockTxnMsg = deserializeMessage(
      {
        magic: blockTxnWire.readUInt32LE(0),
        command: blockTxnWire.subarray(4, 16).toString("ascii").replace(/\0+$/, ""),
        length: blockTxnWire.readUInt32LE(16),
        checksum: blockTxnWire.subarray(20, 24),
      },
      blockTxnWire.subarray(24),
    );
    expect(blockTxnMsg.type).toBe("blocktxn");
    const btTx = (blockTxnMsg as Extract<NetworkMessage, { type: "blocktxn" }>).payload.transactions[0]!;
    expect(isTxImmutable!(btTx)).toBe(true);

    const dumpBytes = encodeMempoolDump(
      [{ tx: rawTxs[1]!, time: 1_700_000_000n, feeDelta: 0n }],
      new Map(),
      new Set(),
      Buffer.alloc(8, 0x01),
    );
    const decodedDump = decodeMempoolDump(dumpBytes);
    expect(isTxImmutable!(decodedDump.entries[0]!.tx)).toBe(true);
  });
});
