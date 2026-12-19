/**
 * Regression & performance tests for:
 *   1. ScriptExecutionCache capacity (>= 250,000) and O(1) Map-order LRU eviction
 *   2. Mempool.removeForBlock O(|block| + |affected|) latency (< 150ms on >=50k txs)
 *      and exact ancestor/descendant/cluster/eviction parity
 *   3. Zero-allocation 32-bit BIP-152 SipHash-2-4 parity + <100ms fillFromMempool
 *      over 50,000 cached-wtxid entries
 *   4. BlockSync.handleCompactBlock concurrent & pending-getblocktxn dedup
 *   5. coreConnectBlockChecks periodic macrotask yield every 512 txs with consensus parity
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ChainStateManager } from "../chain/state.js";
import { UTXOManager } from "../chain/utxo.js";
import { coreConnectBlockChecks } from "../consensus/connect_block.js";
import { compactToBigInt, getBlockSubsidy, REGTEST } from "../consensus/params.js";
import {
  ecdsaSign,
  hash160,
  privateKeyToPublicKey,
} from "../crypto/primitives.js";
import { MAX_CLUSTER_COUNT, Mempool, type MempoolEntry } from "../mempool/mempool.js";
import {
  computeShortTxId,
  computeShortTxIdValue,
  createCompactBlockFromBlock,
  deriveSipHashKeys,
  PartiallyDownloadedBlock,
  ReadStatus,
} from "../p2p/compact_blocks.js";
import type { PeerManager } from "../p2p/manager.js";
import type { Peer } from "../p2p/peer.js";
import { ChainDB, type UTXOEntry } from "../storage/database.js";
import { sipHash24 } from "../storage/indexes.js";
import { BlockSync } from "../sync/blocks.js";
import { HeaderSync } from "../sync/headers.js";
import {
  computeMerkleRoot,
  getBlockHash,
  type Block,
  type BlockHeader,
} from "../validation/block.js";
import {
  DEFAULT_SCRIPT_EXECUTION_CACHE_MAX_ENTRIES,
  ScriptExecutionCache,
} from "../validation/script_execution_cache.js";
import {
  getTxId,
  getTxVSize,
  getTxWeight,
  getWTxId,
  ScriptFlags,
  SIGHASH_ALL,
  sigHashWitnessV0,
  type Transaction,
} from "../validation/tx.js";

const PRIV = Buffer.from(
  "1111111111111111111111111111111111111111111111111111111111111111",
  "hex",
);
const PUB = privateKeyToPublicKey(PRIV, true);
const PKH = hash160(PUB);
const P2WPKH_SPK = Buffer.concat([Buffer.from([0x00, 0x14]), PKH]);
const P2PKH_SPK = Buffer.concat([
  Buffer.from([0x76, 0xa9, 0x14]),
  PKH,
  Buffer.from([0x88, 0xac]),
]);
const OP_TRUE_SPK = Buffer.from([0x51]); // OP_1

const ALL_CONSENSUS_FLAGS =
  ScriptFlags.VERIFY_P2SH |
  ScriptFlags.VERIFY_WITNESS |
  ScriptFlags.VERIFY_TAPROOT |
  ScriptFlags.VERIFY_DERSIG |
  ScriptFlags.VERIFY_NULLDUMMY |
  ScriptFlags.VERIFY_CHECKLOCKTIMEVERIFY |
  ScriptFlags.VERIFY_CHECKSEQUENCEVERIFY;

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

function makeCoinbase(height: number, value: bigint): Transaction {
  return {
    version: 1,
    inputs: [
      {
        prevOut: { txid: Buffer.alloc(32, 0), vout: 0xffffffff },
        scriptSig: Buffer.from([
          0x02,
          height & 0xff,
          (height >> 8) & 0xff,
          0x51,
        ]),
        sequence: 0xffffffff,
        witness: [],
      },
    ],
    outputs: [{ value, scriptPubKey: OP_TRUE_SPK }],
    lockTime: 0,
  };
}

function makeSignedP2WPKHTx(prevTxid: Buffer, amount = 100_000n, fee = 1_000n): Transaction {
  const tx: Transaction = {
    version: 2,
    inputs: [
      {
        prevOut: { txid: prevTxid, vout: 0 },
        scriptSig: Buffer.alloc(0),
        sequence: 0xfffffffd,
        witness: [],
      },
    ],
    outputs: [
      { value: amount - fee, scriptPubKey: P2WPKH_SPK },
      { value: 0n, scriptPubKey: Buffer.from([0x6a]) },
    ],
    lockTime: 0,
  };
  const sighash = sigHashWitnessV0(tx, 0, P2PKH_SPK, amount, SIGHASH_ALL);
  const sig = Buffer.concat([ecdsaSign(sighash, PRIV), Buffer.from([SIGHASH_ALL])]);
  tx.inputs[0]!.witness = [sig, PUB];
  return tx;
}

function makeBlock(txs: Transaction[], prevBlock = Buffer.alloc(32, 0xaa), timestamp = 1_700_000_000): Block {
  const merkleRoot = computeMerkleRoot(txs.map((tx) => getTxId(tx)));
  return {
    header: {
      version: 0x20000000,
      prevBlock,
      merkleRoot,
      timestamp,
      bits: REGTEST.powLimitBits,
      nonce: 0,
    },
    transactions: txs,
  };
}

// ============================================================================
// Test 1: ScriptExecutionCache capacity (>= 250,000) and O(1) LRU eviction
// ============================================================================

describe("Test 1: ScriptExecutionCache capacity & O(1) Map-order LRU eviction", () => {
  const utxoEntry: UTXOEntry = {
    height: 100,
    coinbase: false,
    amount: 100_000n,
    scriptPubKey: P2WPKH_SPK,
  };

  test("default capacity is >= 250,000 to hold 100k+ mainnet mempool without thrashing", () => {
    expect(DEFAULT_SCRIPT_EXECUTION_CACHE_MAX_ENTRIES).toBeGreaterThanOrEqual(250_000);
    const cache = new ScriptExecutionCache();
    expect(cache.capacity).toBeGreaterThanOrEqual(250_000);
  });

  test("LRU eviction retains a hot entry accessed via has() across maxEntries subsequent cold inserts", () => {
    const CAP = 16;
    const cache = new ScriptExecutionCache(CAP);

    const hotTx = makeSimpleTx(makeIdBuf(0, 0x10), 0, 99_000n, 0, [Buffer.from([0x01])]);
    expect(cache.insert(hotTx, [utxoEntry], ALL_CONSENSUS_FLAGS)).toBe(true);

    // Fill remaining CAP - 1 slots with cold entries
    const coldBatch1: Transaction[] = [];
    for (let i = 1; i < CAP; i++) {
      const tx = makeSimpleTx(makeIdBuf(i, 0x10), 0, 99_000n, i, [Buffer.from([0x02])]);
      coldBatch1.push(tx);
      expect(cache.insert(tx, [utxoEntry], ALL_CONSENSUS_FLAGS)).toBe(true);
    }
    expect(cache.size).toBe(CAP);

    // Touch hotTx via has() so it becomes MRU; coldBatch1[0] is now LRU.
    expect(cache.has(hotTx, [utxoEntry], ALL_CONSENSUS_FLAGS)).toBe(true);

    // Insert CAP - 1 new cold entries, touching hotTx periodically (every CAP/2 inserts)
    // plus one full pass of CAP - 1 inserts immediately after the has() refresh.
    for (let i = 0; i < CAP - 1; i++) {
      const tx = makeSimpleTx(makeIdBuf(100 + i, 0x10), 0, 99_000n, 100 + i, [Buffer.from([0x03])]);
      expect(cache.insert(tx, [utxoEntry], ALL_CONSENSUS_FLAGS)).toBe(true);
    }

    // With LRU, all CAP - 1 entries of coldBatch1 were evicted and hotTx survived!
    // Under FIFO ring eviction, hotTx was evicted on the very first new insert.
    expect(cache.size).toBe(CAP);
    expect(cache.has(hotTx, [utxoEntry], ALL_CONSENSUS_FLAGS)).toBe(true);
    for (const cold of coldBatch1) {
      expect(cache.has(cold, [utxoEntry], ALL_CONSENSUS_FLAGS)).toBe(false);
    }

    // Also verify another CAP - 1 cold inserts after the has() hit above still retain hotTx
    for (let i = 0; i < CAP - 1; i++) {
      const tx = makeSimpleTx(makeIdBuf(200 + i, 0x10), 0, 99_000n, 200 + i, [Buffer.from([0x04])]);
      expect(cache.insert(tx, [utxoEntry], ALL_CONSENSUS_FLAGS)).toBe(true);
    }
    expect(cache.size).toBe(CAP);
    expect(cache.has(hotTx, [utxoEntry], ALL_CONSENSUS_FLAGS)).toBe(true);
  });

  test("insert() on existing key refreshes LRU recency while preserving flag-superset soundness", () => {
    const cache = new ScriptExecutionCache(3);
    const tx0 = makeSimpleTx(makeIdBuf(1, 0x20), 0, 99_000n);
    const tx1 = makeSimpleTx(makeIdBuf(2, 0x20), 0, 99_000n);
    const tx2 = makeSimpleTx(makeIdBuf(3, 0x20), 0, 99_000n);
    const tx3 = makeSimpleTx(makeIdBuf(4, 0x20), 0, 99_000n);

    cache.insert(tx0, [utxoEntry], ALL_CONSENSUS_FLAGS);
    cache.insert(tx1, [utxoEntry], ALL_CONSENSUS_FLAGS);
    cache.insert(tx2, [utxoEntry], ALL_CONSENSUS_FLAGS);

    // Re-inserting tx0 with a subset flag mask must keep ALL_CONSENSUS_FLAGS AND refresh recency.
    cache.insert(tx0, [utxoEntry], ScriptFlags.VERIFY_P2SH);
    cache.insert(tx3, [utxoEntry], ALL_CONSENSUS_FLAGS);

    // tx1 was LRU and gets evicted; tx0 survives with full ALL_CONSENSUS_FLAGS intact.
    expect(cache.has(tx1, [utxoEntry], ALL_CONSENSUS_FLAGS)).toBe(false);
    expect(cache.has(tx0, [utxoEntry], ALL_CONSENSUS_FLAGS)).toBe(true);
    expect(cache.has(tx2, [utxoEntry], ALL_CONSENSUS_FLAGS)).toBe(true);
    expect(cache.has(tx3, [utxoEntry], ALL_CONSENSUS_FLAGS)).toBe(true);

    // Incomparable flag masks must NEVER be bitwise-OR'd together.
    const pairCache = new ScriptExecutionCache(4);
    pairCache.insert(tx0, [utxoEntry], ScriptFlags.VERIFY_P2SH);
    pairCache.insert(tx0, [utxoEntry], ScriptFlags.VERIFY_WITNESS);
    expect(
      pairCache.has(tx0, [utxoEntry], ScriptFlags.VERIFY_P2SH | ScriptFlags.VERIFY_WITNESS),
    ).toBe(false);
    expect(pairCache.has(tx0, [utxoEntry], ScriptFlags.VERIFY_WITNESS)).toBe(true);
  });
});

// ============================================================================
// Test 2: Mempool.removeForBlock latency (<150ms on >=50k txs) & exactness
// ============================================================================

describe("Test 2: Mempool.removeForBlock latency (<150ms on 50k+ txs) & exactness", () => {
  let tempDir: string;
  let db: ChainDB;
  let utxo: UTXOManager;
  let mempool: Mempool;

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "hotbuns-removeforblock-perf-"));
    db = new ChainDB(tempDir);
    await db.open();
    utxo = new UTXOManager(db);
    mempool = new Mempool(utxo, REGTEST, 300_000_000);
    mempool.setTipHeight(1_000);
  });

  afterEach(async () => {
    await db.close();
    await rm(tempDir, { recursive: true, force: true });
  });

  /**
   * Populate internal mempool structures consistently (entries, outpointIndex,
   * wtxidIndex, clusters, clusterCache) for large-pool benchmarking & exactness
   * testing without paying 50k LevelDB UTXO setups.
   */
  function injectMempoolEntry(
    mp: Mempool,
    tx: Transaction,
    fee: bigint,
    parentTxidHexes: string[] = [],
  ): { txid: Buffer; txidHex: string; entry: MempoolEntry } {
    const internal = mp as unknown as {
      entries: Map<string, MempoolEntry>;
      outpointIndex: Map<string, string>;
      wtxidIndex: Map<string, string>;
      txidToWtxid: Map<string, string>;
      clusters: { makeSet(id: string): void; union(a: string, b: string): string };
      currentSize: number;
      recordEntryOrder(txidHex: string, entry: MempoolEntry): void;
      trackEntryAdded(tx: Transaction, vsize: number): void;
      clusterCacheDirty: boolean;
    };
    const txid = getTxId(tx);
    const txidHex = txid.toString("hex");
    const wtxid = getWTxId(tx);
    const wtxidHex = wtxid.toString("hex");
    const weight = getTxWeight(tx);
    const vsize = getTxVSize(tx);
    const feeRate = Number(fee) / vsize;

    const dependsOn = new Set(parentTxidHexes);
    const entry: MempoolEntry = {
      tx,
      txid,
      wtxid,
      fee,
      feeRate,
      vsize,
      weight,
      addedTime: 1_700_000_000,
      height: 1_000,
      spentBy: new Set(),
      dependsOn,
      ancestorCount: 1,
      ancestorSize: vsize,
      descendantCount: 1,
      descendantSize: vsize,
      clusterId: txidHex,
      miningScore: feeRate,
      ephemeralDustParents: new Set(),
      hasEphemeralDust: false,
      sigOpCost: 0,
    };

    internal.recordEntryOrder(txidHex, entry);
    internal.entries.set(txidHex, entry);
    internal.wtxidIndex.set(wtxidHex, txidHex);
    internal.txidToWtxid.set(txidHex, wtxidHex);
    internal.currentSize += vsize;
    internal.trackEntryAdded(tx, vsize);

    for (const input of tx.inputs) {
      const key = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
      internal.outpointIndex.set(key, txidHex);
    }

    internal.clusters.makeSet(txidHex);
    for (const pHex of parentTxidHexes) {
      const parent = internal.entries.get(pHex);
      if (parent) {
        parent.spentBy.add(txidHex);
        internal.clusters.union(txidHex, pHex);
      }
    }
    internal.clusterCacheDirty = true;
    return { txid, txidHex, entry };
  }

  /** Reference brute-force stats calculation independent of removeForBlock. */
  function computeReferenceStats(entries: Map<string, MempoolEntry>): Map<
    string,
    { ancestorCount: number; ancestorSize: number; descendantCount: number; descendantSize: number }
  > {
    const out = new Map<
      string,
      { ancestorCount: number; ancestorSize: number; descendantCount: number; descendantSize: number }
    >();
    for (const [id, e] of entries) {
      out.set(id, {
        ancestorCount: 1,
        ancestorSize: e.vsize,
        descendantCount: 1,
        descendantSize: e.vsize,
      });
    }
    for (const [id, e] of entries) {
      if (e.dependsOn.size === 0) continue;
      const anc = new Set<string>();
      const q = Array.from(e.dependsOn);
      for (let i = 0; i < q.length; i++) {
        const cur = q[i]!;
        if (anc.has(cur)) continue;
        const pe = entries.get(cur);
        if (!pe) continue;
        anc.add(cur);
        for (const gp of pe.dependsOn) {
          if (!anc.has(gp)) q.push(gp);
        }
      }
      const selfRef = out.get(id)!;
      let aSize = e.vsize;
      for (const aHex of anc) {
        const ae = entries.get(aHex)!;
        aSize += ae.vsize;
        const aRef = out.get(aHex)!;
        aRef.descendantCount += 1;
        aRef.descendantSize += e.vsize;
      }
      selfRef.ancestorCount = anc.size + 1;
      selfRef.ancestorSize = aSize;
    }
    return out;
  }

  test(
    "connects a 2,000-tx block against a 100,000-tx mempool in <150ms with bit-exact stats, clusters, and eviction parity",
    () => {
      const TOTAL_SINGLETONS = 100_000;
      const CONFIRMED_SINGLETONS = 1_990;
      const blockTxs: Transaction[] = [makeCoinbase(1_001, 5_000_000_000n)];

      // 1. Inject 50,000 singletons; confirm the first 1,990 of them.
      for (let i = 0; i < TOTAL_SINGLETONS; i++) {
        const tx = makeSimpleTx(makeIdBuf(i + 1, 0x31), 0, 50_000n, i);
        injectMempoolEntry(mempool, tx, BigInt(1_000 + (i % 500)));
        if (i < CONFIRMED_SINGLETONS) {
          blockTxs.push(tx);
        }
      }

      // 2. Chain A: confirmed parent -> surviving child (promoted to new singleton)
      const chainAParent = makeSimpleTx(makeIdBuf(1, 0x32), 0, 90_000n, 1);
      const aParent = injectMempoolEntry(mempool, chainAParent, 2_000n);
      const chainAChild = makeSimpleTx(aParent.txid, 0, 88_000n, 2);
      const aChild = injectMempoolEntry(mempool, chainAChild, 1_500n, [aParent.txidHex]);
      blockTxs.push(chainAParent);

      // 3. Multi-gen chain B: B0 (confirmed) -> B1 (confirmed) -> B2 -> B3 -> B4
      const b0Tx = makeSimpleTx(makeIdBuf(1, 0x33), 0, 90_000n, 10);
      const b0 = injectMempoolEntry(mempool, b0Tx, 3_000n);
      const b1Tx = makeSimpleTx(b0.txid, 0, 87_000n, 11);
      const b1 = injectMempoolEntry(mempool, b1Tx, 3_000n, [b0.txidHex]);
      const b2Tx = makeSimpleTx(b1.txid, 0, 84_000n, 12);
      const b2 = injectMempoolEntry(mempool, b2Tx, 1_200n, [b1.txidHex]);
      const b3Tx = makeSimpleTx(b2.txid, 0, 82_000n, 13);
      const b3 = injectMempoolEntry(mempool, b3Tx, 1_400n, [b2.txidHex]);
      const b4Tx = makeSimpleTx(b3.txid, 0, 80_000n, 14);
      const b4 = injectMempoolEntry(mempool, b4Tx, 4_000n, [b3.txidHex]);
      blockTxs.push(b0Tx, b1Tx);

      // 4. Diamond D: D0 (confirmed) -> D1, D2 -> D3 (all D1, D2, D3 survive)
      const d0Tx: Transaction = {
        version: 2,
        inputs: [{ prevOut: { txid: makeIdBuf(1, 0x34), vout: 0 }, scriptSig: Buffer.alloc(0), sequence: 0xfffffffd, witness: [] }],
        outputs: [
          { value: 45_000n, scriptPubKey: OP_TRUE_SPK },
          { value: 45_000n, scriptPubKey: OP_TRUE_SPK },
        ],
        lockTime: 20,
      };
      const d0 = injectMempoolEntry(mempool, d0Tx, 2_500n);
      const d1Tx = makeSimpleTx(d0.txid, 0, 43_000n, 21);
      const d1 = injectMempoolEntry(mempool, d1Tx, 1_000n, [d0.txidHex]);
      const d2Tx = makeSimpleTx(d0.txid, 1, 43_000n, 22);
      const d2 = injectMempoolEntry(mempool, d2Tx, 1_100n, [d0.txidHex]);
      const d3Tx = makeMultiInputTx(
        [{ txid: d1.txid, vout: 0 }, { txid: d2.txid, vout: 0 }],
        80_000n,
        23,
      );
      const d3 = injectMempoolEntry(mempool, d3Tx, 5_000n, [d1.txidHex, d2.txidHex]);
      blockTxs.push(d0Tx);

      // 5. Split tree S: S0 (confirmed) -> S1 (survives) and S2 (survives), disconnected after S0 confirms!
      const s0Tx: Transaction = {
        version: 2,
        inputs: [{ prevOut: { txid: makeIdBuf(1, 0x35), vout: 0 }, scriptSig: Buffer.alloc(0), sequence: 0xfffffffd, witness: [] }],
        outputs: [
          { value: 40_000n, scriptPubKey: OP_TRUE_SPK },
          { value: 40_000n, scriptPubKey: OP_TRUE_SPK },
        ],
        lockTime: 30,
      };
      const s0 = injectMempoolEntry(mempool, s0Tx, 2_000n);
      const s1Tx = makeSimpleTx(s0.txid, 0, 39_000n, 31);
      const s1 = injectMempoolEntry(mempool, s1Tx, 900n, [s0.txidHex]);
      const s2Tx = makeSimpleTx(s0.txid, 1, 38_000n, 32);
      const s2 = injectMempoolEntry(mempool, s2Tx, 1_800n, [s0.txidHex]);
      blockTxs.push(s0Tx);

      // 6. Conflict C: surviving parent C0 -> conflicting child C1 -> C2, plus surviving sibling C3
      //    Block includes an un-mempooled tx that double-spends C1's second input!
      const conflictPrevTxid = makeIdBuf(1, 0x36);
      const c0Tx: Transaction = {
        version: 2,
        inputs: [{ prevOut: { txid: makeIdBuf(2, 0x36), vout: 0 }, scriptSig: Buffer.alloc(0), sequence: 0xfffffffd, witness: [] }],
        outputs: [
          { value: 40_000n, scriptPubKey: OP_TRUE_SPK },
          { value: 40_000n, scriptPubKey: OP_TRUE_SPK },
        ],
        lockTime: 40,
      };
      const c0 = injectMempoolEntry(mempool, c0Tx, 1_500n);
      const c1Tx = makeMultiInputTx(
        [{ txid: c0.txid, vout: 0 }, { txid: conflictPrevTxid, vout: 0 }],
        70_000n,
        41,
      );
      const c1 = injectMempoolEntry(mempool, c1Tx, 1_000n, [c0.txidHex]);
      const c2Tx = makeSimpleTx(c1.txid, 0, 68_000n, 42);
      const c2 = injectMempoolEntry(mempool, c2Tx, 1_000n, [c1.txidHex]);
      const c3Tx = makeSimpleTx(c0.txid, 1, 38_000n, 43);
      const c3 = injectMempoolEntry(mempool, c3Tx, 2_200n, [c0.txidHex]);
      // Conflicting block tx spending conflictPrevTxid:0
      const blockConflictTx = makeSimpleTx(conflictPrevTxid, 0, 35_000n, 999);
      blockTxs.push(blockConflictTx);

      // Pad block to exactly 2,000 txs (plus coinbase = 2,001)
      while (blockTxs.length < 2_001) {
        blockTxs.push(makeSimpleTx(makeIdBuf(blockTxs.length, 0x39), 0, 10_000n, blockTxs.length));
      }

      // Initialize baseline stats and clean clusterCache BEFORE measuring removeForBlock
      const internal = mempool as unknown as {
        entries: Map<string, MempoolEntry>;
        recalculateAllStats(): void;
        rebuildClusters(): void;
        rebuildClusterCache(): void;
        clusterCacheDirty: boolean;
      };
      internal.recalculateAllStats();
      internal.rebuildClusters();
      internal.rebuildClusterCache();
      expect(internal.clusterCacheDirty).toBe(false);

      const block = makeBlock(blockTxs);

      // Measure removeForBlock latency
      const t0 = performance.now();
      mempool.removeForBlock(block);
      const elapsedMs = performance.now() - t0;

      // 1. Latency requirement: < 150 ms (and clean clusterCache stays clean without O(|mempool|) rebuild)
      expect(elapsedMs).toBeLessThan(150);
      expect(internal.clusterCacheDirty).toBe(false);

      // 2. Confirmed & conflicting entries removed; surviving relatives remain
      expect(internal.entries.has(aParent.txidHex)).toBe(false);
      expect(internal.entries.has(aChild.txidHex)).toBe(true);
      expect(internal.entries.has(b0.txidHex)).toBe(false);
      expect(internal.entries.has(b1.txidHex)).toBe(false);
      expect(internal.entries.has(b2.txidHex)).toBe(true);
      expect(internal.entries.has(b3.txidHex)).toBe(true);
      expect(internal.entries.has(b4.txidHex)).toBe(true);
      expect(internal.entries.has(d0.txidHex)).toBe(false);
      expect(internal.entries.has(d1.txidHex)).toBe(true);
      expect(internal.entries.has(d2.txidHex)).toBe(true);
      expect(internal.entries.has(d3.txidHex)).toBe(true);
      expect(internal.entries.has(s0.txidHex)).toBe(false);
      expect(internal.entries.has(s1.txidHex)).toBe(true);
      expect(internal.entries.has(s2.txidHex)).toBe(true);
      expect(internal.entries.has(c0.txidHex)).toBe(true);
      expect(internal.entries.has(c1.txidHex)).toBe(false);
      expect(internal.entries.has(c2.txidHex)).toBe(false);
      expect(internal.entries.has(c3.txidHex)).toBe(true);

      // 3. Exact ancestor/descendant stats parity on EVERY surviving entry
      const refStats = computeReferenceStats(internal.entries);
      for (const [id, entry] of internal.entries) {
        const ref = refStats.get(id)!;
        expect(entry.ancestorCount).toBe(ref.ancestorCount);
        expect(entry.ancestorSize).toBe(ref.ancestorSize);
        expect(entry.descendantCount).toBe(ref.descendantCount);
        expect(entry.descendantSize).toBe(ref.descendantSize);
      }

      // Spot-check specific promoted & split topologies
      const aChildLive = internal.entries.get(aChild.txidHex)!;
      expect(aChildLive.dependsOn.size).toBe(0);
      expect(aChildLive.ancestorCount).toBe(1);
      expect(aChildLive.ancestorSize).toBe(aChildLive.vsize);

      const d3Live = internal.entries.get(d3.txidHex)!;
      expect(d3Live.ancestorCount).toBe(3); // d1, d2, d3 (d0 confirmed)
      expect(d3Live.ancestorSize).toBe(
        d3Live.vsize + internal.entries.get(d1.txidHex)!.vsize + internal.entries.get(d2.txidHex)!.vsize,
      );

      const c0Live = internal.entries.get(c0.txidHex)!;
      expect(c0Live.spentBy.size).toBe(1);
      expect(c0Live.spentBy.has(c3.txidHex)).toBe(true);
      expect(c0Live.descendantCount).toBe(2); // c0 + c3 (c1, c2 conflicted out)

      // 4. Cluster & linearization parity (S1 and S2 must now be SEPARATE singleton clusters!)
      expect(mempool.getClusterId(s1.txidHex)).not.toBe(mempool.getClusterId(s2.txidHex));
      expect(mempool.getClusterSize(s1.txidHex)).toBe(1);
      expect(mempool.getClusterSize(s2.txidHex)).toBe(1);
      expect(mempool.getClusterSize(aChild.txidHex)).toBe(1);
      expect(mempool.getClusterSize(b2.txidHex)).toBe(3);
      expect(mempool.getClusterId(b2.txidHex)).toBe(mempool.getClusterId(b4.txidHex));
      expect(mempool.getClusterSize(d3.txidHex)).toBe(3);
      expect(mempool.getClusterId(d1.txidHex)).toBe(mempool.getClusterId(d3.txidHex));
      expect(mempool.getClusterSize(c0.txidHex)).toBe(2);
      expect(mempool.getClusterId(c0.txidHex)).toBe(mempool.getClusterId(c3.txidHex));

      // Verify clusterCache stayed clean & matches a fresh rebuild
      const beforeClusters = new Map<string, { size: number; score: number }>();
      for (const id of [aChild.txidHex, b2.txidHex, b4.txidHex, d1.txidHex, d3.txidHex, s1.txidHex, s2.txidHex, c0.txidHex, c3.txidHex]) {
        const cl = mempool.getCluster(id);
        expect(cl).not.toBeNull();
        beforeClusters.set(id, { size: cl!.txids.size, score: mempool.getMiningScore(id) });
      }
      internal.rebuildClusters();
      internal.rebuildClusterCache();
      for (const [id, expected] of beforeClusters) {
        const cl = mempool.getCluster(id);
        expect(cl).not.toBeNull();
        expect(cl!.txids.size).toBe(expected.size);
        expect(mempool.getMiningScore(id)).toBeCloseTo(expected.score, 9);
      }
    },
    30_000,
  );

  test("removeForBlock preserves incremental eviction order on surviving split clusters", () => {
    // S0 (confirmed) -> S1 (low fee: 100 sat) and S2 (high fee: 10,000 sat).
    // After S0 confirms, S1 and S2 become separate singleton clusters; trimming
    // to fit only 1 tx must evict S1 and retain S2.
    const s0Tx: Transaction = {
      version: 2,
      inputs: [{ prevOut: { txid: makeIdBuf(1, 0x45), vout: 0 }, scriptSig: Buffer.alloc(0), sequence: 0xfffffffd, witness: [] }],
      outputs: [
        { value: 40_000n, scriptPubKey: OP_TRUE_SPK },
        { value: 40_000n, scriptPubKey: OP_TRUE_SPK },
      ],
      lockTime: 1,
    };
    const s0 = injectMempoolEntry(mempool, s0Tx, 5_000n);
    const s1Tx = makeSimpleTx(s0.txid, 0, 39_900n, 2);
    const s1 = injectMempoolEntry(mempool, s1Tx, 100n, [s0.txidHex]);
    const s2Tx = makeSimpleTx(s0.txid, 1, 30_000n, 3);
    const s2 = injectMempoolEntry(mempool, s2Tx, 10_000n, [s0.txidHex]);

    const internal = mempool as unknown as {
      entries: Map<string, MempoolEntry>;
      recalculateAllStats(): void;
      rebuildClusters(): void;
      rebuildClusterCache(): void;
      evict(): void;
      maxSize: number;
      currentUsage: number;
      clusterCacheDirty: boolean;
    };
    internal.recalculateAllStats();
    internal.rebuildClusters();
    internal.rebuildClusterCache();

    const block = makeBlock([makeCoinbase(1_001, 5_000_000_000n), s0Tx]);
    mempool.removeForBlock(block);
    expect(internal.clusterCacheDirty).toBe(false);

    // Force eviction of exactly one surviving transaction from the incremental clusterCache
    internal.maxSize = Math.max(1, internal.currentUsage - 1);
    internal.evict();

    expect(internal.entries.has(s1.txidHex)).toBe(false);
    expect(internal.entries.has(s2.txidHex)).toBe(true);
  });

  test("removeForBlock after a removal that left the union-find stale (dirty)", async () => {
    type InternalMempool = {
      entries: Map<string, MempoolEntry>;
      recalculateAllStats(): void;
      rebuildClusters(): void;
      rebuildClusterCache(): void;
      removeTransactionInternal(txid: Buffer): void;
      clusterCacheDirty: boolean;
    };

    const assertMatchesFreshRebuild = (mp: Mempool, survivingIds: string[]) => {
      const mpInternal = mp as unknown as InternalMempool;
      const before = new Map<
        string,
        { clusterSize: number; members: string[]; score: number }
      >();
      for (const id of survivingIds) {
        const cl = mp.getCluster(id);
        expect(cl).not.toBeNull();
        before.set(id, {
          clusterSize: mp.getClusterSize(id),
          members: Array.from(cl!.txids).sort(),
          score: mp.getMiningScore(id),
        });
      }
      const usageBefore = mp.dynamicMemoryUsage();

      mpInternal.rebuildClusters();
      mpInternal.rebuildClusterCache();

      expect(mp.dynamicMemoryUsage()).toBe(usageBefore);
      for (const id of survivingIds) {
        const expected = before.get(id)!;
        const fresh = mp.getCluster(id);
        expect(fresh).not.toBeNull();
        expect(mp.getClusterSize(id)).toBe(expected.clusterSize);
        expect(Array.from(fresh!.txids).sort()).toEqual(expected.members);
        expect(mp.getMiningScore(id)).toBeCloseTo(expected.score, 9);
      }
    };

    // Variant 1 (Warden repro 1): clean cluster cache, then removeTransactionInternal(C)
    // where C spends A and B, then removeForBlock of an unrelated tx Y.
    {
      const mp1 = new Mempool(utxo, REGTEST, 300_000_000);
      mp1.setTipHeight(1_000);
      const internal1 = mp1 as unknown as InternalMempool;

      const aTx = makeSimpleTx(makeIdBuf(1, 0x81), 0, 50_000n, 1);
      const bTx = makeSimpleTx(makeIdBuf(2, 0x81), 0, 50_000n, 2);
      const a = injectMempoolEntry(mp1, aTx, 1_000n);
      const b = injectMempoolEntry(mp1, bTx, 1_200n);
      const cTx = makeMultiInputTx(
        [
          { txid: a.txid, vout: 0 },
          { txid: b.txid, vout: 0 },
        ],
        95_000n,
        3,
      );
      const c = injectMempoolEntry(mp1, cTx, 5_000n, [a.txidHex, b.txidHex]);
      const yTx = makeSimpleTx(makeIdBuf(3, 0x81), 0, 40_000n, 4);
      injectMempoolEntry(mp1, yTx, 900n);

      internal1.recalculateAllStats();
      internal1.rebuildClusters();
      internal1.rebuildClusterCache();
      expect(internal1.clusterCacheDirty).toBe(false);
      expect(mp1.getClusterSize(a.txidHex)).toBe(3);
      expect(mp1.getClusterId(a.txidHex)).toBe(mp1.getClusterId(b.txidHex));

      internal1.removeTransactionInternal(c.txid);
      mp1.removeForBlock(makeBlock([makeCoinbase(1_001, 5_000_000_000n), yTx]));

      expect(mp1.getClusterSize(a.txidHex)).toBe(1);
      expect(mp1.getClusterSize(b.txidHex)).toBe(1);
      expect(mp1.getClusterId(a.txidHex)).not.toBe(mp1.getClusterId(b.txidHex));
      assertMatchesFreshRebuild(mp1, [a.txidHex, b.txidHex]);
    }

    // Variant 2 (Warden repro 2): clean cluster cache, parent X of surviving children X1, X2
    // removed alone via removeTransactionInternal(X), then removeForBlock of unrelated tx Y.
    {
      const mp2 = new Mempool(utxo, REGTEST, 300_000_000);
      mp2.setTipHeight(1_000);
      const internal2 = mp2 as unknown as InternalMempool;

      const xTx: Transaction = {
        version: 2,
        inputs: [
          {
            prevOut: { txid: makeIdBuf(1, 0x82), vout: 0 },
            scriptSig: Buffer.alloc(0),
            sequence: 0xfffffffd,
            witness: [],
          },
        ],
        outputs: [
          { value: 45_000n, scriptPubKey: OP_TRUE_SPK },
          { value: 45_000n, scriptPubKey: OP_TRUE_SPK },
        ],
        lockTime: 10,
      };
      const x = injectMempoolEntry(mp2, xTx, 2_000n);
      const x1Tx = makeSimpleTx(x.txid, 0, 44_000n, 11);
      const x1 = injectMempoolEntry(mp2, x1Tx, 1_000n, [x.txidHex]);
      const x2Tx = makeSimpleTx(x.txid, 1, 43_500n, 12);
      const x2 = injectMempoolEntry(mp2, x2Tx, 1_500n, [x.txidHex]);
      const yTx = makeSimpleTx(makeIdBuf(2, 0x82), 0, 30_000n, 13);
      injectMempoolEntry(mp2, yTx, 800n);

      internal2.recalculateAllStats();
      internal2.rebuildClusters();
      internal2.rebuildClusterCache();
      expect(internal2.clusterCacheDirty).toBe(false);
      expect(mp2.getClusterSize(x1.txidHex)).toBe(3);

      internal2.removeTransactionInternal(x.txid);
      mp2.removeForBlock(makeBlock([makeCoinbase(1_001, 5_000_000_000n), yTx]));

      expect(mp2.getClusterSize(x1.txidHex)).toBe(1);
      expect(mp2.getClusterSize(x2.txidHex)).toBe(1);
      expect(mp2.getClusterId(x1.txidHex)).not.toBe(mp2.getClusterId(x2.txidHex));
      assertMatchesFreshRebuild(mp2, [x1.txidHex, x2.txidHex]);
    }

    // Variant 3: public removeTransaction(C) -> intermediate getInfo() (which triggers
    // rebuildClusterCache() and clears clusterCacheDirty) -> coinbase-only removeForBlock.
    {
      const mp3 = new Mempool(utxo, REGTEST, 300_000_000);
      mp3.setTipHeight(1_000);
      const internal3 = mp3 as unknown as InternalMempool;

      const aTx = makeSimpleTx(makeIdBuf(1, 0x83), 0, 50_000n, 21);
      const bTx = makeSimpleTx(makeIdBuf(2, 0x83), 0, 50_000n, 22);
      const a = injectMempoolEntry(mp3, aTx, 1_100n);
      const b = injectMempoolEntry(mp3, bTx, 1_300n);
      const cTx = makeMultiInputTx(
        [
          { txid: a.txid, vout: 0 },
          { txid: b.txid, vout: 0 },
        ],
        96_000n,
        23,
      );
      const c = injectMempoolEntry(mp3, cTx, 4_000n, [a.txidHex, b.txidHex]);

      internal3.recalculateAllStats();
      internal3.rebuildClusters();
      internal3.rebuildClusterCache();

      mp3.removeTransaction(c.txid, true);
      expect(internal3.clusterCacheDirty).toBe(true);
      // Calling getInfo() invokes dynamicMemoryUsage() -> rebuildClusterCache().
      expect(mp3.getInfo().size).toBe(2);
      mp3.removeForBlock(makeBlock([makeCoinbase(1_001, 5_000_000_000n)]));

      expect(mp3.getClusterSize(a.txidHex)).toBe(1);
      expect(mp3.getClusterSize(b.txidHex)).toBe(1);
      expect(mp3.getClusterId(a.txidHex)).not.toBe(mp3.getClusterId(b.txidHex));
      assertMatchesFreshRebuild(mp3, [a.txidHex, b.txidHex]);
    }

    // Variant 4: end-to-end public addTransaction RBF eviction + removeForBlock(Y) +
    // checkClusterSizeLimit policy parity (surviving unbridged parent A is NOT falsely
    // rejected as too-large-cluster by B's 62-tx cluster).
    {
      const P2A_SPK = Buffer.from([0x51, 0x02, 0x4e, 0x73]);
      const utxoRbf = new UTXOManager(db);
      const mpRbf = new Mempool(utxoRbf, REGTEST, 300_000_000);
      mpRbf.setTipHeight(1_000);

      const addConfirmedP2A = (slot: number, amount = 10_000_000n): Buffer => {
        const prevTxid = makeIdBuf(slot, 0x84);
        utxoRbf.getCoinsViewCache().addCoin(
          { txid: prevTxid, vout: 0 },
          { txOut: { value: amount, scriptPubKey: P2A_SPK }, height: 100, isCoinbase: false },
          false,
        );
        return prevTxid;
      };
      const makeStdP2ATx = (
        prevOuts: Array<{ txid: Buffer; vout: number }>,
        outValue: bigint,
        tag: number,
      ): Transaction => ({
        version: 2,
        inputs: prevOuts.map((prevOut) => ({
          prevOut,
          scriptSig: Buffer.alloc(0),
          sequence: 0xfffffffd,
          witness: [],
        })),
        outputs: [
          { value: outValue, scriptPubKey: P2A_SPK },
          {
            value: 0n,
            scriptPubKey: Buffer.from([0x6a, 0x04, tag & 0xff, (tag >> 8) & 0xff, 0, 0]),
          },
        ],
        lockTime: 0,
      });

      const fundA = addConfirmedP2A(1);
      const fundB0 = addConfirmedP2A(2);
      const fundY = addConfirmedP2A(3);

      const aTx = makeStdP2ATx([{ txid: fundA, vout: 0 }], 9_999_000n, 1);
      expect((await mpRbf.addTransaction(aTx)).accepted).toBe(true);
      const aId = getTxId(aTx);
      const aIdHex = aId.toString("hex");

      // Build a (MAX_CLUSTER_COUNT - 3) = 61-tx chain B_0 -> ... -> B_60.
      const chainLen = MAX_CLUSTER_COUNT - 3;
      let prevB = fundB0;
      let valB = 10_000_000n;
      let b0IdHex = "";
      for (let i = 0; i < chainLen; i++) {
        valB -= 1_000n;
        const bTx = makeStdP2ATx([{ txid: prevB, vout: 0 }], valB, 100 + i);
        expect((await mpRbf.addTransaction(bTx)).accepted).toBe(true);
        prevB = getTxId(bTx);
        if (i === 0) b0IdHex = prevB.toString("hex");
      }

      const yTx = makeStdP2ATx([{ txid: fundY, vout: 0 }], 9_999_000n, 500);
      expect((await mpRbf.addTransaction(yTx)).accepted).toBe(true);

      // Bridge A and B_60 with C -> merged cluster size = 1 + 61 + 1 = 63 (<= 64).
      const cTx = makeStdP2ATx(
        [
          { txid: aId, vout: 0 },
          { txid: prevB, vout: 0 },
        ],
        9_999_000n + valB - 2_000n,
        600,
      );
      expect((await mpRbf.addTransaction(cTx)).accepted).toBe(true);
      const cIdHex = getTxId(cTx).toString("hex");
      expect(mpRbf.getCluster(aIdHex)).not.toBeNull();
      expect(mpRbf.getClusterSize(aIdHex)).toBe(MAX_CLUSTER_COUNT - 1);

      // Replace C via RBF with C' spending ONLY B_60 (detaching A!).
      const cPrimeTx = makeStdP2ATx([{ txid: prevB, vout: 0 }], valB - 25_000n, 601);
      const rbfRes = await mpRbf.addTransaction(cPrimeTx);
      expect(rbfRes.accepted).toBe(true);
      expect(rbfRes.replaced).toEqual([cIdHex]);

      // Confirm unrelated Y via removeForBlock.
      mpRbf.removeForBlock(makeBlock([makeCoinbase(1_001, 5_000_000_000n), yTx]));

      expect(mpRbf.getClusterSize(aIdHex)).toBe(1);
      expect(mpRbf.getClusterSize(b0IdHex)).toBe(chainLen + 1);
      expect(mpRbf.getClusterId(aIdHex)).not.toBe(mpRbf.getClusterId(b0IdHex));

      // Policy gate proof: adding 3 descendants onto A must succeed (cluster size = 4 <= 64),
      // whereas a stale union-find keeping A joined to B's 62-tx cluster rejects at 65 > 64.
      let prevA = aId;
      let valA = 9_999_000n;
      const aSurviving = [aIdHex];
      for (let i = 0; i < 3; i++) {
        valA -= 1_000n;
        const childATx = makeStdP2ATx([{ txid: prevA, vout: 0 }], valA, 700 + i);
        const childRes = await mpRbf.addTransaction(childATx);
        expect(childRes.error).toBeUndefined();
        expect(childRes.accepted).toBe(true);
        prevA = getTxId(childATx);
        aSurviving.push(prevA.toString("hex"));
      }
      expect(mpRbf.getClusterSize(aIdHex)).toBe(4);
      assertMatchesFreshRebuild(mpRbf, [...aSurviving, b0IdHex]);
    }
  });

  test("addTransaction always populates MempoolEntry.wtxid Buffer equal to getWTxId(tx)", async () => {
    const prevTxid = makeIdBuf(77, 0x44);
    utxo.getCoinsViewCache().addCoin(
      { txid: prevTxid, vout: 0 },
      { txOut: { value: 100_000n, scriptPubKey: P2WPKH_SPK }, height: 100, isCoinbase: false },
      false,
    );
    const tx = makeSignedP2WPKHTx(prevTxid);
    const res = await mempool.addTransaction(tx);
    expect(res.accepted).toBe(true);
    const entry = mempool.getTransaction(getTxId(tx));
    expect(entry).not.toBeNull();
    expect(Buffer.isBuffer(entry!.wtxid)).toBe(true);
    expect(entry!.wtxid!.equals(getWTxId(tx))).toBe(true);
  });
});

// ============================================================================
// Test 3: 32-bit BIP-152 SipHash-2-4 fast path, handleCompactBlock dedup,
//         and coreConnectBlockChecks periodic macrotask yielding
// ============================================================================

describe("Test 3: BIP-152 SipHash-2-4 fast path, handleCompactBlock dedup, & connectBlock yield", () => {
  test("computeShortTxId / computeShortTxIdValue match reference SipHash-2-4 test vectors bit-for-bit", () => {
    // Official Aumasson-Bernstein SipHash-2-4 key: 00 01 02 ... 0f
    const k0 = 0x0706050403020100n;
    const k1 = 0x0f0e0d0c0b0a0908n;

    // Known reference vectors (truncated to 48 bits)
    expect(computeShortTxIdValue(k0, k1, Buffer.alloc(0))).toBe(0x726fdb47dd0e0e31n & 0xffffffffffffn);
    const vec15 = Buffer.from(Array.from({ length: 15 }, (_, i) => i));
    expect(computeShortTxIdValue(k0, k1, vec15)).toBe(0xa129ca6149be45e5n & 0xffffffffffffn);
    const vec32 = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
    expect(computeShortTxIdValue(k0, k1, vec32)).toBe(0x7127512f72f27ccen & 0xffffffffffffn);

    // Exhaustive lengths 0..64 against reference BigInt sipHash24
    for (let len = 0; len <= 64; len++) {
      const msg = Buffer.from(Array.from({ length: len }, (_, i) => (i * 13 + 7) & 0xff));
      const expected = sipHash24(k0, k1, msg) & 0xffffffffffffn;
      const actualVal = computeShortTxIdValue(k0, k1, msg);
      expect(actualVal).toBe(expected);

      const actualBuf = computeShortTxId(k0, k1, msg);
      expect(actualBuf.length).toBe(6);
      const expectedBuf = Buffer.alloc(8);
      expectedBuf.writeBigUInt64LE(expected, 0);
      expect(actualBuf.equals(expectedBuf.subarray(0, 6))).toBe(true);
    }

    // Extreme carry / high-bit boundary keys and 100 deterministic 32-byte wtxids
    const edgeKeys: Array<[bigint, bigint]> = [
      [0n, 0n],
      [0xffffffffffffffffn, 0xffffffffffffffffn],
      [0x8000000080000000n, 0x7fffffff7fffffffn],
      [0xffffffff00000001n, 0x00000001ffffffffn],
      deriveSipHashKeys(Buffer.alloc(80, 0x5a), 0xfedcba9876543210n),
    ];
    for (const [ek0, ek1] of edgeKeys) {
      for (let i = 0; i < 25; i++) {
        const wtxid = Buffer.alloc(32);
        for (let b = 0; b < 32; b++) {
          wtxid[b] = (i * 37 + b * 17 + 0xa5) & 0xff;
        }
        const expected = sipHash24(ek0, ek1, wtxid) & 0xffffffffffffn;
        expect(computeShortTxIdValue(ek0, ek1, wtxid)).toBe(expected);
        const buf = computeShortTxId(ek0, ek1, wtxid);
        const expBuf = Buffer.alloc(8);
        expBuf.writeBigUInt64LE(expected, 0);
        expect(buf.equals(expBuf.subarray(0, 6))).toBe(true);
      }
    }
  });

  test("PartiallyDownloadedBlock.fillFromMempool scans 50,000 cached-wtxid entries in <100ms", () => {
    const POOL_SIZE = 50_000;
    const entries: MempoolEntry[] = new Array(POOL_SIZE);

    for (let i = 0; i < POOL_SIZE; i++) {
      const tx = makeSimpleTx(makeIdBuf(i + 1, 0x51), 0, 50_000n, i);
      const txid = makeIdBuf(i + 1, 0x52);
      const wtxid = makeIdBuf(i + 1, 0x53);
      entries[i] = {
        tx,
        txid,
        wtxid,
        fee: 1_000n,
        feeRate: 10,
        vsize: 100,
        weight: 400,
        addedTime: 1_700_000_000,
        height: 1_000,
        spentBy: new Set(),
        dependsOn: new Set(),
        ancestorCount: 1,
        ancestorSize: 100,
        descendantCount: 1,
        descendantSize: 100,
        clusterId: "",
        miningScore: 10,
        ephemeralDustParents: new Set(),
        hasEphemeralDust: false,
        sigOpCost: 0,
      };
    }

    // Build compact block containing 200 matches from the pool + 1 missing tx
    // (the 1 missing tx guarantees fillFromMempool must scan ALL 50,000 entries).
    const header: BlockHeader = {
      version: 0x20000000,
      prevBlock: Buffer.alloc(32, 0x11),
      merkleRoot: Buffer.alloc(32, 0x22),
      timestamp: 1_700_000_000,
      bits: REGTEST.powLimitBits,
      nonce: 42,
    };
    const nonce = 0x123456789abcdef0n;
    const headerBuf = Buffer.alloc(80);
    headerBuf.writeInt32LE(header.version, 0);
    header.prevBlock.copy(headerBuf, 4);
    header.merkleRoot.copy(headerBuf, 36);
    headerBuf.writeUInt32LE(header.timestamp, 68);
    headerBuf.writeUInt32LE(header.bits, 72);
    headerBuf.writeUInt32LE(header.nonce, 76);
    const [k0, k1] = deriveSipHashKeys(headerBuf, nonce);

    const shortIds: Buffer[] = [];
    for (let i = 0; i < 200; i++) {
      const pick = entries[i * 250]!;
      shortIds.push(computeShortTxId(k0, k1, pick.wtxid!));
    }
    const missingWtxid = makeIdBuf(999_999, 0x59);
    shortIds.push(computeShortTxId(k0, k1, missingWtxid));

    const payload = {
      header,
      nonce,
      shortIds,
      prefilledTxns: [{ index: 0, tx: makeCoinbase(1_001, 5_000_000_000n) }],
    };

    const mockMempool = {
      getTransaction: () => null,
      getAllEntries: () => entries,
    };

    // Warm up JIT with a small 100-entry scan first
    const warmPartial = new PartiallyDownloadedBlock(payload, "00".repeat(32));
    expect(warmPartial.initData(payload)).toBe(ReadStatus.OK);
    warmPartial.fillFromMempool({ getTransaction: () => null, getAllEntries: () => entries.slice(0, 100) });

    // Measured full 50,000-entry scan
    const partial = new PartiallyDownloadedBlock(payload, "11".repeat(32));
    expect(partial.initData(payload)).toBe(ReadStatus.OK);

    const t0 = performance.now();
    const missing = partial.fillFromMempool(mockMempool);
    const elapsedMs = performance.now() - t0;

    expect(missing).toEqual([201]); // only the 1 non-mempool tx is missing
    expect(partial.mempoolCount).toBe(200);
    expect(elapsedMs).toBeLessThan(100);
  });

  test("BlockSync.handleCompactBlock deduplicates concurrent & pending-getblocktxn announcements across peers", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "hotbuns-cmpct-dedup-"));
    const db = new ChainDB(tempDir);
    await db.open();
    try {
      const chainState = new ChainStateManager(db, REGTEST);
      await chainState.load();
      const headerSync = new HeaderSync(db, REGTEST);
      headerSync.initGenesis();
      const disconnectHandlers: Array<(peer: Peer) => void> = [];
      const mockPeerManager = {
        onMessage(type: string, handler: (peer: Peer, msg: unknown) => void) {
          if (type === "__disconnect__") disconnectHandlers.push(handler as (peer: Peer) => void);
        },
        getConnectedPeers() {
          return [];
        },
      };
      const bs = new BlockSync(db, REGTEST, headerSync, undefined, chainState);
      bs.registerWithPeerManager(mockPeerManager as unknown as PeerManager);

      // Build a block at height 1 extending genesis, with 1 tx missing from mempool
      const genesisHeader = headerSync.getBestHeader()!;
      const genesisHash = Buffer.from(genesisHeader.hash);
      const missingTx = makeSimpleTx(makeIdBuf(1, 0x61), 0, 50_000n, 1);
      const block1 = makeBlock(
        [makeCoinbase(1, getBlockSubsidy(1, REGTEST)), missingTx],
        genesisHash,
        genesisHeader.header.timestamp + 600,
      );
      const target = compactToBigInt(block1.header.bits);
      while (BigInt("0x" + Buffer.from(getBlockHash(block1.header)).reverse().toString("hex")) > target) {
        block1.header.nonce++;
      }
      const cmpct = createCompactBlockFromBlock(block1, 12345n);

      let mempoolScans = 0;
      const spyMempool = {
        getTransaction: () => null,
        getAllEntries: () => {
          mempoolScans++;
          return [];
        },
      };
      bs.setMempool(spyMempool as unknown as Mempool);

      const makeMockPeer = (port: number) => {
        const sent: Array<{ type: string; payload: unknown }> = [];
        const peer = {
          host: "127.0.0.1",
          port,
          state: "connected",
          send(msg: { type: string; payload: unknown }) {
            sent.push(msg);
            return true;
          },
          misbehaving() {},
          addBlockInFlight() {},
          removeBlockInFlight() {},
          updateSyncedHeaders() {},
          updateSyncedBlocks() {},
        };
        return { peer: peer as unknown as Peer, sent };
      };

      const p1 = makeMockPeer(18445);
      const p2 = makeMockPeer(18446);
      const p3 = makeMockPeer(18447);

      // Gate headerSync.processHeaders so p1 yields inside handleCompactBlock while p2 arrives concurrently
      const origProcessHeaders = headerSync.processHeaders.bind(headerSync);
      let releaseHeaders!: () => void;
      const headersGate = new Promise<void>((resolve) => {
        releaseHeaders = resolve;
      });
      let processHeadersCalls = 0;
      headerSync.processHeaders = async (headers, peer, minPowChecked) => {
        processHeadersCalls++;
        await headersGate;
        return origProcessHeaders(headers, peer, minPowChecked);
      };

      const callHandleCompact = (peer: Peer) =>
        (bs as unknown as { handleCompactBlock(p: Peer, payload: typeof cmpct): Promise<void> }).handleCompactBlock(
          peer,
          cmpct,
        );

      // Part A: p1 and p2 arrive concurrently while p1 is reconstructing
      const p1Done = callHandleCompact(p1.peer);
      const p2Done = callHandleCompact(p2.peer);
      releaseHeaders();
      await Promise.all([p1Done, p2Done]);

      expect(processHeadersCalls).toBe(1);
      expect(mempoolScans).toBe(1);
      expect(p1.sent.filter((m) => m.type === "getblocktxn").length).toBe(1);
      expect(p2.sent.filter((m) => m.type === "getblocktxn").length).toBe(0);

      // Part B: p1 now has an in-flight getblocktxn (pendingBlockTxn); p3 arrives sequentially
      await callHandleCompact(p3.peer);
      expect(mempoolScans).toBe(1);
      expect(p3.sent.filter((m) => m.type === "getblocktxn").length).toBe(0);

      // Part C: once p1 disconnects (clearing its pendingBlockTxn), p3's cmpctblock IS processed
      for (const h of disconnectHandlers) h(p1.peer);
      await callHandleCompact(p3.peer);
      expect(mempoolScans).toBe(2);
      expect(p3.sent.filter((m) => m.type === "getblocktxn").length).toBe(1);

      // Part D: when missing.length === 0 (full reconstruction from mempool),
      // reconstructingCompactBlocks stays held across await handleBlock() so a
      // simultaneous second cmpctblock cannot trigger a redundant mempool scan.
      const coinbaseOnlyBlock = makeBlock(
        [makeCoinbase(1, getBlockSubsidy(1, REGTEST))],
        genesisHash,
        genesisHeader.header.timestamp + 1200,
      );
      while (
        BigInt("0x" + Buffer.from(getBlockHash(coinbaseOnlyBlock.header)).reverse().toString("hex")) >
        target
      ) {
        coinbaseOnlyBlock.header.nonce++;
      }
      const fullCmpct = createCompactBlockFromBlock(coinbaseOnlyBlock, 54321n);
      let releaseHandleBlock!: () => void;
      const handleBlockGate = new Promise<void>((resolve) => {
        releaseHandleBlock = resolve;
      });
      let handleBlockEntered!: () => void;
      const handleBlockStarted = new Promise<void>((resolve) => {
        handleBlockEntered = resolve;
      });
      let handleBlockCalls = 0;
      bs.handleBlock = async () => {
        handleBlockCalls++;
        handleBlockEntered();
        await handleBlockGate;
      };
      const scansBeforeD = mempoolScans;
      const d1Done = (bs as unknown as { handleCompactBlock(p: Peer, payload: typeof fullCmpct): Promise<void> }).handleCompactBlock(
        p1.peer,
        fullCmpct,
      );
      await handleBlockStarted;
      // p2 sends the same cmpctblock while p1 is still inside await handleBlock()
      const d2Done = (bs as unknown as { handleCompactBlock(p: Peer, payload: typeof fullCmpct): Promise<void> }).handleCompactBlock(
        p2.peer,
        fullCmpct,
      );
      releaseHandleBlock();
      await Promise.all([d1Done, d2Done]);
      expect(mempoolScans - scansBeforeD).toBe(1);
      expect(handleBlockCalls).toBe(1);
    } finally {
      await db.close();
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("coreConnectBlockChecks yields to macrotask queue every 512 txs while preserving consensus checks", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "hotbuns-connect-yield-"));
    const db = new ChainDB(tempDir);
    await db.open();
    try {
      const utxo = new UTXOManager(db);
      const TX_COUNT = 1_100; // > 2 * 512 => at least 2 macrotask yields (txIndex 512 and 1024)
      const HEIGHT = 5_000;
      const AMOUNT = 10_000n;
      const FEE = 100n;

      const txs: Transaction[] = [];
      for (let i = 0; i < TX_COUNT; i++) {
        const prevTxid = makeIdBuf(i + 1, 0x71);
        utxo.getCoinsViewCache().addCoin(
          { txid: prevTxid, vout: 0 },
          { txOut: { value: AMOUNT, scriptPubKey: OP_TRUE_SPK }, height: 100, isCoinbase: false },
          false,
        );
        txs.push(makeSimpleTx(prevTxid, 0, AMOUNT - FEE, i));
      }

      const validBlock = makeBlock([
        makeCoinbase(HEIGHT, getBlockSubsidy(HEIGHT, REGTEST) + FEE * BigInt(TX_COUNT)),
        ...txs,
      ]);

      // Observe macrotask ticks strictly BETWEEN the first and last spendOutput()
      // inside coreConnectBlockChecks's tx loop. Because all UTXOs hit cache and
      // skipScripts=true, unmodified master runs the entire 1,100-tx loop
      // synchronously with 0 macrotask yields (ticksDuringLoop === 0); with the
      // every-512-tx setTimeout(0) yield, ticksDuringLoop >= 2 deterministically.
      let spendCount = 0;
      let inLoop = false;
      let ticksDuringLoop = 0;
      const scheduleTick = () => {
        setTimeout(() => {
          if (!inLoop) return;
          ticksDuringLoop++;
          scheduleTick();
        }, 0);
      };
      const origSpend = utxo.spendOutput.bind(utxo);
      utxo.spendOutput = ((outpoint) => {
        spendCount++;
        if (spendCount === 1) {
          inLoop = true;
          scheduleTick();
        } else if (spendCount === TX_COUNT) {
          inLoop = false;
        }
        return origSpend(outpoint);
      }) as typeof utxo.spendOutput;

      const res = await coreConnectBlockChecks(validBlock, HEIGHT, utxo, REGTEST, {
        skipScripts: true,
        scriptThreads: 1,
      });
      inLoop = false;

      expect(res.ok ? "ok" : res.error).toBe("ok");
      if (res.ok) {
        expect(res.totalInputValue).toBe(AMOUNT * BigInt(TX_COUNT));
        expect(res.spentOutputs.length).toBe(TX_COUNT);
      }
      expect(ticksDuringLoop).toBeGreaterThanOrEqual(2);

      // Consensus negative control: an invalid tx AFTER a yield boundary (txIndex 700 > 512)
      // must still fail with bad-txns-in-belowout.
      const utxoBad = new UTXOManager(db);
      const badTxs: Transaction[] = [];
      for (let i = 0; i < TX_COUNT; i++) {
        const prevTxid = makeIdBuf(i + 1, 0x72);
        utxoBad.getCoinsViewCache().addCoin(
          { txid: prevTxid, vout: 0 },
          { txOut: { value: AMOUNT, scriptPubKey: OP_TRUE_SPK }, height: 100, isCoinbase: false },
          false,
        );
        const outVal = i === 700 ? AMOUNT + 1n : AMOUNT - FEE;
        badTxs.push(makeSimpleTx(prevTxid, 0, outVal, i));
      }
      const badBlock = makeBlock([
        makeCoinbase(HEIGHT + 1, getBlockSubsidy(HEIGHT + 1, REGTEST) + FEE * BigInt(TX_COUNT)),
        ...badTxs,
      ]);
      const badRes = await coreConnectBlockChecks(badBlock, HEIGHT + 1, utxoBad, REGTEST, {
        skipScripts: true,
        scriptThreads: 1,
      });
      expect(badRes.ok).toBe(false);
      expect(badRes.ok ? "" : badRes.error).toContain("bad-txns-in-belowout");
    } finally {
      await db.close();
      await rm(tempDir, { recursive: true, force: true });
    }
  });
});
