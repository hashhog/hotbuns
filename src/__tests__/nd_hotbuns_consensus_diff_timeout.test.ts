/**
 * Regression tests for nd-hotbuns-consensus-diff-timeout:
 *
 * Nightly consensus-diff timed out at 60 s on the very first BASE_RPCS probe
 * (`getblockchaininfo`) before reaching `getnetworkinfo`, `getdeploymentinfo`,
 * `getblockhash`, or `getblockheader`.
 *
 * Root causes pinned by these tests:
 *  1. `Mempool.evict()` rebuilt the entire cluster cache (`rebuildClusterCache`)
 *     on EVERY evicted chunk in a linear scan (O(N * K)), freezing the single-
 *     threaded Bun event loop for tens of seconds to minutes when trimming a
 *     mainnet-sized mempool at maxmempool.
 *  2. `RPCServer.getBlockchainInfo()` called synchronous `fs.readdirSync` +
 *     `fs.statSync` over the LevelDB directory (`computeSizeOnDisk`) every 30 s
 *     and issued an unnecessary LevelDB `db.getBlockIndex()` read for tip
 *     `difficulty` even when `headerSync` already held the tip header in memory.
 *  3. Steady-state full-mempool admission called `rebuildClusterCache()` on
 *     every incoming transaction because `addToCluster` unconditionally marked
 *     `clusterCacheDirty = true`.
 */

import { describe, test, expect, beforeEach, afterEach, spyOn } from "bun:test";
import * as fs from "fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ChainDB } from "../storage/database.js";
import { REGTEST } from "../consensus/params.js";
import { ChainStateManager } from "../chain/state.js";
import { HeaderSync } from "../sync/headers.js";
import { Mempool } from "../mempool/mempool.js";
import { FeeEstimator } from "../fees/estimator.js";
import { RPCServer, type RPCServerDeps } from "../rpc/server.js";
import { ChainstateManager } from "../chain/snapshot.js";
import { getTxId, getTxVSize, getTxWeight, type Transaction } from "../validation/tx.js";
import { serializeBlockHeader } from "../validation/block.js";

class MockPeerManager {
  getConnectedPeers() {
    return [];
  }
  getPeerCount() {
    return 0;
  }
  getNetworkActive() {
    return true;
  }
  getLocalServices() {
    return 0x0c08n;
  }
  getLocalAddresses() {
    return [];
  }
  broadcast() {}
}

const P2A = Buffer.from([0x51, 0x02, 0x4e, 0x73]);
const P2WPKH = Buffer.concat([Buffer.from([0x00, 0x14]), Buffer.alloc(20, 0x22)]);

async function rpcCall(
  port: number,
  method: string,
  params: unknown[] = []
): Promise<{ result: any; error: any; elapsedMs: number }> {
  const t0 = performance.now();
  const resp = await fetch(`http://127.0.0.1:${port}/`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: `probe-${method}`, method, params }),
  });
  const body = (await resp.json()) as { result: any; error: any };
  return {
    result: body.result,
    error: body.error,
    elapsedMs: performance.now() - t0,
  };
}

/** Build a deterministic 1-in/1-out transaction for fast mempool seeding. */
function makeSeedTx(index: number, feeSat: bigint): { tx: Transaction; txid: Buffer; txidHex: string; vsize: number; weight: number } {
  const prevTxid = Buffer.alloc(32);
  prevTxid.writeUInt32LE(index + 1, 0);
  prevTxid[31] = 0xa5;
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
      { value: 100_000n - feeSat, scriptPubKey: P2WPKH },
    ],
    lockTime: 0,
  };
  const txid = getTxId(tx);
  const vsize = getTxVSize(tx);
  const weight = getTxWeight(tx);
  return { tx, txid, txidHex: txid.toString("hex"), vsize, weight };
}

/** Seed N singleton entries directly into a Mempool (avoids 5k script verifications). */
function seedMempoolSingletons(mempool: Mempool, count: number): string[] {
  const mp = mempool as any;
  const ids: string[] = [];
  const now = Math.floor(Date.now() / 1000);
  for (let i = 0; i < count; i++) {
    const feeSat = BigInt(500 + (i % 400));
    const { tx, txid, txidHex, vsize, weight } = makeSeedTx(i, feeSat);
    const feeRate = Number(feeSat) / vsize;
    const entry = {
      tx,
      txid,
      vsize,
      weight,
      fee: feeSat,
      feeRate,
      addedTime: now,
      height: 100,
      spentBy: new Set<string>(),
      dependsOn: new Set<string>(),
      ancestorCount: 1,
      ancestorSize: vsize,
      descendantCount: 1,
      descendantSize: vsize,
      clusterId: txidHex,
      miningScore: feeRate,
      ephemeralDustParents: new Set<string>(),
      hasEphemeralDust: false,
      sigOpCost: 0,
    };
    mp.recordEntryOrder(txidHex, entry);
    mp.entries.set(txidHex, entry);
    mp.indexWtxid(txidHex, tx);
    mp.currentSize += vsize;
    mp.trackEntryAdded(tx, vsize);
    mp.addToCluster(txidHex, new Set<string>());
    for (const input of tx.inputs) {
      mp.outpointIndex.set(`${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`, txidHex);
    }
    ids.push(txidHex);
  }
  return ids;
}

describe("consensus-diff RPC responsiveness under mempool eviction and disk I/O", () => {
  let dir: string;
  let db: ChainDB;
  let chainState: ChainStateManager;
  let headerSync: HeaderSync;
  let mempool: Mempool;
  let server: RPCServer;
  let port: number;
  let genesisHashHex: string;

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "hotbuns-cdiff-timeout-"));
    db = new ChainDB(dir);
    await db.open();
    chainState = new ChainStateManager(db, REGTEST);
    await chainState.load();

    headerSync = new HeaderSync(db, REGTEST);
    headerSync.initGenesis();

    const genesisEntry = headerSync.getBestHeader()!;
    const genesisHash = genesisEntry.hash;
    genesisHashHex = Buffer.from(genesisHash).reverse().toString("hex");
    await db.putBlockHashByHeight(0, genesisHash);
    await db.putBlockIndex(genesisHash, {
      height: 0,
      header: serializeBlockHeader(genesisEntry.header),
      nTx: 1,
      status: 1 | 2 | 4 | 8,
      dataPos: 1,
    });

    mempool = new Mempool(chainState.getUTXOManager(), REGTEST, 100_000_000);
    mempool.setTipHeight(200);

    const deps: RPCServerDeps = {
      chainState,
      mempool,
      peerManager: new MockPeerManager() as any,
      feeEstimator: new FeeEstimator(mempool),
      headerSync,
      db,
      params: REGTEST,
      chainstateManager: new ChainstateManager(db, REGTEST),
    };
    server = new RPCServer({ port: 0, host: "127.0.0.1", noAuth: true }, deps);
    server.start();
    port = server.listeningPort();
  });

  afterEach(async () => {
    server?.stop();
    await db?.close();
    if (dir) await rm(dir, { recursive: true, force: true }).catch(() => {});
  });

  test("consensus-diff RPC probes stay prompt during large mempool eviction", async () => {
    // Seed 5,000 singleton transactions (1/10th of a mainnet maxmempool),
    // then set maxSize tight enough that admitting one large high-fee tx
    // evicts ~200 low-feerate chunks through the public addTransaction() path.
    seedMempoolSingletons(mempool, 5_000);
    const baseUsage = mempool.dynamicMemoryUsage();
    (mempool as any).maxSize = baseUsage + 2_000;

    // Fund a confirmed UTXO spendable with P2A (no signature overhead).
    const fundTxid = Buffer.alloc(32, 0x42);
    await db.putUTXO(fundTxid, 0, {
      height: 1,
      coinbase: false,
      amount: 500_000_000n,
      scriptPubKey: P2A,
    });

    // Build a standard (~76 kB) 1-in/2,400-out high-fee tx whose dynamic usage
    // (~116 kB) forces ~185 single-tx evictions.
    const outputs = Array.from({ length: 2_400 }, () => ({
      value: 100_000n,
      scriptPubKey: P2WPKH,
    }));
    const largeTx: Transaction = {
      version: 2,
      inputs: [
        {
          prevOut: { txid: fundTxid, vout: 0 },
          scriptSig: Buffer.alloc(0),
          sequence: 0xfffffffd,
          witness: [],
        },
      ],
      outputs,
      lockTime: 0,
    };

    // Start the eviction-triggering admission alongside all 5 consensus-diff
    // probe RPCs over real HTTP. On base, evict() rebuilds all 5,000 clusters
    // per evicted chunk (~2.5-4.5 s synchronous freeze); on head it is <50 ms.
    const addPromise = mempool.addTransaction(largeTx);
    const [bci, net, dep, bhash, bhdr] = await Promise.all([
      rpcCall(port, "getblockchaininfo"),
      rpcCall(port, "getnetworkinfo"),
      rpcCall(port, "getdeploymentinfo"),
      rpcCall(port, "getblockhash", [0]),
      rpcCall(port, "getblockheader", [genesisHashHex, true]),
    ]);
    const addRes = await addPromise;

    expect(addRes.accepted).toBe(true);
    expect(bci.error).toBeUndefined();
    expect(bci.result.chain).toBe("regtest");
    expect(net.error).toBeUndefined();
    expect(net.result.networkactive).toBe(true);
    expect(dep.error).toBeUndefined();
    expect(dep.result.deployments).toBeDefined();
    expect(bhash.error).toBeUndefined();
    expect(bhash.result).toBe(genesisHashHex);
    expect(bhdr.error).toBeUndefined();
    expect(bhdr.result.hash).toBe(genesisHashHex);

    // Every probe must return promptly (well under the 60 s consensus-diff
    // timeout; base stalls >2,500 ms here even at 5,000 txs).
    expect(bci.elapsedMs).toBeLessThan(1_000);
    expect(net.elapsedMs).toBeLessThan(1_000);
    expect(dep.elapsedMs).toBeLessThan(1_000);
    expect(bhash.elapsedMs).toBeLessThan(1_000);
    expect(bhdr.elapsedMs).toBeLessThan(1_000);

    // Eviction invariants: usage is back under maxSize and lowest feerates were evicted.
    expect(mempool.dynamicMemoryUsage()).toBeLessThanOrEqual((mempool as any).maxSize);
    expect(mempool.getMinFee()).toBeGreaterThan(0);
    expect(mempool.getSize()).toBeLessThan(5_000);
  });

  test("steady-state full-mempool burst does not rebuild all clusters per tx", async () => {
    seedMempoolSingletons(mempool, 5_000);
    const baseUsage = mempool.dynamicMemoryUsage();
    (mempool as any).maxSize = baseUsage + 100;

    // Admit 25 high-fee transactions one after another against a full mempool.
    // On base, each admission triggers 2x O(N) rebuildClusterCache (~1,200+ ms
    // total); on head, incremental clusterCache + min-heap keeps it <250 ms.
    const t0 = performance.now();
    for (let i = 0; i < 25; i++) {
      const f = Buffer.alloc(32);
      f.writeUInt32LE(i + 1, 0);
      f[31] = 0x7e;
      await db.putUTXO(f, 0, {
        height: 1,
        coinbase: false,
        amount: 1_000_000n,
        scriptPubKey: P2A,
      });
      const tx: Transaction = {
        version: 2,
        inputs: [
          {
            prevOut: { txid: f, vout: 0 },
            scriptSig: Buffer.alloc(0),
            sequence: 0xfffffffd,
            witness: [],
          },
        ],
        outputs: [{ value: 900_000n, scriptPubKey: P2WPKH }],
        lockTime: 0,
      };
      const res = await mempool.addTransaction(tx);
      expect(res.accepted).toBe(true);
    }
    const elapsedMs = performance.now() - t0;
    expect(elapsedMs).toBeLessThan(400);
    expect(mempool.dynamicMemoryUsage()).toBeLessThanOrEqual((mempool as any).maxSize);
  });

  test("getblockchaininfo never calls synchronous readdirSync/statSync and stale-while-revalidates", async () => {
    const readdirSpy = spyOn(fs, "readdirSync");
    const statSpy = spyOn(fs, "statSync");
    try {
      // Force expired cache state so computeSizeOnDisk must refresh.
      (server as any).sizeOnDiskCache = 0;
      (server as any).sizeOnDiskCacheAt = 0;

      const first = await rpcCall(port, "getblockchaininfo");
      expect(first.error).toBeUndefined();
      expect(typeof first.result.size_on_disk).toBe("number");
      expect(first.result.size_on_disk).toBeGreaterThan(0);

      // Must not have used synchronous filesystem calls on the event loop.
      expect(readdirSpy).toHaveBeenCalledTimes(0);
      expect(statSpy).toHaveBeenCalledTimes(0);

      // Add a new file in the DB directory and expire the 30 s TTL while
      // delaying fs.promises.stat to simulate heavy disk contention.
      const extraFile = join(dir, "extra-table.ldb");
      const extraBytes = 4096;
      await writeFile(extraFile, Buffer.alloc(extraBytes, 0xab));
      (server as any).sizeOnDiskCacheAt = Date.now() - 60_000;

      const origStat = fs.promises.stat.bind(fs.promises);
      const statAsyncSpy = spyOn(fs.promises, "stat").mockImplementation((async (p: any, opts?: any) => {
        await new Promise((r) => setTimeout(r, 150));
        return origStat(p, opts);
      }) as typeof fs.promises.stat);
      try {
        // Warm cache past TTL must return immediately (stale-while-revalidate)
        // without blocking on the slow disk walk.
        const stale = await rpcCall(port, "getblockchaininfo");
        expect(stale.error).toBeUndefined();
        expect(stale.elapsedMs).toBeLessThan(100);
        expect(stale.result.size_on_disk).toBe(first.result.size_on_disk);

        // Wait for background refresh to complete, then confirm updated size.
        await (server as any).sizeOnDiskRefresh;
        const refreshed = await rpcCall(port, "getblockchaininfo");
        expect(refreshed.error).toBeUndefined();
        expect(refreshed.result.size_on_disk).toBeGreaterThanOrEqual(
          first.result.size_on_disk + extraBytes
        );
      } finally {
        statAsyncSpy.mockRestore();
      }
    } finally {
      readdirSpy.mockRestore();
      statSpy.mockRestore();
    }
  });

  test("getblockchaininfo uses in-memory tip header instead of blocking on LevelDB getBlockIndex", async () => {
    // Simulate a stalled LevelDB point-lookup during compaction/flush.
    const origGetBlockIndex = db.getBlockIndex.bind(db);
    let getBlockIndexCalls = 0;
    (db as any).getBlockIndex = async (hash: Buffer) => {
      getBlockIndexCalls++;
      await new Promise((r) => setTimeout(r, 1_500));
      return origGetBlockIndex(hash);
    };
    try {
      const bci = await rpcCall(port, "getblockchaininfo");
      expect(bci.error).toBeUndefined();
      expect(bci.result.blocks).toBe(0);
      expect(bci.result.difficulty).toBeGreaterThan(0);
      expect(bci.elapsedMs).toBeLessThan(200);
      expect(getBlockIndexCalls).toBe(0);
    } finally {
      (db as any).getBlockIndex = origGetBlockIndex;
    }
  });

  test("incremental cluster cache preserves CPFP, V-split, and prioritised eviction semantics", async () => {
    const mp = new Mempool(chainState.getUTXOManager(), REGTEST, 100_000_000);
    mp.setTipHeight(200);

    const fundOut = async (tag: number, amount = 10_000_000n) => {
      const txid = Buffer.alloc(32);
      txid.writeUInt32LE(tag, 0);
      txid[31] = 0xc3;
      await db.putUTXO(txid, 0, { height: 1, coinbase: false, amount, scriptPubKey: P2A });
      return { txid, vout: 0 };
    };
    const mk = (
      inputs: Array<{ txid: Buffer; vout: number }>,
      outputs: Array<{ value: bigint; scriptPubKey: Buffer }>
    ): Transaction => ({
      version: 2,
      inputs: inputs.map((prevOut) => ({
        prevOut,
        scriptSig: Buffer.alloc(0),
        sequence: 0xfffffffd,
        witness: [],
      })),
      outputs: [...outputs, { value: 0n, scriptPubKey: Buffer.from([0x6a, 0x04, 0x00, 0x00, 0x00, 0x00]) }],
      lockTime: 0,
    });

    // 1. CPFP pair: low-fee parent (1,000 sat) + high-fee child (200,000 sat) -> merged 1 chunk (high feerate).
    const pCpfp = mk([await fundOut(1)], [{ value: 9_999_000n, scriptPubKey: P2A }]);
    expect((await mp.addTransaction(pCpfp)).accepted).toBe(true);
    const pCpfpId = getTxId(pCpfp);
    const cCpfp = mk([{ txid: pCpfpId, vout: 0 }], [{ value: 9_799_000n, scriptPubKey: P2WPKH }]);
    expect((await mp.addTransaction(cCpfp)).accepted).toBe(true);
    const cCpfpId = getTxId(cCpfp);

    // 2. V-shaped cluster: two high-fee parents P1, P2 (50,000 sat each) joined by one low-fee child C (500 sat).
    //    Evicting the tail chunk C must split {P1, P2} into two surviving singleton clusters!
    const p1 = mk([await fundOut(2)], [{ value: 9_950_000n, scriptPubKey: P2A }]);
    const p2 = mk([await fundOut(3)], [{ value: 9_950_000n, scriptPubKey: P2A }]);
    expect((await mp.addTransaction(p1)).accepted).toBe(true);
    expect((await mp.addTransaction(p2)).accepted).toBe(true);
    const p1Id = getTxId(p1);
    const p2Id = getTxId(p2);
    const vChild = mk(
      [
        { txid: p1Id, vout: 0 },
        { txid: p2Id, vout: 0 },
      ],
      [{ value: 19_899_500n, scriptPubKey: P2WPKH }]
    );
    expect((await mp.addTransaction(vChild)).accepted).toBe(true);
    const vChildId = getTxId(vChild);

    // 3. Prioritised singleton: low base fee (400 sat) boosted by +300,000 sat delta -> must survive!
    const prioTx = mk([await fundOut(4)], [{ value: 9_999_600n, scriptPubKey: P2WPKH }]);
    expect((await mp.addTransaction(prioTx)).accepted).toBe(true);
    const prioId = getTxId(prioTx);
    mp.prioritiseTransaction(prioId, 300_000n);

    // 4. Plain low-fee singleton (600 sat) -> second to be evicted after vChild (~2.5 sat/vB vs ~6 sat/vB).
    const lowTx = mk([await fundOut(5)], [{ value: 9_999_400n, scriptPubKey: P2WPKH }]);
    expect((await mp.addTransaction(lowTx)).accepted).toBe(true);
    const lowId = getTxId(lowTx);

    // Shrink maxSize so exactly 2 chunks are evicted (vChild first, then lowTx).
    const usageFull = mp.dynamicMemoryUsage();
    (mp as any).maxSize = usageFull - 1_500;
    (mp as any).evict();

    expect(mp.hasTransaction(vChildId)).toBe(false);
    expect(mp.hasTransaction(lowId)).toBe(false);
    expect(mp.hasTransaction(p1Id)).toBe(true);
    expect(mp.hasTransaction(p2Id)).toBe(true);
    expect(mp.hasTransaction(pCpfpId)).toBe(true);
    expect(mp.hasTransaction(cCpfpId)).toBe(true);
    expect(mp.hasTransaction(prioId)).toBe(true);

    // Verify P1 and P2 were cleanly split into separate clusters and usage matches a fresh rebuild.
    const usageIncremental = mp.dynamicMemoryUsage();
    const p1Cluster = mp.getCluster(p1Id.toString("hex"));
    const p2Cluster = mp.getCluster(p2Id.toString("hex"));
    expect(p1Cluster?.id).not.toBe(p2Cluster?.id);
    expect(p1Cluster?.txids.size).toBe(1);
    expect(p2Cluster?.txids.size).toBe(1);

    // Force a full rebuild from scratch and assert exact byte equality of dynamicMemoryUsage().
    (mp as any).clusterCacheDirty = true;
    expect(mp.dynamicMemoryUsage()).toBe(usageIncremental);
  });
});
