/**
 * Regression tests for R4 NO-ORACLE-SURFACE on late-chain `gettxoutsetinfo`
 * (slices 852000-875000, 930000-940000, 940000-950000, 950000-958794).
 *
 * Root causes pinned here:
 *  1. `computeUTXOSetStats` walked LevelDB via `for await` (1 Promise per coin)
 *     with default 16 KiB `highWaterMarkBytes` and allocated per-coin
 *     BufferReader/BufferWriter/Buffer.concat objects, causing multi-hour scans
 *     and 2-3s JSC GC pauses on 166M-186M coins with 940k live headers.
 *  2. Concurrent `gettxoutsetinfo` retries (after a client deadline) ran
 *     overlapping full scans on the same event loop instead of coalescing
 *     (single-flight) for the same tip + hashType.
 *  3. A disconnected HTTP client's `gettxoutsetinfo` scan was never interrupted
 *     via `req.signal`, leaving zombie scans holding the chain lock and CPU.
 *  4. A completed `hash_serialized_3` scan was not cached for the quiescent tip
 *     (the way snapshot-base stats already are), so retries after a close-to-
 *     completion timeout re-walked the entire UTXO set.
 */
import { describe, test, expect, beforeEach, afterEach } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ChainDB, DBPrefix } from "../storage/database.js";
import {
  computeUTXOSetStats,
  computeUTXOSetHash,
  computeUTXOSetMuHash,
  ChainstateManager,
} from "../chain/snapshot.js";
import { REGTEST } from "../consensus/params.js";
import { ChainStateManager } from "../chain/state.js";
import { Mempool } from "../mempool/mempool.js";
import { FeeEstimator } from "../fees/estimator.js";
import { RPCServer, type RPCServerDeps } from "../rpc/server.js";
import { BufferWriter } from "../wire/serialization.js";
import { sha256Hash } from "../crypto/primitives.js";

class MockPeerManager {
  getConnectedPeers() { return []; }
  getPeerCount() { return 0; }
  broadcast() {}
}
class MockHeaderSync {
  getBestHeader() { return null; }
  getHeader() { return null; }
  getHeaderByHeight() { return null; }
  getMedianTimePast() { return 0; }
}
class FakeBlockSync {
  paused = 0;
  constructor(private readonly utxo: ReturnType<ChainStateManager["getUTXOManager"]>) {}
  getUTXOManager() { return this.utxo; }
  async beginExclusiveChainOp() { this.paused++; }
  endExclusiveChainOp() { this.paused--; }
}

interface TestCoin {
  txid: Buffer;
  vout: number;
  height: number;
  coinbase: boolean;
  amount: bigint;
  scriptPubKey: Buffer;
}

function encodeLocalUtxoValue(c: TestCoin): Buffer {
  const w = new BufferWriter();
  w.writeUInt32LE(c.height);
  w.writeUInt8(c.coinbase ? 1 : 0);
  w.writeUInt64LE(c.amount);
  w.writeVarBytes(c.scriptPubKey);
  return w.toBuffer();
}

async function putCoins(db: ChainDB, coins: TestCoin[]): Promise<void> {
  const ops = coins.map((c) => {
    const key = Buffer.allocUnsafe(37);
    key[0] = DBPrefix.UTXO;
    c.txid.copy(key, 1, 0, 32);
    key.writeUInt32LE(c.vout >>> 0, 33);
    return { type: "put" as const, key, value: encodeLocalUtxoValue(c) };
  });
  await (db as any).db.batch(ops);
}

/** Independent reference HASH_SERIALIZED (kernel/coinstats.cpp TxOutSer). */
function referenceHashSerialized(coins: TestCoin[]): Buffer {
  const sorted = [...coins].sort((a, b) => {
    const cmp = a.txid.compare(b.txid);
    return cmp !== 0 ? cmp : a.vout - b.vout;
  });
  const hasher = new Bun.CryptoHasher("sha256");
  for (const c of sorted) {
    const w = new BufferWriter();
    w.writeHash(c.txid);
    w.writeUInt32LE(c.vout);
    w.writeUInt32LE(((c.height << 1) + (c.coinbase ? 1 : 0)) >>> 0);
    w.writeUInt64LE(c.amount);
    w.writeVarBytes(c.scriptPubKey);
    hasher.update(w.toBuffer());
  }
  return sha256Hash(Buffer.from(hasher.digest()));
}

function makeTestCoins(): TestCoin[] {
  const txidA = Buffer.alloc(32, 0x11);
  const txidB = Buffer.alloc(32, 0x22);
  const txidC = Buffer.alloc(32, 0x33);
  const txidD = Buffer.alloc(32, 0x44);

  return [
    // Single-output txid with empty script
    { txid: txidA, vout: 0, height: 1, coinbase: true, amount: 5_000_000_000n, scriptPubKey: Buffer.alloc(0) },
    // Multi-output txid with vout >= 256 (LE byte order != numeric order)
    { txid: txidB, vout: 0, height: 852_000, coinbase: false, amount: 123_456n, scriptPubKey: Buffer.alloc(22, 0xaa) },
    { txid: txidB, vout: 1, height: 852_000, coinbase: false, amount: 21_000_000_000_000n, scriptPubKey: Buffer.alloc(252, 0xbb) },
    { txid: txidB, vout: 256, height: 852_000, coinbase: false, amount: 999_999_999_999n, scriptPubKey: Buffer.alloc(253, 0xcc) },
    { txid: txidB, vout: 257, height: 852_000, coinbase: false, amount: 1n, scriptPubKey: Buffer.alloc(34, 0xdd) },
    { txid: txidB, vout: 65536, height: 852_000, coinbase: false, amount: 42n, scriptPubKey: Buffer.alloc(25, 0xee) },
    // Single-output txid with large script (> 65535 bytes -> 0xfe CompactSize)
    { txid: txidC, vout: 3, height: 958_794, coinbase: false, amount: 0n, scriptPubKey: Buffer.alloc(65536, 0x55) },
    // Single-output txid with standard P2WPKH
    { txid: txidD, vout: 0, height: 958_794, coinbase: true, amount: 312_500_000n, scriptPubKey: Buffer.alloc(22, 0x77) },
  ];
}

describe("R4 gettxoutsetinfo oracle surface performance and resilience", () => {
  let dir: string;
  let db: ChainDB;

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "hotbuns-r4-oracle-"));
    db = new ChainDB(dir);
    await db.open();
  });

  afterEach(async () => {
    await db.close();
    await rm(dir, { recursive: true, force: true }).catch(() => {});
  });

  test("computeUTXOSetStats uses batched nextv with large highWaterMarkBytes and fillCache=false", async () => {
    await putCoins(db, makeTestCoins());

    const rawDb = (db as any).db;
    const origIterator = rawDb.iterator.bind(rawDb);
    let capturedOpts: Record<string, unknown> | null = null;
    let nextvCalls = 0;
    let nextCalls = 0;

    rawDb.iterator = (opts: Record<string, unknown>) => {
      capturedOpts = opts;
      const it = origIterator(opts);
      const origNextv = it.nextv.bind(it);
      const origNext = it.next.bind(it);
      it.nextv = (...args: unknown[]) => {
        nextvCalls++;
        return origNextv(...args);
      };
      it.next = (...args: unknown[]) => {
        nextCalls++;
        return origNext(...args);
      };
      return it;
    };

    const stats = await computeUTXOSetStats(db, "hash_serialized_3");
    expect(stats.txouts).toBe(8n);
    expect(capturedOpts).not.toBeNull();
    expect(capturedOpts!.fillCache).toBe(false);
    expect(typeof capturedOpts!.highWaterMarkBytes).toBe("number");
    expect(capturedOpts!.highWaterMarkBytes as number).toBeGreaterThanOrEqual(1024 * 1024);
    expect(nextvCalls).toBeGreaterThan(0);
    expect(nextCalls).toBe(0);
  });

  test("computeUTXOSetStats matches reference TxOutSer hash and stats across all edge cases", async () => {
    const coins = makeTestCoins();
    await putCoins(db, coins);

    const expectedHash = referenceHashSerialized(coins);
    const expectedTotal = coins.reduce((acc, c) => acc + c.amount, 0n);
    const expectedBogo = coins.reduce((acc, c) => acc + 50n + BigInt(c.scriptPubKey.length), 0n);

    const stats = await computeUTXOSetStats(db, "hash_serialized_3");
    expect(stats.txouts).toBe(BigInt(coins.length));
    expect(stats.transactions).toBe(4n);
    expect(stats.totalAmount).toBe(expectedTotal);
    expect(stats.bogosize).toBe(expectedBogo);
    expect(stats.hash!.equals(expectedHash)).toBe(true);

    // computeUTXOSetHash and computeUTXOSetMuHash stay bit-identical to computeUTXOSetStats
    const hOnly = await computeUTXOSetHash(db);
    expect(hOnly.coinsCount).toBe(BigInt(coins.length));
    expect(hOnly.hash.equals(expectedHash)).toBe(true);

    const statsMu = await computeUTXOSetStats(db, "muhash");
    const muOnly = await computeUTXOSetMuHash(db);
    expect(muOnly.coinsCount).toBe(BigInt(coins.length));
    expect(muOnly.hash.equals(statsMu.hash!)).toBe(true);

    const statsNone = await computeUTXOSetStats(db, "none");
    expect(statsNone.hash).toBeNull();
    expect(statsNone.txouts).toBe(BigInt(coins.length));
    expect(statsNone.totalAmount).toBe(expectedTotal);
  });

  test("concurrent gettxoutsetinfo calls at the same tip coalesce into a single DB scan", async () => {
    await putCoins(db, makeTestCoins());
    const chainState = new ChainStateManager(db, REGTEST);
    await chainState.load();
    const mempool = new Mempool(chainState.getUTXOManager(), REGTEST);
    const blockSync = new FakeBlockSync(chainState.getUTXOManager());
    const server = new RPCServer({ port: 0, host: "127.0.0.1", noAuth: true }, {
      chainState,
      mempool,
      peerManager: new MockPeerManager() as any,
      feeEstimator: new FeeEstimator(mempool),
      headerSync: new MockHeaderSync() as any,
      db,
      params: REGTEST,
      chainstateManager: new ChainstateManager(db, REGTEST),
      blockSync: blockSync as any,
    });

    const rawDb = (db as any).db;
    const origIterator = rawDb.iterator.bind(rawDb);
    let iteratorOpens = 0;
    rawDb.iterator = (opts: Record<string, unknown>) => {
      iteratorOpens++;
      const it = origIterator(opts);
      const origNextv = it.nextv.bind(it);
      it.nextv = async (...args: unknown[]) => {
        await new Promise((r) => setTimeout(r, 40));
        return origNextv(...args);
      };
      const origNext = it.next.bind(it);
      it.next = async (...args: unknown[]) => {
        await new Promise((r) => setTimeout(r, 5));
        return origNext(...args);
      };
      return it;
    };

    const handler = (server as any).methods.get("gettxoutsetinfo");
    const [r1, r2] = await Promise.all([
      handler(["hash_serialized_3"]),
      handler(["hash_serialized_3"]),
    ]);

    expect(r1.hash_serialized_3).toBe(r2.hash_serialized_3);
    expect(r1.txouts).toBe(8);
    expect(iteratorOpens).toBe(1);
    expect(blockSync.paused).toBe(0);
  });

  test("completed hash_serialized_3 scan is cached for the quiescent tip and cleared on tip change", async () => {
    await putCoins(db, makeTestCoins());
    const chainState = new ChainStateManager(db, REGTEST);
    await chainState.load();
    const mempool = new Mempool(chainState.getUTXOManager(), REGTEST);
    const blockSync = new FakeBlockSync(chainState.getUTXOManager());
    const server = new RPCServer({ port: 0, host: "127.0.0.1", noAuth: true }, {
      chainState,
      mempool,
      peerManager: new MockPeerManager() as any,
      feeEstimator: new FeeEstimator(mempool),
      headerSync: new MockHeaderSync() as any,
      db,
      params: REGTEST,
      chainstateManager: new ChainstateManager(db, REGTEST),
      blockSync: blockSync as any,
    });

    const rawDb = (db as any).db;
    const origIterator = rawDb.iterator.bind(rawDb);
    let iteratorOpens = 0;
    rawDb.iterator = (opts: Record<string, unknown>) => {
      iteratorOpens++;
      return origIterator(opts);
    };

    const handler = (server as any).methods.get("gettxoutsetinfo");
    const r1 = await handler(["hash_serialized_3"]);
    const r2 = await handler(["hash_serialized_3"]);
    expect(r2.hash_serialized_3).toBe(r1.hash_serialized_3);
    expect(iteratorOpens).toBe(1);

    // Tip change invalidates the cache so the next call re-scans
    chainState.updateTip(Buffer.alloc(32, 0x99), 1, 2n);
    await handler(["hash_serialized_3"]);
    expect(iteratorOpens).toBe(2);
  });

  test("aborting an HTTP gettxoutsetinfo request interrupts the scan and releases the chain lock", async () => {
    // Seed enough coins across batches to observe mid-scan abort
    const coins: TestCoin[] = [];
    for (let i = 0; i < 64; i++) {
      const txid = Buffer.alloc(32);
      txid.writeUInt32BE(i + 1, 0);
      coins.push({
        txid,
        vout: 0,
        height: 100,
        coinbase: false,
        amount: 1000n,
        scriptPubKey: Buffer.alloc(22, 0x01),
      });
    }
    await putCoins(db, coins);

    const chainState = new ChainStateManager(db, REGTEST);
    await chainState.load();
    const mempool = new Mempool(chainState.getUTXOManager(), REGTEST);
    const blockSync = new FakeBlockSync(chainState.getUTXOManager());
    const server = new RPCServer({ port: 0, host: "127.0.0.1", noAuth: true }, {
      chainState,
      mempool,
      peerManager: new MockPeerManager() as any,
      feeEstimator: new FeeEstimator(mempool),
      headerSync: new MockHeaderSync() as any,
      db,
      params: REGTEST,
      chainstateManager: new ChainstateManager(db, REGTEST),
      blockSync: blockSync as any,
    });

    const rawDb = (db as any).db;
    const origIterator = rawDb.iterator.bind(rawDb);
    let scanCompleted = false;
    let iteratorClosed = false;
    let batchesServed = 0;

    rawDb.iterator = (opts: Record<string, unknown>) => {
      const it = origIterator(opts);
      const origNextv = it.nextv.bind(it);
      const origNext = it.next.bind(it);
      const origClose = it.close.bind(it);
      it.nextv = async (...args: unknown[]) => {
        batchesServed++;
        await new Promise((r) => setTimeout(r, 30));
        // Force small chunks so abort can land mid-scan
        const res = await origNextv(4);
        if (res.length === 0) scanCompleted = true;
        return res;
      };
      it.next = async (...args: unknown[]) => {
        await new Promise((r) => setTimeout(r, 10));
        const res = await origNext(...args);
        if (res === undefined) scanCompleted = true;
        return res;
      };
      it.close = async () => {
        iteratorClosed = true;
        return origClose();
      };
      return it;
    };

    const ac = new AbortController();
    const req = new Request("http://127.0.0.1/", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "gettxoutsetinfo", params: ["hash_serialized_3"] }),
      signal: ac.signal,
    });

    const respPromise = (server as any).handleRequest(req);
    setTimeout(() => ac.abort(), 50);
    await respPromise;

    expect(iteratorClosed).toBe(true);
    expect(scanCompleted).toBe(false);
    expect(blockSync.paused).toBe(0);
    expect(batchesServed).toBeLessThan(20);
  });

  test("retry arriving during an aborted scan's wind-down starts a fresh scan and succeeds", async () => {
    await putCoins(db, makeTestCoins());
    const chainState = new ChainStateManager(db, REGTEST);
    await chainState.load();
    const mempool = new Mempool(chainState.getUTXOManager(), REGTEST);
    const blockSync = new FakeBlockSync(chainState.getUTXOManager());
    const server = new RPCServer({ port: 0, host: "127.0.0.1", noAuth: true }, {
      chainState,
      mempool,
      peerManager: new MockPeerManager() as any,
      feeEstimator: new FeeEstimator(mempool),
      headerSync: new MockHeaderSync() as any,
      db,
      params: REGTEST,
      chainstateManager: new ChainstateManager(db, REGTEST),
      blockSync: blockSync as any,
    });

    const rawDb = (db as any).db;
    const origIterator = rawDb.iterator.bind(rawDb);
    let callIdx = 0;
    rawDb.iterator = (opts: Record<string, unknown>) => {
      const idx = ++callIdx;
      const it = origIterator(opts);
      if (idx === 1) {
        const origNextv = it.nextv.bind(it);
        it.nextv = async (...args: unknown[]) => {
          await new Promise((r) => setTimeout(r, 80));
          return origNextv(...args);
        };
      }
      return it;
    };

    const ac1 = new AbortController();
    const req1 = new Request("http://127.0.0.1/", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "gettxoutsetinfo", params: ["hash_serialized_3"] }),
      signal: ac1.signal,
    });
    const req2 = new Request("http://127.0.0.1/", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "gettxoutsetinfo", params: ["hash_serialized_3"] }),
    });

    const p1 = (server as any).handleRequest(req1);
    await new Promise((r) => setTimeout(r, 20));
    ac1.abort();
    // Immediately issue retry while scan #1 is still winding down
    const resp2 = await (server as any).handleRequest(req2);
    const body2 = await resp2.json();
    await p1;

    expect(body2.error).toBeUndefined();
    expect(body2.result.txouts).toBe(8);
    expect(blockSync.paused).toBe(0);
  });
});
