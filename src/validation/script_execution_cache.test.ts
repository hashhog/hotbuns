/**
 * Regression tests for Part A:
 *   1. Consensus-safe ScriptExecutionCache (Mempool -> coreConnectBlockChecks)
 *   2. Rejection of witness-malleated tx (same bare txid, different wtxid),
 *      altered prevout amount/scriptPubKey, stricter blockScriptFlags, and
 *      non-script consensus failures (BIP-68, missing UTXO, bad fee).
 *   3. Bounded FIFO eviction and non-consensus flag exclusion.
 *   4. Multi-input sweep cache-miss batching without mid-tx batch straddling.
 *
 * Control: HOTBUNS_UNIT_CHILD=1 bun test ./src/validation/script_execution_cache.test.ts
 */
import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { UTXOManager } from "../chain/utxo.js";
import {
  coreConnectBlockChecks,
  getScriptFlagsForBlock,
  type ConnectBlockOpts,
} from "../consensus/connect_block.js";
import { getBlockSubsidy, REGTEST } from "../consensus/params.js";
import {
  ecdsaSign,
  hash160,
  privateKeyToPublicKey,
} from "../crypto/primitives.js";
import { Mempool } from "../mempool/mempool.js";
import { ChainDB, type UTXOEntry } from "../storage/database.js";
import type { Block } from "./block.js";
import * as scriptCheckQueue from "./script_check_queue.js";
import { globalSigCache } from "./sig_cache.js";
import {
  getTxId,
  getWTxId,
  ScriptFlags,
  SIGHASH_ALL,
  sigHashWitnessV0,
  type Transaction,
} from "./tx.js";

const PRIV = Buffer.from(
  "1111111111111111111111111111111111111111111111111111111111111111",
  "hex",
);
const PUB = privateKeyToPublicKey(PRIV, true);
const PKH = hash160(PUB);

const PRIV2 = Buffer.from(
  "2222222222222222222222222222222222222222222222222222222222222222",
  "hex",
);
const PUB2 = privateKeyToPublicKey(PRIV2, true);
const PKH2 = hash160(PUB2);

const HEIGHT = 1_000;
const COIN_HEIGHT = 100;
const AMOUNT = 100_000n;
const FEE = 1_000n;

const p2wpkh = (pkh: Buffer) => Buffer.concat([Buffer.from([0x00, 0x14]), pkh]);
const p2pkh = (pkh: Buffer) =>
  Buffer.concat([Buffer.from([0x76, 0xa9, 0x14]), pkh, Buffer.from([0x88, 0xac])]);

const ALL_CONSENSUS_FLAGS =
  ScriptFlags.VERIFY_P2SH |
  ScriptFlags.VERIFY_WITNESS |
  ScriptFlags.VERIFY_TAPROOT |
  ScriptFlags.VERIFY_DERSIG |
  ScriptFlags.VERIFY_NULLDUMMY |
  ScriptFlags.VERIFY_CHECKLOCKTIMEVERIFY |
  ScriptFlags.VERIFY_CHECKSEQUENCEVERIFY;

function makePrevTxid(index: number, salt = 0x42): Buffer {
  const buf = Buffer.alloc(32, 0);
  buf.writeUInt32LE(index + 1, 0);
  buf.writeUInt32LE(salt, 28);
  return buf;
}

function makeCoinbase(height: number, value: bigint): Transaction {
  return {
    version: 1,
    inputs: [
      {
        prevOut: { txid: Buffer.alloc(32, 0), vout: 0xffffffff },
        scriptSig: Buffer.from([0x02, height & 0xff, (height >> 8) & 0xff, 0x51]),
        sequence: 0xffffffff,
        witness: [],
      },
    ],
    outputs: [{ value, scriptPubKey: p2wpkh(PKH) }],
    lockTime: 0,
  };
}

function makeSignedP2WPKHTx(
  prevTxid: Buffer,
  opts?: {
    amount?: bigint;
    fee?: bigint;
    sequence?: number;
    priv?: Buffer;
    pub?: Buffer;
    pkh?: Buffer;
    outputValue?: bigint;
  },
): Transaction {
  const amount = opts?.amount ?? AMOUNT;
  const fee = opts?.fee ?? FEE;
  const sequence = opts?.sequence ?? 0xfffffffd;
  const priv = opts?.priv ?? PRIV;
  const pub = opts?.pub ?? PUB;
  const pkh = opts?.pkh ?? PKH;
  const outVal = opts?.outputValue ?? amount - fee;

  const tx: Transaction = {
    version: 2,
    inputs: [
      {
        prevOut: { txid: prevTxid, vout: 0 },
        scriptSig: Buffer.alloc(0),
        sequence,
        witness: [],
      },
    ],
    outputs: [
      { value: outVal, scriptPubKey: p2wpkh(PKH) },
      // Keep non-witness size >= 65 bytes (MIN_STANDARD_TX_NONWITNESS_SIZE).
      { value: 0n, scriptPubKey: Buffer.from([0x6a]) },
    ],
    lockTime: 0,
  };

  const sighash = sigHashWitnessV0(tx, 0, p2pkh(pkh), amount, SIGHASH_ALL);
  const sig = Buffer.concat([ecdsaSign(sighash, priv), Buffer.from([SIGHASH_ALL])]);
  tx.inputs[0]!.witness = [sig, pub];
  return tx;
}

function makeMultiInputP2WPKHTx(nIn: number, salt: number): {
  tx: Transaction;
  utxos: UTXOEntry[];
  prevTxids: Buffer[];
} {
  const prevTxids = Array.from({ length: nIn }, (_, i) => makePrevTxid(i, salt));
  const spk = p2wpkh(PKH);
  const tx: Transaction = {
    version: 2,
    inputs: prevTxids.map((txid) => ({
      prevOut: { txid, vout: 0 },
      scriptSig: Buffer.alloc(0),
      sequence: 0xfffffffd,
      witness: [],
    })),
    outputs: [{ value: AMOUNT * BigInt(nIn) - FEE, scriptPubKey: spk }],
    lockTime: 0,
  };
  for (let i = 0; i < nIn; i++) {
    const sighash = sigHashWitnessV0(tx, i, p2pkh(PKH), AMOUNT, SIGHASH_ALL);
    const sig = Buffer.concat([ecdsaSign(sighash, PRIV), Buffer.from([SIGHASH_ALL])]);
    tx.inputs[i]!.witness = [sig, PUB];
  }
  const utxos: UTXOEntry[] = prevTxids.map(() => ({
    height: COIN_HEIGHT,
    coinbase: false,
    amount: AMOUNT,
    scriptPubKey: spk,
  }));
  return { tx, utxos, prevTxids };
}

function makeBlock(txs: Transaction[]): Block {
  return {
    header: {
      version: 0x20000000,
      prevBlock: Buffer.alloc(32, 0xaa),
      merkleRoot: getTxId(txs[0]!),
      timestamp: 1_700_000_000,
      bits: REGTEST.powLimitBits,
      nonce: 0,
    },
    transactions: txs,
  };
}

async function loadCacheMod(): Promise<
  typeof import("./script_execution_cache.js") | null
> {
  try {
    return await import("./script_execution_cache.js");
  } catch {
    return null;
  }
}

describe("ScriptExecutionCache (Mempool -> coreConnectBlockChecks)", () => {
  let tempDir: string;
  let db: ChainDB;
  let utxo: UTXOManager;
  let mempool: Mempool;

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "hotbuns-script-exec-cache-"));
    db = new ChainDB(tempDir);
    await db.open();
    utxo = new UTXOManager(db);
    mempool = new Mempool(utxo, REGTEST, 50_000_000);
    mempool.setTipHeight(HEIGHT - 1);
    globalSigCache.clear();
    scriptCheckQueue.scriptCheckResetStats();
  });

  afterEach(async () => {
    globalSigCache.clear();
    await scriptCheckQueue.shutdownScriptCheckPool();
    await db.close();
    await rm(tempDir, { recursive: true, force: true });
  });

  async function fundCoin(
    prevTxid: Buffer,
    scriptPubKey: Buffer,
    amount: bigint = AMOUNT,
    coinHeight: number = COIN_HEIGHT,
  ): Promise<void> {
    utxo.getCoinsViewCache().addCoin(
      { txid: prevTxid, vout: 0 },
      {
        txOut: { value: amount, scriptPubKey },
        height: coinHeight,
        isCoinbase: false,
      },
      false,
    );
  }

  it(
    "mempool-accepted txs populate ScriptExecutionCache and connect a 256-tx block in <200ms with 0 worker jobs dispatched",
    async () => {
      const TX_COUNT = 256;
      const spk = p2wpkh(PKH);
      const txs: Transaction[] = [];

      for (let i = 0; i < TX_COUNT; i++) {
        const prevTxid = makePrevTxid(i, 0x11);
        await fundCoin(prevTxid, spk);
        const tx = makeSignedP2WPKHTx(prevTxid);
        const res = await mempool.addTransaction(tx);
        expect(res.accepted).toBe(true);
        txs.push(tx);
      }

      const cache = (
        mempool as unknown as {
          getScriptExecutionCache?: () => unknown;
        }
      ).getScriptExecutionCache?.();
      expect(cache).toBeDefined();

      // Clear per-input globalSigCache to prove skipping comes purely from ScriptExecutionCache.
      globalSigCache.clear();
      scriptCheckQueue.scriptCheckResetStats();

      const cb = makeCoinbase(
        HEIGHT,
        getBlockSubsidy(HEIGHT, REGTEST) + FEE * BigInt(TX_COUNT),
      );
      const block = makeBlock([cb, ...txs]);

      const t0 = performance.now();
      const connectRes = await coreConnectBlockChecks(block, HEIGHT, utxo, REGTEST, {
        skipScripts: false,
        scriptThreads: 4,
        enforceBIP68: true,
        prevMTP: 1_700_000_000,
        verifyDERSig: true,
        verifyCLTV: true,
        verifyCSV: true,
        verifyNullDummy: true,
        ...(cache ? ({ scriptExecutionCache: cache } as ConnectBlockOpts) : {}),
      });
      const elapsedMs = performance.now() - t0;

      expect(connectRes.ok).toBe(true);
      expect(scriptCheckQueue.scriptCheckPeakInFlightJobs()).toBe(0);
      const totalDispatched = (
        scriptCheckQueue as unknown as {
          scriptCheckTotalDispatchedJobs?: () => number;
        }
      ).scriptCheckTotalDispatchedJobs?.();
      expect(totalDispatched).toBe(0);
      expect(elapsedMs).toBeLessThan(200);
    },
    { timeout: 30_000 },
  );

  it("(a) rejects witness-malleated tx with the same bare txid but modified witness (wtxid differs)", async () => {
    const mod = await loadCacheMod();
    expect(mod).not.toBeNull();
    const cache = mempool.getScriptExecutionCache();

    const prevTxid = makePrevTxid(1, 0x22);
    const spk = p2wpkh(PKH);
    await fundCoin(prevTxid, spk);

    const validTx = makeSignedP2WPKHTx(prevTxid);
    const accept = await mempool.addTransaction(validTx);
    expect(accept.accepted).toBe(true);
    expect(cache.size).toBe(1);

    // Clone tx with mutated witness byte: bare txid is IDENTICAL, wtxid DIFFERS.
    const badSig = Buffer.from(validTx.inputs[0]!.witness[0]!);
    badSig[badSig.length - 2] ^= 0x01;
    const malleatedTx: Transaction = {
      version: validTx.version,
      inputs: [
        {
          prevOut: validTx.inputs[0]!.prevOut,
          scriptSig: Buffer.from(validTx.inputs[0]!.scriptSig),
          sequence: validTx.inputs[0]!.sequence,
          witness: [badSig, Buffer.from(validTx.inputs[0]!.witness[1]!)],
        },
      ],
      outputs: validTx.outputs,
      lockTime: validTx.lockTime,
    };

    expect(getTxId(malleatedTx).equals(getTxId(validTx))).toBe(true);
    expect(getWTxId(malleatedTx).equals(getWTxId(validTx))).toBe(false);

    const utxoEntry: UTXOEntry = {
      height: COIN_HEIGHT,
      coinbase: false,
      amount: AMOUNT,
      scriptPubKey: spk,
    };
    const blockFlags = getScriptFlagsForBlock(REGTEST, "", true, true, true, true);
    expect(cache.has(validTx, [utxoEntry], blockFlags)).toBe(true);
    expect(cache.has(malleatedTx, [utxoEntry], blockFlags)).toBe(false);

    const cb = makeCoinbase(HEIGHT, getBlockSubsidy(HEIGHT, REGTEST) + FEE);
    const res = await coreConnectBlockChecks(
      makeBlock([cb, malleatedTx]),
      HEIGHT,
      utxo,
      REGTEST,
      {
        skipScripts: false,
        scriptThreads: 1,
        verifyDERSig: true,
        verifyCLTV: true,
        verifyCSV: true,
        verifyNullDummy: true,
        scriptExecutionCache: cache,
      },
    );
    expect(res.ok).toBe(false);
    expect(res.ok ? "" : res.error).toContain("Script verification failed");
  });

  it("(b) rejects tx spending a different prevout amount or scriptPubKey", async () => {
    const mod = await loadCacheMod();
    expect(mod).not.toBeNull();
    const cache = mempool.getScriptExecutionCache();

    const prevTxid = makePrevTxid(2, 0x33);
    const spk = p2wpkh(PKH);
    await fundCoin(prevTxid, spk, AMOUNT);

    const tx = makeSignedP2WPKHTx(prevTxid, { amount: AMOUNT, fee: FEE });
    const accept = await mempool.addTransaction(tx);
    expect(accept.accepted).toBe(true);

    const blockFlags = getScriptFlagsForBlock(REGTEST, "", true, true, true, true);
    // Different prevout amount -> cache miss -> BIP-143 sighash fails!
    const diffAmountUtxo = new UTXOManager(db);
    diffAmountUtxo.getCoinsViewCache().addCoin(
      { txid: prevTxid, vout: 0 },
      { txOut: { value: AMOUNT + 5_000n, scriptPubKey: spk }, height: COIN_HEIGHT, isCoinbase: false },
      false,
    );
    expect(
      cache.has(
        tx,
        [{ amount: AMOUNT + 5_000n, scriptPubKey: spk }],
        blockFlags,
      ),
    ).toBe(false);
    const resAmt = await coreConnectBlockChecks(
      makeBlock([makeCoinbase(HEIGHT, getBlockSubsidy(HEIGHT, REGTEST) + FEE + 5_000n), tx]),
      HEIGHT,
      diffAmountUtxo,
      REGTEST,
      {
        skipScripts: false,
        scriptThreads: 1,
        verifyDERSig: true,
        verifyCLTV: true,
        verifyCSV: true,
        verifyNullDummy: true,
        scriptExecutionCache: cache,
      },
    );
    expect(resAmt.ok).toBe(false);
    expect(resAmt.ok ? "" : resAmt.error).toContain("Script verification failed");

    // Different prevout scriptPubKey -> cache miss -> script verify fails!
    const otherSpk = p2wpkh(PKH2);
    const diffSpkUtxo = new UTXOManager(db);
    diffSpkUtxo.getCoinsViewCache().addCoin(
      { txid: prevTxid, vout: 0 },
      { txOut: { value: AMOUNT, scriptPubKey: otherSpk }, height: COIN_HEIGHT, isCoinbase: false },
      false,
    );
    expect(
      cache.has(
        tx,
        [{ amount: AMOUNT, scriptPubKey: otherSpk }],
        blockFlags,
      ),
    ).toBe(false);
    const resSpk = await coreConnectBlockChecks(
      makeBlock([makeCoinbase(HEIGHT, getBlockSubsidy(HEIGHT, REGTEST) + FEE), tx]),
      HEIGHT,
      diffSpkUtxo,
      REGTEST,
      {
        skipScripts: false,
        scriptThreads: 1,
        verifyDERSig: true,
        verifyCLTV: true,
        verifyCSV: true,
        verifyNullDummy: true,
        scriptExecutionCache: cache,
      },
    );
    expect(resSpk.ok).toBe(false);
    expect(resSpk.ok ? "" : resSpk.error).toContain("Script verification failed");
  });

  it("(c) misses cache and rejects when block requires stricter blockScriptFlags than verifiedFlags", async () => {
    const mod = await loadCacheMod();
    expect(mod).not.toBeNull();
    const cache = new mod!.ScriptExecutionCache();

    // A P2WPKH output spent with an INVALID witness passes under VERIFY_NONE
    // (no VERIFY_WITNESS), so caching under VERIFY_NONE MUST NOT satisfy a
    // block requiring VERIFY_WITNESS.
    const prevTxid = makePrevTxid(3, 0x44);
    const spk = p2wpkh(PKH);
    await fundCoin(prevTxid, spk);

    const badTx = makeSignedP2WPKHTx(prevTxid);
    badTx.inputs[0]!.witness[0]![5] ^= 0xff; // corrupt witness sig

    const utxoEntry: UTXOEntry = {
      height: COIN_HEIGHT,
      coinbase: false,
      amount: AMOUNT,
      scriptPubKey: spk,
    };

    // Cached under weaker flags (P2SH only, NO WITNESS).
    cache.insert(badTx, [utxoEntry], ScriptFlags.VERIFY_P2SH);
    expect(cache.has(badTx, [utxoEntry], ScriptFlags.VERIFY_P2SH)).toBe(true);
    expect(cache.has(badTx, [utxoEntry], ScriptFlags.VERIFY_NONE)).toBe(true);
    expect(
      cache.has(
        badTx,
        [utxoEntry],
        ScriptFlags.VERIFY_P2SH | ScriptFlags.VERIFY_WITNESS,
      ),
    ).toBe(false);

    // Connecting under strict block flags (P2SH | WITNESS | TAPROOT | ...) must miss & reject!
    const res = await coreConnectBlockChecks(
      makeBlock([makeCoinbase(HEIGHT, getBlockSubsidy(HEIGHT, REGTEST) + FEE), badTx]),
      HEIGHT,
      utxo,
      REGTEST,
      {
        skipScripts: false,
        scriptThreads: 1,
        verifyDERSig: true,
        verifyCLTV: true,
        verifyCSV: true,
        verifyNullDummy: true,
        scriptExecutionCache: cache,
      },
    );
    expect(res.ok).toBe(false);
    expect(res.ok ? "" : res.error).toContain("Script verification failed");
  });

  it("(d) still enforces BIP-68 sequence lock, UTXO availability, and fee checks even on a script-cache hit", async () => {
    const mod = await loadCacheMod();
    expect(mod).not.toBeNull();
    const cache = new mod!.ScriptExecutionCache();

    const spk = p2wpkh(PKH);

    // 1. BIP-68 relative height lock of 50 blocks on a coin created at height 980
    //    (requires block height >= 1030, fails at height 1000).
    const prevBip68 = makePrevTxid(4, 0x55);
    await fundCoin(prevBip68, spk, AMOUNT, 980);
    const txBip68 = makeSignedP2WPKHTx(prevBip68, { sequence: 50 });
    cache.insert(
      txBip68,
      [{ amount: AMOUNT, scriptPubKey: spk }],
      ALL_CONSENSUS_FLAGS,
    );
    expect(
      cache.has(
        txBip68,
        [{ amount: AMOUNT, scriptPubKey: spk }],
        ALL_CONSENSUS_FLAGS,
      ),
    ).toBe(true);

    const resBip68 = await coreConnectBlockChecks(
      makeBlock([makeCoinbase(HEIGHT, getBlockSubsidy(HEIGHT, REGTEST) + FEE), txBip68]),
      HEIGHT,
      utxo,
      REGTEST,
      {
        skipScripts: false,
        scriptThreads: 1,
        enforceBIP68: true,
        prevMTP: 1_700_000_000,
        verifyDERSig: true,
        verifyCLTV: true,
        verifyCSV: true,
        verifyNullDummy: true,
        scriptExecutionCache: cache,
      },
    );
    expect(resBip68.ok).toBe(false);
    expect(resBip68.ok ? "" : resBip68.error).toContain("bad-txns-nonfinal");

    // 2. Missing UTXO -> must still fail bad-txns-inputs-missingorspent even though cached!
    const missingPrev = makePrevTxid(5, 0x55);
    const txMissing = makeSignedP2WPKHTx(missingPrev);
    cache.insert(
      txMissing,
      [{ amount: AMOUNT, scriptPubKey: spk }],
      ALL_CONSENSUS_FLAGS,
    );
    const utxoMissing = new UTXOManager(db);
    const resMissing = await coreConnectBlockChecks(
      makeBlock([makeCoinbase(HEIGHT + 1, getBlockSubsidy(HEIGHT + 1, REGTEST) + FEE), txMissing]),
      HEIGHT + 1,
      utxoMissing,
      REGTEST,
      {
        skipScripts: false,
        scriptThreads: 1,
        verifyDERSig: true,
        verifyCLTV: true,
        verifyCSV: true,
        verifyNullDummy: true,
        scriptExecutionCache: cache,
      },
    );
    expect(resMissing.ok).toBe(false);
    expect(resMissing.ok ? "" : resMissing.error).toContain("bad-txns-inputs-missingorspent");

    // 3. Fee / coinbase overpayment (bad-txns-in-belowout) -> must still fail even though cached!
    const prevInflate = makePrevTxid(6, 0x55);
    const utxoInflate = new UTXOManager(db);
    utxoInflate.getCoinsViewCache().addCoin(
      { txid: prevInflate, vout: 0 },
      { txOut: { value: AMOUNT, scriptPubKey: spk }, height: COIN_HEIGHT, isCoinbase: false },
      false,
    );
    const txInflate = makeSignedP2WPKHTx(prevInflate, { outputValue: AMOUNT + 1n });
    cache.insert(
      txInflate,
      [{ amount: AMOUNT, scriptPubKey: spk }],
      ALL_CONSENSUS_FLAGS,
    );
    const resFee = await coreConnectBlockChecks(
      makeBlock([makeCoinbase(HEIGHT + 2, getBlockSubsidy(HEIGHT + 2, REGTEST)), txInflate]),
      HEIGHT + 2,
      utxoInflate,
      REGTEST,
      {
        skipScripts: false,
        scriptThreads: 1,
        verifyDERSig: true,
        verifyCLTV: true,
        verifyCSV: true,
        verifyNullDummy: true,
        scriptExecutionCache: cache,
      },
    );
    expect(resFee.ok).toBe(false);
    expect(resFee.ok ? "" : resFee.error).toContain("bad-txns-in-belowout");
  });

  it("enforces bounded FIFO eviction and excludes non-consensus flags and incomparable flag OR-ing", async () => {
    const mod = await loadCacheMod();
    expect(mod).not.toBeNull();

    const small = new mod!.ScriptExecutionCache(3);
    const spk = p2wpkh(PKH);
    const entry: UTXOEntry = {
      height: COIN_HEIGHT,
      coinbase: false,
      amount: AMOUNT,
      scriptPubKey: spk,
    };

    const txs = [0, 1, 2, 3].map((i) => makeSignedP2WPKHTx(makePrevTxid(i, 0x77)));
    small.insert(txs[0]!, [entry], ALL_CONSENSUS_FLAGS);
    small.insert(txs[1]!, [entry], ALL_CONSENSUS_FLAGS);
    small.insert(txs[2]!, [entry], ALL_CONSENSUS_FLAGS);
    expect(small.size).toBe(3);

    // 4th insert evicts txs[0] (FIFO)
    small.insert(txs[3]!, [entry], ALL_CONSENSUS_FLAGS);
    expect(small.size).toBe(3);
    expect(small.has(txs[0]!, [entry], ALL_CONSENSUS_FLAGS)).toBe(false);
    expect(small.has(txs[1]!, [entry], ALL_CONSENSUS_FLAGS)).toBe(true);
    expect(small.has(txs[3]!, [entry], ALL_CONSENSUS_FLAGS)).toBe(true);

    // Non-consensus / policy bits (e.g. VERIFY_STRICTENC, VERIFY_MINIMALDATA, unknown bit) must be rejected.
    const policyFlagTx = makeSignedP2WPKHTx(makePrevTxid(9, 0x77));
    expect(small.insert(policyFlagTx, [entry], ScriptFlags.VERIFY_STRICTENC)).toBe(false);
    expect(small.has(policyFlagTx, [entry], ScriptFlags.VERIFY_STRICTENC)).toBe(false);
    expect(small.has(txs[1]!, [entry], ALL_CONSENSUS_FLAGS | ScriptFlags.VERIFY_MINIMALDATA)).toBe(false);

    // Two separate runs under {P2SH} and {WITNESS} must NEVER be OR-ed into {P2SH | WITNESS}.
    const pairTx = makeSignedP2WPKHTx(makePrevTxid(10, 0x77));
    const pairCache = new mod!.ScriptExecutionCache(10);
    pairCache.insert(pairTx, [entry], ScriptFlags.VERIFY_P2SH);
    pairCache.insert(pairTx, [entry], ScriptFlags.VERIFY_WITNESS);
    expect(
      pairCache.has(pairTx, [entry], ScriptFlags.VERIFY_P2SH | ScriptFlags.VERIFY_WITNESS),
    ).toBe(false);
  });

  it(
    "multi-input sweep txs on cache miss are batched without straddling across worker batches and populate cache only after full block success",
    async () => {
      const mod = await loadCacheMod();
      expect(mod).not.toBeNull();
      const cache = new mod!.ScriptExecutionCache();

      // Build 5 distinct 40-input P2WPKH sweep transactions (200 inputs total).
      // Without non-straddling tx batching, tx #3 (inputs 120..159) straddles
      // the 128-job batch boundary and gets serialized/cloned into TWO batches.
      const sweeps = Array.from({ length: 5 }, (_, idx) =>
        makeMultiInputP2WPKHTx(40, 0x80 + idx),
      );
      for (const s of sweeps) {
        for (const prevTxid of s.prevTxids) {
          await fundCoin(prevTxid, p2wpkh(PKH));
        }
      }

      const cb = makeCoinbase(
        HEIGHT,
        getBlockSubsidy(HEIGHT, REGTEST) + FEE * BigInt(sweeps.length),
      );
      const block = makeBlock([cb, ...sweeps.map((s) => s.tx)]);

      scriptCheckQueue.scriptCheckResetStats();
      const res = await coreConnectBlockChecks(block, HEIGHT, utxo, REGTEST, {
        skipScripts: false,
        scriptThreads: 4,
        verifyDERSig: true,
        verifyCLTV: true,
        verifyCSV: true,
        verifyNullDummy: true,
        scriptExecutionCache: cache,
      });
      expect(res.ok).toBe(true);

      // Every 40-input tx should be encoded at most ONCE across all worker batches
      // (total unique tx encodings === sweeps.length = 5, not 6+ from straddling).
      const totalEncodedTxs = (
        scriptCheckQueue as unknown as {
          scriptCheckTotalEncodedTxs?: () => number;
        }
      ).scriptCheckTotalEncodedTxs?.();
      expect(totalEncodedTxs).toBe(sweeps.length);

      // After block success, all 5 sweep txs are cached in ScriptExecutionCache!
      expect(cache.size).toBe(sweeps.length);
      for (const s of sweeps) {
        expect(cache.has(s.tx, s.utxos, ALL_CONSENSUS_FLAGS)).toBe(true);
      }
    },
    { timeout: 30_000 },
  );
});
