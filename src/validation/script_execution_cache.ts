/**
 * Whole-transaction script execution cache (Mempool -> ConnectBlock).
 *
 * Modeled on Bitcoin Core's `scriptExecutionCache` in validation.cpp
 * (`CheckInputScripts`), eliminating redundant worker-thread re-verification
 * during `ConnectBlock` for transactions that already passed script checks
 * during mempool acceptance.
 *
 * Key soundness & malleation resistance:
 *   SHA256(
 *     nonce (32B per-process random salt) ||
 *     wtxid (32B witness transaction ID — NEVER bare txid) ||
 *     uint32LE(inputUTXOs.length) ||
 *     foreach input i:
 *       int64LE(utxo[i].amount) ||
 *       uint32LE(utxo[i].scriptPubKey.length) ||
 *       utxo[i].scriptPubKey
 *   )
 *
 * Flag-superset soundness:
 *   Only the 7 monotonic consensus bits in {@link CONSENSUS_SCRIPT_FLAGS_MASK}
 *   are accepted by this cache (any policy/debug/unknown bit causes an
 *   unconditional miss on lookup and is rejected on insert). Each stored value
 *   is the exact bitmask `verifiedFlags` from a SINGLE passing run of all
 *   inputs of `(tx, inputUTXOs)`. A lookup for `requiredFlags` hits iff:
 *     (verifiedFlags & requiredFlags) === requiredFlags
 *   Separate runs with incomparable flag masks are NEVER bitwise-OR'd together.
 *
 * Memory bound:
 *   Default capacity is 250,000 entries (~28 MiB total heap, 2.5x a 100k-tx
 *   mainnet mempool) with O(1) Map insertion-order LRU eviction.
 */

import { createHash, randomBytes } from "crypto";
import type { UTXOEntry } from "../storage/database.js";
import { getWTxId, ScriptFlags, type Transaction } from "./tx.js";

/** Default bounded capacity sized above a 100k-tx mainnet mempool (~28 MiB). */
export const DEFAULT_SCRIPT_EXECUTION_CACHE_MAX_ENTRIES = 250_000;

/**
 * Exhaustive bitmask of monotonic consensus ScriptFlags supported by
 * `scriptFlagsFromBitmask` / `getScriptFlagsForBlock`.
 *
 * Audited against `src/script/interpreter.ts` and `src/validation/tx.ts`:
 * with policy flags disabled (as in `scriptFlagsFromBitmask`), every bit here
 * strictly adds validation restrictions and never relaxes any check.
 * Non-consensus / policy / unknown bits (e.g. VERIFY_STRICTENC,
 * VERIFY_MINIMALDATA) are explicitly excluded.
 */
export const CONSENSUS_SCRIPT_FLAGS_MASK =
  ScriptFlags.VERIFY_P2SH |
  ScriptFlags.VERIFY_WITNESS |
  ScriptFlags.VERIFY_DERSIG |
  ScriptFlags.VERIFY_NULLDUMMY |
  ScriptFlags.VERIFY_CHECKLOCKTIMEVERIFY |
  ScriptFlags.VERIFY_CHECKSEQUENCEVERIFY |
  ScriptFlags.VERIFY_TAPROOT;

const MAX_INT64 = 0x7fff_ffff_ffff_ffffn;

export type ScriptCacheUTXO = Pick<UTXOEntry, "amount" | "scriptPubKey">;

export class ScriptExecutionCache {
  private readonly cache = new Map<string, number>();
  private readonly maxEntries: number;
  readonly nonce: Buffer;

  /**
   * Reusable small scratch buffers for key construction (single-threaded JS
   * isolate — never shared across awaits or workers).
   */
  private readonly countBuf = Buffer.allocUnsafe(4);
  private readonly inputHeaderBuf = Buffer.allocUnsafe(12);

  constructor(
    maxEntries: number = DEFAULT_SCRIPT_EXECUTION_CACHE_MAX_ENTRIES,
    nonce?: Buffer,
  ) {
    this.maxEntries = Math.max(0, Math.floor(maxEntries));
    this.nonce = nonce ?? randomBytes(32);
  }

  /** Returns true iff `flags` contains ONLY audited monotonic consensus bits. */
  isSupportedFlags(flags: number): boolean {
    return (
      Number.isInteger(flags) &&
      flags >= 0 &&
      (flags & ~CONSENSUS_SCRIPT_FLAGS_MASK) === 0
    );
  }

  /**
   * Compute the collision- and malleation-resistant cache key committing to
   * `wtxid` and every spent input's `(amount, scriptPubKey)`.
   */
  computeKey(
    tx: Transaction,
    inputUTXOs: ReadonlyArray<ScriptCacheUTXO>,
  ): string | null {
    const nIn = tx.inputs.length;
    if (nIn === 0 || inputUTXOs.length !== nIn) {
      return null;
    }

    const wtxid = getWTxId(tx);
    const hasher = createHash("sha256");
    hasher.update(this.nonce);
    hasher.update(wtxid);
    this.countBuf.writeUInt32LE(nIn, 0);
    hasher.update(this.countBuf);

    for (let i = 0; i < nIn; i++) {
      const utxo = inputUTXOs[i]!;
      if (utxo.amount < 0n || utxo.amount > MAX_INT64) {
        return null;
      }
      this.inputHeaderBuf.writeBigInt64LE(utxo.amount, 0);
      this.inputHeaderBuf.writeUInt32LE(utxo.scriptPubKey.length, 8);
      hasher.update(this.inputHeaderBuf);
      hasher.update(utxo.scriptPubKey);
    }

    return hasher.digest("base64");
  }

  /**
   * Check whether `(tx, inputUTXOs)` already passed script verification under a
   * single flag mask that is a superset of `requiredFlags`.
   */
  has(
    tx: Transaction,
    inputUTXOs: ReadonlyArray<ScriptCacheUTXO>,
    requiredFlags: number,
  ): boolean {
    if (this.cache.size === 0 || !this.isSupportedFlags(requiredFlags)) {
      return false;
    }
    const key = this.computeKey(tx, inputUTXOs);
    if (key === null) return false;
    const verifiedFlags = this.cache.get(key);
    if (verifiedFlags === undefined) return false;
    if ((verifiedFlags & requiredFlags) !== requiredFlags) {
      return false;
    }
    // O(1) LRU recency refresh using JS Map insertion order.
    this.cache.delete(key);
    this.cache.set(key, verifiedFlags);
    return true;
  }

  /**
   * Record that all inputs of `(tx, inputUTXOs)` passed script verification
   * under `verifiedFlags`. Never call when scripts were skipped or failed.
   */
  insert(
    tx: Transaction,
    inputUTXOs: ReadonlyArray<ScriptCacheUTXO>,
    verifiedFlags: number,
  ): boolean {
    if (this.maxEntries <= 0 || !this.isSupportedFlags(verifiedFlags)) {
      return false;
    }
    const key = this.computeKey(tx, inputUTXOs);
    if (key === null) return false;

    const existing = this.cache.get(key);
    if (existing !== undefined) {
      // Already covered by a single-run superset? Keep existing and refresh LRU.
      const nextFlags =
        (existing & verifiedFlags) === verifiedFlags ? existing : verifiedFlags;
      // Replace with a single run's mask — NEVER bitwise-OR incomparable
      // runs (e.g. {P2SH} + {WITNESS} must never become {P2SH | WITNESS}).
      this.cache.delete(key);
      this.cache.set(key, nextFlags);
      return true;
    }

    if (this.cache.size >= this.maxEntries) {
      const oldest = this.cache.keys().next().value;
      if (oldest !== undefined) {
        this.cache.delete(oldest);
      }
    }

    this.cache.set(key, verifiedFlags);
    return true;
  }

  clear(): void {
    this.cache.clear();
  }

  get size(): number {
    return this.cache.size;
  }

  get capacity(): number {
    return this.maxEntries;
  }
}
