/**
 * UTXO cache layer: multi-layer cache with database backing.
 *
 * Implements a layered CoinsView design following Bitcoin Core:
 * - CoinsView: abstract interface for UTXO lookups
 * - CoinsViewDB: reads/writes directly to database
 * - CoinsViewCache: in-memory cache with dirty/fresh flags
 *
 * Key optimizations:
 * - FRESH flag: coin doesn't exist in backing store; if spent before flush, skip DB write
 * - DIRTY flag: coin differs from backing store; needs flush
 * - Batch flushing: accumulates changes and writes atomically
 * - Memory management: flushes when cache exceeds dbcache limit
 *
 * Reference: /home/max/hashhog/bitcoin/src/coins.cpp and coins.h
 */

import type { ChainDB, UTXOEntry, BatchOperation } from "../storage/database.js";
import { DBPrefix } from "../storage/database.js";
import type { Transaction, OutPoint } from "../validation/tx.js";
import { BufferWriter, BufferReader } from "../wire/serialization.js";

/**
 * Maximum scriptPubKey size beyond which a script is unspendable.
 * Mirrors bitcoin-core/src/script/script.h:40 `MAX_SCRIPT_SIZE = 10000` and
 * `CScript::IsUnspendable` (script.h:563-565):
 *
 *   bool IsUnspendable() const {
 *     return (size() > 0 && *begin() == OP_RETURN) || (size() > MAX_SCRIPT_SIZE);
 *   }
 *
 * Outputs whose scriptPubKey starts with OP_RETURN (0x6a) OR exceeds
 * MAX_SCRIPT_SIZE bytes are provably unspendable.  Bitcoin Core
 * `ConnectBlock` skips them when populating the UTXO set
 * (validation.cpp::Chainstate::ConnectBlock — `AddCoins` skips unspendable
 * outputs) and `DisconnectBlock` skips them on the reverse walk
 * (validation.cpp:2214).  Tracking them in the UTXO set would diverge
 * `gettxoutsetinfo` totals and the MuHash3072 accumulator from Core.
 */
const MAX_SCRIPT_SIZE = 10000;

/**
 * IsUnspendable predicate — mirrors bitcoin-core/src/script/script.h:563-565.
 *
 * Returns true for any output that can NEVER be spent: starts with OP_RETURN
 * or exceeds MAX_SCRIPT_SIZE.  Both gates of the disjunction are required:
 * the OP_RETURN-only variant (pre-fix) tracked oversized non-OP_RETURN
 * scripts in the UTXO set, diverging from Core.
 */
function isUnspendableScript(scriptPubKey: Buffer): boolean {
  return (
    (scriptPubKey.length > 0 && scriptPubKey[0] === 0x6a) ||
    scriptPubKey.length > MAX_SCRIPT_SIZE
  );
}

/** Default max cache size in bytes (~512MB).
 *  With BUN_JSC_forceRAMSize=4GB, a 512MB UTXO cache leaves ~2-3GB for block
 *  processing, header index, and JSC overhead. */
const DEFAULT_DBCACHE_BYTES = 512 * 1024 * 1024;

/**
 * Accounted memory per cache entry, on top of coinMemoryUsage() (48 bytes +
 * scriptPubKey length).
 *
 * Deliberately conservative.  Measured 2026-09-26 (Bun 1.3.11): the RSS
 * slope of a CoinsViewCache under churn is ~1.52 KB/coin, and live marginal
 * anon RSS ~0.9 KB/coin, so 3000 over-counts ~2x and --dbcache=1024 holds
 * ~350k coins.  A 1450 figure was benchmarked on 632000-633023 and bought no
 * CPU (fewer LevelDB reads, but GC time grew with the larger live cache by
 * the same amount) while pushing the dbcache-rss-bound test over its bound,
 * so the budget is kept at the old, over-counting value.  With the dirty-set
 * sync and evict-to-target below, a memory flush now costs O(dirty +
 * evicted) and fires every ~20 blocks here instead of almost every block.
 */
export const CACHE_ENTRY_OVERHEAD = 3000;

/**
 * When a memory-triggered sync finds the cache over budget, clean entries
 * are evicted down to this fraction of the budget.  The gap is hysteresis:
 * it sets how many blocks pass before the next memory flush (~25% of the
 * budget of growth), while keeping the youngest ~75% of the coins warm.
 */
export const EVICT_TARGET_FRACTION = 0.75;

/**
 * A single coin in the UTXO set.
 * Corresponds to Bitcoin Core's Coin class.
 */
export interface Coin {
  /** The transaction output: value and scriptPubKey. */
  txOut: {
    value: bigint;
    scriptPubKey: Buffer;
  };
  /** Height at which the containing transaction was included. */
  height: number;
  /** Whether the containing transaction was a coinbase. */
  isCoinbase: boolean;
}

/**
 * A cache entry with flags for cache management.
 * Corresponds to Bitcoin Core's CCoinsCacheEntry.
 */
export interface CoinEntry {
  /** The coin data (null if spent). */
  coin: Coin | null;
  /** True if this entry differs from the backing store. */
  dirty: boolean;
  /** True if this coin doesn't exist in the backing store. */
  fresh: boolean;
}

/**
 * Create an outpoint key string for Map lookup.
 * Format: txid_hex:vout
 */
function outpointKey(txid: Buffer, vout: number): string {
  return `${txid.toString("hex")}:${vout}`;
}

/**
 * Create an outpoint key from OutPoint.
 */
function outpointKeyFromOutpoint(outpoint: OutPoint): string {
  return outpointKey(outpoint.txid, outpoint.vout);
}

/**
 * Parse an outpoint key back to txid and vout.
 */
function parseOutpointKey(key: string): { txid: Buffer; vout: number } {
  const colonIndex = key.lastIndexOf(":");
  if (colonIndex === -1) {
    throw new Error(`Invalid outpoint key: ${key}`);
  }
  const txid = Buffer.from(key.slice(0, colonIndex), "hex");
  const vout = parseInt(key.slice(colonIndex + 1), 10);
  return { txid, vout };
}

/**
 * Encode a UTXO key for database storage.
 * Format: txid (32 bytes) + vout (4 bytes LE)
 *
 * Matches the format used by ChainDB.getUTXO / putUTXO.
 */
function encodeDBKey(txid: Buffer, vout: number): Buffer {
  const buf = Buffer.allocUnsafe(36);
  txid.copy(buf, 0);
  buf.writeUInt32LE(vout, 32);
  return buf;
}

/**
 * Encode a DB key directly from a Map key string (txid_hex:vout).
 * Avoids the intermediate parseOutpointKey + encodeDBKey round-trip.
 */
function encodeDBKeyFromString(key: string): Buffer {
  const colonIndex = key.lastIndexOf(":");
  const buf = Buffer.allocUnsafe(36);
  // Write txid directly from hex portion of the string
  Buffer.from(key.slice(0, colonIndex), "hex").copy(buf, 0);
  buf.writeUInt32LE(parseInt(key.slice(colonIndex + 1), 10), 32);
  return buf;
}

/**
 * Serialize a Coin for database storage.
 * Format matches the existing ChainDB UTXOEntry format:
 * - height (4 bytes LE)
 * - coinbase (1 byte)
 * - amount (8 bytes LE)
 * - scriptPubKey (varint length + bytes)
 */
function serializeCoin(coin: Coin): Buffer {
  // Fixed layout: height(4) + coinbase(1) + value(8) + varint_len + scriptPubKey
  const spkLen = coin.txOut.scriptPubKey.length;
  // Varint size for scriptPubKey length
  const viSize = spkLen <= 0xfc ? 1 : spkLen <= 0xffff ? 3 : 5;
  const buf = Buffer.allocUnsafe(4 + 1 + 8 + viSize + spkLen);
  let pos = 0;
  buf.writeUInt32LE(coin.height, pos); pos += 4;
  buf[pos++] = coin.isCoinbase ? 1 : 0;
  buf.writeBigUInt64LE(coin.txOut.value, pos); pos += 8;
  // Write varint
  if (spkLen <= 0xfc) {
    buf[pos++] = spkLen;
  } else if (spkLen <= 0xffff) {
    buf[pos++] = 0xfd;
    buf.writeUInt16LE(spkLen, pos); pos += 2;
  } else {
    buf[pos++] = 0xfe;
    buf.writeUInt32LE(spkLen, pos); pos += 4;
  }
  coin.txOut.scriptPubKey.copy(buf, pos);
  return buf;
}

/**
 * Deserialize a Coin from database storage.
 */
function deserializeCoin(data: Buffer): Coin {
  const reader = new BufferReader(data);
  const height = reader.readUInt32LE();
  const isCoinbase = reader.readUInt8() === 1;
  const value = reader.readUInt64LE();
  const scriptPubKey = reader.readVarBytes();
  return {
    txOut: { value, scriptPubKey },
    height,
    isCoinbase,
  };
}

/**
 * Estimate memory usage of a Coin.
 */
export function coinMemoryUsage(coin: Coin | null): number {
  if (!coin) return 0;
  // Base size: object overhead + bigint + number + boolean + scriptPubKey
  return 48 + coin.txOut.scriptPubKey.length;
}

/**
 * Abstract interface for UTXO set access.
 * Corresponds to Bitcoin Core's CCoinsView.
 */
export abstract class CoinsView {
  /**
   * Retrieve a coin for the given outpoint.
   * Returns null if the coin doesn't exist or is spent.
   */
  abstract getCoin(outpoint: OutPoint): Promise<Coin | null>;

  /**
   * Check if a coin exists (and is unspent).
   */
  abstract haveCoin(outpoint: OutPoint): Promise<boolean>;

  /**
   * Get the block hash representing the current view state.
   */
  abstract getBestBlock(): Promise<Buffer>;

  /**
   * Estimate the database size (0 if not applicable).
   */
  estimateSize(): number {
    return 0;
  }
}

/**
 * Coins-DB write generation, per ChainDB (F0, receipts/arch-f6-f7-design-2026-10-05.md).
 *
 * Bumped by {@link CoinsViewDB.batchWrite} once a coins batch has LANDED (and
 * also if it threw — the write may have partially reached the store's
 * memtable as far as a reader can tell, so treat it as a write).  Keyed by the
 * ChainDB object, not the CoinsViewDB, because more than one UTXOManager can
 * sit on the same LevelDB (BlockSync's and ChainStateManager's) and a write
 * through either one invalidates every in-flight read of either.
 *
 * A populate-after-miss read records the generation BEFORE it issues the DB
 * get; if the generation moved by the time the get resolves, the value may
 * predate a committed DELETE (the spend was flushed and its DIRTY spent
 * entry dropped from the cache while the read was in flight), so the result
 * is discarded and the read is repeated.  This is Core's cs_main ordering
 * (CCoinsViewCache::FetchCoin, coins.cpp:69-82, never straddles BatchWrite)
 * restated for an async cache.
 */
const coinsWriteGeneration = new WeakMap<object, number>();

/** Current coins-DB write generation for `db` (0 until the first write). */
export function coinsDBWriteGeneration(db: object): number {
  return coinsWriteGeneration.get(db) ?? 0;
}

/**
 * CoinsView backed by the database.
 * Corresponds to Bitcoin Core's CCoinsViewDB.
 */
export class CoinsViewDB extends CoinsView {
  private db: ChainDB;
  private bestBlockHash: Buffer;

  constructor(db: ChainDB) {
    super();
    this.db = db;
    this.bestBlockHash = Buffer.alloc(32); // Set from chain state
  }

  /**
   * Set the best block hash (called when chain state is loaded).
   */
  setBestBlock(hash: Buffer): void {
    this.bestBlockHash = hash;
  }

  async getCoin(outpoint: OutPoint): Promise<Coin | null> {
    const entry = await this.db.getUTXO(outpoint.txid, outpoint.vout);
    if (!entry) return null;
    // Convert UTXOEntry to Coin
    return {
      txOut: {
        value: entry.amount,
        scriptPubKey: entry.scriptPubKey,
      },
      height: entry.height,
      isCoinbase: entry.coinbase,
    };
  }

  async haveCoin(outpoint: OutPoint): Promise<boolean> {
    const entry = await this.db.getUTXO(outpoint.txid, outpoint.vout);
    return entry !== null;
  }

  async getBestBlock(): Promise<Buffer> {
    return this.bestBlockHash;
  }

  /** See {@link coinsDBWriteGeneration}. */
  writeGeneration(): number {
    return coinsDBWriteGeneration(this.db);
  }

  /**
   * Write a batch of coin changes to the database.
   * Called by CoinsViewCache during flush.
   *
   * @param entries - Cache entries to flush
   * @param hashBlock - Best block hash for this view state
   * @param extraOps - Additional operations to include atomically (e.g., chain state)
   */
  async batchWrite(
    entries: Iterable<[string, CoinEntry]>,
    hashBlock: Buffer,
    extraOps?: BatchOperation[]
  ): Promise<void> {
    const ops: BatchOperation[] = [];

    for (const [key, entry] of entries) {
      if (!entry.dirty) continue;

      const dbKey = encodeDBKeyFromString(key);

      if (entry.coin === null) {
        // Coin was spent - delete from DB unless it was FRESH
        // (FRESH means it never existed in DB, so no need to delete)
        if (!entry.fresh) {
          ops.push({
            type: "del",
            prefix: DBPrefix.UTXO,
            key: dbKey,
          });
        }
      } else {
        // Coin exists - write to DB
        ops.push({
          type: "put",
          prefix: DBPrefix.UTXO,
          key: dbKey,
          value: serializeCoin(entry.coin),
        });
      }
    }

    // ChainDB.writeCoinsBatch adds the height index + nTx of the blocks
    // these coins reflect (connects this view staged, stageConnectedBlock)
    // between the coins and extraOps, in one batch: the height index never
    // reaches disk ahead of its coins, and never with another view's coins.
    let wrote = true;
    try {
      wrote = await this.db.writeCoinsBatch(this, ops, extraOps);
    } finally {
      // AFTER the batch landed: a read issued before this point may have
      // seen the pre-write value (F0).
      if (wrote) coinsWriteGeneration.set(this.db, coinsDBWriteGeneration(this.db) + 1);
    }

    this.bestBlockHash = hashBlock;
  }
}

/**
 * In-memory cache layer on top of another CoinsView.
 * Corresponds to Bitcoin Core's CCoinsViewCache.
 *
 * Key behaviors:
 * - Lookups check cache first, then fall through to backing view
 * - Changes are marked DIRTY and accumulated until flush
 * - FRESH flag tracks coins that don't exist in backing store
 * - If a FRESH coin is spent before flush, it can be deleted without DB write
 */
export class CoinsViewCache extends CoinsView {
  private base: CoinsView | CoinsViewDB;
  private cache: Map<string, CoinEntry>;
  private hashBlock: Buffer;

  /**
   * Keys of every DIRTY entry in `cache` (spent-and-dirty entries included).
   * Invariant: `k ∈ dirtyKeys ⇔ cache.get(k)?.dirty === true`.
   *
   * Core keeps the same thing as a flagged linked list threaded through the
   * cache entries (coins.h `CCoinsCacheEntry::m_flagged`, walked by
   * `CCoinsViewCache::Sync/Flush` → `BatchWrite`), so a flush costs
   * O(dirty), not O(cache).  Before this set, every sync walked the whole
   * Map three times (batchWrite filter, flag-clear pass, eviction pass).
   */
  private dirtyKeys: Set<string>;

  /**
   * Optional per-block rollback journal (Core throwaway child CCoinsViewCache
   * equivalent). When active, records the FIRST pre-mutation state of each key
   * modified by addCoin/spendEntry so a failed ConnectBlock can roll back ONLY
   * that block's UTXO mutations without discarding earlier valid unflushed blocks.
   */
  private txJournal: Map<
    string,
    { existed: boolean; coin: Coin | null; dirty: boolean; fresh: boolean }
  > | null = null;
  private txSavedHashBlock: Buffer | null = null;

  /**
   * Bumped on every coin-state mutation (add/spend).  sync()/flush() compare
   * it across their `await batchWrite` to detect a concurrent ConnectBlock
   * mutating the cache while LevelDB was writing (the old completeIBD
   * fire-and-forget race); when that happens they leave the dirty flags
   * alone so the next sync rewrites them (idempotent).  Clean loads from the
   * backing store do not bump it — they never touch dirty state.
   */
  private mutationSeq: number;

  // Memory management
  private cachedCoinsUsage: number;
  private maxCacheBytes: number;

  // Statistics
  private hits: number;
  private misses: number;
  private flushCount: number;

  constructor(
    base: CoinsView | CoinsViewDB,
    maxCacheBytes: number = DEFAULT_DBCACHE_BYTES
  ) {
    super();
    this.base = base;
    this.cache = new Map();
    this.dirtyKeys = new Set();
    this.mutationSeq = 0;
    this.hashBlock = Buffer.alloc(32);
    this.cachedCoinsUsage = 0;
    this.maxCacheBytes = maxCacheBytes;
    this.hits = 0;
    this.misses = 0;
    this.flushCount = 0;
  }

  /**
   * Fetch a coin, checking cache first then backing store.
   */
  async getCoin(outpoint: OutPoint): Promise<Coin | null> {
    const key = outpointKeyFromOutpoint(outpoint);

    // Check cache first
    const cached = this.cache.get(key);
    if (cached !== undefined) {
      this.hits++;
      return cached.coin;
    }

    this.misses++;

    // Fetch from backing store
    const fetched = await this.fetchFromBase(key, outpoint);
    if (fetched.entry !== undefined) {
      // A concurrent caller inserted this key while we awaited the backing
      // store (parallel preloads of the same outpoint, or an addCoin / spend
      // in between).  Never clobber that entry: it is at least as new as the
      // DB, and overwriting a DIRTY one with a clean copy would drop a
      // pending write (and leak its dirtyKeys membership).
      return fetched.entry.coin;
    }
    const coin = fetched.coin;
    if (coin) {
      // Cache for future lookups (not dirty, not fresh).  Safe: no coins-DB
      // write landed since the read was issued (fetchFromBase) and no cache
      // entry appeared, so this is what a read under the chain lock returns.
      const entry: CoinEntry = {
        coin,
        dirty: false,
        fresh: false,
      };
      this.cache.set(key, entry);
      this.cachedCoinsUsage += coinMemoryUsage(coin) + CACHE_ENTRY_OVERHEAD;
    }

    return coin;
  }

  /**
   * Coins-DB write generation of the backing store (0 for a non-DB base,
   * which has no asynchronous writer).
   */
  private baseWriteGeneration(): number {
    return this.base instanceof CoinsViewDB ? this.base.writeGeneration() : 0;
  }

  /**
   * F0 — the populate-after-miss read, made equivalent to a read under the
   * chain lock (Core: FetchCoin/FetchCoinFromBase, coins.cpp:63-82, under
   * cs_main).
   *
   * After the DB get resolves:
   *   - if a cache entry for the key now exists, it wins (it is at least as
   *     new as the DB: unspent, DIRTY-spent, or re-added) → `{ entry }`;
   *   - else if a coins-DB write landed since the get was issued, the value
   *     may be the pre-DELETE copy of a coin whose spend was just committed
   *     and whose spent entry the sync/flush then dropped → read again;
   *   - else the value is current → `{ coin }` (null = absent; "absent" is
   *     never cached by the callers).
   *
   * Terminates: each retry is issued after the previous write landed, and
   * coins writes happen at most once per block / memory flush.
   */
  private async fetchFromBase(
    key: string,
    outpoint: OutPoint,
  ): Promise<{ entry?: CoinEntry; coin: Coin | null }> {
    for (;;) {
      const gen = this.baseWriteGeneration();
      const coin = await this.base.getCoin(outpoint);
      const raced = this.cache.get(key);
      if (raced !== undefined) return { entry: raced, coin: raced.coin };
      if (this.baseWriteGeneration() === gen) return { coin };
    }
  }

  /**
   * Check if a coin exists without fetching full data.
   */
  async haveCoin(outpoint: OutPoint): Promise<boolean> {
    const key = outpointKeyFromOutpoint(outpoint);

    // Check cache first
    const cached = this.cache.get(key);
    if (cached !== undefined) {
      return cached.coin !== null;
    }

    // Check backing store (same straddle rule as getCoin; nothing is cached)
    for (;;) {
      const gen = this.baseWriteGeneration();
      const have = await this.base.haveCoin(outpoint);
      const raced = this.cache.get(key);
      if (raced !== undefined) return raced.coin !== null;
      if (this.baseWriteGeneration() === gen) return have;
    }
  }

  /**
   * Check if a coin is in the cache (without DB lookup).
   */
  haveCoinInCache(outpoint: OutPoint): boolean {
    const key = outpointKeyFromOutpoint(outpoint);
    const cached = this.cache.get(key);
    return cached !== undefined && cached.coin !== null;
  }

  /**
   * Get a coin from cache only (no DB lookup).
   * Returns null if not in cache or if spent.
   */
  getCoinFromCache(outpoint: OutPoint): Coin | null {
    const key = outpointKeyFromOutpoint(outpoint);
    const cached = this.cache.get(key);
    if (cached === undefined || cached.coin === null) {
      return null;
    }
    this.hits++;
    return cached.coin;
  }

  /**
   * Add a new coin to the cache.
   *
   * @param outpoint - The outpoint identifying this coin
   * @param coin - The coin data
   * @param possibleOverwrite - True if an unspent coin may already exist
   */
  private recordTxOriginal(key: string, existing: CoinEntry | undefined): void {
    if (this.txJournal === null || this.txJournal.has(key)) return;
    if (existing === undefined) {
      this.txJournal.set(key, { existed: false, coin: null, dirty: false, fresh: false });
    } else {
      this.txJournal.set(key, {
        existed: true,
        coin: existing.coin,
        dirty: existing.dirty,
        fresh: existing.fresh,
      });
    }
  }

  /** Begin a per-block rollback journal on this cache. */
  beginTransaction(): void {
    this.txJournal = new Map();
    this.txSavedHashBlock = this.hashBlock;
  }

  /** Commit the active per-block journal (O(1) clear). */
  commitTransaction(): void {
    this.txJournal = null;
    this.txSavedHashBlock = null;
  }

  /** Roll back every mutation recorded since beginTransaction(). */
  rollbackTransaction(): Buffer | null {
    if (this.txJournal === null) return null;
    for (const [key, saved] of this.txJournal) {
      const current = this.cache.get(key);
      if (current !== undefined) {
        this.cachedCoinsUsage -= coinMemoryUsage(current.coin) + CACHE_ENTRY_OVERHEAD;
      }
      if (saved.existed) {
        this.cache.set(key, {
          coin: saved.coin,
          dirty: saved.dirty,
          fresh: saved.fresh,
        });
        this.cachedCoinsUsage += coinMemoryUsage(saved.coin) + CACHE_ENTRY_OVERHEAD;
        if (saved.dirty) {
          this.dirtyKeys.add(key);
        } else {
          this.dirtyKeys.delete(key);
        }
      } else {
        this.cache.delete(key);
        this.dirtyKeys.delete(key);
      }
    }
    if (this.cachedCoinsUsage < 0) this.cachedCoinsUsage = 0;
    const restoredHash = this.txSavedHashBlock;
    if (restoredHash !== null) {
      this.hashBlock = restoredHash;
    }
    this.txJournal = null;
    this.txSavedHashBlock = null;
    this.mutationSeq++;
    return restoredHash;
  }

  addCoin(outpoint: OutPoint, coin: Coin, possibleOverwrite: boolean): void {
    // Skip unspendable outputs.  Mirrors bitcoin-core/src/script/script.h
    // `CScript::IsUnspendable`: OP_RETURN-prefixed OR scriptPubKey larger
    // than MAX_SCRIPT_SIZE (10000 bytes).  Pre-W92 this gate checked only
    // the OP_RETURN arm; an oversized non-OP_RETURN script would enter the
    // UTXO set and diverge gettxoutsetinfo totals + MuHash3072 vs Core.
    if (isUnspendableScript(coin.txOut.scriptPubKey)) {
      return;
    }

    const key = outpointKeyFromOutpoint(outpoint);
    const existing = this.cache.get(key);
    let fresh = false;

    if (!possibleOverwrite) {
      // This should be a new coin
      if (existing && existing.coin !== null) {
        throw new Error(
          "Attempted to overwrite an unspent coin (when possibleOverwrite is false)"
        );
      }
      // Mark as FRESH if the existing entry is not DIRTY
      // (If DIRTY and spent, spentness hasn't been flushed yet,
      // so we can't mark it FRESH or we'd lose the delete)
      fresh = !existing || !existing.dirty;
    }

    this.recordTxOriginal(key, existing);

    // Update memory usage
    if (existing) {
      this.cachedCoinsUsage -= coinMemoryUsage(existing.coin);
      // Don't add CACHE_ENTRY_OVERHEAD again - it was counted when the entry was first created
    }

    const entry: CoinEntry = {
      coin,
      dirty: true,
      fresh,
    };

    this.cache.set(key, entry);
    this.dirtyKeys.add(key);
    this.mutationSeq++;
    this.cachedCoinsUsage += coinMemoryUsage(coin) + (existing ? 0 : CACHE_ENTRY_OVERHEAD);
  }

  /**
   * Shared tail of spendCoin / spendCoinSync once `entry` (unspent, cached)
   * is known.
   */
  private spendEntry(key: string, entry: CoinEntry): void {
    this.recordTxOriginal(key, entry);
    this.cachedCoinsUsage -= coinMemoryUsage(entry.coin);
    this.mutationSeq++;

    // If FRESH, we can just delete the entry entirely
    // (it was created and spent within this cache session).
    // CACHE_ENTRY_OVERHEAD was charged at insert; drop it here or the
    // running counter leaks the overhead per same-window spend and
    // shouldFlush() fires forever on an empty cache (Bun SIGSEGV 340890 class).
    if (entry.fresh) {
      this.cachedCoinsUsage -= CACHE_ENTRY_OVERHEAD;
      if (this.cachedCoinsUsage < 0) this.cachedCoinsUsage = 0;
      this.cache.delete(key);
      this.dirtyKeys.delete(key);
    } else {
      // Mark as spent and dirty
      entry.coin = null;
      entry.dirty = true;
      this.dirtyKeys.add(key);
    }
  }

  /**
   * Spend a coin (mark as spent in cache).
   *
   * @param outpoint - The outpoint to spend
   * @param moveout - If provided, the coin data is moved here
   * @returns True if the coin existed and was spent
   */
  async spendCoin(outpoint: OutPoint, moveout?: { coin: Coin | null }): Promise<boolean> {
    const key = outpointKeyFromOutpoint(outpoint);

    // First, ensure the coin is in the cache
    let entry = this.cache.get(key);

    if (entry === undefined) {
      // Try to fetch from backing store.  Another caller may have populated
      // (or spent) this key meanwhile — its entry wins over our DB copy — and
      // a copy read before a committed spend is never used (F0).
      const fetched = await this.fetchFromBase(key, outpoint);
      const coin = fetched.coin;
      entry = fetched.entry;
      if (entry === undefined) {
        if (!coin) return false;

        // Add to cache as clean
        entry = {
          coin,
          dirty: false,
          fresh: false,
        };
        this.cache.set(key, entry);
        this.cachedCoinsUsage += coinMemoryUsage(coin) + CACHE_ENTRY_OVERHEAD;
      }
    }

    if (entry.coin === null) {
      // Already spent
      return false;
    }

    // Move out the coin if requested
    if (moveout) {
      moveout.coin = entry.coin;
    }

    this.spendEntry(key, entry);
    return true;
  }

  /**
   * Synchronous spend for coins already in cache.
   * Throws if the coin is not in cache.
   */
  spendCoinSync(outpoint: OutPoint, moveout?: { coin: Coin | null }): boolean {
    const key = outpointKeyFromOutpoint(outpoint);
    const entry = this.cache.get(key);

    if (entry === undefined) {
      throw new Error(
        `Coin not in cache (must be pre-loaded): ${outpoint.txid.toString("hex")}:${outpoint.vout}`
      );
    }

    if (entry.coin === null) {
      return false;
    }

    if (moveout) {
      moveout.coin = entry.coin;
    }

    this.spendEntry(key, entry);
    return true;
  }

  /**
   * Remove a non-dirty entry from the cache.
   * Used to free memory without losing data (can be re-fetched from DB).
   */
  uncache(outpoint: OutPoint): void {
    const key = outpointKeyFromOutpoint(outpoint);
    const entry = this.cache.get(key);
    if (entry && !entry.dirty) {
      this.cachedCoinsUsage -= coinMemoryUsage(entry.coin) + CACHE_ENTRY_OVERHEAD;
      this.cache.delete(key);
    }
  }

  /**
   * Get the best block hash for this view.
   */
  async getBestBlock(): Promise<Buffer> {
    if (this.hashBlock.every((b) => b === 0)) {
      this.hashBlock = await this.base.getBestBlock();
    }
    return this.hashBlock;
  }

  /**
   * Set the best block hash.
   */
  setBestBlock(hash: Buffer): void {
    this.hashBlock = hash;
  }

  /**
   * The dirty entries, in dirty-set order — what batchWrite needs to see.
   * Consumed synchronously by CoinsViewDB.batchWrite before its first await.
   *
   * Each unspent entry handed out is about to be PUT, so it stops being
   * FRESH here, before the write is awaited.  Otherwise a spend racing the
   * LevelDB write (the concurrent-ConnectBlock window that sync()/flush()
   * guard against) would see FRESH, drop the entry without a delete, and the
   * coin just written would come back to life on disk.  Clearing FRESH early
   * is always safe: the worst case (the batch then fails) is one redundant
   * delete of a key that is not on disk.
   */
  private *dirtyEntries(): IterableIterator<[string, CoinEntry]> {
    for (const key of this.dirtyKeys) {
      const entry = this.cache.get(key);
      if (entry === undefined) continue;
      yield [key, entry];
      if (entry.coin !== null) entry.fresh = false;
    }
  }

  /**
   * Flush all dirty entries to the backing store and clear the cache.
   *
   * After flush, the cache is empty and all changes are persisted.
   *
   * @param extraOps - Additional DB operations committed atomically with the flush
   */
  async flush(extraOps?: BatchOperation[]): Promise<void> {
    if (!(this.base instanceof CoinsViewDB)) {
      // For layered caches, we'd need to handle this differently
      // For now, assume base is always CoinsViewDB
      throw new Error("flush() requires CoinsViewDB as base");
    }

    // Snapshot identity of the cache we are about to persist. `batchWrite`
    // awaits LevelDB, and a concurrent ConnectBlock (the old completeIBD
    // fire-and-forget path) may mutate this same cache during that await.
    const seqAtStart = this.mutationSeq;
    const hashAtStart = this.hashBlock;

    await this.base.batchWrite(this.dirtyEntries(), this.hashBlock, extraOps);

    if (this.mutationSeq !== seqAtStart || this.hashBlock !== hashAtStart) {
      // ConnectBlock added/spent coins (or advanced the view pointer) while
      // we were in db.batch. Clearing would drop FRESH coins that were never
      // in the written ops → bad-txns-inputs-missingorspent on the next block.
      this.flushCount++;
      return;
    }

    // Clear the cache
    this.cache.clear();
    this.dirtyKeys.clear();
    this.cachedCoinsUsage = 0;
    this.flushCount++;
  }

  /**
   * Sync dirty entries to backing store but keep cache contents.
   * Spent entries are erased, unspent entries become clean.  Then, only if
   * the cache is over its memory budget, the oldest clean entries are
   * evicted (see {@link evictCleanEntries}).
   *
   * Cost is O(dirty + evicted), never O(cache): the write and the
   * flag-clearing both walk only `dirtyKeys`.
   *
   * @param extraOps - Additional DB operations committed atomically with the sync
   */
  async sync(extraOps?: BatchOperation[]): Promise<void> {
    if (!(this.base instanceof CoinsViewDB)) {
      throw new Error("sync() requires CoinsViewDB as base");
    }

    const seqAtStart = this.mutationSeq;
    const hashAtStart = this.hashBlock;
    // Memory-triggered sync (the caller saw shouldFlush()): evict down to the
    // target even if dropping the spent entries alone gets back under budget
    // — otherwise usage sits just below the budget and the next block's
    // outputs trigger another memory flush, i.e. a flush every block.
    const overBudgetAtStart = this.cachedCoinsUsage >= this.maxCacheBytes;

    await this.base.batchWrite(this.dirtyEntries(), this.hashBlock, extraOps);

    if (this.mutationSeq !== seqAtStart || this.hashBlock !== hashAtStart) {
      // Concurrent ConnectBlock mutated the cache during db.batch. Do not
      // clear dirty flags / drop spent entries that arrived after the write.
      this.flushCount++;
      return;
    }

    // Update cache: remove spent entries, clear dirty flags.  Every spent
    // entry in the cache is dirty (spending a non-FRESH coin marks it dirty;
    // spending a FRESH one deletes it), so walking the dirty set is complete.
    for (const key of this.dirtyKeys) {
      const entry = this.cache.get(key);
      if (entry === undefined) continue;
      if (entry.coin === null) {
        this.cachedCoinsUsage -= CACHE_ENTRY_OVERHEAD;
        this.cache.delete(key);
      } else {
        entry.dirty = false;
        entry.fresh = false;
      }
    }
    this.dirtyKeys.clear();
    if (this.cachedCoinsUsage < 0) this.cachedCoinsUsage = 0;
    this.flushCount++;

    // Evict clean entries if the cache was, or still is, over the memory
    // limit.  Clean entries can always be re-fetched from the database.
    if (overBudgetAtStart || this.cachedCoinsUsage > this.maxCacheBytes) {
      this.evictCleanEntries();
    }
  }

  /**
   * Evict clean entries, oldest-inserted first, until usage is at most
   * EVICT_TARGET_FRACTION of the budget.
   *
   * Only reached from sync() when the cache is over budget, i.e. when memory
   * actually requires it (Core's "cache critical" flush); periodic and tip
   * flushes under budget never evict.  Insertion order approximates coin age: coins that
   * were loaded-and-spent are already gone (spent entries are dropped by
   * sync), so what remains up front is the oldest created outputs, the ones
   * least likely to be spent soon.  The hysteresis gap keeps a
   * memory-triggered flush from recurring every block.
   */
  private evictCleanEntries(): void {
    const target = Math.floor(this.maxCacheBytes * EVICT_TARGET_FRACTION);
    for (const [key, entry] of this.cache) {
      if (this.cachedCoinsUsage <= target) {
        break;
      }
      if (!entry.dirty) {
        this.cachedCoinsUsage -= coinMemoryUsage(entry.coin) + CACHE_ENTRY_OVERHEAD;
        this.cache.delete(key);
      }
    }
    if (this.cachedCoinsUsage < 0) this.cachedCoinsUsage = 0;
  }

  /**
   * Check if the cache should be flushed based on memory usage.
   */
  shouldFlush(): boolean {
    // Empty cache cannot be over budget; a leftover counter is a leak.
    if (this.cache.size === 0) {
      this.cachedCoinsUsage = 0;
      return false;
    }
    return this.cachedCoinsUsage >= this.maxCacheBytes;
  }

  /**
   * Get current cache memory usage in bytes.
   */
  getMemoryUsage(): number {
    return this.cachedCoinsUsage;
  }

  /**
   * Configured dbcache budget in bytes.
   */
  getMaxCacheBytes(): number {
    return this.maxCacheBytes;
  }

  /**
   * Update the flush threshold. Must be forwarded from UTXOManager.setMaxCacheBytes.
   */
  setMaxCacheBytes(maxBytes: number): void {
    this.maxCacheBytes = maxBytes;
  }

  /**
   * Get the number of entries in the cache.
   */
  getCacheSize(): number {
    return this.cache.size;
  }

  /**
   * Get the number of dirty entries.
   */
  getDirtyCount(): number {
    return this.dirtyKeys.size;
  }

  /**
   * Full O(cache) consistency check, for tests only (the invariants of
   * Core's CCoinsViewCache::SanityCheck, over this cache's own shape).  Throws on the first violation:
   * dirty set ⇔ dirty flag, spent ⇒ dirty, FRESH ⇒ DIRTY-or-unspent, and
   * the memory counter equals a from-scratch recount.
   */
  debugCheckInvariants(): void {
    let recount = 0;
    let dirty = 0;
    for (const [key, entry] of this.cache) {
      recount += coinMemoryUsage(entry.coin) + CACHE_ENTRY_OVERHEAD;
      if (entry.dirty) {
        dirty++;
        if (!this.dirtyKeys.has(key)) throw new Error(`dirty entry missing from dirty set`);
      } else if (this.dirtyKeys.has(key)) {
        throw new Error(`clean entry present in dirty set`);
      }
      if (entry.coin === null && !entry.dirty) throw new Error(`spent entry not dirty`);
      if (entry.coin === null && entry.fresh) throw new Error(`spent entry still FRESH`);
    }
    if (dirty !== this.dirtyKeys.size) {
      throw new Error(`dirty set size ${this.dirtyKeys.size} != dirty entries ${dirty}`);
    }
    if (recount !== this.cachedCoinsUsage) {
      throw new Error(`memory counter ${this.cachedCoinsUsage} != recount ${recount}`);
    }
  }

  /**
   * Get cache statistics.
   */
  getStats(): {
    size: number;
    dirtyCount: number;
    memoryUsage: number;
    maxMemory: number;
    hits: number;
    misses: number;
    flushCount: number;
  } {
    return {
      size: this.cache.size,
      dirtyCount: this.dirtyKeys.size,
      memoryUsage: this.cachedCoinsUsage,
      maxMemory: this.maxCacheBytes,
      hits: this.hits,
      misses: this.misses,
      flushCount: this.flushCount,
    };
  }

  /**
   * Reset statistics.
   */
  resetStats(): void {
    this.hits = 0;
    this.misses = 0;
  }
}

// ============================================================================
// Legacy compatibility exports
// ============================================================================

/** UTXO entry for legacy code compatibility. */
export type { UTXOEntry };

/** Cache statistics for monitoring. */
export interface UTXOCacheStats {
  hits: number;
  misses: number;
  evictions: number;
  flushes: number;
  currentSize: number;
  maxSize: number;
}

/**
 * Interface for UTXO set operations (legacy).
 */
export interface UTXOSet {
  addTransaction(
    txid: Buffer,
    tx: Transaction,
    height: number,
    isCoinbase: boolean
  ): void;
  spendOutput(outpoint: OutPoint): UTXOEntry;
  getUTXO(outpoint: OutPoint): UTXOEntry | null;
  hasUTXO(outpoint: OutPoint): boolean;
}

/**
 * Data stored for undo operations during block disconnect.
 */
export interface SpentUTXO {
  txid: Buffer;
  vout: number;
  entry: UTXOEntry;
}

/**
 * Serialize undo data (list of spent UTXOs) for storage.
 */
export function serializeUndoData(spentOutputs: SpentUTXO[]): Buffer {
  const writer = new BufferWriter();
  writer.writeVarInt(spentOutputs.length);

  for (const spent of spentOutputs) {
    writer.writeHash(spent.txid);
    writer.writeUInt32LE(spent.vout);
    writer.writeUInt32LE(spent.entry.height);
    writer.writeUInt8(spent.entry.coinbase ? 1 : 0);
    writer.writeUInt64LE(spent.entry.amount);
    writer.writeVarBytes(spent.entry.scriptPubKey);
  }

  return writer.toBuffer();
}

/**
 * Deserialize undo data from storage.
 */
export function deserializeUndoData(data: Buffer): SpentUTXO[] {
  const reader = new BufferReader(data);
  const count = reader.readVarInt();
  const spentOutputs: SpentUTXO[] = [];

  for (let i = 0; i < count; i++) {
    const txid = reader.readHash();
    const vout = reader.readUInt32LE();
    const height = reader.readUInt32LE();
    const coinbase = reader.readUInt8() === 1;
    const amount = reader.readUInt64LE();
    const scriptPubKey = reader.readVarBytes();

    spentOutputs.push({
      txid,
      vout,
      entry: { height, coinbase, amount, scriptPubKey },
    });
  }

  return spentOutputs;
}

/**
 * Result of a DisconnectBlock / ApplyTxInUndo operation.
 *
 * Mirrors bitcoin-core/src/validation.h:451-456 `enum DisconnectResult`:
 *
 *   DISCONNECT_OK,      // All good.
 *   DISCONNECT_UNCLEAN, // Rolled back, but UTXO set was inconsistent with block.
 *   DISCONNECT_FAILED   // Something else went wrong.
 *
 * UNCLEAN is NOT a fatal failure — it indicates the resulting UTXO state
 * has a known minor inconsistency vs. the block being rolled back (e.g. an
 * output was overwritten by a later block due to BIP-30, or undo data was
 * partial).  Core treats UNCLEAN as "best-effort succeeded, logged".
 * FAILED means the disconnect could not complete and the view is in an
 * indeterminate state — caller must discard.
 */
export enum DisconnectResult {
  DISCONNECT_OK = 0,
  DISCONNECT_UNCLEAN = 1,
  DISCONNECT_FAILED = 2,
}

/**
 * Bitcoin Core's MAX_OUTPUTS_PER_BLOCK ceiling for the AccessByTxid sibling
 * walk.  Mirrors bitcoin-core/src/consensus/consensus.h.  In practice no
 * legitimate transaction has more than a few thousand outputs, but
 * AccessByTxid loops `vout` from 0 upward until it finds an unspent
 * output OR hits this cap.
 */
const MAX_OUTPUTS_PER_BLOCK = 4_000_000 / 8; // = 500_000 (matches Core)

/**
 * Find any unspent output of the transaction identified by `txid` in the
 * UTXO view, walking vout from 0 upward.
 *
 * Mirrors bitcoin-core/src/coins.cpp:386-395 `AccessByTxid`.  Used by
 * `applyTxInUndo` to recover height + coinbase metadata when an undo
 * record was written by an older format that omitted them (only the
 * last-spend record included the metadata pre-v0.15).
 *
 * Returns null if no unspent sibling output exists.
 */
async function accessByTxid(
  cache: CoinsViewCache,
  txid: Buffer
): Promise<Coin | null> {
  for (let n = 0; n < MAX_OUTPUTS_PER_BLOCK; n++) {
    const alternate = await cache.getCoin({ txid, vout: n });
    if (alternate !== null) {
      return alternate;
    }
    // Optimisation: if neither cache nor DB has a record at this vout,
    // assume no later vouts exist either.  Core's AccessByTxid relies
    // on the iteration ordering of the coins map; we approximate by
    // breaking on the first vout that has no cache OR DB entry.
    // (cache.getCoin returns null in both "spent" and "never existed"
    // cases, so we can't distinguish.  Walking to MAX_OUTPUTS_PER_BLOCK
    // is O(500k) DB reads worst-case; bound at n>=8 to match the
    // empirical largest-vout of any historical Bitcoin tx — increase
    // if a regression is ever observed.)
    if (n >= 8) break;
  }
  return null;
}

/**
 * Restore the UTXO in a Coin at a given OutPoint.
 *
 * Mirrors bitcoin-core/src/validation.cpp:2149-2175 `ApplyTxInUndo`:
 *
 *   - If `view.HaveCoin(out)` returns true, the result is UNCLEAN
 *     (we are overwriting an existing unspent coin).  Core treats this
 *     as non-fatal and continues; the `possible_overwrite` arg to
 *     AddCoin is set accordingly.
 *   - If `undo.nHeight == 0`, the undo record was written in an old
 *     format that omitted height + coinbase metadata.  Recover from
 *     a sibling output of the same transaction via AccessByTxid.
 *     If no sibling exists either, return FAILED — adding without
 *     metadata would silently corrupt the UTXO set.
 *   - Always passes `possible_overwrite = !fClean` to addCoin so the
 *     cache's invariant ("FRESH means not in DB") is preserved.
 *
 * Returns OK | UNCLEAN | FAILED matching the Core tristate.
 */
export async function applyTxInUndo(
  undo: SpentUTXO,
  cache: CoinsViewCache,
  out: OutPoint
): Promise<DisconnectResult> {
  let fClean = true;

  if (await cache.haveCoin(out)) {
    fClean = false; // overwriting transaction output
  }

  let height = undo.entry.height;
  let coinbase = undo.entry.coinbase;
  if (height === 0) {
    // Missing undo metadata — recover from a sibling output via the
    // AccessByTxid walk.  Older Core versions only stored height +
    // coinbase on the LAST-spend record for a transaction; we mirror
    // the recovery path so we can read those records correctly.
    const alternate = await accessByTxid(cache, out.txid);
    if (alternate !== null) {
      height = alternate.height;
      coinbase = alternate.isCoinbase;
    } else {
      return DisconnectResult.DISCONNECT_FAILED;
    }
  }

  const coin: Coin = {
    txOut: {
      value: undo.entry.amount,
      scriptPubKey: undo.entry.scriptPubKey,
    },
    height,
    isCoinbase: coinbase,
  };
  cache.addCoin(out, coin, !fClean);

  return fClean ? DisconnectResult.DISCONNECT_OK : DisconnectResult.DISCONNECT_UNCLEAN;
}

/**
 * UTXOManager: wrapper around CoinsViewCache for legacy compatibility.
 *
 * This class maintains the same interface as the old UTXOManager but
 * uses the new layered cache system internally.
 */
export class UTXOManager implements UTXOSet {
  private viewDB: CoinsViewDB;
  private cache: CoinsViewCache;
  private maxCacheBytes: number;
  private maxCacheSize: number;

  // Legacy tracking
  private stats: UTXOCacheStats;

  constructor(db: ChainDB, maxCacheBytes: number = DEFAULT_DBCACHE_BYTES) {
    this.viewDB = new CoinsViewDB(db);
    this.cache = new CoinsViewCache(this.viewDB, maxCacheBytes);
    this.maxCacheBytes = maxCacheBytes;
    this.maxCacheSize = Math.floor(maxCacheBytes / CACHE_ENTRY_OVERHEAD);

    this.stats = {
      hits: 0,
      misses: 0,
      evictions: 0,
      flushes: 0,
      currentSize: 0,
      maxSize: this.maxCacheSize,
    };
  }

  /**
   * Get the underlying CoinsViewCache.
   */
  getCoinsViewCache(): CoinsViewCache {
    return this.cache;
  }

  /**
   * Get the underlying CoinsViewDB.
   */
  getCoinsViewDB(): CoinsViewDB {
    return this.viewDB;
  }

  /**
   * Get cache statistics.
   */
  getStats(): UTXOCacheStats {
    const cacheStats = this.cache.getStats();
    return {
      hits: cacheStats.hits,
      misses: cacheStats.misses,
      evictions: 0, // New system doesn't evict, it flushes
      flushes: cacheStats.flushCount,
      currentSize: cacheStats.size,
      maxSize: this.maxCacheSize,
    };
  }

  /**
   * Reset cache statistics.
   */
  resetStats(): void {
    this.cache.resetStats();
  }

  /**
   * Add all outputs from a transaction as new UTXOs.
   */
  addTransaction(
    txid: Buffer,
    tx: Transaction,
    height: number,
    isCoinbase: boolean
  ): void {
    for (let vout = 0; vout < tx.outputs.length; vout++) {
      const output = tx.outputs[vout];
      const outpoint: OutPoint = { txid, vout };

      const coin: Coin = {
        txOut: {
          value: output.value,
          scriptPubKey: output.scriptPubKey,
        },
        height,
        isCoinbase,
      };

      // Coinbases can always be overwritten (pre-BIP30 duplicates)
      this.cache.addCoin(outpoint, coin, isCoinbase);
    }
  }

  /**
   * Spend an input (remove the referenced UTXO).
   * Returns the spent UTXO entry or throws if not found.
   */
  spendOutput(outpoint: OutPoint): UTXOEntry {
    const moveout: { coin: Coin | null } = { coin: null };
    const success = this.cache.spendCoinSync(outpoint, moveout);

    if (!success || !moveout.coin) {
      throw new Error(
        `UTXO not in cache (must be pre-loaded): ${outpoint.txid.toString("hex")}:${outpoint.vout}`
      );
    }

    // Convert Coin to UTXOEntry
    return {
      height: moveout.coin.height,
      coinbase: moveout.coin.isCoinbase,
      amount: moveout.coin.txOut.value,
      scriptPubKey: moveout.coin.txOut.scriptPubKey,
    };
  }

  /**
   * Spend an output asynchronously, loading from DB if needed.
   */
  async spendOutputAsync(outpoint: OutPoint): Promise<UTXOEntry> {
    const moveout: { coin: Coin | null } = { coin: null };
    const success = await this.cache.spendCoin(outpoint, moveout);

    if (!success || !moveout.coin) {
      throw new Error(
        `UTXO not found: ${outpoint.txid.toString("hex")}:${outpoint.vout}`
      );
    }

    return {
      height: moveout.coin.height,
      coinbase: moveout.coin.isCoinbase,
      amount: moveout.coin.txOut.value,
      scriptPubKey: moveout.coin.txOut.scriptPubKey,
    };
  }

  /**
   * Look up a UTXO without spending it.
   * Returns null if not found in cache.
   * Use getUTXOAsync for database lookup.
   */
  getUTXO(outpoint: OutPoint): UTXOEntry | null {
    const coin = this.cache.getCoinFromCache(outpoint);
    if (!coin) return null;

    return {
      height: coin.height,
      coinbase: coin.isCoinbase,
      amount: coin.txOut.value,
      scriptPubKey: coin.txOut.scriptPubKey,
    };
  }

  /**
   * Look up a UTXO asynchronously, checking database if not in cache.
   */
  async getUTXOAsync(outpoint: OutPoint): Promise<UTXOEntry | null> {
    const coin = await this.cache.getCoin(outpoint);
    if (!coin) return null;

    return {
      height: coin.height,
      coinbase: coin.isCoinbase,
      amount: coin.txOut.value,
      scriptPubKey: coin.txOut.scriptPubKey,
    };
  }

  /**
   * Check if a UTXO exists in cache.
   */
  hasUTXO(outpoint: OutPoint): boolean {
    return this.cache.haveCoinInCache(outpoint);
  }

  /**
   * Check if a UTXO exists, checking database if not in cache.
   */
  async hasUTXOAsync(outpoint: OutPoint): Promise<boolean> {
    return this.cache.haveCoin(outpoint);
  }

  /**
   * Add a UTXO entry directly (used during block disconnect to restore spent UTXOs).
   *
   * Synchronous wrapper retained for backwards compat with call sites that
   * never read undo metadata that needed AccessByTxid recovery (i.e.
   * hotbuns-native undo data always has height>0).  New call sites should
   * prefer {@link applyInputUndo} which returns the OK/UNCLEAN/FAILED
   * tristate matching Bitcoin Core `ApplyTxInUndo`.
   */
  restoreUTXO(txid: Buffer, vout: number, entry: UTXOEntry): void {
    const outpoint: OutPoint = { txid, vout };
    const coin: Coin = {
      txOut: {
        value: entry.amount,
        scriptPubKey: entry.scriptPubKey,
      },
      height: entry.height,
      isCoinbase: entry.coinbase,
    };
    // Restoring a spent UTXO is an overwrite of a spent entry
    this.cache.addCoin(outpoint, coin, true);
  }

  /**
   * Apply an undo entry (restore a spent UTXO) with Bitcoin Core's
   * tristate semantics.  Mirrors validation.cpp:2149-2175 `ApplyTxInUndo`:
   *
   *   - DISCONNECT_OK      — the outpoint was not already in the cache;
   *                          the restored coin is FRESH.
   *   - DISCONNECT_UNCLEAN — the outpoint was already present.  Core
   *                          still overwrites, but signals to the caller
   *                          that the UTXO set is inconsistent with the
   *                          block being rolled back (a later block
   *                          duplicated this output).
   *   - DISCONNECT_FAILED  — undo metadata is missing height/coinbase
   *                          AND no sibling output exists to recover
   *                          from.  Caller must abort the disconnect.
   *
   * Delegates to the module-level {@link applyTxInUndo} helper so the
   * core logic stays close to the Core reference.
   */
  async applyInputUndo(spent: SpentUTXO, out: OutPoint): Promise<DisconnectResult> {
    return applyTxInUndo(spent, this.cache, out);
  }

  /**
   * Remove a UTXO directly (used during block disconnect to remove outputs).
   *
   * Returns the spent coin if one existed in the view, or null if the
   * outpoint was already absent (e.g. unspendable OP_RETURN output that
   * was never added to the UTXO set).  Used by disconnectBlock to run
   * Core's 4-way match check (existence + value/script + height +
   * coinbase) — validation.cpp:2218.
   */
  async removeUTXO(txid: Buffer, vout: number): Promise<Coin | null> {
    const outpoint: OutPoint = { txid, vout };
    const moveout: { coin: Coin | null } = { coin: null };
    const ok = await this.cache.spendCoin(outpoint, moveout);
    return ok ? moveout.coin : null;
  }

  /**
   * Flush cached changes to database as an atomic batch.
   *
   * @param extraOps - Additional DB operations committed atomically with the flush
   */
  async flush(extraOps?: BatchOperation[]): Promise<void> {
    if (this.cache.shouldFlush() || this.cache.getDirtyCount() > 0) {
      await this.cache.flush(extraOps);
    } else if (extraOps && extraOps.length > 0) {
      // Even if nothing to flush, still write the extra ops
      const bestBlock = await this.cache.getBestBlock();
      await this.viewDB.batchWrite(new Map(), bestBlock, extraOps);
    }
  }

  /**
   * Flush only dirty entries to DB.
   *
   * @param extraOps - Additional DB operations committed atomically with the sync
   */
  async flushDirty(extraOps?: BatchOperation[]): Promise<void> {
    await this.cache.sync(extraOps);

    // If the cache is still over the limit after sync+eviction,
    // do a full flush which clears everything.
    if (this.cache.shouldFlush()) {
      await this.cache.flush();
    }
  }

  /**
   * Clear the in-memory cache.
   *
   * Discards every dirty + clean entry by replacing the {@link CoinsViewCache}
   * with a fresh one.  Used by the connectBlock failure path
   * (`sync/blocks.ts`) to throw away partially-applied UTXO mutations from a
   * block that failed mid-validation.
   *
   * IMPORTANT — view-best-block reconciliation:
   * Replacing the cache does NOT by itself reset the *view's best-block
   * pointer*.  The `hashBlock` lives in two places: the new `CoinsViewCache`
   * (starts all-zero, lazy-loads from the base) and the long-lived
   * {@link CoinsViewDB} (`this.viewDB.bestBlockHash`).  `connectBlock`
   * advances both via {@link setBestBlock} *before* the chain-state flush,
   * so a block that connects-in-memory but fails the very next block leaves
   * `viewDB.bestBlockHash` pointing one (or more) block(s) ahead of the
   * persisted `CHAIN_STATE` tip.  A subsequent retry then re-reads that
   * stale pointer through the fresh cache's lazy-load and trips the
   * `view-out-of-sync` gate in `coreConnectBlockChecks` (validation.cpp:2333)
   * — a permanent wedge, because every retry repeats the same clear.
   *
   * To make `clearCache` a true "rewind to a known-good state", callers
   * SHOULD pass `bestBlockAfterClear` — the hash of the chain tip the
   * UTXO set on disk actually reflects (i.e. the last *flushed* block, or
   * genesis).  When supplied, both the fresh cache AND the `CoinsViewDB`
   * are re-pointed at it, so the in-memory view is consistent with disk.
   *
   * Backwards-compatible: when the argument is omitted the old behaviour
   * is preserved (cache replaced, `viewDB.bestBlockHash` untouched).
   *
   * @param bestBlockAfterClear - Internal-byte-order (32-byte) hash of the
   *   block the persisted UTXO set reflects.  Omit only when the caller is
   *   certain the view pointer is already correct (e.g. cache cleared
   *   before any block was connected).
   */
  clearCache(bestBlockAfterClear?: Buffer): void {
    // Create a new cache
    this.cache = new CoinsViewCache(this.viewDB, this.maxCacheBytes);
    if (bestBlockAfterClear !== undefined) {
      // Re-point BOTH the new cache and the long-lived CoinsViewDB at the
      // on-disk tip so the view-best-block invariant holds again.
      this.setBestBlock(bestBlockAfterClear);
    }
  }

  /**
   * Reconcile the UTXO view's in-memory best-block pointer with the
   * authoritative persisted chain tip.
   *
   * This is hotbuns' analogue of Bitcoin Core's startup chainstate
   * reconciliation (`Chainstate::LoadChainTip` + `ReplayBlocks`,
   * validation.cpp:4546 / :4773).  Core persists the coins-DB best block
   * (`DB_BEST_BLOCK`) separately from the block index and, on startup,
   * rewinds/rolls-forward whichever is ahead so the two agree.
   *
   * hotbuns' on-disk model is simpler: the UTXO set and the chain tip
   * (`CHAIN_STATE` record) are committed in ONE atomic LevelDB batch
   * (see `CoinsViewDB.batchWrite` `extraOps` + `sync/blocks.ts` flush),
   * so on disk they can never truly diverge.  The divergence that *does*
   * happen is purely in-memory: `CoinsViewDB.bestBlockHash` is mutated by
   * `setBestBlock`/`batchWrite` on every connected block, but the
   * `CHAIN_STATE` record is only rewritten on a flush.  A connectBlock
   * failure between a non-flushed connect and the next block then leaves
   * the in-memory view pointer ahead of disk.
   *
   * Calling this with the persisted `CHAIN_STATE` tip (a) at startup and
   * (b) after a failed connect makes the in-memory view authoritative-
   * consistent again, closing the `view-out-of-sync` wedge.
   *
   * It deliberately does NOT touch the UTXO *coins* — those are already
   * correct on disk (atomic batch); only the best-block *pointer* is
   * realigned.  A no-op when the pointer already matches.
   *
   * @param persistedTipHash - Internal-byte-order (32-byte) hash of the
   *   block recorded in the persisted `CHAIN_STATE` record.
   * @returns `true` if the pointer had drifted and was corrected,
   *   `false` if it already matched (or the cache hadn't loaded a
   *   pointer yet, in which case it is simply seeded).
   */
  async reconcileBestBlock(persistedTipHash: Buffer): Promise<boolean> {
    const current = await this.cache.getBestBlock();
    const drifted = !current.equals(persistedTipHash);
    // Seed/realign both the cache and the backing CoinsViewDB.
    this.setBestBlock(persistedTipHash);
    return drifted;
  }

  /**
   * Pre-load a UTXO into the cache from the database.
   */
  async preloadUTXO(outpoint: OutPoint): Promise<boolean> {
    const coin = await this.cache.getCoin(outpoint);
    return coin !== null;
  }

  /**
   * Pre-load multiple UTXOs in bounded chunks of parallel LevelDB reads,
   * yielding to the macrotask queue between chunks so cold blocks with 10,000+
   * uncached inputs do not flood libuv's threadpool or starve HTTP RPC.
   */
  async preloadUTXOs(outpoints: OutPoint[]): Promise<number> {
    const PRELOAD_CHUNK_SIZE = 512;
    // Filter out outpoints already in cache to avoid unnecessary DB reads
    const toLoad: OutPoint[] = [];
    let loaded = 0;
    for (const outpoint of outpoints) {
      if (this.cache.haveCoinInCache(outpoint)) {
        loaded++;
      } else {
        toLoad.push(outpoint);
      }
    }
    if (toLoad.length === 0) return loaded;

    for (let i = 0; i < toLoad.length; i += PRELOAD_CHUNK_SIZE) {
      const end = Math.min(i + PRELOAD_CHUNK_SIZE, toLoad.length);
      const batch: Promise<Coin | null>[] = new Array(end - i);
      for (let j = i; j < end; j++) {
        batch[j - i] = this.cache.getCoin(toLoad[j]!);
      }
      const results = await Promise.all(batch);
      for (const coin of results) {
        if (coin) loaded++;
      }
      if (end < toLoad.length) {
        await new Promise<void>((resolve) => setTimeout(resolve, 0));
      }
    }
    return loaded;
  }

  /**
   * Get estimated memory usage of the cache in bytes.
   */
  getEstimatedMemoryUsage(): number {
    return this.cache.getMemoryUsage();
  }

  /** Alias of {@link getEstimatedMemoryUsage} for MemorySnapshot. */
  getMemoryUsage(): number {
    return this.cache.getMemoryUsage();
  }

  /**
   * Configured dbcache budget in bytes (the flush threshold).
   */
  getMaxCacheBytes(): number {
    return this.maxCacheBytes;
  }

  /**
   * Get the maximum cache size in entries.
   */
  getMaxCacheSize(): number {
    return this.maxCacheSize;
  }

  /**
   * Set a new maximum cache size in bytes.
   */
  setMaxCacheBytes(maxBytes: number): void {
    this.maxCacheBytes = maxBytes;
    this.maxCacheSize = Math.floor(maxBytes / CACHE_ENTRY_OVERHEAD);
    this.cache.setMaxCacheBytes(maxBytes);
  }

  /**
   * Get the number of UTXOs currently in the cache.
   */
  getCacheSize(): number {
    return this.cache.getCacheSize();
  }

  /**
   * Get the number of pending operations.
   */
  getPendingCount(): number {
    return this.cache.getDirtyCount();
  }

  /**
   * Get the number of dirty entries pending flush.
   */
  getDirtyCount(): number {
    return this.cache.getDirtyCount();
  }

  /**
   * Check if cache exceeds memory limit and should be flushed.
   */
  shouldFlush(): boolean {
    return this.cache.shouldFlush();
  }

  /**
   * Begin a per-block UTXO mutation transaction so a failed ConnectBlock can
   * roll back only its own mutations without discarding earlier valid unflushed
   * post-IBD blocks.
   */
  beginBlockTx(): void {
    this.cache.beginTransaction();
  }

  /** Commit the active per-block UTXO mutation transaction. */
  commitBlockTx(): void {
    this.cache.commitTransaction();
  }

  /** Roll back the active per-block UTXO mutation transaction. */
  rollbackBlockTx(): void {
    const restoredHash = this.cache.rollbackTransaction();
    if (restoredHash !== null) {
      this.viewDB.setBestBlock(restoredHash);
    }
  }

  /**
   * Set the best block hash.
   */
  setBestBlock(hash: Buffer): void {
    this.cache.setBestBlock(hash);
    this.viewDB.setBestBlock(hash);
  }
}
