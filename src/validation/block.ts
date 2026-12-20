/**
 * Block validation: header checks, merkle root, consensus rules.
 *
 * Implements block serialization, merkle tree computation, proof-of-work
 * validation, and full block validation against consensus rules.
 */

import { BufferReader, BufferWriter, varIntSize } from "../wire/serialization.js";
import { hash256 } from "../crypto/primitives.js";
import { ConsensusParams, compactToBigInt } from "../consensus/params.js";
import {
  Transaction,
  deserializeTxSteps,
  runParseSteps,
  PARSE_STEP_BYTES,
  type ParseSteps,
  serializeTx,
  getTxId,
  getWTxId,
  markTxImmutable,
  getTxWeight,
  getTxBaseSize,
  getTxTotalSize,
  hasWitness,
  isCoinbase,
  validateTxBasic,
} from "./tx.js";
import { isP2SH, isP2WPKH, isP2WSH, isPushOnly, Opcode } from "../script/interpreter.js";

// =============================================================================
// BIP-141 Weight / VSize Constants
// Reference: bitcoin-core/src/consensus/consensus.h:14-24
//            bitcoin-core/src/policy/policy.h:25,38,50
// =============================================================================

/**
 * Maximum allowed weight for a block (BIP-141 network rule).
 * Reference: consensus.h:15  static const unsigned int MAX_BLOCK_WEIGHT = 4000000;
 */
export const MAX_BLOCK_WEIGHT = 4_000_000;

/**
 * Witness scale factor (BIP-141).
 * Non-witness data costs 4 weight units per byte; witness data costs 1.
 * Equivalently: weight = stripped_size * 3 + total_size.
 * Reference: consensus.h:21  static const int WITNESS_SCALE_FACTOR = 4;
 */
export const WITNESS_SCALE_FACTOR = 4;

/**
 * Minimum transaction weight (DoS upper-bound for loop counts, NOT a per-tx floor).
 * 60 bytes × 4 = 240 WU.  Used in Core to bound transaction count in block headers
 * and compact block messages, not to reject individual transactions.
 * Reference: consensus.h:23  static const size_t MIN_TRANSACTION_WEIGHT = 4 * 60;
 */
export const MIN_TRANSACTION_WEIGHT = 240;

/**
 * Minimum serializable transaction weight (wire format lower bound).
 * 10 bytes × 4 = 40 WU.  Used to bound loop counts when reading compact blocks.
 * Reference: consensus.h:24  static const size_t MIN_SERIALIZABLE_TRANSACTION_WEIGHT = 4 * 10;
 */
export const MIN_SERIALIZABLE_TRANSACTION_WEIGHT = 40;

// =============================================================================
// Sigop Counting Constants
// =============================================================================

/**
 * Maximum sigops cost per block (weighted).
 * Legacy/P2SH sigops cost 4x, witness sigops cost 1x.
 */
export const MAX_BLOCK_SIGOPS_COST = 80_000;

/**
 * Maximum pubkeys in a CHECKMULTISIG operation.
 */
export const MAX_PUBKEYS_PER_MULTISIG = 20;

/**
 * Block header structure (80 bytes serialized).
 */
export interface BlockHeader {
  version: number; // int32
  prevBlock: Buffer; // 32 bytes
  merkleRoot: Buffer; // 32 bytes
  timestamp: number; // uint32
  bits: number; // uint32 (compact target)
  nonce: number; // uint32
}

/**
 * A complete Bitcoin block.
 */
export interface Block {
  header: BlockHeader;
  transactions: Transaction[];
}

/**
 * Serialize a block header to 80 bytes.
 */
export function serializeBlockHeader(header: BlockHeader): Buffer {
  // Block header is always exactly 80 bytes: version(4) + prevBlock(32) +
  // merkleRoot(32) + timestamp(4) + bits(4) + nonce(4).
  // Write directly into a single buffer instead of using BufferWriter.
  const buf = Buffer.allocUnsafe(80);
  buf.writeInt32LE(header.version, 0);
  header.prevBlock.copy(buf, 4);
  header.merkleRoot.copy(buf, 36);
  buf.writeUInt32LE(header.timestamp, 68);
  buf.writeUInt32LE(header.bits, 72);
  buf.writeUInt32LE(header.nonce, 76);
  return buf;
}

/**
 * Deserialize a block header from a BufferReader.
 */
export function deserializeBlockHeader(reader: BufferReader): BlockHeader {
  const version = reader.readInt32LE();
  const prevBlock = reader.readHash();
  const merkleRoot = reader.readHash();
  const timestamp = reader.readUInt32LE();
  const bits = reader.readUInt32LE();
  const nonce = reader.readUInt32LE();

  return { version, prevBlock, merkleRoot, timestamp, bits, nonce };
}

/**
 * Serialize a complete block.
 */
export function serializeBlock(block: Block): Buffer {
  const writer = new BufferWriter();

  // Header (80 bytes)
  writer.writeBytes(serializeBlockHeader(block.header));

  // Transaction count
  writer.writeVarInt(block.transactions.length);

  // Transactions (with witness data)
  for (const tx of block.transactions) {
    writer.writeBytes(serializeTx(tx, true));
  }

  return writer.toBuffer();
}

/**
 * Deserialize a complete block from a BufferReader.
 */
export function deserializeBlock(reader: BufferReader): Block {
  return runParseSteps(deserializeBlockSteps(reader));
}

/**
 * {@link deserializeBlock} as a stepped parser (see deserializeTxSteps): same
 * bytes consumed, same Block, same errors; it yields every PARSE_STEP_BYTES
 * bytes, inside a transaction and between transactions, so a P2P block can
 * be parsed without holding the event loop for the whole payload.
 */
export function* deserializeBlockSteps(reader: BufferReader): ParseSteps<Block> {
  const header = deserializeBlockHeader(reader);

  const txCount = reader.readVarInt();
  const transactions: Transaction[] = [];

  let nextYieldAt = reader.position + PARSE_STEP_BYTES;
  for (let i = 0; i < txCount; i++) {
    const tx = yield* deserializeTxSteps(reader);
    markTxImmutable(tx);
    transactions.push(tx);
    if (reader.position >= nextYieldAt) {
      nextYieldAt = reader.position + PARSE_STEP_BYTES;
      yield;
    }
  }

  return { header, transactions };
}

/**
 * Compute the block hash (double SHA-256 of the 80-byte header).
 * Returns in little-endian (internal) format.
 */
export function getBlockHash(header: BlockHeader): Buffer {
  return hash256(serializeBlockHeader(header));
}

/**
 * Out-parameter carrier for the CVE-2012-2459 mutation flag, mirroring
 * Bitcoin Core's `bool* mutated` out-parameter on ComputeMerkleRoot
 * (consensus/merkle.cpp:46). Pass an object with `mutated` to receive the
 * detection result; computeMerkleRoot sets `.mutated = true` iff it would
 * hash two identical adjacent hashes together at any level.
 */
export interface MerkleMutationFlag {
  mutated: boolean;
}

/**
 * Compute the merkle root from a list of transaction IDs.
 * If the list is empty, returns 32 zero bytes.
 *
 * Merkle tree construction:
 * - Hash pairs: hash256(left || right)
 * - If odd number of nodes, duplicate the last one
 *
 * CVE-2012-2459 detection (port of bitcoin-core/src/consensus/merkle.cpp:46-63
 * ComputeMerkleRoot with `bool* mutated`): when `out` is supplied, at the TOP
 * of each level-collapse iteration — BEFORE the odd-tail duplication and the
 * pairwise hashing — we scan COMPLETE adjacent pairs (`pos + 1 < size`) and
 * set `out.mutated = true` if any pair holds two identical hashes. This is
 * exactly the case where the tree would hash two identical hashes together,
 * which is how a duplicate-txid attacker preserves the merkle root. The lone
 * trailing element at an odd level is NOT compared at this level (the
 * `pos + 1 < size` bound excludes it), but once it is duplicated it becomes an
 * identical adjacent pair caught on the NEXT level's scan — so honest odd-N
 * blocks are never false-flagged. CheckBlock treats `mutated` identically to a
 * bad merkle root (bad-txns-duplicate), per validation.cpp CheckMerkleRoot.
 */
export function computeMerkleRoot(
  txids: Buffer[],
  out?: MerkleMutationFlag
): Buffer {
  if (out) {
    out.mutated = false;
  }

  if (txids.length === 0) {
    return Buffer.alloc(32, 0);
  }

  // Clone the array to avoid modifying the input
  let level: Buffer[] = txids.map((txid) => Buffer.from(txid));

  while (level.length > 1) {
    // CVE-2012-2459: scan COMPLETE adjacent pairs at the TOP of the level,
    // BEFORE the odd-tail duplication below, exactly like Core
    // (merkle.cpp:49-52). A trailing lone element (pos+1 == size) is excluded
    // here and only caught after duplication on the next level.
    if (out) {
      for (let pos = 0; pos + 1 < level.length; pos += 2) {
        if (level[pos].equals(level[pos + 1])) {
          out.mutated = true;
        }
      }
    }

    const nextLevel: Buffer[] = [];

    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      // If odd, duplicate the last element
      const right = i + 1 < level.length ? level[i + 1] : level[i];
      nextLevel.push(hash256(Buffer.concat([left, right])));
    }

    level = nextLevel;
  }

  return level[0];
}

/**
 * Compute the witness merkle root from witness transaction IDs.
 * The coinbase wtxid is replaced with 32 zero bytes.
 */
export function computeWitnessMerkleRoot(wtxids: Buffer[]): Buffer {
  if (wtxids.length === 0) {
    return Buffer.alloc(32, 0);
  }

  // Clone and replace coinbase wtxid with zeros
  const modifiedWtxids = wtxids.map((wtxid, index) => {
    if (index === 0) {
      return Buffer.alloc(32, 0);
    }
    return Buffer.from(wtxid);
  });

  return computeMerkleRoot(modifiedWtxids);
}

/**
 * BIP-141 witness commitment constants.
 * Reference: bitcoin-core/src/consensus/validation.h:15,18
 */
export const NO_WITNESS_COMMITMENT = -1;
export const MINIMUM_WITNESS_COMMITMENT = 38;

/**
 * Compute the vout index of the witness commitment in the coinbase, or
 * NO_WITNESS_COMMITMENT (-1) if not found.
 *
 * Scans ALL coinbase outputs forward; the LAST matching output wins
 * (Core convention: commitpos is updated in a forward loop).
 *
 * Matching criteria (Core consensus/validation.h:147-165):
 *   scriptPubKey.length >= 38
 *   && scriptPubKey[0] == OP_RETURN (0x6a)
 *   && scriptPubKey[1] == 0x24
 *   && scriptPubKey[2..5] == 0xaa21a9ed
 *
 * Reference: bitcoin-core/src/consensus/validation.h GetWitnessCommitmentIndex()
 */
export function getWitnessCommitmentIndex(block: Block): number {
  if (block.transactions.length === 0) {
    return NO_WITNESS_COMMITMENT;
  }

  const coinbase = block.transactions[0];
  let commitpos = NO_WITNESS_COMMITMENT;

  for (let o = 0; o < coinbase.outputs.length; o++) {
    const script = coinbase.outputs[o].scriptPubKey;

    if (
      script.length >= MINIMUM_WITNESS_COMMITMENT &&
      script[0] === 0x6a &&  // OP_RETURN
      script[1] === 0x24 &&  // push 36 bytes
      script[2] === 0xaa &&
      script[3] === 0x21 &&
      script[4] === 0xa9 &&
      script[5] === 0xed
    ) {
      commitpos = o;  // keep updating — last match wins
    }
  }

  return commitpos;
}

/**
 * Extract the witness commitment from a block's coinbase transaction.
 * Returns null if no witness commitment is found.
 *
 * The witness commitment is in an output with scriptPubKey:
 * OP_RETURN (0x6a) 0x24 0xaa21a9ed <32-byte commitment>
 *
 * If multiple commitments exist, the last one is used.
 *
 * Reference: bitcoin-core/src/consensus/validation.h GetWitnessCommitmentIndex()
 */
export function getWitnessCommitment(block: Block): Buffer | null {
  const commitpos = getWitnessCommitmentIndex(block);
  if (commitpos === NO_WITNESS_COMMITMENT) {
    return null;
  }
  const script = block.transactions[0].outputs[commitpos].scriptPubKey;
  return script.subarray(6, 38);
}

/**
 * Check witness malleation for a block.
 *
 * Mirrors Bitcoin Core's CheckWitnessMalleation() (validation.cpp:3864-3916):
 *
 * Gate A — if segwit is expected (active):
 *   If a witness commitment output exists in the coinbase:
 *     Gate B — coinbase input witness stack must have exactly 1 item (bad-witness-nonce-size)
 *     Gate C — that item must be exactly 32 bytes (bad-witness-nonce-size)
 *     Gate D — SHA256d(witness_merkle_root || witness_nonce) must match the
 *               32 bytes at scriptPubKey[6..38] of the commitment output (bad-witness-merkle-match)
 *     → return true (valid; short-circuit, do NOT run unexpected-witness check)
 *   If no commitment output exists, fall through to unexpected-witness check.
 * Gate E — unexpected-witness:
 *   If ANY transaction in the block has witness data, reject (unexpected-witness).
 *   This fires when:
 *     (a) segwit is NOT active, or
 *     (b) segwit IS active but no commitment output was found.
 *
 * Reference: bitcoin-core/src/validation.cpp:3864-3916
 *            bitcoin-core/src/consensus/validation.h:147-165
 *            bitcoin-core/src/consensus/merkle.cpp:76-85
 */
export function checkWitnessMalleation(
  block: Block,
  expectWitnessCommitment: boolean
): { valid: boolean; error?: string } {
  if (expectWitnessCommitment) {
    // Precondition: block.vtx is non-empty and coinbase has at least one input
    // (caller guarantees this after the coinbase/empty-block checks above).
    const commitpos = getWitnessCommitmentIndex(block);

    if (commitpos !== NO_WITNESS_COMMITMENT) {
      const coinbase = block.transactions[0];
      const witnessStack = coinbase.inputs[0].witness;

      // Gate B+C: coinbase input witness must be exactly one 32-byte item.
      // Reference: validation.cpp:3880-3885
      if (witnessStack.length !== 1 || witnessStack[0].length !== 32) {
        return { valid: false, error: "bad-witness-nonce-size" };
      }

      // Gate D: SHA256d(witness_merkle_root || witness_nonce) must equal
      //         commitment at scriptPubKey[6..38].
      // Witness merkle root: coinbase wtxid is 0x000...000, rest are real wtxids.
      // Reference: validation.cpp:3890-3898, consensus/merkle.cpp:76-85
      const wtxids = block.transactions.map((tx, i) =>
        i === 0 ? Buffer.alloc(32, 0) : getWTxId(tx)
      );
      const witnessMerkleRoot = computeMerkleRoot(wtxids);
      const witnessNonce = witnessStack[0];
      const hashWitness = hash256(Buffer.concat([witnessMerkleRoot, witnessNonce]));

      const commitScript = block.transactions[0].outputs[commitpos].scriptPubKey;
      const committed = commitScript.subarray(6, 38);

      if (!hashWitness.equals(committed)) {
        return { valid: false, error: "bad-witness-merkle-match" };
      }

      // Commitment validated; skip the unexpected-witness scan.
      return { valid: true };
    }
    // No commitment found — fall through to the unexpected-witness scan below.
  }

  // Gate E: no witness data is allowed in blocks that don't commit to witness data.
  // Fires when segwit is not active, OR segwit is active but no commitment exists.
  // Reference: validation.cpp:3906-3913
  for (const tx of block.transactions) {
    if (hasWitness(tx)) {
      return { valid: false, error: "unexpected-witness" };
    }
  }

  return { valid: true };
}

/**
 * Bitcoin Core IsBlockMutated(block, check_witness_root)
 * (validation.cpp 4027-4056), returning Core's reject reason (null = the body
 * matches what the header commits to).
 *
 * A mutated body says NOTHING about the block — the hash commits only to the
 * header. The receiver must drop the body, punish the peer that sent it and
 * fetch the block again elsewhere; it must never mark the block failed and
 * never store or buffer the body (Core net_processing.cpp ProcessMessage
 * "block" runs this before anything else when the parent is known; Core
 * InvalidBlockFound skips BLOCK_MUTATED).
 *
 * Order exactly as Core:
 *   1. CheckMerkleRoot: root mismatch "bad-txnmrklroot", CVE-2012-2459
 *      duplicate "bad-txns-duplicate".
 *   2. First tx not a coinbase: mutated iff some tx is 64 bytes without
 *      witness, otherwise NOT mutated (CheckBlock gives the verdict) and the
 *      witness check is skipped.
 *   3. CheckWitnessMalleation(check_witness_root).
 */
export function blockMutation(block: Block, checkWitnessRoot: boolean): string | null {
  if (block.transactions.length === 0) return "bad-txnmrklroot";
  const flag: MerkleMutationFlag = { mutated: false };
  const root = computeMerkleRoot(block.transactions.map((tx) => getTxId(tx)), flag);
  if (!root.equals(block.header.merkleRoot)) return "bad-txnmrklroot";
  if (flag.mutated) return "bad-txns-duplicate";
  if (!isCoinbase(block.transactions[0])) {
    return block.transactions.some((tx) => getTxBaseSize(tx) === 64)
      ? "mutated: 64-byte transaction in a block without a coinbase"
      : null;
  }
  const w = checkWitnessMalleation(block, checkWitnessRoot);
  return w.valid ? null : (w.error ?? "bad-witness-merkle-match");
}

/** blockMutation as Core's bool. */
export function isBlockMutated(block: Block, checkWitnessRoot: boolean): boolean {
  return blockMutation(block, checkWitnessRoot) !== null;
}

/**
 * Compute the Median Time Past (BIP-113) from an array of timestamps.
 *
 * Returns the median of up to 11 timestamps (sorted ascending, middle element).
 * Returns 0 when the array is empty.
 *
 * Reference: Bitcoin Core chain.h GetMedianTimePast().
 */
export function computeMedianTimePast(timestamps: number[]): number {
  if (timestamps.length === 0) return 0;
  const n = Math.min(timestamps.length, 11);
  const sorted = timestamps.slice(0, n).sort((a, b) => a - b);
  return sorted[Math.floor(n / 2)];
}

/**
 * Validate a block header against consensus rules.
 *
 * Checks:
 * - Timestamp not too far in future (2 hours)
 * - Timestamp > MTP-of-11 (BIP-113) when prevTimestamps are supplied
 * - Target does not exceed powLimit
 * - Proof of work (block hash <= target)
 * - prevBlock matches if provided
 *
 * @param prevTimestamps - Timestamps of the previous up to 11 blocks (index 0 =
 *   the immediate parent), used to compute MTP-of-11 per BIP-113.  When omitted
 *   or empty the MTP check is skipped (genesis / unknown ancestors).
 *   Reference: bitcoin-core/src/validation.cpp:4092-4093.
 */
export function validateBlockHeader(
  header: BlockHeader,
  prevHeader: BlockHeader | null,
  params: ConsensusParams,
  prevTimestamps?: number[]
): { valid: boolean; error?: string } {
  // Timestamp must not be more than 2 hours in the future
  // Check this first to avoid expensive PoW computation for obviously bad headers
  const maxFutureTime = Math.floor(Date.now() / 1000) + 2 * 60 * 60;
  if (header.timestamp > maxFutureTime) {
    return { valid: false, error: "Block timestamp too far in future" };
  }

  // BIP-113: block timestamp must be strictly greater than MTP of previous 11
  // blocks.  Bitcoin Core validation.cpp:4092:
  //   if (block.GetBlockTime() <= pindexPrev->GetMedianTimePast())
  //     return state.Invalid(..., "time-too-old", ...)
  if (prevTimestamps && prevTimestamps.length > 0) {
    const mtp = computeMedianTimePast(prevTimestamps);
    if (header.timestamp <= mtp) {
      return { valid: false, error: `Block timestamp ${header.timestamp} <= MTP ${mtp} (time-too-old)` };
    }
  }

  // Target must not exceed powLimit
  const target = compactToBigInt(header.bits);
  if (target > params.powLimit) {
    return { valid: false, error: "Target exceeds powLimit" };
  }

  // Check proof of work
  const blockHash = getBlockHash(header);

  // Convert block hash to big-endian number for comparison
  // The hash is in little-endian, so we need to reverse it for numeric comparison
  const hashReversed = Buffer.from(blockHash).reverse();
  const hashValue = BigInt("0x" + hashReversed.toString("hex"));

  if (hashValue > target) {
    return { valid: false, error: "Proof of work failed: hash > target" };
  }

  // If we have a previous header, check that prevBlock matches
  if (prevHeader !== null) {
    const prevHash = getBlockHash(prevHeader);
    if (!header.prevBlock.equals(prevHash)) {
      return { valid: false, error: "prevBlock does not match previous header hash" };
    }
  }

  return { valid: true };
}

/**
 * Build the canonical BIP-34 byte encoding for a block height.
 *
 * Mirrors Bitcoin Core's CScript() << nHeight (script.h:433-448):
 *   height == 0  → Buffer([0x00])         (OP_0, single byte)
 *   1..16        → Buffer([0x51..0x60])   (OP_1..OP_16, single byte)
 *   otherwise    → length-prefixed sign-magnitude CScriptNum
 *
 * Reference: Bitcoin Core validation.cpp:4151-4159, script.h:433-448
 */
export function encodeBip34Height(height: number): Buffer {
  if (height === 0) {
    return Buffer.from([0x00]); // OP_0
  }
  if (height >= 1 && height <= 16) {
    return Buffer.from([0x50 + height]); // OP_1..OP_16
  }
  // CScriptNum: minimal little-endian sign-magnitude with length prefix.
  const le: number[] = [];
  let h = height;
  while (h > 0) {
    le.push(h & 0xff);
    h = Math.floor(h / 256);
  }
  // If high bit of last byte is set, append zero sign byte.
  if (le[le.length - 1] & 0x80) {
    le.push(0x00);
  }
  return Buffer.from([le.length, ...le]);
}

/**
 * Validate BIP-34 coinbase height encoding.
 *
 * Performs byte-exact PREFIX match against the canonical encoding of height,
 * matching Bitcoin Core's ContextualCheckBlock (validation.cpp:4151-4159):
 *   CScript expect = CScript() << nHeight;
 *   sig.size() >= expect.size() && equal(expect, sig[:expect.size()])
 *
 * Non-canonical forms (OP_PUSHDATA1 prefix, zero-padded mantissa, redundant
 * sign byte, length-prefixed for heights 1..16) are rejected.
 */
export function validateBip34Height(
  coinbaseTx: Transaction,
  height: number
): boolean {
  if (coinbaseTx.inputs.length === 0) return false;
  const scriptSig = coinbaseTx.inputs[0].scriptSig;
  const expect = encodeBip34Height(height);
  if (scriptSig.length < expect.length) return false;
  return scriptSig.subarray(0, expect.length).equals(expect);
}

/**
 * Validate a complete block against consensus rules.
 *
 * Checks:
 * - Block is non-empty
 * - First transaction is coinbase
 * - No other transactions are coinbase
 * - Merkle root matches computed value
 * - BIP34 coinbase height encoding (byte-exact prefix match, Core parity)
 * - Witness commitment matches (if segwit active)
 * - Total block weight within limit
 * - Each transaction is valid
 *
 * With `contextual: false` only Core's context-free CheckBlock subset runs
 * (size, coinbase placement, merkle root / mutation, the stripped-size limit,
 * CheckTransaction): the checks that need the parent (witness commitment,
 * block weight, nVersion floors, BIP34 height — ContextualCheckBlockHeader /
 * ContextualCheckBlock) are skipped and `height` is ignored. This is what
 * Core runs for a block whose parent it does not know, before
 * AcceptBlockHeader rejects it with prev-blk-not-found.
 */
export function validateBlock(
  block: Block,
  height: number,
  params: ConsensusParams,
  options: { contextual?: boolean } = {}
): { valid: boolean; error?: string } {
  const contextual = options.contextual ?? true;
  // Block must have at least one transaction.
  // Core CheckBlock (validation.cpp:3947-3948) folds vtx.empty() into the
  // SIZE-LIMITS check, so an empty block rejects with "bad-blk-length"
  // ("size limits failed"), NOT a coinbase reason. Emit Core's exact token
  // (bwmc corpus entry A2-empty-block: hotbuns said generic "rejected").
  if (block.transactions.length === 0) {
    return { valid: false, error: "bad-blk-length" };
  }

  // First transaction must be coinbase.
  // Core CheckBlock (validation.cpp:3951-3952): "bad-cb-missing"
  // ("first tx is not coinbase").
  const coinbaseTx = block.transactions[0];
  if (!isCoinbase(coinbaseTx)) {
    return { valid: false, error: "bad-cb-missing" };
  }

  // No other transaction can be coinbase.
  // Core CheckBlock (validation.cpp:3953-3955): "bad-cb-multiple"
  // ("more than one coinbase"). This runs BEFORE the per-tx CheckTransaction
  // loop (which is where bad-cb-length surfaces), so a two-coinbase block
  // always answers bad-cb-multiple even if the first coinbase's scriptSig is
  // also out of range — the cb-length check below must stay AFTER this loop
  // (bwmc corpus entries A5-two-coinbases / A6-coinbase-at-index2: hotbuns
  // said generic "rejected").
  for (let i = 1; i < block.transactions.length; i++) {
    if (isCoinbase(block.transactions[i])) {
      return { valid: false, error: "bad-cb-multiple" };
    }
  }

  // Coinbase scriptSig must be 2..100 bytes.
  // Bitcoin Core: consensus/tx_check.cpp CheckTransaction "bad-cb-length"
  // (COINBASE_SCRIPT_SIZE_MIN=2, COINBASE_SCRIPT_SIZE_MAX=100), surfaced
  // through CheckBlock's CheckTransaction loop (validation.cpp:3959-3967),
  // which Core runs after the bad-cb-missing / bad-cb-multiple checks above.
  const cbScriptLen = coinbaseTx.inputs[0].scriptSig.length;
  if (cbScriptLen < 2 || cbScriptLen > 100) {
    return { valid: false, error: "bad-cb-length" };
  }

  // Verify merkle root + CVE-2012-2459 mutation detection.
  // Reference: bitcoin-core/src/validation.cpp CheckBlock/CheckMerkleRoot
  // (3850-3858): the computed root must match the header's merkleRoot, AND the
  // `mutated` out-parameter must be false. A mutated block (two identical
  // adjacent hashes hashed together at some level, the CVE-2012-2459
  // duplicate-txid malleation) is rejected with bad-txns-duplicate even though
  // its computed root equals the header root — that is the whole point of the
  // attack. We check `mutated` FIRST so the more specific error wins.
  const txids = block.transactions.map((tx) => getTxId(tx));
  const merkleFlag: MerkleMutationFlag = { mutated: false };
  const computedMerkleRoot = computeMerkleRoot(txids, merkleFlag);

  if (merkleFlag.mutated) {
    return { valid: false, error: "bad-txns-duplicate" };
  }

  if (!computedMerkleRoot.equals(block.header.merkleRoot)) {
    return { valid: false, error: "Merkle root mismatch" };
  }

  if (!contextual) {
    // Core CheckBlock size limit (validation.cpp CheckBlock): the block
    // without witness data, scaled by WITNESS_SCALE_FACTOR, must fit
    // MAX_BLOCK_WEIGHT ("bad-blk-length"). The full-weight check below is
    // ContextualCheckBlock's.
    if (getBlockBaseSize(block) * 4 > params.maxBlockWeight) {
      return { valid: false, error: "bad-blk-length" };
    }
    for (let i = 0; i < block.transactions.length; i++) {
      const result = validateTxBasic(block.transactions[i]);
      if (!result.valid) {
        return { valid: false, error: `Transaction ${i}: ${result.error}` };
      }
    }
    return { valid: true };
  }

  // BIP-141 witness commitment / malleation check.
  // Reference: bitcoin-core/src/validation.cpp:4161-4171 (ContextualCheckBlock),
  //            CheckWitnessMalleation() at validation.cpp:3870-3916.
  //
  // This must run even when no non-coinbase transactions carry witness data,
  // because:
  //  (a) A commitment output may exist with only a coinbase witness nonce, and
  //  (b) When segwit is NOT active, any witness data at all is invalid
  //      ("unexpected-witness"), which the old `segwitActive && hasWitnessData`
  //      gate silently allowed through.
  const segwitActive = height >= params.segwitHeight;
  const witnessMalleation = checkWitnessMalleation(block, segwitActive);
  if (!witnessMalleation.valid) {
    return { valid: false, error: witnessMalleation.error };
  }

  // Calculate block weight using the canonical getBlockWeight() formula.
  // Bitcoin Core ContextualCheckBlock (validation.cpp:4179):
  //   if (GetBlockWeight(block) > MAX_BLOCK_WEIGHT) ...
  // GetBlockWeight uses stripped_size * 3 + total_size over the FULL block
  // serialization including the tx-count varint. The previous shortcut:
  //   sum(getTxWeight(tx)) + 80*4
  // was incorrect because it omitted varintSize(txCount)*4 weight units
  // (Bug 3 fixed here).
  const totalWeight = getBlockWeight(block);

  if (totalWeight > params.maxBlockWeight) {
    return { valid: false, error: "Block weight exceeds maximum" };
  }

  // Contextual header-version floor (BIP34 / BIP66 / BIP65).
  // Core validation.cpp:4113-4118 (ContextualCheckBlockHeader):
  //   nVersion<2 && DeploymentActiveAfter(HEIGHTINCB)  -> bad-version
  //   nVersion<3 && DeploymentActiveAfter(DERSIG/BIP66) -> bad-version
  //   nVersion<4 && DeploymentActiveAfter(CLTV/BIP65)   -> bad-version
  // DeploymentActiveAfter(pindexPrev, ...) ≡ (parent.height+1) >= deployHeight,
  // i.e. height >= deployHeight. This gate lives in HeaderSync.validateHeader
  // for the P2P/headers path; it MUST also run here so blocks admitted via the
  // submitblock RPC (server.ts -> validateBlock -> injectBlock, which never
  // touches the headers-first validator) are held to the same contextual
  // nVersion floor. Mirrors headers.ts:568-585. Error string matches Core's
  // "bad-version(0x%08x)".
  const badVersion = (): { valid: false; error: string } => ({
    valid: false,
    error: `bad-version(0x${(block.header.version >>> 0).toString(16).padStart(8, "0")}): rejected nVersion=0x${(block.header.version >>> 0).toString(16).padStart(8, "0")} block`,
  });
  if (height >= params.bip34Height && block.header.version < 2) {
    return badVersion();
  }
  if (height >= params.bip66Height && block.header.version < 3) {
    return badVersion();
  }
  if (height >= params.bip65Height && block.header.version < 4) {
    return badVersion();
  }

  // BIP34: coinbase scriptSig must start with byte-exact canonical encoding of
  // the block height. Core validation.cpp:4151-4159, script.h:433-448.
  if (height >= params.bip34Height) {
    if (!validateBip34Height(coinbaseTx, height)) {
      return { valid: false, error: "bad-cb-height" };
    }
  }

  // Validate each transaction
  for (let i = 0; i < block.transactions.length; i++) {
    const tx = block.transactions[i];
    const result = validateTxBasic(tx);
    if (!result.valid) {
      return { valid: false, error: `Transaction ${i}: ${result.error}` };
    }
  }

  // Note: Full validation would also check:
  // - Coinbase output value <= subsidy + fees
  // - All inputs exist and are unspent (UTXO validation)
  // - Script validation for all inputs
  // - No double spends within block
  // - Total sigops cost (requires prevOutputs, done in connectBlock)

  return { valid: true };
}

/**
 * Calculate the base size of a block (without witness data).
 */
export function getBlockBaseSize(block: Block): number {
  // Header is always 80 bytes
  let size = 80;

  // varint tx count
  const txCount = block.transactions.length;
  if (txCount <= 0xfc) size += 1;
  else if (txCount <= 0xffff) size += 3;
  else if (txCount <= 0xffffffff) size += 5;
  else size += 9;

  // Each transaction without witness. getTxBaseSize is the length of
  // serializeTx(tx, false) computed arithmetically: validateBlock used to
  // serialize every tx here, again for the total size, and again in
  // validateTxBasic — ~3 full re-serialisations of each block on the
  // validation thread just to learn byte counts.
  for (const tx of block.transactions) {
    size += getTxBaseSize(tx);
  }

  return size;
}

/**
 * Calculate the total size of a block (with witness data).
 */
export function getBlockTotalSize(block: Block): number {
  // == serializeBlock(block).length: 80-byte header + CompactSize(nTx) +
  // each tx with witness (Core GetSerializeSize(TX_WITH_WITNESS(block))).
  let size = 80 + varIntSize(block.transactions.length);
  for (const tx of block.transactions) {
    size += getTxTotalSize(tx);
  }
  return size;
}

/**
 * Calculate block weight (BIP-141).
 * weight = base_size * 3 + total_size
 */
export function getBlockWeight(block: Block): number {
  const baseSize = getBlockBaseSize(block);
  const totalSize = getBlockTotalSize(block);
  return baseSize * 3 + totalSize;
}

// =============================================================================
// Sigop Counting Implementation
// =============================================================================
// Reference: Bitcoin Core consensus/tx_verify.cpp and script/script.cpp
// =============================================================================

/**
 * Count signature operations in a raw script.
 *
 * If `accurate` is true (for P2SH redeem scripts and witness scripts),
 * OP_CHECKMULTISIG(VERIFY) uses the preceding OP_N to determine the
 * key count. Otherwise, it counts as MAX_PUBKEYS_PER_MULTISIG (20).
 *
 * @param script - The raw script bytes
 * @param accurate - Whether to use accurate multisig counting
 * @returns The number of sigops in the script
 */
export function countScriptSigOps(script: Buffer, accurate: boolean): number {
  let sigOps = 0;
  let lastOpcode = 0xff; // Invalid opcode
  let pos = 0;

  while (pos < script.length) {
    const opcode = script[pos];
    pos++;

    // Skip push data
    if (opcode <= Opcode.OP_PUSHDATA4) {
      if (opcode === 0) {
        // OP_0 - no data to skip
      } else if (opcode >= 1 && opcode <= 75) {
        // Direct push
        pos += opcode;
      } else if (opcode === Opcode.OP_PUSHDATA1) {
        if (pos >= script.length) break;
        const len = script[pos];
        pos += 1 + len;
      } else if (opcode === Opcode.OP_PUSHDATA2) {
        if (pos + 1 >= script.length) break;
        const len = script[pos] | (script[pos + 1] << 8);
        pos += 2 + len;
      } else if (opcode === Opcode.OP_PUSHDATA4) {
        if (pos + 3 >= script.length) break;
        const len =
          (script[pos] |
          (script[pos + 1] << 8) |
          (script[pos + 2] << 16) |
          (script[pos + 3] << 24)) >>> 0;  // unsigned right shift to treat as uint32
        pos += 4 + len;
      }
      lastOpcode = opcode;
      continue;
    }

    // Count sigops
    if (opcode === Opcode.OP_CHECKSIG || opcode === Opcode.OP_CHECKSIGVERIFY) {
      sigOps++;
    } else if (
      opcode === Opcode.OP_CHECKMULTISIG ||
      opcode === Opcode.OP_CHECKMULTISIGVERIFY
    ) {
      // If accurate mode and preceding opcode was OP_1-OP_16, use that as key count
      if (accurate && lastOpcode >= Opcode.OP_1 && lastOpcode <= Opcode.OP_16) {
        sigOps += lastOpcode - Opcode.OP_1 + 1;
      } else {
        // Default to max pubkeys
        sigOps += MAX_PUBKEYS_PER_MULTISIG;
      }
    }

    lastOpcode = opcode;
  }

  return sigOps;
}

/**
 * Count legacy sigops in a transaction.
 *
 * This counts sigops from:
 * - scriptSig (input scripts)
 * - scriptPubKey (output scripts)
 *
 * Uses inaccurate counting (OP_CHECKMULTISIG = 20 sigops).
 *
 * Reference: Bitcoin Core GetLegacySigOpCount()
 */
export function getLegacySigOpCount(tx: Transaction): number {
  let sigOps = 0;

  // Count sigops in all input scriptSigs
  for (const input of tx.inputs) {
    sigOps += countScriptSigOps(input.scriptSig, false);
  }

  // Count sigops in all output scriptPubKeys
  for (const output of tx.outputs) {
    sigOps += countScriptSigOps(output.scriptPubKey, false);
  }

  return sigOps;
}

/**
 * Extract the last push data from a scriptSig.
 * Used for P2SH redeem script extraction.
 *
 * @param scriptSig - The input script
 * @returns The last pushed data item, or null if none
 */
function getLastPushData(scriptSig: Buffer): Buffer | null {
  let lastData: Buffer | null = null;
  let pos = 0;

  while (pos < scriptSig.length) {
    const opcode = scriptSig[pos];
    pos++;

    if (opcode === 0) {
      // OP_0 - empty push
      lastData = Buffer.alloc(0);
    } else if (opcode >= 1 && opcode <= 75) {
      // Direct push
      if (pos + opcode > scriptSig.length) return null;
      lastData = scriptSig.subarray(pos, pos + opcode);
      pos += opcode;
    } else if (opcode === Opcode.OP_PUSHDATA1) {
      if (pos >= scriptSig.length) return null;
      const len = scriptSig[pos];
      pos++;
      if (pos + len > scriptSig.length) return null;
      lastData = scriptSig.subarray(pos, pos + len);
      pos += len;
    } else if (opcode === Opcode.OP_PUSHDATA2) {
      if (pos + 1 >= scriptSig.length) return null;
      const len = scriptSig[pos] | (scriptSig[pos + 1] << 8);
      pos += 2;
      if (pos + len > scriptSig.length) return null;
      lastData = scriptSig.subarray(pos, pos + len);
      pos += len;
    } else if (opcode === Opcode.OP_PUSHDATA4) {
      if (pos + 3 >= scriptSig.length) return null;
      // Use >>> 0 to treat as unsigned 32-bit (same fix as countScriptSigOps above).
      const len =
        (scriptSig[pos] |
        (scriptSig[pos + 1] << 8) |
        (scriptSig[pos + 2] << 16) |
        (scriptSig[pos + 3] << 24)) >>> 0;
      pos += 4;
      if (pos + len > scriptSig.length) return null;
      lastData = scriptSig.subarray(pos, pos + len);
      pos += len;
    } else if (opcode > Opcode.OP_16) {
      // Non-push opcode - P2SH scriptSig must be push-only
      return null;
    } else {
      // OP_1NEGATE, OP_1-OP_16 (push small numbers)
      // Not relevant for P2SH as redeem scripts are typically larger
      lastData = Buffer.from([opcode === Opcode.OP_1NEGATE ? 0x81 : opcode - Opcode.OP_1 + 1]);
    }
  }

  return lastData;
}

/**
 * Count P2SH sigops in a transaction.
 *
 * For each input spending a P2SH output, extract the redeem script
 * from the scriptSig and count sigops with accurate mode.
 *
 * Reference: Bitcoin Core GetP2SHSigOpCount()
 *
 * @param tx - The transaction
 * @param prevOutputs - The scriptPubKeys being spent, indexed by input
 * @returns Additional P2SH sigops (not including legacy count)
 */
export function getP2SHSigOpCount(
  tx: Transaction,
  prevOutputs: Buffer[]
): number {
  // Coinbase has no P2SH inputs
  if (isCoinbase(tx)) {
    return 0;
  }

  let sigOps = 0;

  for (let i = 0; i < tx.inputs.length; i++) {
    const input = tx.inputs[i];
    const prevScript = prevOutputs[i] ?? Buffer.alloc(0);

    // Check if previous output is P2SH
    if (!isP2SH(prevScript)) {
      continue;
    }

    // Extract the redeem script from scriptSig
    // P2SH scriptSig must be push-only
    if (!isPushOnly(input.scriptSig)) {
      continue;
    }

    const redeemScript = getLastPushData(input.scriptSig);
    if (!redeemScript) {
      continue;
    }

    // Count sigops in redeem script with accurate mode
    sigOps += countScriptSigOps(redeemScript, true);
  }

  return sigOps;
}

/**
 * Count sigops in a witness program (P2WPKH or P2WSH).
 *
 * - P2WPKH (20-byte program): 1 sigop
 * - P2WSH (32-byte program): count from witness script with accurate mode
 *
 * Reference: Bitcoin Core WitnessSigOps()
 *
 * @param witnessVersion - The witness version (0 for v0)
 * @param witnessProgram - The witness program bytes
 * @param witness - The witness stack
 * @returns Sigop count (NOT scaled)
 */
export function countWitnessProgramSigOps(
  witnessVersion: number,
  witnessProgram: Buffer,
  witness: Buffer[]
): number {
  if (witnessVersion === 0) {
    // P2WPKH: 20-byte program = 1 sigop
    if (witnessProgram.length === 20) {
      return 1;
    }

    // P2WSH: 32-byte program = count from witness script
    if (witnessProgram.length === 32 && witness.length > 0) {
      const witnessScript = witness[witness.length - 1];
      return countScriptSigOps(witnessScript, true);
    }
  }

  // Future witness versions: 0 sigops
  return 0;
}

/**
 * Check if a script is a witness program and extract its version and program.
 *
 * Witness programs have the form: OP_N <2-40 bytes>
 * where OP_N is OP_0 (0x00) or OP_1-OP_16 (0x51-0x60)
 *
 * @param script - The scriptPubKey
 * @returns [version, program] or null if not a witness program
 */
export function parseWitnessProgram(
  script: Buffer
): [number, Buffer] | null {
  if (script.length < 4 || script.length > 42) {
    return null;
  }

  const version = script[0];

  // OP_0 or OP_1-OP_16
  if (version !== 0x00 && (version < 0x51 || version > 0x60)) {
    return null;
  }

  // Second byte is the push length
  const programLen = script[1];
  if (programLen + 2 !== script.length) {
    return null;
  }

  // Program must be 2-40 bytes
  if (programLen < 2 || programLen > 40) {
    return null;
  }

  const witnessVersion = version === 0x00 ? 0 : version - 0x50;
  const program = script.subarray(2);

  return [witnessVersion, program];
}

/**
 * Count witness sigops for a transaction input.
 *
 * Handles:
 * - Native witness programs (P2WPKH, P2WSH)
 * - P2SH-wrapped witness programs (P2SH-P2WPKH, P2SH-P2WSH)
 *
 * Reference: Bitcoin Core CountWitnessSigOps()
 *
 * @param input - The transaction input
 * @param prevScript - The scriptPubKey being spent
 * @returns Sigop count (NOT scaled)
 */
export function countInputWitnessSigOps(
  input: { scriptSig: Buffer; witness: Buffer[] },
  prevScript: Buffer
): number {
  // Check for native witness program
  const nativeProgram = parseWitnessProgram(prevScript);
  if (nativeProgram) {
    const [version, program] = nativeProgram;
    return countWitnessProgramSigOps(version, program, input.witness);
  }

  // Check for P2SH-wrapped witness program
  if (isP2SH(prevScript) && isPushOnly(input.scriptSig)) {
    const redeemScript = getLastPushData(input.scriptSig);
    if (redeemScript) {
      const wrappedProgram = parseWitnessProgram(redeemScript);
      if (wrappedProgram) {
        const [version, program] = wrappedProgram;
        return countWitnessProgramSigOps(version, program, input.witness);
      }
    }
  }

  return 0;
}

/**
 * Calculate the total sigop cost for a transaction.
 *
 * This is the weighted sigop count:
 * - Legacy sigops: count * WITNESS_SCALE_FACTOR (4)
 * - P2SH sigops: count * WITNESS_SCALE_FACTOR (4)
 * - Witness sigops: count * 1
 *
 * Reference: Bitcoin Core GetTransactionSigOpCost()
 *
 * @param tx - The transaction
 * @param prevOutputs - The scriptPubKeys being spent, indexed by input
 * @param verifyP2SH - Whether P2SH is active (BIP 16)
 * @param verifyWitness - Whether witness is active (BIP 141)
 * @returns The weighted sigop cost
 */
export function getTransactionSigOpCost(
  tx: Transaction,
  prevOutputs: Buffer[],
  verifyP2SH: boolean,
  verifyWitness: boolean
): number {
  // Legacy sigops (scriptSig + scriptPubKey) scaled by witness factor
  let cost = getLegacySigOpCount(tx) * WITNESS_SCALE_FACTOR;

  // Coinbase has no inputs to examine
  if (isCoinbase(tx)) {
    return cost;
  }

  // P2SH sigops (from redeem scripts) scaled by witness factor
  if (verifyP2SH) {
    cost += getP2SHSigOpCount(tx, prevOutputs) * WITNESS_SCALE_FACTOR;
  }

  // Witness sigops (not scaled - already at weight 1)
  if (verifyWitness) {
    for (let i = 0; i < tx.inputs.length; i++) {
      cost += countInputWitnessSigOps(tx.inputs[i], prevOutputs[i] ?? Buffer.alloc(0));
    }
  }

  return cost;
}

/**
 * Calculate the total sigop cost for a block.
 *
 * @param block - The block
 * @param prevOutputsMap - Map from input index to prevOut scriptPubKey for each tx
 * @param verifyP2SH - Whether P2SH is active
 * @param verifyWitness - Whether witness is active
 * @returns The total weighted sigop cost
 */
export function getBlockSigOpsCost(
  block: Block,
  prevOutputsMap: Map<number, Buffer[]>,
  verifyP2SH: boolean,
  verifyWitness: boolean
): number {
  let totalCost = 0;

  for (let i = 0; i < block.transactions.length; i++) {
    const tx = block.transactions[i];
    const prevOutputs = prevOutputsMap.get(i) ?? [];
    totalCost += getTransactionSigOpCost(tx, prevOutputs, verifyP2SH, verifyWitness);
  }

  return totalCost;
}

/**
 * Validate that a block's sigop cost is within the limit.
 *
 * @param block - The block
 * @param prevOutputsMap - Map from tx index to prevOut scriptPubKeys
 * @param verifyP2SH - Whether P2SH is active
 * @param verifyWitness - Whether witness is active
 * @returns Validation result
 */
export function validateBlockSigOps(
  block: Block,
  prevOutputsMap: Map<number, Buffer[]>,
  verifyP2SH: boolean,
  verifyWitness: boolean
): { valid: boolean; error?: string; cost?: number } {
  const cost = getBlockSigOpsCost(block, prevOutputsMap, verifyP2SH, verifyWitness);

  if (cost > MAX_BLOCK_SIGOPS_COST) {
    return {
      valid: false,
      error: `Block sigops cost ${cost} exceeds maximum ${MAX_BLOCK_SIGOPS_COST}`,
      cost,
    };
  }

  return { valid: true, cost };
}
