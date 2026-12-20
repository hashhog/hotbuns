/**
 * Transaction mempool: unconfirmed transaction storage and eviction.
 *
 * Manages the pool of unconfirmed transactions waiting to be included in blocks.
 * Validates transactions, tracks dependencies between mempool transactions,
 * enforces fee-rate minimums, and evicts low-fee transactions when full.
 *
 * Uses cluster mempool architecture: transactions are organized into clusters
 * (connected components of the dependency graph) and each cluster is linearized
 * for optimal fee-rate ordering.
 */

import { EventEmitter } from "events";
import { fatalRefusal, isFatal, isSystemFault } from "../chain/fatal.js";
import type { UTXOEntry } from "../storage/database.js";
import type { UTXOManager } from "../chain/utxo.js";
import type { ConsensusParams } from "../consensus/params.js";
import type { Block } from "../validation/block.js";
import {
  getTransactionSigOpCost,
  WITNESS_SCALE_FACTOR,
  countScriptSigOps,
} from "../validation/block.js";
import type { Transaction, OutPoint, UTXOConfirmation } from "../validation/tx.js";
import {
  validateTxBasic,
  getTxId,
  getWTxId,
  markTxImmutable,
  getTxWeight,
  getTxVSize,
  isCoinbase,
  serializeTx,
  checkSequenceLocks,
  getSigOpsAdjustedWeight,
  SEQUENCE_LOCKTIME_DISABLE_FLAG,
  SEQUENCE_LOCKTIME_TYPE_FLAG,
  SEQUENCE_FINAL,
} from "../validation/tx.js";
import { isFinalTx } from "../mining/template.js";
import { MissingAncestorHeaderError } from "../consensus/pow.js";

/** nLockTime values at or above this are UNIX times (Core LOCKTIME_THRESHOLD). */
const LOCKTIME_THRESHOLD_MTP = 500_000_000;

/**
 * Active-chain time source for mempool admission (Core CheckFinalTxAtTip /
 * CalculateLockPointsAtTip read m_chain.Tip()). Both may throw
 * MissingAncestorHeaderError.
 */
export interface ChainMTPProvider {
  /** Median-time-past of the active tip. */
  tipMTP(): number;
  /** tip->GetAncestor(max(coinHeight-1,0))->GetMedianTimePast(). */
  coinMTP(coinHeight: number): number;
}
import { sha256Hash } from "../crypto/primitives.js";
import {
  verifyScript,
  getStandardFlags,
  scriptFlagsFromBitmask,
  scriptErrorString,
  ScriptError,
  isP2A,
  isP2SH,
  isP2WSH,
  isP2TR,
  isWitnessProgram,
  isPushOnly,
  getScriptType,
  getBareMultisigParams,
  type ScriptFlags,
} from "../script/interpreter.js";
import { getScriptFlagsForBlock } from "../consensus/connect_block.js";
import { ScriptExecutionCache } from "../validation/script_execution_cache.js";

/**
 * Core util/moneystr.cpp FormatMoney: BTC with 8 decimals, trailing zeros
 * trimmed to at least two ("0.00006", "1.00").
 */
export function formatMoney(sats: bigint): string {
  const neg = sats < 0n;
  const abs = neg ? -sats : sats;
  let str = `${abs / 100_000_000n}.${(abs % 100_000_000n).toString().padStart(8, "0")}`;
  while (str.endsWith("0") && str[str.length - 3] !== ".") str = str.slice(0, -1);
  return neg ? `-${str}` : str;
}

/**
 * Policy script flags for every mempool admission (Core
 * STANDARD_SCRIPT_VERIFY_FLAGS is a constant, policy/policy.h:119).
 */
const MEMPOOL_STANDARD_FLAGS: ScriptFlags = getStandardFlags(Number.MAX_SAFE_INTEGER);
import {
  sigHashLegacy,
  sigHashWitnessV0,
  buildTaprootContext,
  type TaprootSigHashCache,
} from "../validation/tx.js";
import {
  shouldSkipScripts,
  type AssumeValidBlockEntry,
} from "../consensus/assumevalid.js";
import {
  signalsOptInRBF,
  isRBFOptIn,
  entriesAndTxidsDisjoint,
  RBFTransactionState,
  MAX_BIP125_RBF_SEQUENCE,
  MAX_REPLACEMENT_CANDIDATES,
} from "./rbf.js";
import { nowSeconds } from "../clock.js";

/**
 * Maximum cluster count: maximum number of transactions in a cluster.
 * Bitcoin Core: policy/policy.h DEFAULT_CLUSTER_LIMIT = 64.
 * Reference: bitcoin-core/src/policy/policy.h:72
 */
export const MAX_CLUSTER_COUNT = 64;

/**
 * Maximum cluster size in vbytes — the CONFIGURATION-facing value.
 * Bitcoin Core: kernel/mempool_limits.h:22 cluster_size_vbytes = DEFAULT_CLUSTER_SIZE_LIMIT_KVB * 1000 = 101,000.
 * Reference: bitcoin-core/src/policy/policy.h:74 (DEFAULT_CLUSTER_SIZE_LIMIT_KVB = 101)
 *
 * This is what `getmempoolinfo.limitclustersize` reports (Core rpc/mempool.cpp:1062).
 * It is NOT the unit the limit is enforced in — see MAX_CLUSTER_SIZE_WEIGHT.
 */
export const MAX_CLUSTER_SIZE_VBYTES = 101_000;

/**
 * Maximum cluster size in WEIGHT units — the ENFORCEMENT value.
 *
 * Core converts the vbyte config into weight exactly once, when it builds the
 * TxGraph (bitcoin-core/src/txmempool.cpp:181):
 *
 *     max_cluster_size = m_opts.limits.cluster_size_vbytes * WITNESS_SCALE_FACTOR
 *
 * and TxGraph then accumulates per-transaction *sigop-adjusted weight*
 * (`GetSigOpsAdjustedWeight(GetTransactionWeight(tx), sigops, nBytesPerSigOp)`,
 * txmempool.cpp:1017 → policy/policy.cpp:390) and rejects on
 * `total_size > m_max_cluster_size` (txgraph.cpp:2059).
 *
 * The sum is taken in weight units with NO per-transaction division and NO
 * per-transaction rounding. Summing per-tx ceilinged vsize instead
 * (Σ⌈wᵢ/4⌉ ≥ (Σwᵢ)/4) is systematically STRICTER than Core and must not be
 * reintroduced as a "simplification".
 */
export const MAX_CLUSTER_SIZE_WEIGHT = MAX_CLUSTER_SIZE_VBYTES * WITNESS_SCALE_FACTOR; // 404,000

/**
 * @deprecated Use MAX_CLUSTER_COUNT instead.
 * Kept for backward-compat with existing imports in cluster_mempool.test.ts.
 */
export const MAX_CLUSTER_SIZE = MAX_CLUSTER_COUNT;

/**
 * Default dust relay fee rate in sat/kvB.
 * Used to calculate the dust threshold for outputs.
 */
const DUST_RELAY_FEE = 3000;

/**
 * Maximum number of dust outputs allowed per transaction.
 * Per ephemeral anchor policy, only one dust output is allowed.
 */
export const MAX_DUST_OUTPUTS_PER_TX = 1;

// ============================================================================
// IsStandardTx policy constants (mirrors bitcoin-core/src/policy/policy.h)
// ============================================================================

/**
 * Minimum standard transaction version (policy.h TX_MIN_STANDARD_VERSION = 1).
 * Version 0 is non-standard.
 */
export const TX_MIN_STANDARD_VERSION = 1;

/**
 * Maximum standard transaction version (policy.h TX_MAX_STANDARD_VERSION = 3).
 * Version > 3 is non-standard. TRUC uses version 3 (BIP-431).
 */
export const TX_MAX_STANDARD_VERSION = 3;

/**
 * Minimum non-witness serialized size for a standard transaction (65 bytes).
 * Mitigates CVE-2017-12842 (64-byte transaction / merkle-branch confusion).
 * Bitcoin Core: validation.cpp MIN_STANDARD_TX_NONWITNESS_SIZE = 65.
 */
export const MIN_STANDARD_TX_NONWITNESS_SIZE = 65;

/**
 * Maximum scriptSig size in bytes per input (policy.h MAX_STANDARD_SCRIPTSIG_SIZE = 1650).
 * Biggest standard scriptSig is 15-of-15 P2SH multisig (1627 bytes rounded to 1650).
 */
export const MAX_STANDARD_SCRIPTSIG_SIZE = 1650;

/**
 * Maximum cumulative OP_RETURN (nulldata) payload bytes per transaction.
 * policy.h MAX_OP_RETURN_RELAY = MAX_STANDARD_TX_WEIGHT / WITNESS_SCALE_FACTOR
 * = 400_000 / 4 = 100_000 bytes.
 */
export const MAX_OP_RETURN_RELAY = 100_000;

// ============================================================================
// IsWitnessStandard policy constants (mirrors bitcoin-core/src/policy/policy.h)
// Reference: bitcoin-core/src/policy/policy.cpp:265-352 (IsWitnessStandard)
// ============================================================================

/**
 * Maximum witness script (redeemScript) size for P2WSH inputs (3600 bytes).
 * policy.h MAX_STANDARD_P2WSH_SCRIPT_SIZE = 3600.
 */
export const MAX_STANDARD_P2WSH_SCRIPT_SIZE = 3_600;

/**
 * Maximum number of witness stack items (excluding witnessScript) for P2WSH (100).
 * policy.h MAX_STANDARD_P2WSH_STACK_ITEMS = 100.
 */
export const MAX_STANDARD_P2WSH_STACK_ITEMS = 100;

/**
 * Maximum size of each individual witness stack item for P2WSH inputs (80 bytes).
 * policy.h MAX_STANDARD_P2WSH_STACK_ITEM_SIZE = 80.
 */
export const MAX_STANDARD_P2WSH_STACK_ITEM_SIZE = 80;

/**
 * Maximum size of each individual tapscript witness stack item (80 bytes).
 * policy.h MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE = 80.
 */
export const MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE = 80;

/**
 * Taproot annex tag byte (0x50). Inputs with an annex are non-standard.
 * BIP-341: if the last witness stack item starts with 0x50, it is an annex.
 * policy.cpp ANNEX_TAG = 0x50.
 */
const ANNEX_TAG = 0x50;

/**
 * Taproot leaf version mask (0xfe). Masks the parity bit from the control block's
 * first byte to isolate the leaf version.
 * policy.cpp TAPROOT_LEAF_MASK = 0xfe.
 */
const TAPROOT_LEAF_MASK = 0xfe;

/**
 * Maximum weighted sigop cost for a standard transaction (policy.h).
 * Equals MAX_BLOCK_SIGOPS_COST / 5 = 80_000 / 5 = 16_000.
 * Reference: bitcoin-core/src/policy/policy.h:44
 *   static constexpr unsigned int MAX_STANDARD_TX_SIGOPS_COST{MAX_BLOCK_SIGOPS_COST/5};
 * Enforced in Bitcoin Core validation.cpp:941 before mempool admission.
 */
export const MAX_STANDARD_TX_SIGOPS_COST = 16_000;

/**
 * Default bytes-per-sigop for sigop-adjusted vsize calculation (policy.h).
 * Reference: bitcoin-core/src/policy/policy.h:50
 *   static constexpr unsigned int DEFAULT_BYTES_PER_SIGOP{20};
 * Used by GetVirtualTransactionSize() to compute sigop-adjusted vsize:
 *   adjWeight = max(weight, sigOpCost * bytes_per_sigop)
 *   vsize = ceil(adjWeight / WITNESS_SCALE_FACTOR)
 */
export const DEFAULT_BYTES_PER_SIGOP = 20;

/**
 * Taproot leaf version for tapscript (0xc0, BIP-342).
 * When (controlBlock[0] & TAPROOT_LEAF_MASK) === TAPROOT_LEAF_TAPSCRIPT,
 * the per-item stack size limit applies.
 * policy.cpp TAPROOT_LEAF_TAPSCRIPT = 0xc0.
 */
const TAPROOT_LEAF_TAPSCRIPT = 0xc0;

/**
 * Maximum number of sigops allowed in a P2SH redeem script (policy gate).
 *
 * Reference: bitcoin-core/src/policy/policy.h:42 — MAX_P2SH_SIGOPS = 15.
 * Used by `validateInputsStandardness` to reject P2SH inputs whose
 * redeem script declares more than 15 sigops, mirroring Core's
 * "p2sh redeemscript sigops exceed limit" policy gate.
 */
const MAX_P2SH_SIGOPS = 15;

/**
 * Evaluate a push-only scriptSig into a stack of buffer items.
 *
 * Used by isWitnessStandard() to extract the redeemScript from a P2SH input's
 * scriptSig without running full script validation. Mirrors what Bitcoin Core
 * does with EvalScript(..., SCRIPT_VERIFY_NONE, ...) in IsWitnessStandard:
 * it only needs the resulting stack, and the scriptSig has already been
 * validated as push-only by the IsStandardTx gate.
 *
 * Returns null if the scriptSig contains any opcode that is not a pure push
 * (which should not happen after the push-only gate, but we guard anyway).
 */
function evalPushOnlyScriptSig(scriptSig: Buffer): Buffer[] | null {
  const stack: Buffer[] = [];
  let i = 0;
  while (i < scriptSig.length) {
    const op = scriptSig[i];
    if (op === 0x00) {
      // OP_0 → push empty buffer
      stack.push(Buffer.alloc(0));
      i++;
    } else if (op >= 0x01 && op <= 0x4b) {
      // OP_PUSHBYTES_N
      const len = op;
      if (i + 1 + len > scriptSig.length) return null;
      stack.push(Buffer.from(scriptSig.subarray(i + 1, i + 1 + len)));
      i += 1 + len;
    } else if (op === 0x4c) {
      // OP_PUSHDATA1
      if (i + 1 >= scriptSig.length) return null;
      const len = scriptSig[i + 1];
      if (i + 2 + len > scriptSig.length) return null;
      stack.push(Buffer.from(scriptSig.subarray(i + 2, i + 2 + len)));
      i += 2 + len;
    } else if (op === 0x4d) {
      // OP_PUSHDATA2
      if (i + 2 >= scriptSig.length) return null;
      const len = scriptSig.readUInt16LE(i + 1);
      if (i + 3 + len > scriptSig.length) return null;
      stack.push(Buffer.from(scriptSig.subarray(i + 3, i + 3 + len)));
      i += 3 + len;
    } else if (op === 0x4e) {
      // OP_PUSHDATA4
      if (i + 4 >= scriptSig.length) return null;
      const len = scriptSig.readUInt32LE(i + 1);
      if (i + 5 + len > scriptSig.length) return null;
      stack.push(Buffer.from(scriptSig.subarray(i + 5, i + 5 + len)));
      i += 5 + len;
    } else if (op === 0x4f) {
      // OP_1NEGATE → push -1
      stack.push(Buffer.from([0x81]));
      i++;
    } else if (op >= 0x51 && op <= 0x60) {
      // OP_1 .. OP_16
      stack.push(Buffer.from([op - 0x50]));
      i++;
    } else {
      // Non-push opcode — should not happen after the push-only gate
      return null;
    }
  }
  return stack;
}

/**
 * IsWitnessStandard policy check.
 *
 * Mirrors Bitcoin Core's IsWitnessStandard() (policy/policy.cpp:265-352).
 * Called after the input UTXOs are resolved so that we have the prevout
 * scriptPubKey for each input.
 *
 * 6 gates (matching Core's order):
 *  1. P2A prevScript + any witness → reject "bad-witness-nonstandard"
 *  2. P2SH-wrapped: eval scriptSig → fail/empty reject; top item = redeemScript
 *  3. Non-witness prevScript + non-empty witness → reject "bad-witness-nonstandard"
 *  4. P2WSH v0 32B: witnessScript ≤ 3600B; ≤ 100 stack items; each item ≤ 80B
 *  5. P2TR v1 32B (not P2SH-wrapped): annex 0x50 → reject; tapscript leaf 0xc0
 *     → each item ≤ 80B; empty stack → reject
 *  6. Coinbase (handled by caller — coinbase txs skip the IsWitnessStandard check)
 *
 * @param tx  The transaction being evaluated.
 * @param inputUtxos  Resolved UTXOs for each input (same order as tx.inputs).
 * @returns  { ok: true } or { ok: false, reason: string }
 */
function isWitnessStandard(
  tx: Transaction,
  inputUtxos: Array<{ utxo: { scriptPubKey: Buffer }; input: (typeof tx.inputs)[0] }>
): { ok: true } | { ok: false; reason: string } {
  for (let i = 0; i < tx.inputs.length; i++) {
    const witness = tx.inputs[i].witness;

    // Skip inputs with no witness — they cannot be bloated.
    // Core skips vin[i] when scriptWitness.IsNull() (policy.cpp:274-275).
    if (witness.length === 0) continue;

    let prevScript = inputUtxos[i].utxo.scriptPubKey;

    // Gate 1: P2A prevScript + any witness → reject.
    // Core policy.cpp:283-285: if (prevScript.IsPayToAnchor()) return false;
    if (isP2A(prevScript)) {
      return { ok: false, reason: "bad-witness-nonstandard: P2A input must not carry witness data" };
    }

    // Gate 2: P2SH-wrapped witness programs.
    // Core policy.cpp:287-298: EvalScript(scriptSig → stack, redeemScript = stack.back()).
    let p2sh = false;
    if (isP2SH(prevScript)) {
      const scriptSig = tx.inputs[i].scriptSig;
      const stack = evalPushOnlyScriptSig(scriptSig);
      if (stack === null || stack.length === 0) {
        return { ok: false, reason: "bad-witness-nonstandard: P2SH scriptSig eval failed or produced empty stack" };
      }
      prevScript = stack[stack.length - 1];
      p2sh = true;
    }

    // Gate 3: non-witness prevScript + non-empty witness → reject.
    // Core policy.cpp:301-306: if (!prevScript.IsWitnessProgram(...)) return false;
    // Note: at this point prevScript is the redeemScript for P2SH, so we check if
    // it is a witness program. If it is not (and we already know witness is non-empty),
    // reject as non-standard witness stuffing.
    if (!isWitnessProgram(prevScript)) {
      return { ok: false, reason: "bad-witness-nonstandard: witness present for non-witness-program input" };
    }

    // Parse witness version and program from the (possibly unwrapped) prevScript.
    // isWitnessProgram guarantees: byte[0] = version opcode, byte[1] = pushLen, then program bytes.
    const witnessVersion = prevScript[0] === 0x00 ? 0 : prevScript[0] - 0x50;
    // prevScript[1] is the push-length byte (already validated by isWitnessProgram)
    const programLen = prevScript[1];

    // Gate 4: P2WSH (v0, 32-byte program) standard limits.
    // Core policy.cpp:309-318.
    if (witnessVersion === 0 && programLen === 32) {
      // witness[-1] is the witnessScript; its size must be ≤ 3600.
      const witnessScript = witness[witness.length - 1];
      if (witnessScript.length > MAX_STANDARD_P2WSH_SCRIPT_SIZE) {
        return { ok: false, reason: `bad-witness-nonstandard: P2WSH witnessScript too large (${witnessScript.length} > ${MAX_STANDARD_P2WSH_SCRIPT_SIZE})` };
      }
      // Remaining stack items (excluding witnessScript) must be ≤ 100.
      const sizeWitnessStack = witness.length - 1;
      if (sizeWitnessStack > MAX_STANDARD_P2WSH_STACK_ITEMS) {
        return { ok: false, reason: `bad-witness-nonstandard: P2WSH witness stack too deep (${sizeWitnessStack} > ${MAX_STANDARD_P2WSH_STACK_ITEMS})` };
      }
      // Each of those stack items must be ≤ 80 bytes.
      for (let j = 0; j < sizeWitnessStack; j++) {
        if (witness[j].length > MAX_STANDARD_P2WSH_STACK_ITEM_SIZE) {
          return { ok: false, reason: `bad-witness-nonstandard: P2WSH witness stack item ${j} too large (${witness[j].length} > ${MAX_STANDARD_P2WSH_STACK_ITEM_SIZE})` };
        }
      }
    }

    // Gate 5: P2TR (v1, 32-byte program, not P2SH-wrapped) Taproot limits.
    // Core policy.cpp:324-348.
    if (witnessVersion === 1 && programLen === 32 && !p2sh) {
      // Work with a mutable view of the stack (we may pop the annex).
      // In Core this is std::span, here we track an end index.
      let stackEnd = witness.length; // exclusive end index into witness[]

      // Check for annex: if ≥2 stack items and the last one starts with ANNEX_TAG.
      // Core policy.cpp:327-330.
      if (stackEnd >= 2 && witness[stackEnd - 1].length > 0 && witness[stackEnd - 1][0] === ANNEX_TAG) {
        return { ok: false, reason: "bad-witness-nonstandard: Taproot annex present" };
      }

      if (stackEnd >= 2) {
        // Script-path spend: 2+ items after optional annex removal.
        // Core policy.cpp:331-341: control_block = SpanPopBack(stack); SpanPopBack(script).
        const controlBlock = witness[stackEnd - 1];
        // stackEnd - 1 is the control block; stackEnd - 2 is the script; remaining are args.
        const numArgs = stackEnd - 2; // items before script and control block

        if (controlBlock.length === 0) {
          return { ok: false, reason: "bad-witness-nonstandard: Taproot control block is empty" };
        }
        if ((controlBlock[0] & TAPROOT_LEAF_MASK) === TAPROOT_LEAF_TAPSCRIPT) {
          // Leaf version 0xc0 (Tapscript, BIP-342): enforce per-item size limit.
          for (let j = 0; j < numArgs; j++) {
            if (witness[j].length > MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE) {
              return { ok: false, reason: `bad-witness-nonstandard: tapscript witness item ${j} too large (${witness[j].length} > ${MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE})` };
            }
          }
        }
        // Non-tapscript leaf versions: no additional policy limits applied.
      } else if (stackEnd === 1) {
        // Key-path spend: single stack item (signature). No policy limits.
      } else {
        // 0 stack elements: already invalid by consensus (Core policy.cpp:345-348).
        return { ok: false, reason: "bad-witness-nonstandard: Taproot witness stack is empty" };
      }
    }
  }

  return { ok: true };
}

/**
 * ValidateInputsStandardness policy check.
 *
 * Mirrors Bitcoin Core's `ValidateInputsStandardness()` (policy/policy.cpp:214-263).
 * Called during ATMP PreChecks after CheckTxInputs has resolved all prevouts.
 *
 * For each input:
 *  - If the prevScript classifies as `nonstandard` → reject "bad-txns-nonstandard-inputs".
 *  - If the prevScript classifies as `witness_unknown` (witness v2-v16) → reject
 *    "bad-txns-nonstandard-inputs (witness program undefined)". The script
 *    interpreter would also catch this via DISCOURAGE flags later, but Core
 *    rejects earlier as a defense-in-depth gate.
 *  - If the prevScript is P2SH, eval the (already-validated push-only) scriptSig
 *    to obtain the redeemScript (the top stack item), then count its sigops
 *    in accurate mode. Reject if the redeemScript count exceeds
 *    MAX_P2SH_SIGOPS (=15).
 *
 * Reference: bitcoin-core/src/policy/policy.cpp:226-260.
 *
 * @param tx          The transaction being validated.
 * @param inputUtxos  Resolved UTXOs for each input (same order as tx.inputs).
 */
function validateInputsStandardness(
  tx: Transaction,
  inputUtxos: Array<{ utxo: { scriptPubKey: Buffer }; input: (typeof tx.inputs)[0] }>
): { ok: true } | { ok: false; reason: string } {
  for (let i = 0; i < inputUtxos.length; i++) {
    const { utxo, input } = inputUtxos[i];
    const spk = utxo.scriptPubKey;
    const scriptType = getScriptType(spk);

    if (scriptType === "nonstandard") {
      return { ok: false, reason: `bad-txns-nonstandard-inputs: input ${i} script unknown` };
    }
    if (scriptType === "witness_unknown") {
      return {
        ok: false,
        reason: `bad-txns-nonstandard-inputs: input ${i} witness program is undefined`,
      };
    }
    if (scriptType === "p2sh") {
      // The scriptSig has already been validated as push-only by IsStandardTx.
      // Eval it to a stack; the top item is the redeemScript.
      const stack = evalPushOnlyScriptSig(input.scriptSig);
      if (stack === null) {
        return {
          ok: false,
          reason: `bad-txns-nonstandard-inputs: p2sh scriptsig malformed (input ${i})`,
        };
      }
      if (stack.length === 0) {
        return {
          ok: false,
          reason: `bad-txns-nonstandard-inputs: input ${i} P2SH redeemscript missing`,
        };
      }
      const redeemScript = stack[stack.length - 1];
      // Core uses accurate sigop counting on the redeemScript
      // (policy.cpp:254: subscript.GetSigOpCount(true)).
      const sigopCount = countScriptSigOps(redeemScript, true);
      if (sigopCount > MAX_P2SH_SIGOPS) {
        return {
          ok: false,
          reason: `bad-txns-nonstandard-inputs: p2sh redeemscript sigops exceed limit (input ${i}: ${sigopCount} > ${MAX_P2SH_SIGOPS})`,
        };
      }
    }
  }
  return { ok: true };
}

// MAX_ANCESTORS / MAX_DESCENDANTS / MAX_ANCESTOR_SIZE / MAX_DESCENDANT_SIZE were
// REMOVED here (Wave A, cluster limits). Core v31 no longer enforces general
// ancestor/descendant count or size limits at all — MemPoolLimits still carries
// ancestor_count/descendant_count fields (kernel/mempool_limits.h:24-26) but
// nothing gates admission on them, and the `too-long-mempool-chain` token is gone
// from the tree. The cluster count/weight gate is the sole replacement; see
// MAX_CLUSTER_COUNT / MAX_CLUSTER_SIZE_WEIGHT above and checkClusterSizeLimit.
//
// DEFAULT_ANCESTOR_LIMIT (25) survives in Core only as -limitancestorcount's
// default and as MAX_PACKAGE_COUNT below, which is a DIFFERENT limit (how many
// txs may be submitted in one submitpackage call) and stays at 25.

/**
 * TRUC (v3) policy constants per BIP 431.
 * v3 transactions have stricter relay rules to enable more reliable fee bumping.
 */
export const TRUC_VERSION = 3;
/** Maximum number of transactions including a TRUC tx and all its mempool ancestors. */
export const TRUC_ANCESTOR_LIMIT = 2;
/** Maximum number of transactions including an unconfirmed tx and its descendants. */
export const TRUC_DESCENDANT_LIMIT = 2;
/** Maximum sigop-adjusted virtual size of all v3 transactions. */
export const TRUC_MAX_VSIZE = 10_000;
/** Maximum sigop-adjusted virtual size of a tx which spends from an unconfirmed TRUC transaction. */
export const TRUC_CHILD_MAX_VSIZE = 1000;

/**
 * Package relay limits.
 * MAX_PACKAGE_COUNT: Maximum number of transactions in a package
 * MAX_PACKAGE_WEIGHT: Maximum total weight of a package (404,000 WU = 101 kvB)
 */
export const MAX_PACKAGE_COUNT = 25;
export const MAX_PACKAGE_WEIGHT = 404_000;

/**
 * Standard transaction weight ceiling (BIP-141 / policy).
 *
 * `MAX_STANDARD_TX_WEIGHT` is the relay-policy gate Bitcoin Core enforces
 * inside `IsStandardTx` (`bitcoin-core/src/policy/policy.cpp`). It is *not*
 * a consensus rule — the consensus limit is the per-block weight ceiling
 * (`maxBlockWeight = 4_000_000`). Standard txs are 10× tighter so a single
 * relay tx cannot crowd out the rest of the block.
 *
 * Stored as a bigint because the rest of hotbuns's serialization layer
 * uses bigints for 64-bit values.  Compared against `getTxWeight()` which
 * returns a regular `number` — a `BigInt(weight)` cast happens at the
 * comparison site to avoid bigint↔number mixing here.
 */
export const MAX_STANDARD_TX_WEIGHT = 400_000n;

/**
 * Default mempool size (300 MB).
 * kernel/mempool_options.h: DEFAULT_MAX_MEMPOOL_SIZE_MB = 300 → 300 * 1_000_000 bytes.
 */
const DEFAULT_MAX_SIZE = 300_000_000;

/**
 * Estimate the real JS-heap retention of a mempool entry, in bytes.
 *
 * Mirrors Bitcoin Core's per-entry `nUsageSize = RecursiveDynamicUsage(tx)`
 * (kernel/mempool_entry.h:94, core_memusage.h) which measures actual
 * allocation, NOT serialized size. Core's TrimToSize compares
 * `DynamicMemoryUsage()` against -maxmempool (txmempool.cpp:778,868);
 * before 2026-07 hotbuns compared raw vsize instead, so the "300 MB"
 * knob admitted a tx graph that retained 10-20x that in JS heap
 * (parsed object graphs, Buffers, hex-string map keys) — the S3 finding
 * in receipts/BUG-hotbuns-memleak-2026-07-20.md.
 *
 * Cost model (64-bit V8/JSC, deliberately on the conservative/high side —
 * overestimating shrinks the pool, underestimating re-opens the OOM):
 *   - plain JS object: ~64 B header+slack
 *   - Buffer: ~96 B (view + backing ArrayBuffer headers) + payload
 *   - Map/Set entry: ~64 B; 64-char hex key string: ~88 B
 *
 * Deterministic in (tx, vsize) so add/remove sites can recompute it
 * symmetrically without storing a new field on MempoolEntry (avoids
 * rotting test fixtures that hard-code every entry field).
 */
export function estimateEntryUsage(tx: Transaction, vsize: number): number {
  const OBJ = 64;
  const BUF = 96;
  const MAP_ENTRY = 64;
  const HEX_KEY = 88;

  // MempooEntry object (~20 fields) + entries-Map slot + txid-hex key +
  // txid Buffer + three (usually small) Sets + cluster/linearization refs.
  let usage = OBJ * 4 + MAP_ENTRY + HEX_KEY + (BUF + 32) + 256;

  for (const input of tx.inputs) {
    usage += OBJ * 2; // input object + prevOut object
    usage += BUF + 32; // prevOut.txid Buffer
    usage += BUF + input.scriptSig.length;
    usage += 32; // witness array header
    for (const item of input.witness) {
      usage += BUF + item.length;
    }
    // outpointIndex entry: "txidhex:vout" key + map slot
    usage += MAP_ENTRY + HEX_KEY + 16;
  }

  for (const output of tx.outputs) {
    usage += OBJ; // output object
    usage += BUF + output.scriptPubKey.length;
    usage += 24; // bigint amount
  }

  // Usage can never be less than the serialized footprint itself.
  return Math.max(usage, vsize);
}

/**
 * Core's `memusage::MallocUsage` on a 64-bit build (memusage.h): the bytes
 * malloc really hands out for an `alloc`-byte request.
 */
export function mallocUsage(alloc: number): number {
  if (alloc <= 0) return 0;
  return Math.floor((alloc + 31) / 16) * 16;
}

/**
 * `memusage::DynamicUsage(CScript)`: a CScript is a `prevector<36, uint8_t>`
 * (script/script.h CScriptBase), so a script of up to 36 bytes lives inline
 * and allocates nothing; a longer one allocates exactly its length.
 */
function scriptDynamicUsage(len: number): number {
  return len > 36 ? mallocUsage(len) : 0;
}

/** sizeof(CTxIn) / sizeof(CTxOut) on x86_64 (CScript is 40 bytes). */
const CORE_SIZEOF_TXIN = 112;
const CORE_SIZEOF_TXOUT = 48;

/**
 * Per-entry constant of Core's CTxMemPool::DynamicMemoryUsage() for a
 * transaction alone in its cluster: MallocUsage(sizeof(CTxMemPoolEntry) +
 * 9 pointers) for the mapTx node, plus the TxGraph Entry, plus the
 * SingletonClusterImpl (MallocUsage(48) + the unique_ptr slot = 72), plus one
 * m_main_chunkindex node (64). Measured against Core 31.1 regtest: every
 * single-transaction pool equals 632 + RecursiveDynamicUsage(tx) +
 * 64 * inputs + the txns_randomized vector.
 */
export const CORE_SINGLETON_ENTRY_USAGE = 632;
/** SingletonClusterImpl: MallocUsage(sizeof = 48) + sizeof(unique_ptr). */
const CORE_SINGLETON_CLUSTER_USAGE = 72;
/** GenericClusterImpl: MallocUsage(sizeof = 104) + sizeof(unique_ptr). */
const CORE_GENERIC_CLUSTER_USAGE = 136;
/** One std::set node of TxGraph's m_main_chunkindex (per chunk). */
const CORE_CHUNKINDEX_NODE_USAGE = 64;
/** One indirectmap node of mapNextTx (per spent outpoint). */
const CORE_MAPNEXTTX_NODE_USAGE = 64;
/** sizeof(std::pair<Wtxid, TxHandle>), the txns_randomized element. */
const CORE_TXNS_RANDOMIZED_ELEM = 40;

/**
 * Core's per-transaction share of `CTxMemPool::DynamicMemoryUsage()`
 * (txmempool.cpp:778) when the transaction is a singleton cluster:
 * `RecursiveDynamicUsage(tx)` (core_memusage.h — the vin / vout vectors,
 * scripts longer than 36 bytes, witness stacks and items), its mapNextTx
 * nodes, and CORE_SINGLETON_ENTRY_USAGE. Multi-transaction clusters are
 * corrected for in rebuildClusterCache() (clusterUsageCorrection).
 */
export function coreEntryUsage(tx: Transaction): number {
  let usage =
    CORE_SINGLETON_ENTRY_USAGE +
    mallocUsage(CORE_SIZEOF_TXIN * tx.inputs.length) +
    mallocUsage(CORE_SIZEOF_TXOUT * tx.outputs.length);
  for (const input of tx.inputs) {
    usage += scriptDynamicUsage(input.scriptSig.length);
    // CScriptWitness::stack is a std::vector<std::vector<unsigned char>>.
    usage += mallocUsage(24 * input.witness.length);
    for (const item of input.witness) usage += mallocUsage(item.length);
    usage += CORE_MAPNEXTTX_NODE_USAGE;
  }
  for (const output of tx.outputs) {
    usage += scriptDynamicUsage(output.scriptPubKey.length);
  }
  return usage;
}

/**
 * TxGraph memory of one cluster of `txCount` transactions with `chunkCount`
 * chunks (txgraph.cpp GetMainMemoryUsage / *ClusterImpl::TotalMemoryUsage),
 * less what CORE_SINGLETON_ENTRY_USAGE already counts per transaction. Zero
 * for a singleton. A GenericClusterImpl holds m_mapping and m_linearization
 * (uint32 each) and a DepGraph entry of 32 bytes per transaction, compacted
 * to size after a merge.
 */
export function coreClusterUsageCorrection(txCount: number, chunkCount: number): number {
  const perTxInBasis = CORE_SINGLETON_CLUSTER_USAGE + CORE_CHUNKINDEX_NODE_USAGE;
  if (txCount <= 1) return 0;
  const cluster =
    CORE_GENERIC_CLUSTER_USAGE +
    2 * mallocUsage(4 * txCount) +
    mallocUsage(32 * txCount);
  return cluster + CORE_CHUNKINDEX_NODE_USAGE * chunkCount - perTxInBasis * txCount;
}

/**
 * The old JS-heap estimate (estimateEntryUsage) is kept only as an OOM
 * backstop: the pool is also trimmed if it exceeds this multiple of
 * -maxmempool. It must never bind before Core's limit does, so the factor is
 * above the largest ratio estimateEntryUsage / coreEntryUsage can reach. Per
 * element the estimate charges at most: an output 184 + script bytes against
 * Core's 48 for a script of up to 36 bytes (4.58x; a longer script adds about
 * the same bytes to both); an input without witness 552 + scriptSig against
 * Core's 176 (3.3x); a witness item 96 + bytes against Core's 24-byte stack
 * slot plus MallocUsage(bytes) (4x when empty); the entry itself 792 against
 * 632. So the ratio stays below 4.6 (a 1-in/100-out P2WSH fan-out is 3.9x:
 * 23,595 against Core's 6,024).
 */
const HEAP_BACKSTOP_FACTOR = 5;

/**
 * Upper bound on how much one addition that joins an existing cluster can
 * raise coreClusterUsageCorrection (two singletons -> one pair is +136; a
 * larger cluster grows by its vector rounding and at most one chunk).
 */
const CLUSTER_JOIN_SLACK = 256;

/**
 * Default mempool expiry in seconds (336 hours = 14 days).
 * kernel/mempool_options.h: DEFAULT_MEMPOOL_EXPIRY_HOURS = 336.
 * Reference: bitcoin-core/src/txmempool.cpp:811-827 (Expire)
 */
export const MEMPOOL_EXPIRY_SECONDS = 336 * 60 * 60; // 1_209_600 seconds

/**
 * Rolling fee halflife in seconds (12 hours).
 * Reference: bitcoin-core/src/txmempool.h:212
 *   static const int ROLLING_FEE_HALFLIFE = 60 * 60 * 12;
 * Used in GetMinFee() decay: rate /= pow(2, Δt / halflife).
 * Halflife is halved when pool is < half-full, quartered when < quarter-full.
 */
const ROLLING_FEE_HALFLIFE = 60 * 60 * 12; // 43_200 seconds

/**
 * Default minimum relay fee rate (sat/vB).
 *
 * This is the static min-relay floor (Core's `-minrelaytxfee`): a transaction
 * paying below it is rejected with "min relay fee not met". It is the initial
 * admission floor; the dynamic floor rises above it during TrimToSize eviction.
 *
 * Value: 0.1 sat/vB = 100 sat/kvB = 0.00000100 BTC/kvB. This is Core's actual
 * default — `DEFAULT_MIN_RELAY_TX_FEE{100}` in policy.h is 100 sat/kvB, and a
 * default-config Core node reports `minrelaytxfee: 0.00000100` /
 * `mempoolminfee: 0.00000100` from getmempoolinfo (confirmed against the box's
 * live v31.99 node). A zero-/below-floor-fee tx is still rejected with
 * "min relay fee not met"; a paying tx at >= 0.1 sat/vB is accepted.
 *
 * Reference: bitcoin-core/src/policy/policy.h:70 DEFAULT_MIN_RELAY_TX_FEE{100}
 * (sat/kvB) and the CFeeRate(minrelaytxfee) floor applied in validation.cpp's
 * fee gate.
 *
 * Previously 1 sat/vB — 10x Core's real default. That value still rejected
 * zero-fee txs (good) but over-rejected at the floor relative to default Core,
 * and it tripped a wallet cross-regression: the wallet's effective send rate
 * (~0.993 sat/vB on a 1-in/2-out P2WPKH, where the crude vsize estimate
 * undershoots the real serialized vsize) fell just below the 1 sat/vB floor and
 * sendtoaddress self-rejected with "min relay fee not met". Aligning to Core's
 * 0.1 sat/vB restores wallet-send-feerate >= min-relay-floor == Core's value.
 * (The wallet send path now also pads its effective rate to >= the floor; see
 * Wallet.createTransaction.)
 */
export const DEFAULT_MIN_FEE_RATE = 0.1;

/**
 * Default incremental relay fee rate (sat/vB).
 * Core policy.h:48: DEFAULT_INCREMENTAL_RELAY_FEE = 100 sat/kvB = 0.1 sat/vB.
 * Bug fixed: was 1 sat/vB (10× too high), causing RBF Rule #4 to demand too much.
 * Reference: bitcoin-core/src/policy/policy.h:48
 */
const DEFAULT_INCREMENTAL_RELAY_FEE = 0.1; // 100 sat/kvB

// MAX_REPLACEMENT_CANDIDATES (100) is imported from ./rbf.js.

/**
 * A replacement refusal in Core's TxValidationState shape: `rejectReason` is
 * the reject-reason testmempoolaccept reports, `rejectDetails` the debug
 * message, and `error` is TxValidationState::ToString() ("reason, details"),
 * the text sendrawtransaction returns with -26.
 */
function rbfReject(
  rejectReason: string,
  rejectDetails: string,
): { accepted: false; error: string; rejectReason: string; rejectDetails: string } {
  return {
    accepted: false,
    error: `${rejectReason}, ${rejectDetails}`,
    rejectReason,
    rejectDetails,
  };
}

/** Txid in display (RPC) byte order, as Core's uint256::ToString prints it. */
function displayTxidHex(txid: Buffer): string {
  return Buffer.from(txid).reverse().toString("hex");
}

/**
 * Package validation result types.
 */
export enum PackageValidationResult {
  /** Package validation state was not set (success). */
  PCKG_RESULT_UNSET = 0,
  /** Package policy validation failed. */
  PCKG_POLICY = 1,
  /** One or more transactions in the package failed validation. */
  PCKG_TX = 2,
  /** Internal mempool error. */
  PCKG_MEMPOOL_ERROR = 3,
}

/**
 * Result of validating/accepting a single transaction within a package.
 */
export interface PackageTxResult {
  /** Transaction ID (hex). */
  txid: string;
  /** Witness transaction ID (hex). */
  wtxid: string;
  /** Whether the transaction was accepted. */
  accepted: boolean;
  /** Error message if not accepted. */
  error?: string;
  /** Virtual size if accepted. */
  vsize?: number;
  /** Fee in satoshis if accepted. */
  fee?: bigint;
  /** Effective fee rate (package fee rate) if accepted. */
  effectiveFeeRate?: number;
  /** WTXIDs of transactions included in the effective fee rate calculation. */
  effectiveIncludes?: string[];
  /** Fee and vsize the effective feerate is computed from (Core CFeeRate(fee, vsize)). */
  effectiveFee?: bigint;
  effectiveVsize?: number;
  /** Already in the mempool (Core MEMPOOL_ENTRY): no effective feerate is reported. */
  alreadyInMempool?: boolean;
  /** Same txid already in the mempool with this other wtxid (Core DIFFERENT_WITNESS). */
  otherWtxid?: string;
}

/**
 * Result of package validation/acceptance.
 */
export interface PackageResult {
  /** Overall package validation result. */
  result: PackageValidationResult;
  /** Human-readable message. */
  message: string;
  /** Per-transaction results keyed by wtxid. */
  txResults: Map<string, PackageTxResult>;
  /** Transactions that were replaced (RBF). */
  replacedTxids: string[];
}

/**
 * An entry in the mempool representing an unconfirmed transaction.
 */
export interface MempoolEntry {
  /** The transaction. */
  tx: Transaction;
  /** The transaction ID (hash of non-witness serialization). */
  txid: Buffer;
  /** Cached witness transaction ID (computed once on admission for O(1) BIP-152 reconstruction). */
  wtxid?: Buffer;
  /** Transaction fee in satoshis. */
  fee: bigint;
  /** Fee rate in satoshis per virtual byte. */
  feeRate: number;
  /** Virtual size (vsize = ceil(weight/4)). */
  vsize: number;
  /** Transaction weight (BIP-141). */
  weight: number;
  /** Unix timestamp when added to mempool. */
  addedTime: number;
  /** Chain height when the transaction was added. */
  height: number;
  /** Set of txids (hex) that spend outputs of this transaction (children). */
  spentBy: Set<string>;
  /** Set of txids (hex) that this transaction depends on (parents in mempool). */
  dependsOn: Set<string>;
  /** Cached ancestor count (including self). */
  ancestorCount: number;
  /** Cached total ancestor size in vbytes (including self). */
  ancestorSize: number;
  /** Cached descendant count (including self). */
  descendantCount: number;
  /** Cached total descendant size in vbytes (including self). */
  descendantSize: number;
  /** Cluster ID this transaction belongs to. */
  clusterId: string;
  /** Mining score (effective fee rate as sat/vB from chunk). */
  miningScore: number;
  /** Set of ephemeral dust parent txids (hex) that this tx spends from. */
  ephemeralDustParents: Set<string>;
  /** True if this transaction has ephemeral dust outputs. */
  hasEphemeralDust: boolean;
  /**
   * Weighted sigop cost for this transaction.
   * legacy sigops × WITNESS_SCALE_FACTOR + P2SH sigops × WITNESS_SCALE_FACTOR
   * + witness sigops × 1.
   * Reference: Bitcoin Core GetTransactionSigOpCost()
   */
  sigOpCost: number;
  /**
   * Spends a confirmed coinbase output (Core CTxMemPoolEntry::GetSpendsCoinbase).
   * removeForReorg re-checks maturity only for these; undefined (an entry
   * built by a path that did not read the coins) is always re-checked.
   */
  spendsCoinbase?: boolean;
}

/**
 * Ancestor/descendant accounting of a mempool entry as Core's entryToJSON
 * reports it (see Mempool.getEntryRelatives).
 */
export interface MempoolEntryRelatives {
  /** Ancestors including self. */
  ancestorCount: number;
  /** Total vsize of ancestors including self. */
  ancestorSize: number;
  /** Total modified fee of ancestors including self, in satoshis. */
  ancestorFees: bigint;
  /** Descendants including self. */
  descendantCount: number;
  /** Total vsize of descendants including self. */
  descendantSize: number;
  /** Total modified fee of descendants including self, in satoshis. */
  descendantFees: bigint;
  /** In-mempool parent txids, display hex, sorted. */
  depends: string[];
  /** Child txids, display hex, in internal-byte order. */
  spentby: string[];
}

/**
 * UTXO entry from mempool (not yet confirmed).
 */
interface MempoolUTXO {
  amount: bigint;
  scriptPubKey: Buffer;
  txid: Buffer;
  vout: number;
}

// ============================================================================
// Ephemeral Anchor Policy Functions
// ============================================================================

/** Maximum script size (script/script.h MAX_SCRIPT_SIZE). */
const MAX_SCRIPT_SIZE = 10000;

/**
 * Get the dust threshold (in satoshis) for an output with the given
 * scriptPubKey at the given dust relay fee rate (sat/kvB).
 *
 * Faithful to Core `GetDustThreshold` (policy/policy.cpp:27-63):
 *
 *   nSize = GetSerializeSize(txout) + spending_cost
 *         = (8 + CompactSize(scriptlen) + scriptlen) + spending_cost
 * where the spending cost estimates the CTxIn needed to spend it:
 *   * witness program: 32 + 4 + 1 + (107 / 4) + 4 = 67  (WITNESS_SCALE_FACTOR=4)
 *   * non-witness:     32 + 4 + 1 + 107 + 4                          = 148
 * The witness branch is Core's `IsWitnessProgram` test — uniform across all
 * witness versions/sizes (P2WPKH, P2WSH, P2TR, unknown-witness all take the
 * segwit-discounted 67), NOT a per-script-type table.
 *
 * threshold = dustRelayFee.GetFee(nSize) = CeilDiv(nSize * fee, 1000)
 * (Core `CFeeRate::GetFee` → `FeePerVSize::EvaluateFeeUp` → `CeilDiv`,
 * util/feefrac.h:212). Unspendable scripts (OP_RETURN, oversize) return 0.
 *
 * Default dust relay fee 3000 sat/kvB yields the canonical Core thresholds:
 * P2PKH 546, P2SH 540, P2WPKH 294, P2WSH 330, P2TR 330.
 *
 * NON-consensus: mempool RELAY policy (IsStandardTx / ephemeral-anchor),
 * never block/tx validation.
 */
export function getDustThreshold(
  scriptPubKey: Buffer,
  dustRelayFee: number = DUST_RELAY_FEE,
): bigint {
  // Core: txout.scriptPubKey.IsUnspendable() ⇒ 0.
  // IsUnspendable() = (size > 0 && first == OP_RETURN) || size > MAX_SCRIPT_SIZE.
  if (
    (scriptPubKey.length > 0 && scriptPubKey[0] === 0x6a) ||
    scriptPubKey.length > MAX_SCRIPT_SIZE
  ) {
    return 0n;
  }

  // GetSerializeSize(txout) = 8 (value) + CompactSize(scriptlen) + scriptlen.
  const scriptLen = scriptPubKey.length;
  let prefix: bigint;
  if (scriptLen < 0xfd) prefix = 1n;
  else if (scriptLen <= 0xffff) prefix = 3n;
  else prefix = 5n;
  let nSize = 8n + prefix + BigInt(scriptLen);

  // Core: CScript::IsWitnessProgram — size in [4,42], first byte OP_0 or
  // OP_1..OP_16, and program-length-byte + 2 == size.
  const isWitness =
    scriptLen >= 4 &&
    scriptLen <= 42 &&
    (scriptPubKey[0] === 0x00 ||
      (scriptPubKey[0] >= 0x51 && scriptPubKey[0] <= 0x60)) &&
    scriptPubKey[1] + 2 === scriptLen;

  if (isWitness) {
    // 107 / WITNESS_SCALE_FACTOR (=4) = 26 (BigInt floor), segwit-discounted.
    nSize += 32n + 4n + 1n + 107n / 4n + 4n; // 67
  } else {
    nSize += 32n + 4n + 1n + 107n + 4n; // 148
  }

  // CFeeRate::GetFee(nSize) = CeilDiv(nSize * dustRelayFee, 1000).
  const fee = BigInt(dustRelayFee);
  return (nSize * fee + 999n) / 1000n;
}

/**
 * Check if an output is dust (value below dust threshold).
 */
export function isDust(value: bigint, scriptPubKey: Buffer): boolean {
  return value < getDustThreshold(scriptPubKey);
}

/**
 * Check if an output is ephemeral dust (0-value dust output).
 * Ephemeral dust is a 0-value output that would normally be considered dust.
 */
export function isEphemeralDust(value: bigint, scriptPubKey: Buffer): boolean {
  return value === 0n && isDust(value, scriptPubKey);
}

/**
 * Get all dust output indices for a transaction.
 */
export function getDustOutputs(tx: Transaction): number[] {
  const dustOutputs: number[] = [];
  for (let i = 0; i < tx.outputs.length; i++) {
    const output = tx.outputs[i];
    if (isDust(output.value, output.scriptPubKey)) {
      dustOutputs.push(i);
    }
  }
  return dustOutputs;
}

/**
 * Get all ephemeral dust output indices for a transaction.
 * Ephemeral dust must be 0-value.
 */
export function getEphemeralDustOutputs(tx: Transaction): number[] {
  const ephemeralOutputs: number[] = [];
  for (let i = 0; i < tx.outputs.length; i++) {
    const output = tx.outputs[i];
    if (output.value === 0n && isDust(output.value, output.scriptPubKey)) {
      ephemeralOutputs.push(i);
    }
  }
  return ephemeralOutputs;
}

/**
 * Check if a transaction has ephemeral dust outputs.
 */
export function hasEphemeralDust(tx: Transaction): boolean {
  return getEphemeralDustOutputs(tx).length > 0;
}

/**
 * Pre-check ephemeral transaction: a tx with dust must have 0 fee.
 * This ensures we never give incentive to mine a dust-creating tx alone.
 */
export function preCheckEphemeralTx(tx: Transaction, fee: bigint): { valid: boolean; error?: string } {
  const dustOutputs = getDustOutputs(tx);

  // If there's no dust, the transaction passes
  if (dustOutputs.length === 0) {
    return { valid: true };
  }

  // A transaction with dust outputs must have 0 fee (ephemeral-dust rule).
  // Core reject token is the bare "dust" (ephemeral_policy.cpp:26-27, surfaced
  // via rpc/mempool.cpp); the "must be 0-fee" detail is Core's debug string only.
  if (fee !== 0n) {
    return {
      valid: false,
      error: "dust"
    };
  }

  // Only MAX_DUST_OUTPUTS_PER_TX (=1) dust output permitted (Core IsStandardTx
  // policy.cpp:158-162, GetDust(tx).size() > MAX_DUST_OUTPUTS_PER_TX). Bare token.
  if (dustOutputs.length > MAX_DUST_OUTPUTS_PER_TX) {
    return {
      valid: false,
      error: "dust"
    };
  }

  return { valid: true };
}

/**
 * Result of ephemeral spend check.
 */
export interface EphemeralSpendResult {
  valid: boolean;
  /** If invalid, the txid of the transaction that failed the check. */
  failedTxid?: string;
  /** If invalid, the wtxid of the transaction that failed the check. */
  failedWtxid?: string;
  /** Error message if invalid. */
  error?: string;
}

/**
 * Check that all ephemeral dust outputs from parents are spent by children.
 *
 * For each transaction in the package:
 * 1. Find all in-package and in-mempool parents
 * 2. Collect all dust outputs from those parents
 * 3. Verify the child spends ALL parent dust outputs
 */
export function checkEphemeralSpends(
  packageTxs: Transaction[],
  mempoolEntries: Map<string, MempoolEntry>
): EphemeralSpendResult {
  // Build txid -> Transaction map for package lookups
  const packageTxMap = new Map<string, Transaction>();
  for (const tx of packageTxs) {
    packageTxMap.set(getTxId(tx).toString("hex"), tx);
  }

  // For each transaction, check that it spends all parent dust
  for (const tx of packageTxs) {
    const processedParents = new Set<string>();
    const unspentParentDust = new Set<string>(); // "txid:vout" format

    // Collect dust from all parents (both in-package and in-mempool)
    for (const input of tx.inputs) {
      const parentTxid = input.prevOut.txid.toString("hex");

      // Skip already processed parents
      if (processedParents.has(parentTxid)) {
        continue;
      }

      // Look for parent in package or mempool
      let parentTx: Transaction | undefined;

      // Check package first
      if (packageTxMap.has(parentTxid)) {
        parentTx = packageTxMap.get(parentTxid);
      } else {
        // Check mempool
        const mempoolEntry = mempoolEntries.get(parentTxid);
        if (mempoolEntry) {
          parentTx = mempoolEntry.tx;
        }
      }

      // If we found the parent, collect its dust outputs
      if (parentTx) {
        for (let i = 0; i < parentTx.outputs.length; i++) {
          const output = parentTx.outputs[i];
          if (isDust(output.value, output.scriptPubKey)) {
            unspentParentDust.add(`${parentTxid}:${i}`);
          }
        }
      }

      processedParents.add(parentTxid);
    }

    // If no parent dust, this tx passes
    if (unspentParentDust.size === 0) {
      continue;
    }

    // Mark dust outputs as spent by this transaction's inputs
    for (const input of tx.inputs) {
      const outpointKey = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
      unspentParentDust.delete(outpointKey);
    }

    // If there's still unspent parent dust, the check fails
    if (unspentParentDust.size > 0) {
      const txid = getTxId(tx).toString("hex");
      const wtxid = getWTxId(tx).toString("hex");
      return {
        valid: false,
        failedTxid: txid,
        failedWtxid: wtxid,
        error: `tx ${txid.slice(0, 16)}... did not spend parent's ephemeral dust`,
      };
    }
  }

  return { valid: true };
}

// ============================================================================
// Cluster Mempool Data Structures
// ============================================================================

/**
 * Union-Find (Disjoint Set Union) data structure for efficient cluster identification.
 * Uses weighted union with path compression for near-constant time operations.
 */
export class UnionFind {
  /** Parent pointers. Maps txid hex -> parent txid hex. */
  private parent: Map<string, string>;
  /** Rank (tree depth) for each root. */
  private rank: Map<string, number>;
  /** Size of each set (number of elements). */
  private size: Map<string, number>;
  /**
   * Member list of each NON-singleton root (a singleton root's only member is
   * itself, so it has no entry). Maintained by {@link union} — the smaller
   * list is appended to the larger — so enumerating one cluster costs
   * O(cluster) instead of the O(mempool) scan-and-find it replaces in
   * checkClusterSizeLimit / improvesFeerateDiagram. Like `parent`, it only
   * ever grows until {@link clear}: callers filter by mempool membership,
   * exactly as the scan they replace filtered by `find(txid) === root`.
   */
  private memberLists: Map<string, string[]>;

  constructor() {
    this.parent = new Map();
    this.rank = new Map();
    this.size = new Map();
    this.memberLists = new Map();
  }

  /**
   * Add a new element to the union-find structure.
   */
  makeSet(id: string): void {
    if (this.parent.has(id)) return;
    this.parent.set(id, id);
    this.rank.set(id, 0);
    this.size.set(id, 1);
  }

  /**
   * Find the root of the set containing the given element.
   * Uses path compression for efficiency.
   *
   * Singletons are implicit: elements not present in `parent` return
   * themselves directly without allocating Map entries.
   */
  find(id: string): string {
    if (!this.parent.has(id)) {
      return id;
    }
    let root = id;
    // Find root
    while (this.parent.get(root) !== root) {
      root = this.parent.get(root)!;
    }
    // Path compression
    let current = id;
    while (current !== root) {
      const next = this.parent.get(current)!;
      this.parent.set(current, root);
      current = next;
    }
    return root;
  }

  /**
   * Union two sets. Returns the root of the merged set.
   * Uses union by rank. Materializes implicit singletons on first union.
   */
  union(a: string, b: string): string {
    if (a === b) return this.find(a);
    if (!this.parent.has(a)) this.makeSet(a);
    if (!this.parent.has(b)) this.makeSet(b);
    const rootA = this.find(a);
    const rootB = this.find(b);

    if (rootA === rootB) return rootA;

    const rankA = this.rank.get(rootA)!;
    const rankB = this.rank.get(rootB)!;
    const sizeA = this.size.get(rootA)!;
    const sizeB = this.size.get(rootB)!;

    // Union by rank
    if (rankA < rankB) {
      this.parent.set(rootA, rootB);
      this.size.set(rootB, sizeA + sizeB);
      this.mergeMembers(rootB, rootA);
      return rootB;
    } else if (rankA > rankB) {
      this.parent.set(rootB, rootA);
      this.size.set(rootA, sizeA + sizeB);
      this.mergeMembers(rootA, rootB);
      return rootA;
    } else {
      this.parent.set(rootB, rootA);
      this.rank.set(rootA, rankA + 1);
      this.size.set(rootA, sizeA + sizeB);
      this.mergeMembers(rootA, rootB);
      return rootA;
    }
  }

  /** Move `absorbed`'s members under `newRoot` (smaller list into larger). */
  private mergeMembers(newRoot: string, absorbed: string): void {
    const a = this.memberLists.get(newRoot) ?? [newRoot];
    const b = this.memberLists.get(absorbed) ?? [absorbed];
    this.memberLists.delete(absorbed);
    if (a.length >= b.length) {
      for (const id of b) a.push(id);
      this.memberLists.set(newRoot, a);
    } else {
      for (const id of a) b.push(id);
      this.memberLists.set(newRoot, b);
    }
  }

  /**
   * Every element ever placed in the set whose root is `root` (which MUST be
   * a current root, i.e. a value returned by {@link find}). Equivalent to
   * `{ id in parent : find(id) === root }`, without touching other sets.
   */
  membersOfRoot(root: string): readonly string[] {
    return this.memberLists.get(root) ?? [root];
  }

  /**
   * Get the size of the set containing the given element.
   * Implicit singletons (absent from `parent`) have size 1.
   */
  getSize(id: string): number {
    if (!this.parent.has(id)) return 1;
    const root = this.find(id);
    return this.size.get(root) ?? 1;
  }

  /**
   * Check if two elements are in the same set.
   */
  connected(a: string, b: string): boolean {
    return this.find(a) === this.find(b);
  }

  /**
   * Remove an element from the structure.
   * Note: This is expensive - requires rebuilding affected sets.
   */
  remove(id: string): void {
    this.parent.delete(id);
    this.rank.delete(id);
    this.size.delete(id);
    this.memberLists.delete(id);
  }

  /**
   * Clear the entire structure.
   */
  clear(): void {
    this.parent.clear();
    this.rank.clear();
    this.size.clear();
    this.memberLists.clear();
  }

  /**
   * Get all unique root IDs (cluster IDs).
   */
  getAllRoots(): Set<string> {
    const roots = new Set<string>();
    for (const id of this.parent.keys()) {
      roots.add(this.find(id));
    }
    return roots;
  }
}

/**
 * A chunk in the linearization: a set of transactions with aggregate fee rate.
 * Chunks are contiguous prefixes of the linearization that form valid topological orderings.
 */
export interface Chunk {
  /** Transaction IDs (hex) in this chunk. */
  txids: Set<string>;
  /** Total fee (satoshis). */
  totalFee: bigint;
  /** Total vsize (vbytes). */
  totalVsize: number;
  /** Aggregate fee rate (sat/vB). */
  feeRate: number;
}

/**
 * A linearization of a cluster: an ordered list of chunks.
 */
export interface Linearization {
  /** Ordered list of chunks from highest to lowest fee rate. */
  chunks: Chunk[];
  /** Map from txid hex -> chunk index in the linearization. */
  txToChunk: Map<string, number>;
}

/**
 * A cluster: a connected component of transactions in the mempool.
 */
export interface Cluster {
  /** Cluster ID (typically the root txid in union-find). */
  id: string;
  /** All transaction IDs in this cluster. */
  txids: Set<string>;
  /** Total fee. */
  totalFee: bigint;
  /** Total vsize. */
  totalVsize: number;
  /** Current linearization of the cluster. */
  linearization: Linearization;
}

/**
 * Caller-provided options for AcceptToMemoryPool / addTransaction.
 *
 * Mirrors a subset of Bitcoin Core's `ATMPArgs` (validation.cpp:451-489) that is
 * meaningful for the single-tx path:
 *
 *  - `maxFeeRateSatPerVB`: caller-defined max fee rate in sat/vB. If the
 *    transaction's effective feerate exceeds this, the tx is rejected inline
 *    with error `max-fee-exceeded`. Mirrors `args.m_client_maxfeerate` and
 *    its check at validation.cpp:1367-1371. Pass 0 / undefined to disable.
 *
 *    The previous hotbuns sendrawtransaction handler enforced this AFTER
 *    addTransaction returned, then removed the tx — which fired the
 *    txAccepted notification and bumped mempoolSequence even for txs that
 *    ultimately ended up rejected. Threading the option through here lets
 *    the gate fire BEFORE the tx is committed to the pool.
 */
export interface AcceptToMemoryPoolOptions {
  /** Caller-defined max fee rate (sat/vB). Reject if the tx exceeds this. */
  maxFeeRateSatPerVB?: number;
  /**
   * Dry-run mode: run all validation but do NOT commit the transaction to the
   * pool (skip entries.set, outpointIndex.set, cluster wiring, and ZMQ emit).
   * Mirrors Bitcoin Core's test_accept path in AcceptToMemoryPool
   * (validation.cpp — ATMPArgs::m_test_accept).
   */
  testAccept?: boolean;
  /**
   * Package context (Core AcceptMultipleTransactions). Set by the package
   * paths only; a single-tx caller never passes it.
   */
  inPackage?: PackageAcceptContext;
  /**
   * Core ATMPArgs::m_bypass_limits, set by the reorg re-accept of
   * disconnected transactions (MaybeUpdateMempoolForReorg): skip the
   * min-relay and rolling minimum fee floors (CheckFeeRate) and the size
   * trim. Every other check still runs.
   */
  bypassLimits?: boolean;
  /**
   * Entry height to record instead of the mempool tip (Core
   * CTxMemPoolEntry::entryHeight is the chain height when ATMP ran; the
   * reorg re-accept runs after each DisconnectTip, one block above the final
   * tip per block still to disconnect).
   */
  entryHeight?: number;
}

/**
 * How a tx is evaluated as one member of a package (Core ATMPArgs for
 * AcceptMultipleTransactions plus its m_viewmempool package coins).
 */
export interface PackageAcceptContext {
  /**
   * Earlier package txs by txid hex: their outputs are spendable like
   * mempool coins (CCoinsViewMemPool::PackageAddTransaction).
   */
  coins: Map<string, Transaction>;
  /**
   * Core m_package_feerates: the individual feerate gate is skipped, the
   * package feerate is checked instead (submitpackage, not testmempoolaccept).
   */
  packageFeerates: boolean;
  /** Core m_allow_replacement (false for testmempoolaccept packages). */
  allowReplacement: boolean;
  /** Return after PreChecks, before any script check. */
  preChecksOnly?: boolean;
}

/** What addTransaction reports about a tx it validated. */
export interface AcceptResult {
  accepted: boolean;
  error?: string;
  /** Core reject-reason, when the refusal carries one separate from `error`. */
  rejectReason?: string;
  /** Core reject debug message paired with `rejectReason`. */
  rejectDetails?: string;
  fee?: bigint;
  vsize?: number;
  /** Sigop-adjusted weight (what the cluster limit counts). */
  adjWeight?: number;
  /** In-mempool parents (txid hex). */
  mempoolParents?: Set<string>;
  /** Mempool txs this one conflicts with, plus their descendants. */
  conflicts?: MempoolEntry[];
  /** Only the mempool txs this one spends an input of (Core m_iters_conflicting). */
  directConflicts?: MempoolEntry[];
  /** Txid hex of the mempool txs it replaced (committed admissions only). */
  replaced?: string[];
}

/**
 * Transaction memory pool.
 *
 * Validates and stores unconfirmed transactions. When full, evicts transactions
 * with the lowest fee rate. Tracks dependencies between mempool transactions
 * to handle chained unconfirmed transactions.
 *
 * Uses cluster mempool architecture where transactions are organized into
 * clusters (connected components) and linearized for optimal mining.
 */
export class Mempool {
  /** Map of txid hex -> entry. */
  private entries: Map<string, MempoolEntry>;

  /**
   * Tail of the ATMP queue: the Core LOCK(cs_main) + LOCK(m_pool.cs) that
   * MemPoolAccept holds for a whole accept. addTransaction awaits coin
   * lookups between its duplicate/conflict checks and the insert, so two
   * accepts that interleave there could both pass the conflict check and
   * both insert a spend of the same outpoint. Every public accept path
   * (single, package, test-accept package, reorg re-add) runs under
   * withAtmpLock; their internal calls use addTransactionLocked, never the
   * public addTransaction, which would wait on the lock they hold.
   */
  private atmpTail: Promise<void> = Promise.resolve();

  /** Map of "txid_hex:vout" -> spending txid hex. */
  private outpointIndex: Map<string, string>;

  /**
   * BIP-339 witness-txid index: wtxid hex -> txid hex, plus its inverse.
   *
   * The pool is keyed by txid, but the p2p relay loop announces and requests
   * by WTXID against every peer that negotiated `wtxidrelay` — i.e. nearly all
   * of them. Without this index the only way to answer "is this wtxid in the
   * mempool?" is a full scan that re-serializes and double-SHA256s every
   * entry (that is precisely what `BlockSync.findMempoolTxForInv` used to do,
   * once per announced inv item). Bitcoin Core keeps the equivalent index as
   * the `index_by_wtxid` hashed index on CTxMemPool::indexed_transaction_set
   * (txmempool.h), which is what makes its `exists(GenTxid)` O(1) for both
   * hash forms.
   *
   * Maintained ONLY through {@link indexWtxid} / {@link unindexWtxid} so the
   * two maps cannot drift apart.
   */
  private wtxidIndex: Map<string, string>;
  private txidToWtxid: Map<string, string>;

  /**
   * User-created fee-priority deltas keyed by internal-order txid hex.
   * Mirrors Core's CTxMemPool::mapDeltas (txmempool.h:330). A delta may name
   * a txid that is not (yet) in the mempool — it is kept so the tx is
   * prioritised if it later arrives. Deltas accumulate (saturating int64 add)
   * and an entry whose net delta returns to 0 is erased.
   * Reference: bitcoin-core/src/txmempool.cpp PrioritiseTransaction.
   */
  private mapDeltas: Map<string, bigint>;

  /**
   * Core CTxMemPool::m_unbroadcast_txids: locally submitted transactions
   * (sendrawtransaction / submitpackage) whose initial broadcast no peer has
   * acknowledged yet. Internal-order txid hex. Cleared when a peer fetches
   * the tx via getdata or the tx leaves the pool.
   */
  private unbroadcastTxids: Set<string> = new Set();

  /** Maximum mempool size in vbytes. */
  private maxSize: number;

  /** Current total vsize of all entries. */
  private currentSize: number;

  /**
   * Sum of coreEntryUsage() over all entries: Core's
   * CTxMemPool::DynamicMemoryUsage() (txmempool.cpp:778) on a
   * singleton-cluster basis. dynamicMemoryUsage() adds the txns_randomized
   * vector and the multi-transaction cluster correction; `maxSize` bounds that
   * total, like Core's -maxmempool.
   */
  private currentUsage: number;

  /**
   * Sum of estimateEntryUsage() (the JS-heap estimate) over all entries; only
   * used for the HEAP_BACKSTOP_FACTOR OOM guard (BUG-hotbuns-memleak S3).
   */
  private heapUsage = 0;

  /**
   * Emulation of Core's `txns_randomized` vector (size and libstdc++
   * capacity), whose allocation is part of DynamicMemoryUsage(): it grows by
   * doubling on emplace_back, shrinks to fit when under half full, and keeps
   * its capacity when cleared (txmempool.cpp addNewTransaction /
   * removeUnchecked). An emptied pool therefore reports 64 or more, not 0.
   */
  private txnsRandomizedSize = 0;
  private txnsRandomizedCapacity = 0;

  /**
   * TxGraph usage of multi-transaction clusters beyond the singleton basis,
   * recomputed in rebuildClusterCache(). `clusterJoinsSinceRebuild` counts
   * additions that joined an existing cluster since then (the correction is
   * stale by at most CLUSTER_JOIN_SLACK each).
   */
  private clusterUsageCorrection = 0;
  private clusterJoinsSinceRebuild = 0;

  /** UTXO manager for checking confirmed outputs. */
  private utxo: UTXOManager;

  /** Consensus parameters. */
  private params: ConsensusParams;

  /** Minimum fee rate to accept (sat/vB). Dynamic based on eviction. */
  private minFeeRate: number;

  /** Current chain tip height. */
  private tipHeight: number;

  /** Median Time Past of the current chain tip (BIP-113 / BIP-68).
   *  Fallback only — used when no chain-MTP provider is wired (unit tests). */
  private tipMTP: number;

  /** Active-chain time source wired by cli.ts (see setChainMTPProvider). */
  private chainMTPProvider: ChainMTPProvider | null = null;

  /** Incremental relay fee rate (sat/vB). Replacement must pay this per vbyte over replaced fees. */
  private incrementalRelayFee: number;

  /** Union-Find structure for cluster identification. */
  private clusters: UnionFind;

  /** Map of cluster ID -> Cluster object with linearization. */
  private clusterCache: Map<string, Cluster>;

  /** Lazy min-heap of cluster tail-chunk feerates for O(log N) eviction picks. */
  private tailChunkHeap: Array<{ feeRate: number; clusterId: string; cluster: Cluster }>;

  /** Whether cluster union-find has un-repaired removals/insertions and must be rebuilt. */
  private clustersDirty: boolean;

  /** Whether cluster cache needs to be rebuilt. */
  private clusterCacheDirty: boolean;
  /**
   * Position of each entry in `entries`' iteration order (a Map iterates in
   * key-insertion order; re-setting an existing key keeps its position).
   * Lets an O(cluster) member walk reproduce the exact order the former
   * O(mempool) scan visited cluster members in — the RBF feerate-diagram
   * linearization stable-sorts on feerate, so ties depend on that order.
   */
  private entryOrder = new WeakMap<MempoolEntry, number>();
  private nextEntryOrder = 0;

  /** Optional event emitter for ZMQ notifications. */
  private notificationEmitter: EventEmitter | null;

  /** Monotonically increasing sequence number for mempool events. */
  private mempoolSequence: bigint;

  // ============================================================================
  // Rolling minimum fee state (GetMinFee / TrimToSize / trackPackageRemoved)
  // Reference: bitcoin-core/src/txmempool.h:195-197, txmempool.cpp:829-859
  // ============================================================================

  /**
   * Current rolling minimum fee rate (sat/kvB, floating-point double).
   * Starts at 0 and rises when TrimToSize evicts transactions.
   * Decays exponentially toward 0 with ROLLING_FEE_HALFLIFE (12h).
   * Reference: bitcoin-core/src/txmempool.h:197
   */
  private rollingMinimumFeeRate: number;

  /**
   * Whether a block has been received since the last rolling fee rate bump.
   * When true, decay is applied in GetMinFee(). When false (bump just happened),
   * the rate is returned as-is until the next decay interval.
   * Reference: bitcoin-core/src/txmempool.h:196
   */
  private blockSinceLastRollingFeeBump: boolean;

  /**
   * Unix timestamp (seconds) of the last rolling fee rate decay computation.
   * Reference: bitcoin-core/src/txmempool.h:195
   */
  private lastRollingFeeUpdate: number;

  /**
   * Optional header sync for assumevalid ancestor checks.
   * When set, the script-verification skip gate is evaluated before each
   * script check. For mempool transactions (always above the assumevalid
   * height), the decision will always be "verify scripts" — the gate is
   * provided here so that it fires automatically once the IBD path gains
   * script verification (P2-OPT-ROUND-2).
   */
  private headerSync: import("../sync/headers.js").HeaderSync | null = null;

  /**
   * Whole-transaction script execution cache shared with BlockSync /
   * ChainStateManager so ConnectBlock skips redundant worker verification for
   * transactions already verified during mempool acceptance.
   */
  private scriptExecutionCache: ScriptExecutionCache;

  constructor(
    utxo: UTXOManager,
    params: ConsensusParams,
    maxSize: number = DEFAULT_MAX_SIZE,
    notificationEmitter: EventEmitter | null = null
  ) {
    this.entries = new Map();
    this.outpointIndex = new Map();
    this.wtxidIndex = new Map();
    this.txidToWtxid = new Map();
    this.mapDeltas = new Map();
    this.maxSize = maxSize;
    this.currentSize = 0;
    this.currentUsage = 0;
    this.heapUsage = 0;
    this.txnsRandomizedSize = 0;
    this.txnsRandomizedCapacity = 0;
    this.clusterUsageCorrection = 0;
    this.clusterJoinsSinceRebuild = 0;
    this.utxo = utxo;
    this.params = params;
    this.minFeeRate = DEFAULT_MIN_FEE_RATE;
    this.incrementalRelayFee = DEFAULT_INCREMENTAL_RELAY_FEE;
    this.tipHeight = 0;
    this.tipMTP = 0;
    this.clusters = new UnionFind();
    this.clusterCache = new Map();
    this.tailChunkHeap = [];
    this.clustersDirty = false;
    this.clusterCacheDirty = false;
    this.notificationEmitter = notificationEmitter;
    this.mempoolSequence = 0n;
    // Rolling fee state (txmempool.h:195-197)
    this.rollingMinimumFeeRate = 0;
    this.blockSinceLastRollingFeeBump = false;
    this.lastRollingFeeUpdate = nowSeconds();
    this.scriptExecutionCache = new ScriptExecutionCache();
  }

  /** Return the shared ScriptExecutionCache populated by mempool acceptance. */
  getScriptExecutionCache(): ScriptExecutionCache {
    return this.scriptExecutionCache;
  }

  /** Replace the ScriptExecutionCache instance (e.g. shared injection in tests). */
  setScriptExecutionCache(cache: ScriptExecutionCache): void {
    this.scriptExecutionCache = cache;
  }

  /**
   * Re-point the mempool at the node's AUTHORITATIVE coin view (F0).
   *
   * cli.ts builds the mempool before BlockSync exists, over
   * ChainStateManager's UTXOManager.  Blocks connect through BlockSync's own
   * UTXOManager, and nothing propagates a spend into the first view's cache:
   * a coin the mempool once looked up stayed "unspent" there after a block
   * spent it, so a re-spend of a confirmed-spent coin was accepted.  Core has
   * one CCoinsViewCache (pcoinsTip) that the mempool reads through
   * CCoinsViewMemPool; BlockSync.setMempool calls this to get the same.
   */
  setUTXOManager(utxo: UTXOManager): void {
    this.utxo = utxo;
  }

  /**
   * Set the notification event emitter for ZMQ.
   */
  setNotificationEmitter(emitter: EventEmitter): void {
    this.notificationEmitter = emitter;
  }

  /**
   * Set the header sync reference for assumevalid ancestor checks.
   *
   * Once set, the script-verification skip gate (shouldSkipScripts) is
   * evaluated before each per-input verifyScript call in addTransaction.
   * For unconfirmed mempool txns the check will always return "verify
   * scripts" since they are above the assumevalid height. This wiring
   * exists so the canonical gate is in place for the IBD path once
   * script verification is added there (P2-OPT-ROUND-2).
   */
  setHeaderSync(headerSync: import("../sync/headers.js").HeaderSync): void {
    this.headerSync = headerSync;
  }

  /**
   * Get the current mempool sequence number.
   */
  getMempoolSequence(): bigint {
    return this.mempoolSequence;
  }

  /**
   * Set the current chain tip height.
   */
  setTipHeight(height: number): void {
    this.tipHeight = height;
  }

  /**
   * Get the current chain tip height.
   */
  getTipHeight(): number {
    return this.tipHeight;
  }

  /**
   * Set the Median Time Past of the current chain tip.
   * Used for BIP-113 IsFinalTx and BIP-68 SequenceLocks checks.
   *
   * @param mtp - MTP in Unix timestamp seconds
   */
  setTipMTP(mtp: number): void {
    this.tipMTP = mtp;
  }

  /**
   * Wire the ACTIVE-chain time source (cli.ts). `tipMTP()` is the active
   * tip's median-time-past; `coinMTP(h)` is the BIP-68 coin time of a
   * confirmed coin at height h on the active chain. Both are read on demand
   * per admission, so they follow every connect / disconnect / reorg with no
   * update hook to forget. Either may throw MissingAncestorHeaderError,
   * which refuses a time-locked tx.
   */
  setChainMTPProvider(provider: ChainMTPProvider | null): void {
    this.chainMTPProvider = provider;
  }

  /**
   * Get the current chain tip MTP.
   */
  getTipMTP(): number {
    return this.tipMTP;
  }

  /**
   * AcceptToMemoryPool validates and adds a transaction to the mempool.
   * This is the canonical entry point matching Bitcoin Core's naming convention.
   * Performs all policy checks including BIP125 RBF, fee-rate validation,
   * script verification, and cluster mempool limits.
   */
  async acceptToMemoryPool(
    tx: Transaction,
    options?: AcceptToMemoryPoolOptions,
  ): Promise<{ accepted: boolean; error?: string }> {
    return this.addTransaction(tx, options);
  }

  /**
   * Validate and add a transaction to the mempool.
   *
   * Validation steps:
   * 1. Basic structural validation (validateTxBasic)
   * 2. Not already in mempool or confirmed
   * 3. No double-spend conflicts with existing mempool entries
   * 4. All inputs exist (in UTXO set or mempool)
   * 5. Input values >= output values (positive fee)
   * 6. Fee rate >= minFeeRate
   * 7. Script validation for all inputs
   * 8. Weight <= MAX_BLOCK_WEIGHT
   * 9. Ancestor/descendant limits
   */
  async addTransaction(
    tx: Transaction,
    options?: AcceptToMemoryPoolOptions,
  ): Promise<AcceptResult> {
    return this.withAtmpLock(() => this.addTransactionLocked(tx, options));
  }

  /**
   * Run `fn` with the ATMP lock held: it starts only after every earlier
   * locked call has settled (resolved or thrown), and the next one starts
   * only after it settles. Not re-entrant: `fn` must not call a public
   * accept method.
   */
  private async withAtmpLock<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.atmpTail;
    let release!: () => void;
    this.atmpTail = new Promise<void>((r) => {
      release = r;
    });
    try {
      await prev;
      return await fn();
    } finally {
      release();
    }
  }

  /** addTransaction body; the caller holds the ATMP lock. */
  private async addTransactionLocked(
    tx: Transaction,
    options?: AcceptToMemoryPoolOptions,
  ): Promise<AcceptResult> {
    const inPackage = options?.inPackage;
    // Gate 6: after AbortNode the mempool accepts nothing. fatal-error is not
    // a rejection reason (callers must not add it to recent-rejects).
    if (isFatal()) {
      return { accepted: false, error: fatalRefusal() };
    }
    // 1. Basic structural validation
    const basicResult = validateTxBasic(tx);
    if (!basicResult.valid) {
      return { accepted: false, error: basicResult.error };
    }

    // Coinbase transactions cannot be in mempool
    if (isCoinbase(tx)) {
      return { accepted: false, error: "Coinbase transaction not allowed in mempool" };
    }

    const txid = getTxId(tx);
    const txidHex = txid.toString("hex");
    const wtxid = getWTxId(tx);
    const wtxidHex = wtxid.toString("hex");

    // 2. Mempool duplicate detection: Core checks both (a) exact wtxid match
    //    → "txn-already-in-mempool", and (b) same nonwitness data (= same txid)
    //    but DIFFERENT witness → "txn-same-nonwitness-data-in-mempool".
    //    Reference: bitcoin-core/src/validation.cpp:823-830.
    //
    //    hotbuns keys entries by txid only, so we recover (a) vs (b) by comparing
    //    the wtxid of the existing entry against the incoming tx's wtxid.
    //    Returning the correct error matters for the p2p layer: case (a) is a
    //    legitimate "we already have it" signal; case (b) means a peer relayed
    //    a malleated witness that we should not re-relay.
    {
      const existing = this.entries.get(txidHex);
      if (existing) {
        const existingWtxidHex = getWTxId(existing.tx).toString("hex");
        if (existingWtxidHex === wtxidHex) {
          return { accepted: false, error: "txn-already-in-mempool" };
        } else {
          return { accepted: false, error: "txn-same-nonwitness-data-in-mempool" };
        }
      }
    }

    // 2a. IsStandardTx: version range [TX_MIN_STANDARD_VERSION, TX_MAX_STANDARD_VERSION]
    //     Mirrors Bitcoin Core IsStandardTx (policy/policy.cpp:102-105,
    //     policy.h TX_MIN_STANDARD_VERSION=1, TX_MAX_STANDARD_VERSION=3).
    //     Rejects version 0 and any version > 3 as non-standard.
    if (tx.version < TX_MIN_STANDARD_VERSION || tx.version > TX_MAX_STANDARD_VERSION) {
      return {
        accepted: false,
        error: `version: tx version ${tx.version} out of standard range [${TX_MIN_STANDARD_VERSION},${TX_MAX_STANDARD_VERSION}]`,
      };
    }

    // 2b. IsStandardTx: weight gate (MAX_STANDARD_TX_WEIGHT = 400_000 WU).
    //     Mirrors Bitcoin Core IsStandardTx (policy/policy.cpp:111-115).
    //     Checked before the input/output loops — matches Core's order and ensures
    //     we reject the tx-size reason before scriptpubkey/datacarrier reasons.
    {
      const earlyWeight = getTxWeight(tx);
      if (BigInt(earlyWeight) > MAX_STANDARD_TX_WEIGHT) {
        return {
          accepted: false,
          error: `tx-size: weight ${earlyWeight} exceeds standard limit ${MAX_STANDARD_TX_WEIGHT}`,
        };
      }
      // Consensus block-weight ceiling (4 MWU). Defence-in-depth.
      if (earlyWeight > this.params.maxBlockWeight) {
        return {
          accepted: false,
          error: `Transaction weight ${earlyWeight} exceeds max ${this.params.maxBlockWeight}`,
        };
      }
    }

    // 2b2. IsStandardTx: minimum non-witness size (65 bytes).
    //      Mitigates CVE-2017-12842 (64-byte transaction / merkle-branch confusion).
    //      Mirrors Bitcoin Core MIN_STANDARD_TX_NONWITNESS_SIZE = 65 (validation.cpp:813).
    {
      const nonWitnessSize = serializeTx(tx, false).length;
      if (nonWitnessSize < MIN_STANDARD_TX_NONWITNESS_SIZE) {
        return {
          accepted: false,
          error: `tx-size-small: non-witness size ${nonWitnessSize} < ${MIN_STANDARD_TX_NONWITNESS_SIZE} bytes`,
        };
      }
    }

    // 2c. IsStandardTx: per-input scriptSig checks
    //     (policy/policy.cpp:117-135, MAX_STANDARD_SCRIPTSIG_SIZE = 1650).
    //     1. scriptSig must not exceed 1650 bytes.
    //     2. scriptSig must be push-only (IsPushOnly).
    //     Both mitigate CPU-exhaustion DoS from oversized / non-push scriptSigs.
    for (let i = 0; i < tx.inputs.length; i++) {
      const scriptSig = tx.inputs[i].scriptSig;
      if (scriptSig.length > MAX_STANDARD_SCRIPTSIG_SIZE) {
        return {
          accepted: false,
          error: `scriptsig-size: input ${i} scriptSig ${scriptSig.length} > ${MAX_STANDARD_SCRIPTSIG_SIZE} bytes`,
        };
      }
      if (scriptSig.length > 0 && !isPushOnly(scriptSig)) {
        return {
          accepted: false,
          error: `scriptsig-not-pushonly: input ${i} scriptSig contains non-push opcodes`,
        };
      }
    }

    // 2d. IsStandardTx: per-output scriptPubKey standardness + datacarrier budget.
    //     (policy/policy.cpp:139-156).
    //     - Each output must be a known standard type: p2pkh, p2sh, p2wpkh, p2wsh,
    //       p2tr, anchor, nulldata, p2pk, or multisig (x-of-3 max, n ≤ 3).
    //       "nonstandard" and "witness_unknown" outputs are rejected.
    //     - Cumulative nulldata (OP_RETURN) payload capped at MAX_OP_RETURN_RELAY
    //       (100_000 bytes) per transaction.
    //     - Core default permit_bare_multisig = true, so bare multisig up to
    //       x-of-3 is accepted. n > 3 → reject (IsStandard multisig check,
    //       policy.cpp:91-94).
    {
      let datacarrierBytesUsed = 0;
      for (let i = 0; i < tx.outputs.length; i++) {
        const spk = tx.outputs[i].scriptPubKey;
        const scriptType = getScriptType(spk);

        if (scriptType === "nonstandard") {
          return {
            accepted: false,
            error: `scriptpubkey: output ${i} uses non-standard script type`,
          };
        }

        if (scriptType === "witness_unknown") {
          return {
            accepted: false,
            error: `scriptpubkey: output ${i} uses undefined witness program version`,
          };
        }

        if (scriptType === "multisig") {
          // IsStandard() additional check: bare multisig n must be ≤ 3.
          // Core policy.cpp:88-94: n ∈ [1,3], m ∈ [1,n].
          const params = getBareMultisigParams(spk);
          if (params === null || params.n > 3 || params.n < 1 || params.m < 1 || params.m > params.n) {
            return {
              accepted: false,
              error: `scriptpubkey: output ${i} bare multisig exceeds x-of-3 standard limit`,
            };
          }
        }

        if (scriptType === "nulldata") {
          // Track cumulative OP_RETURN script bytes for MAX_OP_RETURN_RELAY budget.
          // Core policy.cpp:147: size = txout.scriptPubKey.size() (the whole script).
          datacarrierBytesUsed += spk.length;
          if (datacarrierBytesUsed > MAX_OP_RETURN_RELAY) {
            return {
              accepted: false,
              error: `datacarrier: cumulative OP_RETURN data ${datacarrierBytesUsed} > ${MAX_OP_RETURN_RELAY} bytes`,
            };
          }
        }
      }
    }

    // 3. Check for double-spend conflicts - with RBF support
    const conflicts = this.checkConflicts(tx);
    let isReplacement = false;
    let conflictsToEvict: MempoolEntry[] = [];
    let totalConflictingFee = 0n;
    let totalConflictingVsize = 0;
    // Rule #5 input: distinct clusters among the DIRECT conflicts. Checked in
    // the replacement block below, where Core's ReplacementChecks runs it.
    let conflictingClusterCount = 0;

    if (conflicts.length > 0) {
      // Core PreChecks: a package that may not replace stops at the conflict.
      if (inPackage && !inPackage.allowReplacement) {
        return { accepted: false, error: "txn-mempool-conflict" };
      }
      // Mark this as a potential RBF replacement - we'll validate the fees later
      isReplacement = true;

      // Core v31 GetEntriesForConflicts (policy/rbf.cpp) bounds a replacement
      // by the number of distinct clusters it conflicts with directly
      // (GetUniqueClusterCount), not by how many transactions it evicts. A
      // cluster holds at most MAX_CLUSTER_COUNT txs, so the eviction set
      // gathered below stays bounded and is not capped a second time.
      conflictingClusterCount = this.uniqueClusterCount(conflicts);

      // Gather all conflicts and their descendants
      const allConflictTxids = new Set<string>();
      for (const conflict of conflicts) {
        allConflictTxids.add(conflict.txid.toString("hex"));
        const descendants = this.getDescendantSet(conflict.txid.toString("hex"));
        for (const desc of descendants) {
          allConflictTxids.add(desc);
        }
      }

      // Collect all entries to be evicted
      for (const txidHex of allConflictTxids) {
        const entry = this.entries.get(txidHex);
        if (entry) {
          conflictsToEvict.push(entry);
          totalConflictingFee += entry.fee;
          totalConflictingVsize += entry.vsize;
        }
      }
    }

    // 4. Check all inputs exist and calculate fee
    let totalInput = 0n;
    const parentTxids: Set<string> = new Set();
    const inputUtxos: Array<{
      utxo: UTXOEntry | MempoolUTXO;
      input: (typeof tx.inputs)[0];
      isMempool: boolean;
    }> = [];

    // MAX_MONEY = 21_000_000 * 100_000_000 satoshis. Defined here locally so
    // we can run the per-input MoneyRange check below without importing a new
    // constant. Mirrors Bitcoin Core consensus/amount.h:MAX_MONEY.
    const MAX_MONEY_SATS = 2_100_000_000_000_000n;
    const moneyInRange = (v: bigint): boolean => v >= 0n && v <= MAX_MONEY_SATS;

    for (const input of tx.inputs) {
      const outpointKey = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
      const parentTxidHex = input.prevOut.txid.toString("hex");

      // Check if input is from mempool
      const mempoolParent = this.entries.get(parentTxidHex);
      const packageParent = mempoolParent ? undefined : inPackage?.coins.get(parentTxidHex);
      if (packageParent) {
        // An earlier tx of the same package: spent like a mempool coin
        // (unconfirmed, MEMPOOL_HEIGHT for BIP68) but not a mempool parent.
        if (input.prevOut.vout >= packageParent.outputs.length) {
          return { accepted: false, error: `bad-txns-inputs-missingorspent: ${outpointKey}` };
        }
        const output = packageParent.outputs[input.prevOut.vout];
        if (!moneyInRange(output.value)) {
          return { accepted: false, error: "bad-txns-inputvalues-outofrange" };
        }
        totalInput += output.value;
        if (!moneyInRange(totalInput)) {
          return { accepted: false, error: "bad-txns-inputvalues-outofrange" };
        }
        inputUtxos.push({
          utxo: {
            amount: output.value,
            scriptPubKey: output.scriptPubKey,
            txid: input.prevOut.txid,
            vout: input.prevOut.vout,
          },
          input,
          isMempool: true,
        });
      } else if (mempoolParent) {
        if (input.prevOut.vout >= mempoolParent.tx.outputs.length) {
          return {
            accepted: false,
            error: `Invalid mempool input: ${outpointKey}`,
          };
        }

        const output = mempoolParent.tx.outputs[input.prevOut.vout];
        // bad-txns-inputvalues-outofrange: per-input + accumulated MoneyRange.
        // Reference: bitcoin-core/src/consensus/tx_verify.cpp:184-188.
        // Defense-in-depth: a mempool parent should already be value-range-clean,
        // but a confirmed-coin path could be corrupted (DB read error, etc.),
        // and accumulated overflow is its own gate.
        if (!moneyInRange(output.value)) {
          return { accepted: false, error: "bad-txns-inputvalues-outofrange" };
        }
        totalInput += output.value;
        if (!moneyInRange(totalInput)) {
          return { accepted: false, error: "bad-txns-inputvalues-outofrange" };
        }
        parentTxids.add(parentTxidHex);
        inputUtxos.push({
          utxo: {
            amount: output.value,
            scriptPubKey: output.scriptPubKey,
            txid: input.prevOut.txid,
            vout: input.prevOut.vout,
          },
          input,
          isMempool: true,
        });
      } else {
        // Check UTXO set
        const utxo = await this.utxo.getUTXOAsync(input.prevOut);
        if (!utxo) {
          // Inputs missing: Core distinguishes "we already have this tx (it's
          // confirmed)" from "we don't have the parent yet (orphan)" by checking
          // whether any of this tx's OWN outputs are present in the coins cache.
          // If yes → `txn-already-known`; if no → `bad-txns-inputs-missingorspent`.
          //
          // Reference: bitcoin-core/src/validation.cpp:857-867 — this distinction
          // drives different downstream behavior at the p2p layer (already-known
          // is silent dedup; missingorspent enters the orphan-tx flow).
          for (let outIdx = 0; outIdx < tx.outputs.length; outIdx++) {
            const ownOutpoint = { txid, vout: outIdx };
            const ownCoin = await this.utxo.getUTXOAsync(ownOutpoint);
            if (ownCoin) {
              return { accepted: false, error: "txn-already-known" };
            }
          }
          return {
            accepted: false,
            error: `bad-txns-inputs-missingorspent: ${outpointKey}`,
          };
        }

        // Check coinbase maturity. Core CheckTxInputs measures depth from the
        // spend height, and the mempool spends in the next block: nSpendHeight
        // = tip + 1 (validation.cpp:891-892, tx_verify.cpp:179-181). Using the
        // tip itself rejected a coinbase one block after Core accepts it.
        if (utxo.coinbase) {
          const depth = this.tipHeight + 1 - utxo.height;
          if (depth < this.params.coinbaseMaturity) {
            return {
              accepted: false,
              // Core TxValidationState::ToString(): "<reason>, <debug>".
              error: `bad-txns-premature-spend-of-coinbase, tried to spend coinbase at depth ${depth}`,
            };
          }
        }

        // bad-txns-inputvalues-outofrange: per-input + accumulated MoneyRange
        // for the confirmed-UTXO path. Reference: tx_verify.cpp:184-188.
        if (!moneyInRange(utxo.amount)) {
          return { accepted: false, error: "bad-txns-inputvalues-outofrange" };
        }
        totalInput += utxo.amount;
        if (!moneyInRange(totalInput)) {
          return { accepted: false, error: "bad-txns-inputvalues-outofrange" };
        }
        inputUtxos.push({ utxo, input, isMempool: false });
      }
    }

    // 5. Calculate fee
    let totalOutput = 0n;
    for (const output of tx.outputs) {
      totalOutput += output.value;
    }

    if (totalInput < totalOutput) {
      // Reference: bitcoin-core/src/consensus/tx_verify.cpp:196-199 —
      // `bad-txns-in-belowout` is the canonical consensus error name.
      return {
        accepted: false,
        error: `bad-txns-in-belowout: value in ${totalInput} < value out ${totalOutput}`,
      };
    }

    const fee = totalInput - totalOutput;

    // bad-txns-fee-outofrange: defense-in-depth on the computed fee.
    // Core's tx_verify.cpp:203-210 notes this is unreachable given the
    // preconditions, but checks anyway. We mirror that.
    if (!moneyInRange(fee)) {
      return { accepted: false, error: "bad-txns-fee-outofrange" };
    }

    // Calculate weight and sigop cost; derive sigop-adjusted vsize.
    //
    // Bitcoin Core computes GetTransactionSigOpCost() immediately after all
    // inputs are fetched (validation.cpp:908), then:
    //  1. Enforces MAX_STANDARD_TX_SIGOPS_COST = 16_000 (policy.h:44, validation.cpp:941).
    //  2. Uses sigop-adjusted vsize for fee-rate math (mempool_entry.h:110-112):
    //       adjWeight = max(weight, sigOpCost * DEFAULT_BYTES_PER_SIGOP)
    //       vsize = ceil(adjWeight / WITNESS_SCALE_FACTOR)
    const weight = getTxWeight(tx);
    const prevOutputsForSigOps: Buffer[] = tx.inputs.map((inp) => {
      const utxoEntry = inputUtxos.find((u) => u.input === inp);
      return utxoEntry ? Buffer.from(utxoEntry.utxo.scriptPubKey) : Buffer.alloc(0);
    });
    const sigOpCost = getTransactionSigOpCost(
      tx,
      prevOutputsForSigOps,
      /* verifyP2SH */ true,
      /* verifyWitness */ true
    );

    // Policy gate: reject txs with excessive sigops (validation.cpp:941).
    // MAX_STANDARD_TX_SIGOPS_COST = MAX_BLOCK_SIGOPS_COST / 5 = 80_000 / 5 = 16_000.
    if (sigOpCost > MAX_STANDARD_TX_SIGOPS_COST) {
      return {
        accepted: false,
        error: `bad-txns-too-many-sigops: sigop cost ${sigOpCost} exceeds maximum ${MAX_STANDARD_TX_SIGOPS_COST}`,
      };
    }

    // Sigop-adjusted weight: mirrors GetSigOpsAdjustedWeight(weight, sigop_cost, bytes_per_sigop)
    // in bitcoin-core/src/policy/policy.cpp:390-393 = max(weight, sigop_cost * 20).
    // This is the quantity Core feeds to TxGraph for cluster accounting
    // (txmempool.cpp:1017) and it is what the cluster gate consumes below —
    // in weight units, undivided. Uses the shared helper so the per-tx form here
    // and the per-entry form in clusterWeightContribution() cannot drift apart.
    const adjWeight = getSigOpsAdjustedWeight(weight, sigOpCost, DEFAULT_BYTES_PER_SIGOP);
    // Sigop-adjusted vsize: GetVirtualTransactionSize (policy.cpp:395-397).
    // Still used for fee-rate math and RPC reporting — NOT for cluster size.
    const vsize = Math.ceil(adjWeight / WITNESS_SCALE_FACTOR);

    // 8a. PreCheckEphemeralTx: a tx with dust outputs must have 0 fee
    //     so that no miner has an incentive to mine it alone.
    //     Reference: bitcoin-core/src/policy/ephemeral_policy.cpp:23-31
    //     and validation.cpp:935-939 (called in single-tx ATMP after vsize is
    //     known, before the sigop-cost gate).
    //
    //     Previously this gate was only run from the package-validation path
    //     (validatePackage in mempool.ts), so a single-tx submission with a dust
    //     output and a non-zero fee bypassed the dust-relay-fee gate.
    {
      const ephemeralPreCheck = preCheckEphemeralTx(tx, fee);
      if (!ephemeralPreCheck.valid) {
        return { accepted: false, error: ephemeralPreCheck.error };
      }
    }

    // 8c. BIP-113 IsFinalTx: nLockTime must be satisfied at the next block.
    //     Reference: Bitcoin Core CheckFinalTxAtTip() (validation.cpp):
    //     IsFinalTx(tx, tip->nHeight + 1, tip->GetMedianTimePast()).
    //
    //     The MTP is the ACTIVE tip's, read on demand from the chain-MTP
    //     provider cli.ts wires (setChainMTPProvider). 2026-10-05: before
    //     that wiring existed nothing in production ever set tipMTP, so it
    //     stayed 0 and every time-based nLockTime tx and every time-type
    //     relative lock was refused; the headerSync fallback that was here
    //     read the best HEADER, not the active tip, and was never wired
    //     either. Without a provider (unit tests) the setTipMTP value is used.
    const nextHeight = this.tipHeight + 1;
    let currentMTP: number;
    try {
      currentMTP = this.chainMTPProvider
        ? this.chainMTPProvider.tipMTP()
        : this.tipMTP;
    } catch (err) {
      if (err instanceof MissingAncestorHeaderError) {
        // Only a tx whose finality actually depends on time needs the MTP;
        // without the window we refuse such a tx, never guess.
        currentMTP = Number.NaN;
      } else {
        throw err;
      }
    }
    const needsTime =
      ((tx.lockTime >>> 0) >= LOCKTIME_THRESHOLD_MTP &&
        tx.inputs.some((i) => (i.sequence >>> 0) !== SEQUENCE_FINAL)) ||
      (tx.version >= 2 && tx.inputs.some((i) =>
        ((i.sequence >>> 0) & SEQUENCE_LOCKTIME_DISABLE_FLAG) === 0 &&
        ((i.sequence >>> 0) & SEQUENCE_LOCKTIME_TYPE_FLAG) !== 0));
    if (Number.isNaN(currentMTP)) {
      if (needsTime) {
        return {
          accepted: false,
          error: "non-final: active-tip median-time-past unavailable (missing-ancestor-header)",
        };
      }
      currentMTP = 0; // never read for a tx with no time-based lock
    }
    if (!isFinalTx(tx, nextHeight, currentMTP)) {
      return {
        accepted: false,
        error: "non-final: bad-txns-nonfinal",
      };
    }

    // 8d. BIP-68 SequenceLocks: per-input relative locktimes (CSV).
    //     Reference: Bitcoin Core CalculateLockPointsAtTip +
    //     CheckSequenceLocksAtTip (validation.cpp):
    //       - mempool parent  -> coin height tip+1 (MEMPOOL_HEIGHT), coin
    //         time = GetAncestor(tip+1-1 = tip)->MTP = tip MTP;
    //       - confirmed coin  -> its own height, coin time =
    //         tip->GetAncestor(max(h-1,0))->GetMedianTimePast().
    const enforceBIP68 =
      tx.version >= 2 &&
      this.tipHeight >= (this.params.csvHeight ?? 0);
    if (enforceBIP68) {
      let utxoConfirmations: UTXOConfirmation[];
      try {
      utxoConfirmations = inputUtxos.map(({ utxo, isMempool: isMp }, idx) => {
        const seq = tx.inputs[idx].sequence >>> 0;
        const timeLocked =
          (seq & SEQUENCE_LOCKTIME_DISABLE_FLAG) === 0 &&
          (seq & SEQUENCE_LOCKTIME_TYPE_FLAG) !== 0;
        if (isMp) {
          return { height: nextHeight, medianTimePast: currentMTP };
        }
        const confirmedUtxo = utxo as UTXOEntry;
        // Coin time is only read for time-type inputs (Core computes it
        // inside the TYPE_FLAG branch only); skip the lookup otherwise.
        if (!timeLocked) {
          return { height: confirmedUtxo.height, medianTimePast: 0 };
        }
        let coinMTP: number;
        if (this.chainMTPProvider) {
          coinMTP = this.chainMTPProvider.coinMTP(confirmedUtxo.height);
        } else if (this.headerSync && confirmedUtxo.height > 0 &&
                   this.headerSync.getHeaderByHeight(confirmedUtxo.height - 1)) {
          coinMTP = this.headerSync.getCoinMedianTimePast(confirmedUtxo.height);
        } else {
          // No chain source at all (bare unit-test mempool): the tip MTP is
          // >= every coin MTP, so this can only over-reject, never admit.
          coinMTP = currentMTP;
        }
        return { height: confirmedUtxo.height, medianTimePast: coinMTP };
      });
      } catch (err) {
        if (err instanceof MissingAncestorHeaderError) {
          return { accepted: false, error: err.message };
        }
        throw err;
      }
      if (!checkSequenceLocks(tx, enforceBIP68, nextHeight, currentMTP, utxoConfirmations)) {
        return {
          accepted: false,
          error: "non-BIP68-final: bad-txns-nonfinal",
        };
      }
    }

    // 6. Check fee rate.
    //
    //    Bitcoin Core's CheckFeeRate (validation.cpp:699-713) enforces two
    //    distinct gates with distinct error strings:
    //
    //      (a) Rolling minimum fee (`mempool min fee not met`):
    //          m_pool.GetMinFee().GetFee(package_size) — the dynamic floor
    //          set by the most recently evicted chunk, decayed exponentially
    //          with ROLLING_FEE_HALFLIFE. Returns sat/kvB.
    //
    //      (b) Static min-relay fee (`min relay fee not met`):
    //          m_pool.m_opts.min_relay_feerate.GetFee(package_size).
    //
    //    Previously hotbuns only enforced (b) via `this.minFeeRate`, and
    //    `getMinFee()` (the rolling rate) only got reflected into
    //    `this.minFeeRate` during eviction — between eviction events the
    //    rolling rate could decay back below `this.minFeeRate` (correct) but
    //    could ALSO stay above without being checked here against the
    //    current decayed value. We now query getMinFee() inline so the
    //    rolling-min decay path is enforced at admission time as well.
    const feeRate = Number(fee) / vsize;
    // getMinFee() returns sat/kvB; convert to sat/vB for the gate.
    const rollingMinSatPerVB = this.getMinFee() / 1000;
    // Core PreChecks skips CheckFeeRate when m_package_feerates: the
    // package's aggregate feerate is checked instead (validation.cpp:1507).
    const individualFeerate = !inPackage?.packageFeerates && !options?.bypassLimits;
    if (individualFeerate && rollingMinSatPerVB > 0 && feeRate < rollingMinSatPerVB) {
      return {
        accepted: false,
        error: `mempool min fee not met: ${feeRate.toFixed(8)} sat/vB < ${rollingMinSatPerVB.toFixed(8)} sat/vB`,
      };
    }
    if (individualFeerate && feeRate < this.minFeeRate) {
      return {
        accepted: false,
        error: `min relay fee not met: ${feeRate.toFixed(8)} sat/vB < ${this.minFeeRate} sat/vB`,
      };
    }

    // 6a. Caller-defined max fee rate (matches Bitcoin Core ATMPArgs.m_client_maxfeerate
    //     at validation.cpp:1367-1371). RPC callers (e.g. sendrawtransaction) use
    //     this to refuse to broadcast obviously-overpaying txs. Checking here, before
    //     conflict-eviction or notification emit, avoids the prior-pattern "accept,
    //     emit notification, then remove" race.
    if (
      options?.maxFeeRateSatPerVB !== undefined &&
      options.maxFeeRateSatPerVB > 0 &&
      feeRate > options.maxFeeRateSatPerVB
    ) {
      return {
        accepted: false,
        error: `max-fee-exceeded: ${feeRate.toFixed(8)} sat/vB > ${options.maxFeeRateSatPerVB} sat/vB`,
      };
    }

    // 9a. Check TRUC (v3) policy rules.
    //
    // Core runs SingleTRUCChecks at the end of PreChecks, BEFORE
    // ReplacementChecks (validation.cpp). On a sibling-eviction verdict it adds
    // the sibling to ws.m_conflicts and sets m_sibling_eviction, so the
    // sibling is replaced under the full RBF rules below (Rule #5, PaysForRBF
    // Rules #3/#4, cluster limit, ImprovesFeerateDiagram), not a bare
    // fee > sibling.fee test that let each replacement cost 1 sat.
    let siblingEviction = false;
    const trucResult = this.checkTRUCPolicy(
      tx,
      vsize,
      parentTxids,
      conflicts,
      isReplacement
    );
    if (!trucResult.valid) {
      // If sibling eviction is possible, add the sibling to conflicts
      if (trucResult.siblingToEvict) {
        // Sibling eviction: v3 child can replace existing v3 child
        const siblingEntry = this.entries.get(trucResult.siblingToEvict);
        if (siblingEntry) {
          // In a package the RBF block below is skipped (package RBF runs on
          // the package instead), so keep the absolute-fee floor there.
          if (inPackage && fee <= siblingEntry.fee) {
            return {
              accepted: false,
              error: `TRUC sibling eviction requires higher fee: ${fee} <= ${siblingEntry.fee}`,
            };
          }

          // Add the sibling (and, generally, its descendants: Core's
          // GetEntriesForConflicts walks them) to the eviction list.
          const siblingHex = siblingEntry.txid.toString("hex");
          const evicting = new Set<string>(conflictsToEvict.map((e) => e.txid.toString("hex")));
          for (const h of [siblingHex, ...this.getDescendantSet(siblingHex)]) {
            if (evicting.has(h)) continue;
            const e = this.entries.get(h);
            if (!e) continue;
            evicting.add(h);
            conflictsToEvict.push(e);
            totalConflictingFee += e.fee;
            totalConflictingVsize += e.vsize;
          }
          // Core inserts the sibling into m_iters_conflicting, so Rule #5
          // counts its cluster among the direct conflicts' clusters.
          conflictingClusterCount = this.uniqueClusterCount([...conflicts, siblingEntry]);
          isReplacement = true;
          siblingEviction = true;
        }
      } else {
        return { accepted: false, error: trucResult.error };
      }
    }

    // RBF replacement checks (BIP 125 Rule #2, #3, #4). In a package Core
    // runs PackageRBFChecks on the whole package instead (validation.cpp:1515).
    if (isReplacement && !inPackage) {
      // Rule #2 (BIP-125, ref bitcoin-core/src/policy/rbf.cpp::HasNoNewUnconfirmed
      //         pre-removal era): the replacement may only spend an
      //         unconfirmed input if that input was already known —
      //         either an in-mempool ancestor of one of the conflicts
      //         being replaced, or one of the conflicts themselves.
      //         Any new unconfirmed input → reject.
      //
      // Build the set of "already-known" mempool txids: union of conflicts
      // plus all mempool ancestors of the conflicts. Then walk the
      // replacement's inputs; any input whose prev-out points at a mempool
      // tx outside this set is a new unconfirmed input.
      // Build the direct-conflicts set (by txid-hex) and the ancestor sets.
      const conflictTxids = new Set<string>();
      const conflictParents = new Set<string>();
      for (const conflict of conflictsToEvict) {
        conflictTxids.add(conflict.txid.toString("hex"));
        for (const p of conflict.dependsOn) conflictParents.add(p);
      }
      const conflictAncestors = this.getAncestorSet(conflictParents);

      // Rule #2 / HasNoNewUnconfirmed
      // (bitcoin-core/src/policy/rbf.cpp, pre-removal HasNoNewUnconfirmed):
      // The replacement may only spend an unconfirmed input if that input was
      // already known — either an in-mempool ancestor of one of the conflicts
      // being replaced, or one of the conflicts themselves.
      // The "already-known" set is conflicts ∪ ancestors-of-conflicts.
      const allowedUnconfirmed = new Set<string>([
        ...conflictTxids,
        ...conflictAncestors,
      ]);
      for (const input of tx.inputs) {
        const parentHex = input.prevOut.txid.toString("hex");
        // Only inputs that reference an in-mempool tx need to be checked;
        // confirmed (chainstate) inputs are always allowed by Rule 2.
        if (this.entries.has(parentHex) && !allowedUnconfirmed.has(parentHex)) {
          return {
            accepted: false,
            error: `RBF replacement adds new unconfirmed input ${parentHex.slice(0, 16)}...:${input.prevOut.vout} (BIP-125 Rule 2)`,
          };
        }
      }

      // Gate #5 / EntriesAndTxidsDisjoint
      // (bitcoin-core/src/policy/rbf.cpp:EntriesAndTxidsDisjoint)
      // Verify that no ancestor of the *replacement* transaction appears in
      // the direct-conflicts set. If an ancestor is being evicted, the
      // replacement would spend an output of a transaction that no longer
      // exists, which is topologically impossible.
      const replacementAncestors = this.getAncestorSet(parentTxids);
      const disjointErr = entriesAndTxidsDisjoint(
        replacementAncestors,
        conflictTxids,
        txid.toString("hex")
      );
      if (disjointErr !== null) {
        return { accepted: false, error: disjointErr };
      }

      // Rule #5 (bitcoin-core/src/policy/rbf.cpp:GetEntriesForConflicts, run
      // first in validation.cpp MemPoolAccept::ReplacementChecks): more than
      // MAX_REPLACEMENT_CANDIDATES distinct conflicting clusters is refused.
      // Five clusters of 21 txs (105 evictions) is five, and is allowed.
      if (conflictingClusterCount > MAX_REPLACEMENT_CANDIDATES) {
        return rbfReject(
          siblingEviction
            ? "too many potential replacements (including sibling eviction)"
            : "too many potential replacements",
          `rejecting replacement ${displayTxidHex(txid)}; too many conflicting clusters (${conflictingClusterCount} > ${MAX_REPLACEMENT_CANDIDATES})`,
        );
      }

      // Rule #3: Replacement fees must be >= original fees.
      // (bitcoin-core/src/policy/rbf.cpp:PaysForRBF, line 109: `replacement_fees < original_fees`)
      // Core accepts equal fees here; Rule #4 rejects zero-increment cases.
      // Core ReplacementChecks: TX_RECONSIDERABLE "insufficient fee" with
      // PaysForRBF's text, so a package can retry it with its child.
      if (fee < totalConflictingFee) {
        if (siblingEviction) {
          return rbfReject(
            "insufficient fee (including sibling eviction)",
            `rejecting replacement ${displayTxidHex(txid)}, less fees than conflicting txs; ${formatMoney(fee)} < ${formatMoney(totalConflictingFee)}`,
          );
        }
        return {
          accepted: false,
          error: `insufficient fee: rejecting replacement ${Buffer.from(txid).reverse().toString("hex")}, less fees than conflicting txs; ${formatMoney(fee)} < ${formatMoney(totalConflictingFee)}`, // BIP-125 Rule 3
        };
      }

      // Rule #4: Additional fee must cover the replacement's own bandwidth.
      // newFee - sumOldFees >= incrementalRelayFee * newVsize
      // (bitcoin-core/src/policy/rbf.cpp:PaysForRBF, line 118)
      const additionalFee = fee - totalConflictingFee;
      const requiredIncrementalFee = BigInt(Math.ceil(this.incrementalRelayFee * vsize));
      if (additionalFee < requiredIncrementalFee) {
        if (siblingEviction) {
          return rbfReject(
            "insufficient fee (including sibling eviction)",
            `rejecting replacement ${displayTxidHex(txid)}, not enough additional fees to relay; ${formatMoney(additionalFee)} < ${formatMoney(requiredIncrementalFee)}`,
          );
        }
        return {
          accepted: false,
          error: `RBF incremental fee ${additionalFee} < required ${requiredIncrementalFee} (${this.incrementalRelayFee} sat/vB * ${vsize} vB) (BIP-125 Rule 4)`,
        };
      }

      // NOTE: No per-conflict fee-rate comparison. Bitcoin Core (policy/rbf.cpp)
      // does NOT require the replacement's fee rate to exceed every individual
      // conflicting tx's fee rate — only the absolute and incremental fee gates
      // above apply.

      // Gate #8 / ImprovesFeerateDiagram (Core 27+ cluster mempool).
      // Reference: bitcoin-core/src/policy/rbf.cpp:127-138 (ImprovesFeerateDiagram),
      //            bitcoin-core/src/util/feefrac.cpp:10-73 (CompareChunks).
      //
      // The replacement must strictly improve the mempool's feerate diagram.
      // "Before" = linearize(affected cluster); "After" = same cluster minus
      // conflicts plus replacement.  After must dominate Before at every
      // cumulative-vsize boundary (CompareChunks(after, before) > 0).
      //
      // Core stages the removals and runs CheckMemPoolPolicyLimits BEFORE the
      // diagram (validation.cpp ReplacementChecks), so a replacement that both
      // breaks the cluster limit and worsens the diagram is "too-large-cluster",
      // and a diagram failure always means the fee was insufficient:
      // "replacement-failed" with the diagram text as the debug message.
      {
        const stagedRemovals = new Set<string>(conflictsToEvict.map((e) => e.txid.toString("hex")));
        const stagedCluster = this.checkClusterSizeLimit(parentTxids, adjWeight, stagedRemovals);
        if (!stagedCluster.valid) {
          return { accepted: false, error: stagedCluster.error };
        }
        const diagramErr = this.improvesFeerateDiagram(
          txid.toString("hex"),
          fee,
          adjWeight,
          parentTxids,
          conflictsToEvict,
        );
        if (diagramErr !== null) {
          return rbfReject("replacement-failed", diagramErr);
        }
      }
    }

    // (9a. TRUC policy runs before the RBF block above, as in Core PreChecks.)

    // 9b. Cluster limits — the ONLY general mempool topology bound.
    //
    // Since Core v31 this REPLACES the ancestor/descendant count+size limits
    // rather than supplementing them: `too-long-mempool-chain` is gone from the
    // Core tree entirely. TRUC/v3's 2-ancestor/2-descendant rule is separate and
    // still enforced above by checkTRUCPolicy.
    //
    // The new tx contributes its sigop-adjusted WEIGHT (`adjWeight`, computed
    // above as max(weight, sigOpCost * 20)) — the same quantity Core hands to
    // TxGraph at txmempool.cpp:1017. Passing `vsize` here would re-introduce the
    // per-tx ceiling and make the gate stricter than Core.
    //
    // For RBF, evaluate against the POST-eviction state: the conflicts (and
    // their descendants gathered above into `conflictsToEvict`) will be
    // removed before the new tx is added, so they must not count toward the
    // cluster's count/weight when checking the limit. Mirrors
    // `m_subpackage.m_changeset->CheckMemPoolPolicyLimits()` in
    // bitcoin-core/src/validation.cpp:1023 (ReplacementChecks).
    //
    // For non-RBF the excluded set is empty and this reduces to the prior
    // behavior. For TRUC, checkTRUCPolicy has already applied its own (stricter)
    // limits with the same eviction semantics.
    const evictedTxidSet = new Set<string>();
    if (isReplacement) {
      for (const e of conflictsToEvict) {
        evictedTxidSet.add(e.txid.toString("hex"));
      }
    }
    // A package checks its cluster as a whole (CheckMemPoolPolicyLimits on
    // the package changeset); a member alone would undercount its parents.
    const clusterResult = inPackage
      ? { valid: true as const, error: undefined }
      : this.checkClusterSizeLimit(parentTxids, adjWeight, evictedTxidSet);
    if (!clusterResult.valid) {
      return { accepted: false, error: clusterResult.error };
    }

    // (No ancestor/descendant count or size gate here by design. Core v31 deleted
    //  MemPoolLimits::{ancestor,descendant}_count enforcement along with the
    //  `too-long-mempool-chain` reject token; the cluster gate above subsumes it,
    //  since a tx's ancestor set and each ancestor's descendant set are both
    //  subsets of the connected component the cluster gate measures.)

    // 2e1. ValidateInputsStandardness: per-input prevScript policy checks.
    //      Mirrors Bitcoin Core's ValidateInputsStandardness() (policy/policy.cpp:214-263),
    //      called from PreChecks (validation.cpp:896-901) after CheckTxInputs.
    //      Three rejections:
    //        - nonstandard prevScript → "bad-txns-nonstandard-inputs"
    //        - witness_unknown prevScript (witness v2-v16) → undefined witness program
    //        - P2SH redeemScript with > MAX_P2SH_SIGOPS (=15) sigops in accurate mode
    {
      const inputsStdResult = validateInputsStandardness(tx, inputUtxos);
      if (!inputsStdResult.ok) {
        return { accepted: false, error: inputsStdResult.reason };
      }
    }

    // 2e. IsWitnessStandard: per-input witness policy checks.
    //     Mirrors Bitcoin Core's IsWitnessStandard() (policy/policy.cpp:265-352).
    //     Called here (after inputUtxos is fully resolved) because we need the
    //     prevout scriptPubKey for each input to classify the witness spend type.
    //     6 gates (Core order):
    //       1. P2A prevScript + any witness → reject
    //       2. P2SH-wrapped: eval scriptSig → get redeemScript; fail/empty → reject
    //       3. Non-witness prevScript + non-empty witness → reject
    //       4. P2WSH v0 32B: witnessScript ≤ 3600; ≤ 100 stack items; each ≤ 80B
    //       5. P2TR v1 32B (!p2sh): annex 0x50 → reject; tapscript leaf 0xc0 → items ≤ 80B; empty stack → reject
    //       6. Coinbase: exempt (checked before addTransaction is called)
    {
      const witnessResult = isWitnessStandard(tx, inputUtxos);
      if (!witnessResult.ok) {
        return { accepted: false, error: witnessResult.reason };
      }
    }

    // 9c. CheckEphemeralSpends (single-tx ATMP path).
    //     Mirrors Bitcoin Core's CheckEphemeralSpends() (policy/ephemeral_policy.cpp:33-95),
    //     called in single-tx ATMP at validation.cpp:1373-1378 with the singleton
    //     package {ptx}.
    //
    //     For every mempool parent with ephemeral dust outputs, the child must
    //     spend all of those dust outpoints. Without this gate in the single-tx
    //     path, a CPFP child that doesn't actually pay for the dust gets in,
    //     and the dust parent becomes unprunable.
    if (!inPackage) {
      const ephemeralSpendResult = checkEphemeralSpends([tx], this.entries);
      if (!ephemeralSpendResult.valid) {
        return { accepted: false, error: ephemeralSpendResult.error };
      }
    }

    if (inPackage?.preChecksOnly) {
      return {
        accepted: true,
        fee,
        vsize,
        adjWeight,
        mempoolParents: parentTxids,
        conflicts: conflictsToEvict,
        directConflicts: conflicts,
      };
    }

    // 7. Script validation
    //
    // Evaluate the assumevalid skip gate before the per-input script loop.
    // For mempool transactions (unconfirmed, at tip height) the ancestor
    // check will always fail (the tx isn't in any confirmed block), so the
    // gate always returns "verify scripts" here. The gate is wired here so
    // that when the IBD path gains script verification (P2-OPT-ROUND-2),
    // the canonical shouldSkipScripts() function fires automatically.
    //
    // NOTE: hotbuns's IBD path (BlockSync.connectBlock) does not currently
    // invoke script verification — this is the separate P2-OPT-ROUND-2 gap
    // "hotbuns has verifyAllInputsParallel defined but never imported; script
    // verification absent from IBD path". Once that is fixed, the assumevalid
    // decision function will fire in the IBD path automatically.
    let skipScripts = false;
    if (this.headerSync && this.params.assumedValid) {
      // Build a pseudo-pindex for the mempool context.
      // Mempool txns are unconfirmed so height is tipHeight+1; hash is
      // unknown — we use an empty hex which will fail the ancestor check,
      // ensuring skipScripts=false for all mempool txns as expected.
      const pindexEntry: AssumeValidBlockEntry = {
        hash: "",
        height: this.tipHeight + 1,
        chainWork: 0n,
      };
      const bestHeader = this.headerSync.getBestHeader();
      const skipResult = shouldSkipScripts({
        pindex: pindexEntry,
        assumedValidHash: this.params.assumedValid,
        getBlockByHash: (hashHex) => {
          const entry = this.headerSync!.getHeader(Buffer.from(hashHex, "hex"));
          if (!entry) return null;
          return { hash: entry.hash.toString("hex"), height: entry.height, chainWork: entry.chainWork };
        },
        getBlockAtHeight: (height) => {
          const entry = this.headerSync!.getHeaderByHeight(height);
          if (!entry) return null;
          return { hash: entry.hash.toString("hex"), height: entry.height, chainWork: entry.chainWork };
        },
        bestHeader: bestHeader
          ? { hash: bestHeader.hash.toString("hex"), height: bestHeader.height, chainWork: bestHeader.chainWork }
          : null,
        minimumChainWork: this.params.nMinimumChainWork,
        // Condition 5 (DoS defense): GetBlockProofEquivalentTime uses the
        // best header's bits.  0 is a safe default → tipProof=0 → equivTime=0
        // → "too recent" → scripts verified (fail-safe).
        bestHeaderBits: bestHeader ? bestHeader.header.bits : 0,
        powTargetSpacing: this.params.targetSpacing,
      });
      skipScripts = skipResult.skip;
    }

    // Mempool uses standard (policy) flags — stricter than consensus block flags.
    // Core PolicyScriptChecks uses STANDARD_SCRIPT_VERIFY_FLAGS, a constant
    // (policy/policy.h:119): the policy flags never depend on the tip height.
    // They used to come from getStandardFlags(tipHeight), whose gates are
    // MAINNET activation heights, so on regtest (tip ~200) no P2SH, witness
    // or NULLFAIL rule applied and a P2WPKH spend with a bad signature was
    // accepted. MEMPOOL_STANDARD_FLAGS is the set getStandardFlags gives
    // once every deployment is active — what mainnet already used.
    const flags = MEMPOOL_STANDARD_FLAGS;

    // All-prevouts (scriptPubKey, amount) of EVERY input, in input order —
    // already resolved above in step 4 (confirmed UTXO set + mempool
    // parents). The BIP-341 sighash commits to sha_amounts /
    // sha_scriptpubkeys over ALL prevouts, so taproot verification needs the
    // full array, not just the input being checked. Mirrors Core
    // CheckInputScripts (validation.cpp:2086-2097), which gathers every
    // spent coin into PrecomputedTransactionData::Init(tx, spent_outputs)
    // before any signature check — on the mempool path just like the block
    // path.
    const prevOuts = inputUtxos.map(({ utxo }) => ({
      scriptPubKey: utxo.scriptPubKey,
      value: utxo.amount,
    }));
    // Shared per-tx taproot sighash cache, reused across the policy and
    // consensus verifyAllInputs passes below — sighashes do not depend on
    // script flags. Core likewise reuses ws.m_precomputed_txdata "across
    // PolicyScriptChecks and ConsensusScriptChecks" (validation.cpp:660-661).
    const taprootSigHashCache: TaprootSigHashCache = {};

    // Helper to verify all inputs under a given flag set. Used twice: once
    // for PolicyScriptChecks (standard flags) and once for
    // ConsensusScriptChecks (consensus block flags).
    // Core CheckInputScripts reports "<token> (<ScriptErrorString>)" with the
    // CScriptCheck debug "input %u of %s (wtxid %s), spending %s:%u"
    // (validation.cpp:2120); hotbuns carries the debug after ": ".
    const txidDisplay = Buffer.from(txid).reverse().toString("hex");
    const wtxidDisplay = Buffer.from(getWTxId(tx)).reverse().toString("hex");
    const scriptFailure = (token: string, i: number, code: string | undefined): string => {
      const prev = tx.inputs[i].prevOut;
      const prevDisplay = Buffer.from(prev.txid).reverse().toString("hex");
      return `${token} (${scriptErrorString(code)}): input ${i} of ${txidDisplay} (wtxid ${wtxidDisplay}), spending ${prevDisplay}:${prev.vout}`;
    };
    const verifyAllInputs = (
      flagSet: ScriptFlags,
      token: string,
    ): { ok: true } | { ok: false; reason: string } => {
      for (let i = 0; i < tx.inputs.length; i++) {
        const { utxo, input } = inputUtxos[i];
        const sigHasher = (subscript: Buffer, hashType: number): Buffer => {
          const witnessProgram = utxo.scriptPubKey;
          const isSegwit =
            (witnessProgram.length === 22 &&
              witnessProgram[0] === 0x00 &&
              witnessProgram[1] === 20) ||
            (witnessProgram.length === 34 &&
              witnessProgram[0] === 0x00 &&
              witnessProgram[1] === 32);
          if (isSegwit || input.witness.length > 0) {
            return sigHashWitnessV0(tx, i, subscript, utxo.amount, hashType);
          } else {
            return sigHashLegacy(tx, i, subscript, hashType);
          }
        };
        // BIP-341 taproot context: key-path AND script-path sighash closures
        // over all prevouts, built by the same helper the block path uses
        // (validation/tx.ts verifyInputSignature). DIV-hotbuns-044: this
        // argument was literally `undefined`, so every P2TR key-path relay
        // spend threw SCRIPT_ERR_TAPROOT_CONTEXT_MISSING and was dropped
        // from the mempool. The interpreter only consults taprootCtx for
        // P2TR scriptPubKeys, so passing it unconditionally is harmless for
        // every other script type.
        const taprootCtx = buildTaprootContext(tx, i, prevOuts, taprootSigHashCache);
        try {
          const valid = verifyScript(
            input.scriptSig,
            utxo.scriptPubKey,
            input.witness,
            flagSet,
            sigHasher,
            taprootCtx,
            { txVersion: tx.version, txLockTime: tx.lockTime, txSequence: input.sequence }
          );
          if (!valid) {
            // A bare false carries no code; Core would name the rule, hotbuns
            // cannot, so it says what Core says for an uncoded failure.
            return { ok: false, reason: scriptFailure(token, i, undefined) };
          }
        } catch (e) {
          // ScriptError (e.g. SCRIPT_ERR_SCHNORR_SIG on an invalid taproot
          // signature) → clean reject reason, mirroring the try/catch the
          // block path keeps around its verifyScript/verifyTaproot calls in
          // validation/tx.ts. Core maps script failures to a
          // TxValidationState reject reason, never an escaping exception.
          // Gate 6: a system fault (OOM, FFI pin failure, ...) is NOT a
          // reject reason — it propagates, so the tx is not put in
          // recent-rejects and its relayer is not penalised.
          if (isSystemFault(e)) throw e;
          return {
            ok: false,
            reason: scriptFailure(token, i, e instanceof ScriptError ? e.code : undefined),
          };
        }
      }
      return { ok: true };
    };

    if (!skipScripts) {
      // PolicyScriptChecks: verify with STANDARD (policy) flags.
      // Mirrors bitcoin-core/src/validation.cpp:1135-1156 — uses
      // STANDARD_SCRIPT_VERIFY_FLAGS, the strictest set, and is the
      // "expensive checks last" gate of ATMP.
      const policyResult = verifyAllInputs(flags, "mempool-script-verify-flag-failed");
      if (!policyResult.ok) {
        return { accepted: false, error: policyResult.reason };
      }

      // ConsensusScriptChecks: re-verify with current-block CONSENSUS flags.
      // Mirrors bitcoin-core/src/validation.cpp:1158-1189. This is a defense-
      // in-depth check that catches bugs where STANDARD_SCRIPT_VERIFY_FLAGS
      // would *accept* a script that the looser MANDATORY/consensus flags would
      // *reject* — historically the STRICTENC flag was incorrectly allowing
      // certain CHECKSIG NOT scripts to pass even though they were invalid.
      // If policy passed but consensus rejects, we still reject (better safe).
      // Cheap to run since the sig cache (when wired) would already have
      // cached the signature verifications.
      // Core: GetBlockScriptFlags(*m_chain.Tip()) — this network's
      // deployment heights, not mainnet's. The tip is never one of the two
      // historic script_flag_exceptions blocks, so no hash is looked up.
      const tipHeight = this.tipHeight;
      const consensusFlagsMask = getScriptFlagsForBlock(
        this.params,
        "",
        tipHeight >= this.params.bip66Height,
        tipHeight >= this.params.bip65Height,
        tipHeight >= this.params.csvHeight,
        tipHeight >= this.params.segwitHeight,
      );
      const consensusFlags = scriptFlagsFromBitmask(consensusFlagsMask);
      // Core CheckInputsFromMempoolAndCache under block flags reports
      // "block-script-verify-flag-failed (...)" (no standard-only flag set).
      const consensusResult = verifyAllInputs(consensusFlags, "block-script-verify-flag-failed");
      if (!consensusResult.ok) {
        return { accepted: false, error: consensusResult.reason };
      }

      // Populate ScriptExecutionCache with the exact consensus flag bitmask
      // verified above (never on skipScripts, failure, testAccept, or coinbase).
      if (!options?.testAccept && !isCoinbase(tx)) {
        this.scriptExecutionCache.insert(
          tx,
          inputUtxos.map((u) => u.utxo),
          consensusFlagsMask,
        );
      }
    }

    // Dry-run path: validation passed but caller only wants a yes/no answer.
    // Do NOT commit anything to the pool (mirrors Core's test_accept=true path)
    // — and that includes evicting RBF conflicts: this return used to come
    // after the eviction below, so a testmempoolaccept of a replacement
    // removed the original from the mempool.
    // Report the base fee + sigop-adjusted vsize the checks above used
    // (Core MempoolAcceptResult m_base_fees / m_vsize), so testmempoolaccept
    // answers the real numbers instead of a placeholder 0.
    if (options?.testAccept) {
      return {
        accepted: true,
        fee,
        vsize,
        adjWeight,
        mempoolParents: parentTxids,
        conflicts: conflictsToEvict,
        directConflicts: conflicts,
      };
    }

    // If this is an RBF replacement, remove all conflicting transactions first.
    // Not on the test_accept path: testmempoolaccept of a replacement must
    // leave the conflicts in the pool (Core never stages removals there).
    if (isReplacement && !options?.testAccept) {
      for (const conflictEntry of conflictsToEvict) {
        // Remove without removing dependents since we're removing all of them
        this.removeTransactionInternal(conflictEntry.txid);
      }
      if (conflictsToEvict.length > 0) {
        this.clusterCacheDirty = true;
      }
    }

    // Calculate ancestor stats before creating entry
    const { ancestorCount, ancestorSize } = this.calculateAncestorStats(parentTxids, vsize);

    // Track ephemeral dust relationships
    const ephemeralDustParents = new Set<string>();
    for (const parentTxidHex of parentTxids) {
      const parent = this.entries.get(parentTxidHex);
      if (parent && parent.hasEphemeralDust) {
        ephemeralDustParents.add(parentTxidHex);
      }
    }

    // Check if this tx has ephemeral dust outputs
    const txHasEphemeralDust = hasEphemeralDust(tx);

    // Create the mempool entry
    // (sigOpCost and vsize are computed early above, after inputs are gathered)
    const entry: MempoolEntry = {
      tx,
      txid,
      wtxid,
      fee,
      feeRate,
      vsize,
      weight,
      addedTime: nowSeconds(),
      height: options?.entryHeight ?? this.tipHeight,
      spentBy: new Set(),
      dependsOn: parentTxids,
      ancestorCount,
      ancestorSize,
      descendantCount: 1, // Only self initially
      descendantSize: vsize,
      clusterId: txidHex, // Will be updated by addToCluster
      miningScore: feeRate, // Will be updated by linearization
      ephemeralDustParents,
      hasEphemeralDust: txHasEphemeralDust,
      sigOpCost,
      spendsCoinbase: inputUtxos.some(
        (u) => !u.isMempool && (u.utxo as UTXOEntry).coinbase === true
      ),
    };

    // Add to mempool
    markTxImmutable(tx);
    this.recordEntryOrder(txidHex, entry);
    this.entries.set(txidHex, entry);
    this.indexWtxid(txidHex, tx, wtxid);
    this.currentSize += vsize;
    this.trackEntryAdded(tx, vsize);

    // Update parent entries' spentBy and descendant stats
    for (const parentTxidHex of parentTxids) {
      const parent = this.entries.get(parentTxidHex);
      if (parent) {
        parent.spentBy.add(txidHex);
      }
    }

    // Update all ancestors' descendant counts
    this.updateAncestorDescendantStats(txidHex, vsize);

    // Add to cluster structure
    this.addToCluster(txidHex, parentTxids);

    // Index the spent outpoints
    for (const input of tx.inputs) {
      const outpointKey = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
      this.outpointIndex.set(outpointKey, txidHex);
    }

    // Evict if over size limit. Core trims on DynamicMemoryUsage()
    // (txmempool.cpp:868); the vsize check is kept as a belt-and-braces
    // lower bound (usage >= vsize always, so it is normally redundant).
    // bypass_limits: the reorg re-accept trims once at the end (Core
    // MaybeUpdateMempoolForReorg -> LimitMempoolSize).
    if (
      !options?.bypassLimits &&
      this.mayBeOverLimit()
    ) {
      this.evict();
    }

    // Emit notification for ZMQ
    if (this.notificationEmitter) {
      const seq = this.mempoolSequence;
      this.mempoolSequence += 1n;
      this.notificationEmitter.emit("txAccepted", tx, seq);
    }

    return {
      accepted: true,
      fee,
      vsize,
      replaced: isReplacement ? conflictsToEvict.map((e) => e.txid.toString("hex")) : [],
    };
  }

  /**
   * Remove a transaction from the mempool.
   *
   * @param txid - The transaction ID to remove
   * @param removeDependents - If true, also remove all dependent transactions (default: true)
   */
  removeTransaction(txid: Buffer, removeDependents: boolean = true): void {
    const txidHex = txid.toString("hex");
    const entry = this.entries.get(txidHex);

    if (!entry) {
      return;
    }

    // If removing dependents, recursively remove children first
    if (removeDependents) {
      for (const childTxidHex of entry.spentBy) {
        const childTxid = Buffer.from(childTxidHex, "hex");
        this.removeTransaction(childTxid, true);
      }
    }

    // Ephemeral anchor cascade: if this tx spends ephemeral dust from a parent,
    // and this is the only child spending that parent's dust, the parent must
    // also be removed (it can't exist in mempool without its dust being spent).
    const ephemeralParentsToRemove: string[] = [];
    for (const parentTxidHex of entry.ephemeralDustParents) {
      const parent = this.entries.get(parentTxidHex);
      if (parent && parent.hasEphemeralDust) {
        // Check if any other child still spends this parent's dust
        let hasOtherChild = false;
        for (const otherChildHex of parent.spentBy) {
          if (otherChildHex !== txidHex && this.entries.has(otherChildHex)) {
            const otherChild = this.entries.get(otherChildHex)!;
            if (otherChild.ephemeralDustParents.has(parentTxidHex)) {
              hasOtherChild = true;
              break;
            }
          }
        }
        if (!hasOtherChild) {
          ephemeralParentsToRemove.push(parentTxidHex);
        }
      }
    }

    // Update ancestors' descendant stats before removing
    const ancestors = this.getAncestorSet(entry.dependsOn);
    for (const ancestorTxidHex of ancestors) {
      const ancestor = this.entries.get(ancestorTxidHex);
      if (ancestor) {
        ancestor.descendantCount -= 1;
        ancestor.descendantSize -= entry.vsize;
      }
    }

    // Remove from parent's spentBy
    for (const parentTxidHex of entry.dependsOn) {
      const parent = this.entries.get(parentTxidHex);
      if (parent) {
        parent.spentBy.delete(txidHex);
      }
    }

    // Remove outpoint index entries
    for (const input of entry.tx.inputs) {
      const outpointKey = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
      this.outpointIndex.delete(outpointKey);
    }

    // Remove from entries
    this.entries.delete(txidHex);
    this.unbroadcastTxids.delete(txidHex);
    this.unindexWtxid(txidHex);
    this.currentSize -= entry.vsize;
    this.trackEntryRemoved(entry.tx, entry.vsize);

    // Mark union-find and cluster cache as dirty
    this.clustersDirty = true;
    this.clusterCacheDirty = true;

    // Emit notification for ZMQ
    if (this.notificationEmitter) {
      const seq = this.mempoolSequence;
      this.mempoolSequence += 1n;
      this.notificationEmitter.emit("txRemoved", txid, seq);
    }

    // Cascade removal of ephemeral dust parents that no longer have their dust spent
    for (const parentTxidHex of ephemeralParentsToRemove) {
      const parentTxid = Buffer.from(parentTxidHex, "hex");
      this.removeTransaction(parentTxid, true);
    }
  }

  /**
   * Remove all transactions confirmed in a block.
   *
   * Also removes any transactions that conflict with the block
   * (double-spends that weren't included).
   */
  removeForBlock(block: Block): void {
    const confirmedTxids = new Set<string>();
    const removedConfirmed: Array<[string, MempoolEntry]> = [];
    const affectedSeeds = new Set<string>();
    const touchedClusterRoots = new Set<string>();
    const unionFindStaleOnEntry = this.clustersDirty || this.clusterCacheDirty;
    let canUpdateClusterCache = !unionFindStaleOnEntry && this.clusterCache.size > 0;

    // First, collect all confirmed txids and remove them
    for (const tx of block.transactions) {
      if (isCoinbase(tx)) continue;

      const txid = getTxId(tx);
      const txidHex = txid.toString("hex");
      confirmedTxids.add(txidHex);

      // A confirmed tx's prioritisation delta is cleared (Core removeForBlock
      // -> ClearPrioritisation, txmempool.cpp:420) so it cannot leak onto a
      // future unrelated tx reusing this txid. Done regardless of whether the
      // tx was actually in our mempool, matching Core.
      this.mapDeltas.delete(txidHex);

      // Remove the transaction (but not its dependents yet - they may also be confirmed)
      const entry = this.entries.get(txidHex);
      if (entry) {
        touchedClusterRoots.add(this.clusters.find(txidHex));
        removedConfirmed.push([txidHex, entry]);

        // Remove outpoint index entries
        for (const input of entry.tx.inputs) {
          const outpointKey = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
          this.outpointIndex.delete(outpointKey);
        }

        // Remove from entries
        this.entries.delete(txidHex);
        this.unbroadcastTxids.delete(txidHex);
        this.unindexWtxid(txidHex);
        this.currentSize -= entry.vsize;
        this.trackEntryRemoved(entry.tx, entry.vsize);
      }
    }

    // Detach confirmed transactions directly from their surviving neighbors in
    // O(|confirmed_edges|) instead of scanning all remaining this.entries.
    for (const [removedHex, removedEntry] of removedConfirmed) {
      for (const parentTxidHex of removedEntry.dependsOn) {
        if (confirmedTxids.has(parentTxidHex)) continue;
        const parent = this.entries.get(parentTxidHex);
        if (parent) {
          parent.spentBy.delete(removedHex);
          affectedSeeds.add(parentTxidHex);
        }
      }
      for (const childTxidHex of removedEntry.spentBy) {
        if (confirmedTxids.has(childTxidHex)) continue;
        const child = this.entries.get(childTxidHex);
        if (child) {
          child.dependsOn.delete(removedHex);
          affectedSeeds.add(childTxidHex);
        }
      }
    }

    // Now check for conflicts (mempool txs that spend inputs used by block txs)
    const conflictingTxids: string[] = [];

    for (const tx of block.transactions) {
      if (isCoinbase(tx)) continue;

      for (const input of tx.inputs) {
        const outpointKey = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
        const spendingTxid = this.outpointIndex.get(outpointKey);

        if (spendingTxid && !confirmedTxids.has(spendingTxid)) {
          conflictingTxids.push(spendingTxid);
        }
      }
    }

    // Remove conflicting transactions (with their dependents)
    for (const txidHex of conflictingTxids) {
      if (this.entries.has(txidHex)) {
        const root = this.clusters.find(txidHex);
        touchedClusterRoots.add(root);
        for (const memberHex of this.clusters.membersOfRoot(root)) {
          if (memberHex !== txidHex && this.entries.has(memberHex)) {
            affectedSeeds.add(memberHex);
          }
        }
      }
      const txid = Buffer.from(txidHex, "hex");
      // Conflicted-out txs also drop their delta (Core removeConflicts ->
      // ClearPrioritisation). Other removal reasons (RBF replace, size-limit
      // eviction, expiry, reorg) preserve the delta so a re-entering tx stays
      // prioritised — hence this is done here and not in removeTransaction.
      this.mapDeltas.delete(txidHex);
      this.removeTransaction(txid, true);
    }

    // Recalculate ancestor/descendant stats only for surviving connected
    // components touched by confirmed or conflicting removals.
    const affectedComponent = this.recalculateAffectedStats(affectedSeeds);
    for (const txidHex of affectedComponent) {
      touchedClusterRoots.add(this.clusters.find(txidHex));
    }

    // Incrementally update UnionFind (and clusterCache when clean) only for
    // clusters touched by removed/conflicting transactions, avoiding O(|mempool|)
    // rebuilds inside ConnectTip when the union-find was clean on entry. When
    // earlier removals (RBF, expire, removeTransaction, etc.) left the cluster
    // state dirty/stale before this call, fall back to rebuildClusters() so
    // untouched clusters are re-derived from the surviving entries.
    if (this.entries.size === 0) {
      this.clusters.clear();
      this.clusterCache.clear();
      this.tailChunkHeap.length = 0;
      this.clusterUsageCorrection = 0;
      this.clusterJoinsSinceRebuild = 0;
      this.clustersDirty = false;
      this.clusterCacheDirty = false;
    } else if (unionFindStaleOnEntry) {
      this.rebuildClusters();
    } else if (touchedClusterRoots.size > 0) {
      const survivingSet = new Set<string>();
      for (const root of touchedClusterRoots) {
        if (canUpdateClusterCache) {
          const oldCluster = this.clusterCache.get(root);
          if (oldCluster) {
            this.clusterCache.delete(root);
            this.clusterUsageCorrection -= coreClusterUsageCorrection(
              oldCluster.txids.size,
              oldCluster.linearization.chunks.length
            );
          } else {
            canUpdateClusterCache = false;
            this.clusterCacheDirty = true;
          }
        }

        const oldMembers = Array.from(this.clusters.membersOfRoot(root));
        for (const id of oldMembers) {
          this.clusters.remove(id);
          if (this.entries.has(id)) {
            survivingSet.add(id);
          }
        }
      }

      for (const id of affectedComponent) {
        if (this.entries.has(id)) {
          this.clusters.remove(id);
          survivingSet.add(id);
        }
      }

      if (survivingSet.size > 0) {
        for (const id of survivingSet) {
          const entry = this.entries.get(id)!;
          if (entry.dependsOn.size === 0) continue;
          for (const parentTxidHex of entry.dependsOn) {
            if (this.entries.has(parentTxidHex)) {
              this.clusters.union(id, parentTxidHex);
            }
          }
        }
        if (canUpdateClusterCache) {
          const subClusters = new Map<string, Set<string>>();
          for (const id of survivingSet) {
            const subRoot = this.clusters.find(id);
            let set = subClusters.get(subRoot);
            if (!set) {
              set = new Set();
              subClusters.set(subRoot, set);
            }
            set.add(id);
          }
          for (const [subRoot, subTxids] of subClusters) {
            this.buildCachedCluster(subRoot, subTxids, true);
          }
        }
      }

      this.clustersDirty = false;
      if (canUpdateClusterCache) {
        this.clusterCacheDirty = false;
      }
    }

    // After a block is connected, reset rolling fee decay timer and set the
    // blockSinceLastRollingFeeBump flag so that GetMinFee() will apply decay
    // going forward.
    // Reference: bitcoin-core/src/txmempool.cpp:426-427
    this.lastRollingFeeUpdate = nowSeconds();
    this.blockSinceLastRollingFeeBump = true;
  }

  /**
   * Recalculate cached ancestor/descendant stats only for the surviving
   * connected components reachable from `seeds` via dependsOn/spentBy edges.
   * Produces bit-identical stats to recalculateAllStats() for every entry in
   * `this.entries` while avoiding O(|mempool|) scans over untouched singletons.
   */
  private recalculateAffectedStats(seeds: Set<string>): Set<string> {
    const component = new Set<string>();
    if (seeds.size === 0) return component;

    const queue: string[] = [];
    for (const txidHex of seeds) {
      if (this.entries.has(txidHex) && !component.has(txidHex)) {
        component.add(txidHex);
        queue.push(txidHex);
      }
    }

    for (let head = 0; head < queue.length; head++) {
      const txidHex = queue[head]!;
      const entry = this.entries.get(txidHex);
      if (!entry) continue;
      for (const parentTxidHex of entry.dependsOn) {
        if (this.entries.has(parentTxidHex) && !component.has(parentTxidHex)) {
          component.add(parentTxidHex);
          queue.push(parentTxidHex);
        }
      }
      for (const childTxidHex of entry.spentBy) {
        if (this.entries.has(childTxidHex) && !component.has(childTxidHex)) {
          component.add(childTxidHex);
          queue.push(childTxidHex);
        }
      }
    }

    for (const txidHex of component) {
      const entry = this.entries.get(txidHex)!;
      entry.ancestorCount = 1;
      entry.ancestorSize = entry.vsize;
      entry.descendantCount = 1;
      entry.descendantSize = entry.vsize;
    }

    for (const txidHex of component) {
      const entry = this.entries.get(txidHex)!;
      if (entry.dependsOn.size === 0) continue;
      const ancestors = this.getAncestorSet(entry.dependsOn);
      let ancestorSize = entry.vsize;
      for (const ancestorTxidHex of ancestors) {
        const ancestor = this.entries.get(ancestorTxidHex);
        if (ancestor) {
          ancestorSize += ancestor.vsize;
          ancestor.descendantCount += 1;
          ancestor.descendantSize += entry.vsize;
        }
      }
      entry.ancestorCount = ancestors.size + 1;
      entry.ancestorSize = ancestorSize;
    }

    return component;
  }

  /**
   * Rebuild the cluster union-find structure from scratch.
   * Called after bulk operations like removeForBlock when union-find was
   * stale on entry. Runs in O(|entries| + |non_singletons|) with zero Map
   * allocations for singletons because UnionFind treats absent keys as
   * implicit size-1 sets.
   */
  private rebuildClusters(): void {
    this.clusters.clear();
    this.clusterCache.clear();
    this.tailChunkHeap.length = 0;
    this.clusterUsageCorrection = 0;
    this.clusterJoinsSinceRebuild = 0;

    // Union only transactions with in-mempool dependencies; singletons stay implicit.
    for (const [txidHex, entry] of this.entries) {
      if (entry.dependsOn.size === 0) continue;
      for (const parentTxidHex of entry.dependsOn) {
        if (this.entries.has(parentTxidHex)) {
          this.clusters.union(txidHex, parentTxidHex);
        }
      }
    }

    this.clustersDirty = false;
    this.clusterCacheDirty = true;
  }

  /**
   * Recalculate all cached ancestor/descendant stats.
   * Called after bulk operations like removeForBlock.
   */
  private recalculateAllStats(): void {
    // Reset all stats
    for (const entry of this.entries.values()) {
      entry.ancestorCount = 1; // Self
      entry.ancestorSize = entry.vsize;
      entry.descendantCount = 1; // Self
      entry.descendantSize = entry.vsize;
    }

    // Recalculate ancestors and descendants in a single pass; skip singletons
    // (dependsOn.size === 0) to avoid allocating 2N temporary sets per block.
    for (const [, entry] of this.entries) {
      if (entry.dependsOn.size === 0) continue;
      const ancestors = this.getAncestorSet(entry.dependsOn);
      let ancestorSize = entry.vsize;
      for (const ancestorTxidHex of ancestors) {
        const ancestor = this.entries.get(ancestorTxidHex);
        if (ancestor) {
          ancestorSize += ancestor.vsize;
          ancestor.descendantCount += 1;
          ancestor.descendantSize += entry.vsize;
        }
      }
      entry.ancestorCount = ancestors.size + 1;
      entry.ancestorSize = ancestorSize;
    }
  }

  /**
   * Core Chainstate::MaybeUpdateMempoolForReorg (validation.cpp) for the
   * transactions of blocks taken off the active chain. The caller is the
   * chain writer (BlockSync, under the chain lock) and has already re-pointed
   * the coin view and the mempool tip at the new tip.
   *
   * `disconnected` is EARLIEST-CONFIRMED FIRST (Core walks the disconnect
   * pool in reverse), so a parent is re-accepted before its child.
   *
   *   1. re-accept each tx through ATMP with bypass_limits; a refused tx is
   *      removeRecursive'd: its in-mempool spenders go with it (they would
   *      otherwise spend an output that exists nowhere);
   *   2. UpdateTransactionsFromBlock: link in-mempool children of the
   *      re-accepted txs (they entered while the parent was confirmed), then
   *      TxGraph::Trim the clusters that link made too large;
   *   3. removeForReorg: drop, with descendants, every entry that at tip+1 is
   *      non-final, sequence-locked or spends an immature coinbase;
   *   4. LimitMempoolSize.
   */
  async updateForReorg(
    disconnected: Transaction[],
    addToMempool: (tx: Transaction) => boolean = () => true,
    entryHeight: (tx: Transaction) => number | undefined = () => undefined
  ): Promise<{ readded: number; refused: number; trimmed: number; removedForReorg: number }> {
    return this.withAtmpLock(() => this.updateForReorgLocked(disconnected, addToMempool, entryHeight));
  }

  private async updateForReorgLocked(
    disconnected: Transaction[],
    addToMempool: (tx: Transaction) => boolean,
    entryHeight: (tx: Transaction) => number | undefined
  ): Promise<{ readded: number; refused: number; trimmed: number; removedForReorg: number }> {
    const readded: string[] = [];
    let refused = 0;
    for (const tx of disconnected) {
      if (isCoinbase(tx)) continue;
      const txidHex = getTxId(tx).toString("hex");
      if (this.entries.has(txidHex)) continue;
      let accepted = false;
      if (addToMempool(tx)) {
        const r = await this.addTransactionLocked(tx, { bypassLimits: true, entryHeight: entryHeight(tx) });
        accepted = r.accepted;
        if (!accepted) {
          console.log(
            `[mempool-reorg] disconnected tx ${txidHex.slice(0, 16)}... not re-accepted (${r.error}); removing its in-mempool descendants`
          );
        }
      }
      if (accepted) {
        readded.push(txidHex);
      } else {
        refused++;
        this.removeRecursiveForTx(tx);
      }
    }
    const trimmed = this.updateTransactionsFromBlock(readded);
    const removedForReorg = await this.removeForReorg();
    if (this.mayBeOverLimit()) {
      this.evict();
    }
    console.log(
      `[mempool-reorg] MaybeUpdateMempoolForReorg: ${disconnected.length} disconnected, ` +
        `${readded.length} re-accepted, ${refused} refused, ${trimmed} trimmed, ` +
        `${removedForReorg} removed for reorg (tip ${this.tipHeight}, mempool ${this.entries.size})`
    );
    return { readded: readded.length, refused, trimmed, removedForReorg };
  }

  /**
   * Core CTxMemPool::removeRecursive(tx): remove `tx` with its descendants;
   * when `tx` is not in the pool (a disconnected tx that was not re-accepted)
   * remove every in-mempool spender of its outputs, with descendants.
   */
  private removeRecursiveForTx(tx: Transaction): void {
    const txid = getTxId(tx);
    const txidHex = txid.toString("hex");
    if (this.entries.has(txidHex)) {
      this.removeTransaction(txid, true);
      return;
    }
    for (let vout = 0; vout < tx.outputs.length; vout++) {
      const spender = this.outpointIndex.get(`${txidHex}:${vout}`);
      if (spender && this.entries.has(spender)) {
        this.removeTransaction(Buffer.from(spender, "hex"), true);
      }
    }
  }

  /**
   * Core CTxMemPool::UpdateTransactionsFromBlock (txmempool.cpp): a
   * re-accepted tx may already have children in the pool, admitted while it
   * was confirmed. Add those parent -> child links, then enforce the cluster
   * limits on the clusters they merge (m_txgraph->Trim(), removal reason
   * SIZELIMIT). Returns the number of transactions trimmed.
   */
  private updateTransactionsFromBlock(readded: string[]): number {
    const links: Array<[string, string]> = [];
    for (const parentHex of readded) {
      const parent = this.entries.get(parentHex);
      if (!parent) continue;
      for (let vout = 0; vout < parent.tx.outputs.length; vout++) {
        const childHex = this.outpointIndex.get(`${parentHex}:${vout}`);
        if (!childHex || childHex === parentHex) continue;
        const child = this.entries.get(childHex);
        if (!child || child.dependsOn.has(parentHex)) continue;
        links.push([parentHex, childHex]);
      }
    }
    if (links.length === 0) return 0;

    // The pre-link clusters and their linearizations: Trim orders each
    // cluster's transactions by their chunk feerate there.
    this.rebuildClusterCache();
    const touched = new Map<string, Cluster>();
    for (const [p, c] of links) {
      for (const id of [p, c]) {
        const root = this.clusters.find(id);
        const cluster = this.clusterCache.get(root);
        if (cluster) touched.set(root, cluster);
      }
    }
    const preLink = Array.from(touched.values());

    for (const [p, c] of links) {
      this.entries.get(p)!.spentBy.add(c);
      this.entries.get(c)!.dependsOn.add(p);
    }
    this.recalculateAllStats();
    this.rebuildClusters();

    const toRemove = this.trimClusters(preLink);
    for (const txidHex of toRemove) {
      if (this.entries.has(txidHex)) {
        this.removeTransaction(Buffer.from(txidHex, "hex"), true);
      }
    }
    // removeTransaction leaves the union-find sets as they were; re-derive
    // them so the trimmed cluster's size is its real member count.
    if (toRemove.length > 0) this.rebuildClusters();
    return toRemove.length;
  }

  /**
   * Core TxGraphImpl::Trim (txgraph.cpp) over the clusters the new links merged.
   * For each merged cluster over MAX_CLUSTER_COUNT / MAX_CLUSTER_SIZE_WEIGHT,
   * build the rudimentary linearization: repeatedly take the highest
   * chunk-feerate transaction whose dependencies are all taken (dependencies
   * = the new links, the existing parent links, and an implicit link between
   * consecutive transactions of each pre-link cluster's linearization). A
   * transaction whose partition (it plus everything it depends on, by union)
   * would break a limit is skipped; everything never taken is removed, so a
   * skipped transaction's descendants go with it.
   */
  private trimClusters(preLink: Cluster[]): string[] {
    type Node = {
      id: string;
      fee: bigint;
      size: number; // chunk size, for the chunk feerate
      weight: number; // sigop-adjusted weight, the cluster size unit
      parents: string[];
      children: string[];
      depsLeft: number;
      included: boolean;
      uf: Node;
      ufCount: number;
      ufWeight: number;
    };
    const nodes = new Map<string, Node>();
    for (const cluster of preLink) {
      let prev: string | null = null;
      for (const chunk of cluster.linearization.chunks) {
        for (const id of this.topologicalSort(chunk.txids)) {
          const entry = this.entries.get(id);
          if (!entry) continue;
          const node = {
            id,
            fee: chunk.totalFee,
            size: chunk.totalVsize,
            weight: this.clusterWeightContribution(entry),
            parents: [] as string[],
            children: [] as string[],
            depsLeft: 0,
            included: false,
            ufCount: 1,
            ufWeight: 0,
          } as Node;
          node.uf = node;
          nodes.set(id, node);
          if (prev !== null) node.parents.push(prev);
          prev = id;
        }
      }
    }
    for (const node of nodes.values()) {
      for (const p of this.entries.get(node.id)!.dependsOn) {
        if (nodes.has(p) && !node.parents.includes(p)) node.parents.push(p);
      }
    }
    for (const node of nodes.values()) {
      for (const p of node.parents) nodes.get(p)!.children.push(node.id);
      node.depsLeft = node.parents.length;
    }
    const find = (n: Node): Node => {
      while (n.uf !== n) {
        n.uf = n.uf.uf;
        n = n.uf;
      }
      return n;
    };
    // FeeFrac order: higher feerate first; equal feerate, smaller size first.
    const better = (a: Node, b: Node): boolean => {
      const l = a.fee * BigInt(b.size);
      const r = b.fee * BigInt(a.size);
      return l !== r ? l > r : a.size < b.size;
    };

    const removed: string[] = [];
    const groups = new Map<string, Node[]>();
    for (const node of nodes.values()) {
      const root = this.clusters.find(node.id);
      if (!groups.has(root)) groups.set(root, []);
      groups.get(root)!.push(node);
    }
    for (const group of groups.values()) {
      let weight = 0;
      for (const n of group) weight += n.weight;
      if (group.length <= MAX_CLUSTER_COUNT && weight <= MAX_CLUSTER_SIZE_WEIGHT) continue;
      const ready = group.filter((n) => n.depsLeft === 0 && n.weight <= MAX_CLUSTER_SIZE_WEIGHT);
      while (ready.length > 0) {
        let bi = 0;
        for (let i = 1; i < ready.length; i++) if (better(ready[i], ready[bi])) bi = i;
        const node = ready.splice(bi, 1)[0];
        node.ufWeight = node.weight;
        const reps = new Set<Node>();
        for (const p of node.parents) reps.add(find(nodes.get(p)!));
        let count = 1;
        let w = node.weight;
        for (const r of reps) {
          count += r.ufCount;
          w += r.ufWeight;
        }
        if (count > MAX_CLUSTER_COUNT || w > MAX_CLUSTER_SIZE_WEIGHT) continue;
        for (const r of reps) {
          r.uf = node;
          node.ufCount += r.ufCount;
          node.ufWeight += r.ufWeight;
        }
        node.included = true;
        for (const c of node.children) {
          const child = nodes.get(c)!;
          if (--child.depsLeft === 0) ready.push(child);
        }
      }
      for (const n of group) if (!n.included) removed.push(n.id);
    }
    return removed;
  }

  /**
   * Core CTxMemPool::removeForReorg with MaybeUpdateMempoolForReorg's
   * filter_final_and_mature (validation.cpp): remove, with descendants, every
   * entry that at tip+1 is non-final (CheckFinalTxAtTip, BIP113), fails its
   * sequence locks (CheckSequenceLocksAtTip, BIP68) or spends a coinbase that
   * is immature at tip+1. A confirmed input missing from the coin view also
   * removes the entry (it can no longer be mined). Returns the number removed.
   */
  async removeForReorg(): Promise<number> {
    if (this.entries.size === 0) return 0;
    const nextHeight = this.tipHeight + 1;
    let tipMTP: number;
    try {
      tipMTP = this.chainMTPProvider ? this.chainMTPProvider.tipMTP() : this.tipMTP;
    } catch (err) {
      if (!(err instanceof MissingAncestorHeaderError)) throw err;
      tipMTP = Number.NaN;
    }
    const enforceBIP68 = this.tipHeight >= (this.params.csvHeight ?? 0);
    const remove: string[] = [];
    for (const [txidHex, entry] of Array.from(this.entries)) {
      const tx = entry.tx;
      // A time-based nLockTime with no MTP available is refused, never
      // guessed (same rule as admission).
      const timeLocked =
        (tx.lockTime >>> 0) >= LOCKTIME_THRESHOLD_MTP &&
        tx.inputs.some((i) => (i.sequence >>> 0) !== SEQUENCE_FINAL);
      if (timeLocked && Number.isNaN(tipMTP)) {
        remove.push(txidHex);
        continue;
      }
      if (!isFinalTx(tx, nextHeight, Number.isNaN(tipMTP) ? 0 : tipMTP)) {
        remove.push(txidHex);
        continue;
      }
      const hasRelativeLock =
        enforceBIP68 &&
        tx.version >= 2 &&
        tx.inputs.some((i) => ((i.sequence >>> 0) & SEQUENCE_LOCKTIME_DISABLE_FLAG) === 0);
      if (!hasRelativeLock && entry.spendsCoinbase === false) continue;
      let bad = false;
      const confs: UTXOConfirmation[] = [];
      for (const input of tx.inputs) {
        if (this.entries.has(input.prevOut.txid.toString("hex"))) {
          confs.push({ height: nextHeight, medianTimePast: tipMTP });
          continue;
        }
        const coin = await this.utxo.getUTXOAsync(input.prevOut);
        if (!coin) {
          bad = true;
          break;
        }
        if (coin.coinbase && nextHeight - coin.height < this.params.coinbaseMaturity) {
          bad = true;
          break;
        }
        if (!hasRelativeLock) continue;
        const seq = input.sequence >>> 0;
        const timeType =
          (seq & SEQUENCE_LOCKTIME_DISABLE_FLAG) === 0 &&
          (seq & SEQUENCE_LOCKTIME_TYPE_FLAG) !== 0;
        let coinMTP = 0;
        if (timeType) {
          try {
            coinMTP = this.chainMTPProvider ? this.chainMTPProvider.coinMTP(coin.height) : tipMTP;
          } catch (err) {
            if (!(err instanceof MissingAncestorHeaderError)) throw err;
            coinMTP = Number.NaN;
          }
          if (Number.isNaN(coinMTP) || Number.isNaN(tipMTP)) {
            bad = true;
            break;
          }
        }
        confs.push({ height: coin.height, medianTimePast: coinMTP });
      }
      if (
        !bad &&
        hasRelativeLock &&
        !checkSequenceLocks(tx, true, nextHeight, Number.isNaN(tipMTP) ? 0 : tipMTP, confs)
      ) {
        bad = true;
      }
      if (bad) remove.push(txidHex);
    }
    const before = this.entries.size;
    for (const txidHex of remove) {
      if (this.entries.has(txidHex)) {
        this.removeTransaction(Buffer.from(txidHex, "hex"), true);
      }
    }
    return before - this.entries.size;
  }

  /**
   * Re-add transactions after a block disconnect (reorg).
   *
   * Attempts to re-add transactions that were previously confirmed
   * but are now unconfirmed due to a chain reorganization.
   *
   * Per-tx accept/reject is logged so the reorg dispatcher can
   * surface partial-refill conditions (Pattern B2) in operator logs
   * without trying to re-thread the result back through the caller
   * chain.
   */
  async readdTransactions(txs: Transaction[]): Promise<void> {
    return this.withAtmpLock(() => this.readdTransactionsLocked(txs));
  }

  private async readdTransactionsLocked(txs: Transaction[]): Promise<void> {
    for (const tx of txs) {
      // Skip coinbase
      if (isCoinbase(tx)) continue;

      // Try to add back to mempool — log failure reason.  Reorg refill
      // is best-effort (Bitcoin Core's MaybeUpdateMempoolForReorg
      // semantics: drop txs that are no longer policy-valid against
      // the new tip).  Surfacing the error helps diagnose Pattern B2
      // partial-refill bugs vs. transient policy mismatches.
      const result = await this.addTransactionLocked(tx);
      if (!result.accepted) {
        const txid = getTxId(tx).toString("hex");
        console.warn(
          `[mempool-readd] tx ${txid.slice(0, 16)}... rejected during reorg refill: ${result.error}`
        );
      }
    }
  }

  /**
   * Re-admit transactions disconnected by a chain reorg WITHOUT
   * re-running input UTXO / script / standardness checks.  Used by
   * the reorg-refill code path (BlockSync.connectBlock detects a
   * tip-prev mismatch and feeds disconnected txs here to mirror
   * Bitcoin Core's MaybeUpdateMempoolForReorg, validation.cpp).
   *
   * Why an unchecked path is needed in hotbuns specifically:
   *
   *   1. hotbuns's IBD-time block connect (BlockSync.connectBlock)
   *      does NOT persist undo data — coreConnectBlockChecks returns
   *      `spentOutputs` but BlockSync drops it (only the chain/state.ts
   *      path persists undo data, and that path is unwired during IBD).
   *      Without persisted undo data, a true UTXO disconnect is
   *      impossible: the inputs that the disconnected txs consumed
   *      cannot be restored to the UTXO set.
   *   2. The full validation that addTransaction runs (input lookup,
   *      script, BIP-68/113, fee) would therefore reject every refill
   *      candidate with "Missing input" because the input UTXOs were
   *      consumed by the now-disconnected blocks but never restored.
   *
   * This unchecked admission is policy-correct for the refill case
   * because the txs WERE valid against the chain that included them
   * (the disconnected blocks) — Core's MaybeUpdateMempoolForReorg
   * makes the same trust assumption (it does run a re-validation but
   * only because Core HAS a proper UTXO disconnect; with that prereq
   * met, all checks pass).  The ancestor/descendant + cluster
   * accounting and indexes are still maintained for getrawmempool /
   * RBF / fee-rate ordering correctness.
   *
   * Cross-impl audit:
   * CORE-PARITY-AUDIT/_mempool-refill-on-reorg-fleet-result-2026-05-05.md
   * Reference: camlcoin lib/sync.ml:2354-2363 (uses checked path
   * because OCaml's reorg has full UTXO disconnect first).
   *
   * Side effect: emits a [mempool-reorg-refill] log line per
   * admission so the corpus harness diagnosis (Pattern B1
   * vs B2 vs ordering) can be cross-referenced against per-impl logs.
   */
  reorgRefillUnchecked(txs: Transaction[]): void {
    for (const tx of txs) {
      if (isCoinbase(tx)) continue;
      const txid = getTxId(tx);
      const txidHex = txid.toString("hex");

      // Idempotency: if already in mempool (e.g. user broadcast
      // arrived between disconnect and refill), skip.  Mirrors
      // addTransaction's "already in mempool" guard.
      if (this.entries.has(txidHex)) continue;

      const weight = getTxWeight(tx);
      const vsize = getTxVSize(tx);
      // Fee + feeRate cannot be computed without the input UTXO set.
      // Use 0 (sentinel) — getrawmempool returns the txid which is
      // what the corpus harness checks; ordering uses miningScore
      // which we set to 0 too, so refill txs sort to the end (mining
      // selection prefers paying txs).
      const fee = 0n;
      const feeRate = 0;

      const wtxid = getWTxId(tx);
      const entry: MempoolEntry = {
        tx,
        txid,
        wtxid,
        fee,
        feeRate,
        vsize,
        weight,
        addedTime: nowSeconds(),
        height: this.tipHeight,
        spentBy: new Set<string>(),
        dependsOn: new Set<string>(), // unchecked path: no parent tracking
        ancestorCount: 1,
        ancestorSize: vsize,
        descendantCount: 1,
        descendantSize: vsize,
        clusterId: txidHex,
        miningScore: 0,
        ephemeralDustParents: new Set<string>(),
        hasEphemeralDust: false,
        sigOpCost: 0,
      };

      markTxImmutable(tx);
      this.recordEntryOrder(txidHex, entry);
      this.entries.set(txidHex, entry);
      this.clustersDirty = true;
      this.clusterCacheDirty = true;
      this.indexWtxid(txidHex, tx, wtxid);
      this.currentSize += vsize;
      this.trackEntryAdded(tx, vsize);

      // Index spent outpoints so a later RBF / double-spend would
      // surface this entry as a conflict (defence-in-depth).
      for (const input of tx.inputs) {
        const outpointKey = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
        this.outpointIndex.set(outpointKey, txidHex);
      }

      console.log(
        `[mempool-reorg-refill] re-admitted disconnected tx ${txidHex.slice(0, 16)}... (vsize=${vsize})`
      );
    }
  }

  /**
   * Get transactions sorted by fee rate (descending) for block template.
   */
  getTransactionsByFeeRate(): MempoolEntry[] {
    const entries = Array.from(this.entries.values());

    // FIX-72: rank by MODIFIED fee rate (base + prioritisetransaction delta),
    // not the raw base fee rate. This is the entry's own single-entry mining
    // rank — an operator-prioritised low-base-fee tx now surfaces ahead of a
    // higher-base-fee peer, matching Core (txmempool.cpp:636-643 drives mining
    // off GetModifiedFee). Un-prioritised txs (delta 0) compare on entry.feeRate
    // exactly, so their relative order is unchanged. Multi-ancestor delta
    // folding is the W106 G8 separate follow-up.
    entries.sort((a, b) => this.getEntryModifiedFeeRate(b) - this.getEntryModifiedFeeRate(a));

    return entries;
  }

  /**
   * Get a transaction from the mempool by txid.
   */
  getTransaction(txid: Buffer): MempoolEntry | null {
    const txidHex = txid.toString("hex");
    return this.entries.get(txidHex) ?? null;
  }

  /**
   * Ancestor/descendant accounting and parent/child lists for one entry, as
   * Core's entryToJSON reports them (rpc/mempool.cpp).
   *
   * Computed from the live graph rather than the cached ancestor/descendant
   * fields, as Core does (CTxMemPool::CalculateAncestorData /
   * CalculateDescendantData walk the txgraph): counts, sizes and fees cover
   * the full transitive set including the entry itself, and fees are
   * MODIFIED fees (prioritisetransaction deltas included).
   *
   * depends: in-mempool parents' txids, display hex, sorted as strings
   *   (Core collects them in a std::set<std::string>).
   * spentby: children's txids, display hex, sorted by the txid's internal
   *   byte order (Core GetChildren sorts by CompareIteratorByHash).
   */
  getEntryRelatives(txid: Buffer): MempoolEntryRelatives | null {
    const txidHex = txid.toString("hex");
    const entry = this.entries.get(txidHex);
    if (!entry) return null;

    const sum = (set: Set<string>): { count: number; size: number; fees: bigint } => {
      let size = entry.vsize;
      let fees = this.getModifiedFee(entry.txid);
      let count = 1;
      for (const hex of set) {
        const e = this.entries.get(hex);
        if (!e) continue;
        count++;
        size += e.vsize;
        fees += this.getModifiedFee(e.txid);
      }
      return { count, size, fees };
    };

    const inPool = (set: Set<string>): string[] =>
      Array.from(set).filter((hex) => this.entries.has(hex));
    const toDisplay = (hex: string): string =>
      Buffer.from(hex, "hex").reverse().toString("hex");

    const ancestors = sum(this.getAncestorSet(entry.dependsOn));
    const descendants = sum(this.getDescendantSet(txidHex));

    return {
      ancestorCount: ancestors.count,
      ancestorSize: ancestors.size,
      ancestorFees: ancestors.fees,
      descendantCount: descendants.count,
      descendantSize: descendants.size,
      descendantFees: descendants.fees,
      depends: inPool(entry.dependsOn).map(toDisplay).sort(),
      // Internal hex compares like the internal bytes (memcmp order).
      spentby: inPool(entry.spentBy).sort().map(toDisplay),
    };
  }

  /**
   * Check if a transaction exists in the mempool.
   */
  hasTransaction(txid: Buffer): boolean {
    return this.entries.has(txid.toString("hex"));
  }

  /**
   * Hex-keyed variant of {@link hasTransaction}. The mempool is keyed by txid
   * hex internally, so callers on the per-announcement hot path (BlockSync's
   * AlreadyHaveTx equivalent) can probe without allocating a 32-byte Buffer
   * just to have it converted straight back to hex.
   */
  hasTxidHex(txidHex: string): boolean {
    return this.entries.has(txidHex);
  }

  /**
   * O(1) wtxid membership test (BIP-339 relay). See {@link wtxidIndex}.
   */
  hasWtxidHex(wtxidHex: string): boolean {
    return this.wtxidIndex.has(wtxidHex);
  }

  /**
   * Resolve a witness txid to the pool entry it names, or null. O(1).
   */
  getTransactionByWtxidHex(wtxidHex: string): MempoolEntry | null {
    const txidHex = this.wtxidIndex.get(wtxidHex);
    if (txidHex === undefined) return null;
    return this.entries.get(txidHex) ?? null;
  }

  /**
   * Register a pool entry in the wtxid index. Called at every `entries.set`.
   * Computes the wtxid once, on admission, instead of once per announcement.
   */
  private indexWtxid(txidHex: string, tx: Transaction, precomputedWtxid?: Buffer): void {
    const wtxid = precomputedWtxid ?? getWTxId(tx);
    const wtxidHex = wtxid.toString("hex");
    const entry = this.entries.get(txidHex);
    if (entry) {
      entry.wtxid = wtxid;
    }
    // Re-indexing the SAME txid with a DIFFERENT witness (witness malleation
    // produces an identical txid but a different wtxid) must retire the old
    // wtxid key, or `wtxidIndex[oldWtxid] -> txidHex` survives as a stale
    // entry. That is not cosmetic: alreadyHaveInv would then report a false
    // "already have" for the stale wtxid and we would silently skip requesting
    // a transaction we do not hold under that wtxid, and a getdata MSG_WTX for
    // it would be answered with the wrong-witness transaction.
    // Reachable via the async TOCTOU in addTransaction (the duplicate check at
    // :1490 is followed by an await before the insert), and via
    // sendrawtransaction and mempool reload, which the cli.ts latch does not
    // cover. Found by adversarial review of this very change.
    const previousWtxid = this.txidToWtxid.get(txidHex);
    if (previousWtxid !== undefined && previousWtxid !== wtxidHex) {
      this.wtxidIndex.delete(previousWtxid);
    }
    this.wtxidIndex.set(wtxidHex, txidHex);
    this.txidToWtxid.set(txidHex, wtxidHex);
  }

  /**
   * Drop a pool entry from the wtxid index. Called at every `entries.delete`.
   * Uses the stored inverse mapping so removal costs no hashing.
   */
  private unindexWtxid(txidHex: string): void {
    const wtxidHex = this.txidToWtxid.get(txidHex);
    if (wtxidHex !== undefined) {
      // Guard against a same-txid replacement having re-pointed the wtxid
      // entry at a different (or the same) txid before this removal ran.
      if (this.wtxidIndex.get(wtxidHex) === txidHex) {
        this.wtxidIndex.delete(wtxidHex);
      }
      this.txidToWtxid.delete(txidHex);
    }
  }

  /**
   * Get all transaction IDs in the mempool.
   */
  getAllTxids(): Buffer[] {
    return Array.from(this.entries.keys()).map((hex) => Buffer.from(hex, "hex"));
  }

  /**
   * Iterate over all entries in the mempool without allocating a copy.
   * Used by BIP-152 compact block reconstruction (PartiallyDownloadedBlock.fillFromMempool).
   */
  getAllEntries(): Iterable<MempoolEntry> {
    return this.entries.values();
  }

  // ==========================================================================
  // Prioritisation (PrioritiseTransaction / mapDeltas / GetModifiedFee)
  // Reference: bitcoin-core/src/txmempool.cpp:630 (PrioritiseTransaction),
  //   :657 (ApplyDelta), :673 (GetPrioritisedTransactions), and
  //   kernel/mempool_entry.h GetModifiedFee/UpdateModifiedFee.
  // ==========================================================================

  /**
   * int64 saturating add — Core uses SaturatingAdd on CAmount (int64) so that
   * extreme stacked deltas clamp instead of overflowing. fee_delta is a signed
   * 64-bit satoshi value.
   */
  private static saturatingAddI64(a: bigint, b: bigint): bigint {
    const I64_MAX = 9_223_372_036_854_775_807n;
    const I64_MIN = -9_223_372_036_854_775_808n;
    const sum = a + b;
    if (sum > I64_MAX) return I64_MAX;
    if (sum < I64_MIN) return I64_MIN;
    return sum;
  }

  /**
   * Apply a fee-priority delta for *txid* (Core: PrioritiseTransaction).
   *
   * Accumulates onto any existing delta (saturating int64 add). The txid may
   * name a transaction not currently in the mempool: Core stores the delta
   * anyway so a later-arriving tx is prioritised. When the net delta returns
   * to 0 the entry is erased from the map (Core txmempool.cpp:644-653).
   *
   * @param txid internal-order txid bytes (the mempool's keying order).
   * @param deltaSats satoshis to add (negative subtracts). Signed int64.
   */
  prioritiseTransaction(txid: Buffer, deltaSats: bigint): void {
    const txidHex = txid.toString("hex");
    const current = this.mapDeltas.get(txidHex) ?? 0n;
    const newDelta = Mempool.saturatingAddI64(current, deltaSats);
    if (newDelta === 0n) {
      this.mapDeltas.delete(txidHex);
    } else {
      this.mapDeltas.set(txidHex, newDelta);
    }
    // The delta feeds the modified-fee mining rank + eviction via the cluster
    // cache; invalidate so getMiningScore()/linearizeCluster() recompute. Core
    // UpdateModifiedFee likewise re-sorts the entry in-place (txmempool.cpp:636).
    this.clusterCacheDirty = true;
  }

  /**
   * Modified fee for *txid* = base fee + stored delta (Core GetModifiedFee).
   * Returns the base fee unchanged when no delta is set. If the tx is not in
   * the mempool the base is 0, so the result is just the stored delta.
   *
   * @param txid internal-order txid bytes.
   */
  getModifiedFee(txid: Buffer): bigint {
    const txidHex = txid.toString("hex");
    const entry = this.entries.get(txidHex);
    const base = entry ? entry.fee : 0n;
    const delta = this.mapDeltas.get(txidHex) ?? 0n;
    return base + delta;
  }

  /**
   * Modified fee for an in-mempool *entry* = base fee + stored delta, clamped
   * at 0 on net-negative (Core GetModifiedFee never goes negative in the
   * mining/eviction comparators — kernel/mempool_entry.h). Takes the entry by
   * reference so callers in the hot linearization/sort paths avoid a second
   * map lookup. When no delta is set this returns `entry.fee` unchanged, which
   * keeps un-prioritised txs byte-identical to the pre-delta behaviour.
   *
   * FIX-72 (mirrors rustoshi get_modified_fee, mempool.rs:3372): the entry's
   * OWN single-entry mining rank + eviction pick consult this. Multi-ancestor
   * delta folding (an ancestor's delta propagating into a descendant's
   * cluster/ancestor score) is the W106 G8 separate follow-up and is NOT done
   * here — chunk merges still aggregate raw `entry.fee`.
   */
  private getEntryModifiedFee(entry: MempoolEntry): bigint {
    const delta = this.mapDeltas.get(entry.txid.toString("hex")) ?? 0n;
    if (delta === 0n) return entry.fee;
    const modified = entry.fee + delta;
    return modified > 0n ? modified : 0n;
  }

  /**
   * Modified fee *rate* (sat/vB) for an in-mempool *entry* = modified fee /
   * vsize. This is the per-entry rank used by the block-template selection sort
   * and by each transaction's seed chunk in cluster linearization (which in
   * turn drives both `miningScore` and the eviction tail-chunk pick). For an
   * un-prioritised tx this equals `entry.feeRate` exactly.
   */
  private getEntryModifiedFeeRate(entry: MempoolEntry): number {
    const delta = this.mapDeltas.get(entry.txid.toString("hex")) ?? 0n;
    if (delta === 0n) return entry.feeRate;
    if (entry.vsize <= 0) return entry.feeRate;
    return Number(this.getEntryModifiedFee(entry)) / entry.vsize;
  }

  /** Core AddUnbroadcastTx: only meaningful for a tx that is in the pool. */
  addUnbroadcastTx(txid: Buffer): void {
    const txidHex = txid.toString("hex");
    if (this.entries.has(txidHex)) this.unbroadcastTxids.add(txidHex);
  }

  /** Core RemoveUnbroadcastTx. */
  removeUnbroadcastTx(txid: Buffer): void {
    this.unbroadcastTxids.delete(txid.toString("hex"));
  }

  /** Core IsUnbroadcastTx. */
  isUnbroadcast(txid: Buffer): boolean {
    return this.unbroadcastTxids.has(txid.toString("hex"));
  }

  /** Core GetUnbroadcastTxs: internal-order txid hex snapshot. */
  getUnbroadcastTxs(): Set<string> {
    return new Set(this.unbroadcastTxids);
  }

  /**
   * Return the full mapDeltas snapshot (internal-order txid hex -> delta) for
   * persistence (mempool.dat). Caller owns the copy.
   */
  getFeeDeltas(): Map<string, bigint> {
    return new Map(this.mapDeltas);
  }

  /**
   * Restore a single fee delta on load from mempool.dat. Unlike
   * prioritiseTransaction this is an absolute set (the persisted value is
   * already the accumulated net delta), and a 0 value is ignored.
   *
   * @param txid internal-order txid bytes.
   */
  loadFeeDelta(txid: Buffer, deltaSats: bigint): void {
    if (deltaSats === 0n) return;
    this.mapDeltas.set(txid.toString("hex"), deltaSats);
    this.clusterCacheDirty = true;
  }

  /**
   * Per-tx delta info for the getprioritisedtransactions RPC. Mirrors Core
   * CTxMemPool::GetPrioritisedTransactions (txmempool.cpp:673): one record per
   * mapDeltas entry, with modified_fee present only when the tx is in mempool.
   * Returned txids are in internal byte order; the RPC layer reverses to
   * display order for the JSON keys.
   */
  getPrioritisedTransactions(): Array<{
    txid: Buffer;
    feeDelta: bigint;
    inMempool: boolean;
    modifiedFee: bigint | null;
  }> {
    const result: Array<{
      txid: Buffer;
      feeDelta: bigint;
      inMempool: boolean;
      modifiedFee: bigint | null;
    }> = [];
    for (const [txidHex, delta] of this.mapDeltas) {
      const entry = this.entries.get(txidHex);
      const inMempool = entry !== undefined;
      result.push({
        txid: Buffer.from(txidHex, "hex"),
        feeDelta: delta,
        inMempool,
        modifiedFee: inMempool ? entry!.fee + delta : null,
      });
    }
    return result;
  }

  /**
   * Drop *txid*'s prioritisation delta (Core ClearPrioritisation). Called when
   * a tx confirms in a block so its delta does not leak onto a future
   * unrelated tx that happens to reuse the txid. Other removal reasons
   * (RBF replace, size-limit eviction, expiry, reorg) preserve the delta.
   *
   * @param txid internal-order txid bytes.
   */
  clearPrioritisation(txid: Buffer): void {
    if (this.mapDeltas.delete(txid.toString("hex"))) {
      this.clusterCacheDirty = true;
    }
  }

  /**
   * Check if a transaction is already confirmed in the blockchain.
   *
   * A transaction is considered confirmed if at least one of its outputs
   * exists in the UTXO set (or was spent after being confirmed).
   * We check output 0 as a heuristic - if the tx was confirmed, at least
   * one output must have been created.
   *
   * @param txid The transaction ID to check
   * @returns true if the transaction appears to be confirmed
   */
  async isTransactionConfirmed(txid: Buffer): Promise<boolean> {
    // Check if output 0 exists in the UTXO set
    // If it does, the transaction is confirmed (output exists)
    const utxoExists = await this.utxo.hasUTXOAsync({ txid, vout: 0 });
    return utxoExists;
  }

  /**
   * Check if a transaction conflicts with existing mempool entries.
   *
   * A conflict occurs when the transaction spends an output that is
   * already spent by another mempool transaction (double-spend).
   */
  private checkConflicts(tx: Transaction): MempoolEntry[] {
    const conflicts: MempoolEntry[] = [];

    for (const input of tx.inputs) {
      const outpointKey = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
      const spendingTxid = this.outpointIndex.get(outpointKey);

      if (spendingTxid) {
        const entry = this.entries.get(spendingTxid);
        if (entry && !conflicts.includes(entry)) {
          conflicts.push(entry);
        }
      }
    }

    return conflicts;
  }

  /** Core CTxMemPool::GetUniqueClusterCount: distinct clusters among `entries`. */
  private uniqueClusterCount(entries: Iterable<MempoolEntry>): number {
    const roots = new Set<string>();
    for (const e of entries) roots.add(this.clusters.find(e.txid.toString("hex")));
    return roots.size;
  }

  // checkAncestorLimits() was REMOVED here (Wave A, cluster limits).
  //
  // It enforced four gates that Bitcoin Core v31 deleted outright: ancestor
  // count (25), ancestor vsize (101,000 vB), per-ancestor descendant count (25)
  // and per-ancestor descendant vsize (101,000 vB), all emitting the
  // `too-long-mempool-chain` reject token. That token no longer appears anywhere
  // in the Core tree; the cluster count/weight gate in checkClusterSizeLimit is
  // now the sole general topology bound, and it is strictly wider-scoped (it
  // measures the whole connected component, of which the ancestor set and each
  // ancestor's descendant set are subsets), so removing these gates cannot leave
  // a cluster unbounded in either count or size.
  //
  // calculateAncestorStats() is retained — the ancestorCount/ancestorSize fields
  // on MempoolEntry are still populated for RPC reporting (getmempoolentry) and
  // mining/linearization, they are simply no longer an admission gate.
  //
  // TRUC/v3's 2-ancestor / 2-descendant limits are unaffected: see
  // checkTRUCPolicy below and TRUC_ANCESTOR_LIMIT / TRUC_DESCENDANT_LIMIT.

  /**
   * Check TRUC (v3) policy rules for a transaction.
   *
   * Rules for nVersion === 3 transactions:
   * 1. A v3 tx can have at most 1 unconfirmed ancestor (parent) in the mempool.
   * 2. A v3 tx can have at most 1 unconfirmed descendant (child).
   * 3. A v3 child tx must be at most 1000 vbytes.
   * 4. A v3 parent can be up to standard size (TRUC_MAX_VSIZE = 10000).
   * 5. v3 transactions are always replaceable (implicit RBF signaling).
   * 6. A v3 child can replace an existing v3 child of the same parent without
   *    the normal RBF fee-rate rule (sibling eviction).
   * 7. Non-v3 transactions cannot spend unconfirmed v3 outputs;
   *    v3 transactions cannot spend unconfirmed non-v3 outputs.
   *
   * @returns Result with optional siblingToEvict txid for sibling eviction
   */
  private checkTRUCPolicy(
    tx: Transaction,
    vsize: number,
    parentTxids: Set<string>,
    conflicts: MempoolEntry[],
    isReplacement: boolean
  ): { valid: boolean; error?: string; siblingToEvict?: string } {
    const isV3 = tx.version === TRUC_VERSION;

    // Get mempool parents (those that are in the mempool)
    const mempoolParents: MempoolEntry[] = [];
    for (const parentTxidHex of parentTxids) {
      const parent = this.entries.get(parentTxidHex);
      if (parent) {
        mempoolParents.push(parent);
      }
    }

    // Rule 7: Check version inheritance between this tx and its mempool parents
    for (const parent of mempoolParents) {
      const parentIsV3 = parent.tx.version === TRUC_VERSION;

      if (isV3 && !parentIsV3) {
        // v3 tx cannot spend unconfirmed non-v3 outputs
        return {
          valid: false,
          error: `version=3 tx cannot spend from non-version=3 unconfirmed tx ${parent.txid.toString("hex").slice(0, 16)}...`,
        };
      }

      if (!isV3 && parentIsV3) {
        // non-v3 tx cannot spend unconfirmed v3 outputs
        return {
          valid: false,
          error: `non-version=3 tx cannot spend from version=3 unconfirmed tx ${parent.txid.toString("hex").slice(0, 16)}...`,
        };
      }
    }

    // The rest of the rules only apply to v3 transactions
    if (!isV3) {
      return { valid: true };
    }

    // Rule 4: v3 tx must be within TRUC_MAX_VSIZE
    if (vsize > TRUC_MAX_VSIZE) {
      return {
        valid: false,
        error: `version=3 tx is too big: ${vsize} > ${TRUC_MAX_VSIZE} vbytes`,
      };
    }

    // Rule 1: v3 tx can have at most 1 unconfirmed ancestor (parent) in mempool
    // With TRUC_ANCESTOR_LIMIT = 2, that means parent + self
    if (mempoolParents.length > 1) {
      return {
        valid: false,
        error: `version=3 tx would have too many ancestors: ${mempoolParents.length + 1} > ${TRUC_ANCESTOR_LIMIT}`,
      };
    }

    // If there's a mempool parent, ensure it doesn't also have an ancestor.
    // Mirrors Bitcoin Core SingleTRUCChecks: GetAncestorCount(parent) + 1 > TRUC_ANCESTOR_LIMIT.
    // ancestorCount includes the parent itself, so ancestorCount >= 2 means parent has an ancestor.
    if (mempoolParents.length === 1) {
      const parent = mempoolParents[0];
      // ancestorCount includes the parent itself; > 1 means parent itself has an unconfirmed ancestor.
      // Equivalent to Core's GetAncestorCount(mempool_parents[0]) + 1 > TRUC_ANCESTOR_LIMIT (= 2).
      if (parent.ancestorCount > 1) {
        return {
          valid: false,
          error: `version=3 tx would have too many ancestors`,
        };
      }

      // Rule 3: If this is a child (has unconfirmed parent), it must be small
      if (vsize > TRUC_CHILD_MAX_VSIZE) {
        return {
          valid: false,
          error: `version=3 child tx is too big: ${vsize} > ${TRUC_CHILD_MAX_VSIZE} vbytes`,
        };
      }

      // Rule 2: Check descendant limit for the parent.
      // Mirrors Bitcoin Core SingleTRUCChecks:
      //   if (pool.GetDescendantCount(parent_entry) + 1 > TRUC_DESCENDANT_LIMIT && !child_will_be_replaced)
      // GetDescendantCount includes the entry itself, so GetDescendantCount = 1 means no children.
      // We use parent.descendantCount (cached, transitive) as the primary count, and scan spentBy
      // only to identify the sibling candidate for eviction.
      const parentTxidHex = parent.txid.toString("hex");

      // Collect conflict txids so we can credit replacements.
      const conflictTxids = new Set(conflicts.map((c) => c.txid.toString("hex")));

      // Count conflicts that are direct children of the parent (will be removed).
      let conflictedChildCount = 0;
      let existingChild: MempoolEntry | undefined;
      for (const childTxidHex of parent.spentBy) {
        const child = this.entries.get(childTxidHex);
        if (conflictTxids.has(childTxidHex)) {
          conflictedChildCount++;
        } else if (child) {
          // Track the non-conflict child as a sibling candidate.
          existingChild = child;
        }
      }

      // parent.descendantCount includes the parent itself. Subtract 1 (self) to get
      // number of existing descendants. Subtract conflicted children that will be evicted.
      // If after accounting for replacements the count is >= 1, we already have a child.
      const currentDescendants = (parent.descendantCount - 1) - conflictedChildCount;

      // If parent already has a descendant that isn't being replaced
      if (currentDescendants >= 1) {
        // Sibling eviction: if there's exactly one existing v3 child, we can evict it.
        // Mirrors Bitcoin Core SingleTRUCChecks (policy/truc_policy.cpp):
        //   consider_sibling_eviction = (GetDescendantCount(parent) == 2)
        //                            && (GetAncestorCount(sibling) == 2)
        // The ancestor count guard (ancestorCount === 2) rejects sibling eviction
        // when the sibling itself has extra ancestors (e.g. after a reorg), which
        // Core also refuses in that case.
        if (
          currentDescendants === 1 &&
          existingChild &&
          existingChild.descendantCount === 1 && // sibling has no grandchildren
          existingChild.ancestorCount === 2       // sibling has exactly 1 mempool ancestor (the shared parent)
        ) {
          // Allow sibling eviction - return the sibling to be evicted
          return {
            valid: false,
            error: `version=3 tx would exceed descendant limit`,
            siblingToEvict: existingChild.txid.toString("hex"),
          };
        }

        return {
          valid: false,
          error: `version=3 tx would exceed descendant limit: parent ${parentTxidHex.slice(0, 16)}... already has ${currentDescendants} descendant(s)`,
        };
      }
    }

    return { valid: true };
  }

  /**
   * Calculate ancestor count and size for a new transaction.
   */
  private calculateAncestorStats(
    parentTxids: Set<string>,
    newTxVsize: number
  ): { ancestorCount: number; ancestorSize: number } {
    const ancestors = this.getAncestorSet(parentTxids);

    let ancestorSize = newTxVsize; // Include self
    for (const txidHex of ancestors) {
      const entry = this.entries.get(txidHex);
      if (entry) {
        ancestorSize += entry.vsize;
      }
    }

    return {
      ancestorCount: ancestors.size + 1, // +1 for self
      ancestorSize,
    };
  }

  /**
   * Get the set of all ancestor txids (not including self).
   */
  private getAncestorSet(parentTxids: Set<string>): Set<string> {
    const ancestors = new Set<string>();
    const queue = Array.from(parentTxids);

    while (queue.length > 0) {
      const txidHex = queue.shift()!;

      if (ancestors.has(txidHex)) continue;
      ancestors.add(txidHex);

      const entry = this.entries.get(txidHex);
      if (entry) {
        for (const parentTxidHex of entry.dependsOn) {
          if (!ancestors.has(parentTxidHex)) {
            queue.push(parentTxidHex);
          }
        }
      }
    }

    return ancestors;
  }

  /**
   * Update all ancestors' descendant counts when a new tx is added.
   */
  private updateAncestorDescendantStats(newTxidHex: string, newTxVsize: number): void {
    const entry = this.entries.get(newTxidHex);
    if (!entry) return;

    const ancestors = this.getAncestorSet(entry.dependsOn);
    for (const ancestorTxidHex of ancestors) {
      const ancestor = this.entries.get(ancestorTxidHex);
      if (ancestor) {
        ancestor.descendantCount += 1;
        ancestor.descendantSize += newTxVsize;
      }
    }
  }

  /**
   * Count the number of descendants for a transaction (using BFS, not cache).
   * This is used for verification/debugging.
   */
  private countDescendants(txidHex: string): number {
    const descendants = new Set<string>();
    const queue: string[] = [];

    const entry = this.entries.get(txidHex);
    if (!entry) return 0;

    for (const childTxidHex of entry.spentBy) {
      queue.push(childTxidHex);
    }

    while (queue.length > 0) {
      const childTxidHex = queue.shift()!;

      if (descendants.has(childTxidHex)) continue;
      descendants.add(childTxidHex);

      const childEntry = this.entries.get(childTxidHex);
      if (childEntry) {
        for (const grandchildTxidHex of childEntry.spentBy) {
          if (!descendants.has(grandchildTxidHex)) {
            queue.push(grandchildTxidHex);
          }
        }
      }
    }

    return descendants.size;
  }

  /**
   * Get the set of all descendant txids (not including self).
   * Used for RBF to calculate total eviction count.
   */
  private getDescendantSet(txidHex: string): Set<string> {
    const descendants = new Set<string>();
    const queue: string[] = [];

    const entry = this.entries.get(txidHex);
    if (!entry) return descendants;

    for (const childTxidHex of entry.spentBy) {
      queue.push(childTxidHex);
    }

    while (queue.length > 0) {
      const childTxidHex = queue.shift()!;

      if (descendants.has(childTxidHex)) continue;
      descendants.add(childTxidHex);

      const childEntry = this.entries.get(childTxidHex);
      if (childEntry) {
        for (const grandchildTxidHex of childEntry.spentBy) {
          if (!descendants.has(grandchildTxidHex)) {
            queue.push(grandchildTxidHex);
          }
        }
      }
    }

    return descendants;
  }

  /**
   * Remove a transaction from the mempool without removing dependents.
   * Used internally by RBF when we're removing all conflicts at once.
   */
  private removeTransactionInternal(txid: Buffer, callerRepairsCluster: boolean = false): void {
    const txidHex = txid.toString("hex");
    const entry = this.entries.get(txidHex);

    if (!entry) {
      return;
    }

    // Update ancestors' descendant stats before removing
    const ancestors = this.getAncestorSet(entry.dependsOn);
    for (const ancestorTxidHex of ancestors) {
      const ancestor = this.entries.get(ancestorTxidHex);
      if (ancestor) {
        ancestor.descendantCount -= 1;
        ancestor.descendantSize -= entry.vsize;
      }
    }

    // Remove from parent's spentBy
    for (const parentTxidHex of entry.dependsOn) {
      const parent = this.entries.get(parentTxidHex);
      if (parent) {
        parent.spentBy.delete(txidHex);
      }
    }

    // Remove outpoint index entries
    for (const input of entry.tx.inputs) {
      const outpointKey = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
      this.outpointIndex.delete(outpointKey);
    }

    // Remove from entries
    this.entries.delete(txidHex);
    this.unbroadcastTxids.delete(txidHex);
    this.unindexWtxid(txidHex);
    this.currentSize -= entry.vsize;
    this.trackEntryRemoved(entry.tx, entry.vsize);

    if (!callerRepairsCluster) {
      this.clustersDirty = true;
      this.clusterCacheDirty = true;
    }
  }

  /**
   * Return the BIP-125 RBF opt-in state for a mempool transaction.
   *
   * Reports "yes" if the transaction itself or any of its mempool ancestors
   * signals opt-in RBF via nSequence <= MAX_BIP125_RBF_SEQUENCE (0xfffffffd).
   * Reports "no" if neither the tx nor any ancestor signals.
   * Reports "unknown" if the txid is not in the mempool.
   *
   * Used for the "bip125-replaceable" field in getmempoolentry / getrawmempool.
   * Mirrors bitcoin-core/src/policy/rbf.cpp:IsRBFOptIn.
   *
   * Note: hotbuns runs full-RBF (all mempool transactions are practically
   * replaceable regardless of this signal), but we report the BIP-125 signal
   * status faithfully for RPC compatibility with Bitcoin Core.
   */
  getRBFOptInState(txid: Buffer): RBFTransactionState {
    const txidHex = txid.toString("hex");
    const entry = this.entries.get(txidHex);
    if (!entry) {
      return RBFTransactionState.UNKNOWN;
    }

    // Build the ancestor Transaction iterable (lazy: just walk dependsOn).
    const self = this;
    function* ancestorTxs(): Iterable<import("../validation/tx.js").Transaction> {
      const visited = new Set<string>();
      const queue = Array.from(entry!.dependsOn);
      while (queue.length > 0) {
        const parentHex = queue.shift()!;
        if (visited.has(parentHex)) continue;
        visited.add(parentHex);
        const parentEntry = self.entries.get(parentHex);
        if (parentEntry) {
          yield parentEntry.tx;
          for (const grandparentHex of parentEntry.dependsOn) {
            if (!visited.has(grandparentHex)) queue.push(grandparentHex);
          }
        }
      }
    }

    return isRBFOptIn(entry.tx, true, ancestorTxs());
  }

  /**
   * Check if a transaction is replaceable.
   *
   * In full-RBF mode (hotbuns default) every mempool transaction is
   * replaceable regardless of BIP-125 sequence signaling.  Returns true for
   * any known txid, false for unknown (not in mempool).
   *
   * For the BIP-125 signal status (used in "bip125-replaceable" RPC field),
   * use getRBFOptInState() instead.
   */
  isReplaceable(txid: Buffer): boolean {
    // Full RBF: every known mempool transaction is replaceable.
    return this.entries.has(txid.toString("hex"));
  }

  /**
   * Check whether a transaction signals opt-in RBF via BIP-125.
   * Mirrors bitcoin-core/src/util/rbf.cpp:SignalsOptInRBF.
   * Does NOT walk ancestors — use getRBFOptInState() for the full check.
   */
  static signalsOptInRBF(tx: import("../validation/tx.js").Transaction): boolean {
    return signalsOptInRBF(tx);
  }

  /**
   * Expire transactions that have been in the mempool too long.
   *
   * Removes all transactions whose addedTime is older than `time` (Unix seconds),
   * including all descendants of each expired transaction.
   *
   * Reference: bitcoin-core/src/txmempool.cpp:811-827 (CTxMemPool::Expire)
   * Core signature: int CTxMemPool::Expire(std::chrono::seconds time)
   *
   * @param time - Expiry cutoff in Unix seconds. Transactions added before this
   *               time are removed. Defaults to (now - MEMPOOL_EXPIRY_SECONDS).
   * @returns Number of transactions removed.
   */
  expire(time?: number): number {
    const cutoff = time ?? (nowSeconds() - MEMPOOL_EXPIRY_SECONDS);

    // Collect all txids whose addedTime is before the cutoff, in insertion order.
    // We remove in topological order (parents first) to avoid removing children
    // of entries we haven't yet removed; removeTransaction(removeDependents=true)
    // handles cascading cleanly regardless, but collecting the set first mirrors
    // Core's approach.
    const toRemove = new Set<string>();
    for (const [txidHex, entry] of this.entries) {
      if (entry.addedTime < cutoff) {
        toRemove.add(txidHex);
      }
    }

    // Expand to include all descendants (mirrors Core's CalculateDescendants +
    // RemoveStaged).
    const stage = new Set<string>(toRemove);
    for (const txidHex of toRemove) {
      const descendants = this.getDescendantSet(txidHex);
      for (const d of descendants) {
        stage.add(d);
      }
    }

    for (const txidHex of stage) {
      if (this.entries.has(txidHex)) {
        const entry = this.entries.get(txidHex)!;
        this.removeTransactionInternal(entry.txid);
      }
    }
    if (stage.size > 0) {
      this.clusterCacheDirty = true;
    }

    return stage.size;
  }

  /**
   * Update the rolling minimum fee rate when a chunk is evicted.
   *
   * Called by trimToSize() for each evicted chunk. If the chunk's fee rate
   * exceeds the current rolling minimum, the rolling minimum is updated and
   * blockSinceLastRollingFeeBump is cleared (rate just bumped, no decay yet).
   *
   * Reference: bitcoin-core/src/txmempool.cpp:853-859 (CTxMemPool::trackPackageRemoved)
   */
  private trackPackageRemoved(rateSatPerKvB: number): void {
    if (rateSatPerKvB > this.rollingMinimumFeeRate) {
      this.rollingMinimumFeeRate = rateSatPerKvB;
      this.blockSinceLastRollingFeeBump = false;
    }
  }

  /**
   * Get the dynamic minimum fee rate for mempool admission.
   *
   * When the mempool is full and transactions are being evicted, this returns
   * the fee rate of the last-evicted chunk (plus incrementalRelayFee) so that
   * new transactions must pay at least that much to enter.
   *
   * The rate decays exponentially with ROLLING_FEE_HALFLIFE (12 hours):
   *   - If pool usage < sizelimit/4: halflife is quartered (faster decay)
   *   - If pool usage < sizelimit/2: halflife is halved (faster decay)
   *   - Otherwise: full 12h halflife
   *
   * Returns 0 once the rate decays below incrementalRelayFee/2. The floor
   * when non-zero is max(rollingMinimumFeeRate, incrementalRelayFee).
   *
   * Reference: bitcoin-core/src/txmempool.cpp:829-851 (CTxMemPool::GetMinFee)
   *
   * @returns Minimum fee rate in sat/kvB.
   */
  getMinFee(): number {
    // Core returns CFeeRate(llround(rollingMinimumFeeRate)): whole sat/kvB.
    if (!this.blockSinceLastRollingFeeBump || this.rollingMinimumFeeRate === 0) {
      return Math.round(this.rollingMinimumFeeRate);
    }

    const now = nowSeconds();
    if (now > this.lastRollingFeeUpdate + 10) {
      // Choose halflife based on how full the pool is.
      // Reference: txmempool.cpp:836-841
      let halflife = ROLLING_FEE_HALFLIFE;
      // Core compares DynamicMemoryUsage() (real allocation), not vsize,
      // against sizelimit here — txmempool.cpp:836-841.
      const usage = this.approxDynamicMemoryUsage();
      if (usage < this.maxSize / 4) {
        halflife /= 4;
      } else if (usage < this.maxSize / 2) {
        halflife /= 2;
      }

      // Exponential decay: rate /= 2^(Δt / halflife)
      // Reference: txmempool.cpp:842
      this.rollingMinimumFeeRate =
        this.rollingMinimumFeeRate / Math.pow(2.0, (now - this.lastRollingFeeUpdate) / halflife);
      this.lastRollingFeeUpdate = now;

      // Floor: once rate < incrementalRelayFee/2, zero it out entirely.
      // Reference: txmempool.cpp:845-848
      const incrementalRelayKvB = this.incrementalRelayFee * 1000; // sat/vB → sat/kvB
      if (this.rollingMinimumFeeRate < incrementalRelayKvB / 2) {
        this.rollingMinimumFeeRate = 0;
        return 0;
      }
    }

    // Return the greater of the rolling rate and the incremental relay fee.
    // Reference: txmempool.cpp:850
    const incrementalRelayKvB = Math.round(this.incrementalRelayFee * 1000);
    return Math.max(Math.round(this.rollingMinimumFeeRate), incrementalRelayKvB);
  }

  /**
   * Trim the mempool to `sizelimit` bytes by evicting the lowest-feerate chunks.
   *
   * Core eviction algorithm (TrimToSize, txmempool.cpp:861-911):
   *  1. While DynamicMemoryUsage() > sizelimit:
   *     a. Get the worst chunk from the cluster linearization (lowest fee-rate chunk
   *        in the worst-ordered cluster).
   *     b. Compute removed_feerate = chunk_feerate + incrementalRelayFee.
   *     c. Call trackPackageRemoved(removed_feerate) to bump the rolling minimum.
   *     d. Remove all transactions in the chunk.
   *  2. Log the max fee rate removed.
   *
   * The crucial difference from the old evict(): Core evicts an entire *chunk*
   * atomically (which may be multiple transactions), not just the single
   * worst-scoring individual transaction. This ensures the CPFP cluster is
   * evicted together.
   *
   * Reference: bitcoin-core/src/txmempool.cpp:861-911
   */
  private evict(): void {
    this.rebuildClusterCache();

    const incrementalRelayKvB = Math.round(this.incrementalRelayFee * 1000);

    while (
      this.isOverLimit() &&
      this.entries.size > 0
    ) {
      // Pop the cluster with the lowest tail-chunk fee rate from the lazy
      // min-heap in O(log N) amortized time instead of scanning and rebuilding
      // every cluster on each eviction.
      const worstCluster = this.popWorstCluster();
      if (!worstCluster) break;

      const lin = worstCluster.linearization;
      const tailChunk = lin.chunks[lin.chunks.length - 1];
      const worstChunkTxids = Array.from(tailChunk.txids);
      const worstChunkTotalVsize = tailChunk.totalVsize;
      const worstChunkTotalFee = tailChunk.totalFee;

      if (worstChunkTxids.length === 0) break;

      // Compute the evicted fee rate in sat/kvB and add incrementalRelayFee.
      // Reference: txmempool.cpp TrimToSize: `CFeeRate removed{fee, size};
      // removed += incremental_relay_feerate;` CFeeRate::operator+= adds the
      // two GetFeePerK() values, i.e. floor(fee * 1000 / vsize) (EvaluateFeeDown)
      // plus the incremental fee, so the rolling minimum is a whole number of
      // sat/kvB (policy/feerate.h).
      const chunkFeeRateKvB =
        worstChunkTotalVsize > 0
          ? Math.floor((Number(worstChunkTotalFee) * 1000) / worstChunkTotalVsize)
          : 0;
      const removedKvB = chunkFeeRateKvB + incrementalRelayKvB;

      this.trackPackageRemoved(removedKvB);

      // Remove the affected cluster from clusterCache and adjust usage correction.
      this.clusterCache.delete(worstCluster.id);
      this.clusterUsageCorrection -= coreClusterUsageCorrection(
        worstCluster.txids.size,
        lin.chunks.length
      );

      // Remove all transactions in the tail chunk.
      // removeTransactionInternal handles descendant stats + index cleanup.
      for (const txidHex of worstChunkTxids) {
        if (this.entries.has(txidHex)) {
          const entry = this.entries.get(txidHex)!;
          this.removeTransactionInternal(entry.txid, true);
        }
      }

      // Incrementally update UnionFind and clusterCache ONLY for this cluster
      // (<= MAX_CLUSTER_COUNT = 64 txs), leaving all other clusters untouched.
      const remaining: string[] = [];
      for (const id of worstCluster.txids) {
        if (this.entries.has(id)) {
          remaining.push(id);
        }
      }

      const oldMembers = Array.from(this.clusters.membersOfRoot(worstCluster.id));
      for (const id of oldMembers) {
        this.clusters.remove(id);
      }

      if (remaining.length > 0) {
        // Re-partition surviving members (evicting a shared child can split
        // a cluster into multiple connected components). Singletons stay implicit.
        const remSet = new Set(remaining);
        for (const id of remaining) {
          const entry = this.entries.get(id)!;
          if (entry.dependsOn.size === 0) continue;
          for (const parentTxidHex of entry.dependsOn) {
            if (remSet.has(parentTxidHex)) {
              this.clusters.union(id, parentTxidHex);
            }
          }
        }
        const subClusters = new Map<string, Set<string>>();
        for (const id of remaining) {
          const subRoot = this.clusters.find(id);
          let set = subClusters.get(subRoot);
          if (!set) {
            set = new Set();
            subClusters.set(subRoot, set);
          }
          set.add(id);
        }
        for (const [subRoot, subTxids] of subClusters) {
          this.buildCachedCluster(subRoot, subTxids, true);
        }
      }
    }

    // The evicted feerate lives only in the rolling minimum
    // (trackPackageRemoved), which admission reads through getMinFee() and
    // which decays. Core never raises min_relay_feerate (-minrelaytxfee) here;
    // copying the rolling rate into this.minFeeRate pinned mempoolminfee at
    // the eviction rate forever.
  }

  /**
   * Get mempool statistics.
   */
  getInfo(): { size: number; bytes: number; usage: number; maxmempool: number; minFeeRate: number } {
    // Expose the dynamic minimum (rolling + static floor) as sat/vB.
    const dynamicMinSatPerVB = Math.max(this.minFeeRate, this.getMinFee() / 1000);
    return {
      size: this.entries.size,
      bytes: this.currentSize,
      // Estimated real heap retention — the value `maxmempool` bounds
      // (Core getmempoolinfo "usage" = DynamicMemoryUsage()).
      usage: this.dynamicMemoryUsage(),
      maxmempool: this.maxSize,
      minFeeRate: dynamicMinSatPerVB,
    };
  }

  /**
   * Set the static admission min-relay fee rate (sat/vB). Mirrors the
   * `-minrelaytxfee` configuration knob in Bitcoin Core. The dynamic
   * rolling-min always supersedes this when higher.
   */
  setMinFeeRate(satPerVB: number): void {
    this.minFeeRate = satPerVB;
  }

  /**
   * The static admission min-relay fee rate (sat/vB), Core's
   * `m_opts.min_relay_feerate` (chain().relayMinFee() for the wallet).
   */
  getMinRelayFeeRate(): number {
    return this.minFeeRate;
  }

  /**
   * Get the minimum fee rate in sat/kvB (for BIP133 feefilter).
   *
   * Returns the rolling dynamic minimum (with decay), floored by the static
   * admission minFeeRate, converted to sat/kvB as an integer.
   *
   * Reference: bitcoin-core/src/txmempool.cpp:829-851 (GetMinFee),
   *            net_processing.cpp BIP133 feefilter message construction.
   */
  getMinFeeRateKvB(): bigint {
    // getMinFee() returns sat/kvB (rolling minimum with decay).
    // Convert the static admission floor (sat/vB) to sat/kvB for comparison.
    const rollingKvB = this.getMinFee();
    const admissionKvB = this.minFeeRate * 1000;
    return BigInt(Math.floor(Math.max(rollingKvB, admissionKvB)));
  }

  /**
   * Set the incremental relay fee rate (sat/vB).
   * For RBF, replacement must pay at least this * newVsize more than replaced fees.
   */
  setIncrementalRelayFee(rate: number): void {
    this.incrementalRelayFee = rate;
  }

  /**
   * Get the incremental relay fee rate (sat/vB).
   */
  getIncrementalRelayFee(): number {
    return this.incrementalRelayFee;
  }

  /**
   * Get mempool entry count.
   */
  getSize(): number {
    return this.entries.size;
  }

  /**
   * Clear all mempool entries.
   */
  clear(): void {
    this.entries.clear();
    this.unbroadcastTxids.clear();
    this.outpointIndex.clear();
    this.wtxidIndex.clear();
    this.txidToWtxid.clear();
    this.currentSize = 0;
    this.currentUsage = 0;
    this.heapUsage = 0;
    this.txnsRandomizedSize = 0;
    this.txnsRandomizedCapacity = 0;
    this.clusterUsageCorrection = 0;
    this.clusterJoinsSinceRebuild = 0;
    this.minFeeRate = DEFAULT_MIN_FEE_RATE;
    this.clusters.clear();
    this.clusterCache.clear();
    this.tailChunkHeap.length = 0;
    this.clustersDirty = false;
    this.clusterCacheDirty = false;
    // Reset rolling fee state.
    this.rollingMinimumFeeRate = 0;
    this.blockSinceLastRollingFeeBump = false;
    this.lastRollingFeeUpdate = nowSeconds();
  }

  /**
   * Check if an outpoint is spent by a mempool transaction.
   */
  isOutpointSpent(txid: Buffer, vout: number): boolean {
    const outpointKey = `${txid.toString("hex")}:${vout}`;
    return this.outpointIndex.has(outpointKey);
  }

  /**
   * Return the txid (hex, internal byte order) of the mempool transaction that
   * spends `(txid, vout)`, or null when no mempool tx spends it. The mempool
   * reverse-index (`outpointIndex`) analog of Bitcoin Core's
   * `CTxMemPool::GetConflictTx` — used by `gettxspendingprevout` to resolve the
   * MEMPOOL-spend path before consulting the on-chain txospenderindex.
   *
   * `txid` is internal/wire byte order (matching `input.prevOut.txid`).
   * Reference: bitcoin-core/src/txmempool.h::GetConflictTx.
   */
  getSpendingTxid(txid: Buffer, vout: number): string | null {
    const outpointKey = `${txid.toString("hex")}:${vout}`;
    return this.outpointIndex.get(outpointKey) ?? null;
  }

  // ============================================================================
  // Cluster Mempool Methods
  // ============================================================================

  /**
   * Get the cluster ID for a transaction.
   */
  getClusterId(txidHex: string): string {
    return this.clusters.find(txidHex);
  }

  /**
   * Get the size of a cluster (number of transactions).
   */
  getClusterSize(txidHex: string): number {
    return this.clusters.getSize(txidHex);
  }

  /**
   * Per-transaction contribution to a cluster's size, in WEIGHT units.
   *
   * Core: `GetSigOpsAdjustedWeight(GetTransactionWeight(tx), sigops_cost, ::nBytesPerSigOp)`
   * — bitcoin-core/src/policy/policy.cpp:390, fed into TxGraph at
   * bitcoin-core/src/txmempool.cpp:1017 (ChangeSet::StageAddition).
   *
   *     max(weight, sigop_cost * DEFAULT_BYTES_PER_SIGOP)
   *
   * Deliberately NOT `entry.vsize`: that field is the ceilinged
   * `ceil(adjWeight/4)`, and summing it over a cluster over-counts relative to
   * Core (Σ⌈wᵢ/4⌉ ≥ (Σwᵢ)/4). Cluster accounting stays in weight end to end.
   */
  private clusterWeightContribution(entry: MempoolEntry): number {
    return getSigOpsAdjustedWeight(entry.weight, entry.sigOpCost, DEFAULT_BYTES_PER_SIGOP);
  }

  /**
   * Check if adding a transaction would exceed the cluster limits.
   *
   * This is mempool POLICY, not consensus — nothing here affects block validation.
   *
   * Since Bitcoin Core v31 the cluster limits are the ONLY general mempool
   * topology bound: the ancestor/descendant count and size limits were removed
   * (`too-long-mempool-chain` no longer exists anywhere in the Core tree). The
   * only surviving ancestor/descendant enforcement is TRUC/v3's 2-ancestor /
   * 2-descendant rule, which is separate and untouched (see checkTRUCPolicy).
   *
   * Enforces two gates, both scoped to the whole CONNECTED COMPONENT (cluster)
   * that would result from this admission — not to the ancestor set:
   *
   *   Gate 1 — cluster count:  reject when merged tx count  > MAX_CLUSTER_COUNT (64).
   *             Core: DEFAULT_CLUSTER_LIMIT = 64 (policy.h:72), carried into
   *             MemPoolLimits::cluster_count (kernel/mempool_limits.h:20).
   *   Gate 2 — cluster weight: reject when merged sigop-adjusted weight
   *             > MAX_CLUSTER_SIZE_WEIGHT (404,000 WU = 101,000 vB * 4).
   *             Core: txmempool.cpp:181 scales cluster_size_vbytes by
   *             WITNESS_SCALE_FACTOR before handing it to TxGraph.
   *
   * Both comparisons are strictly `>`, matching Core's single oversize test at
   * bitcoin-core/src/txgraph.cpp:2059:
   *
   *     if (total_count > m_max_cluster_count || total_size > m_max_cluster_size)
   *
   * so 64 transactions ACCEPT and 65 REJECT; 404,000 WU ACCEPT and 404,001 REJECT.
   *
   * The rejection token is the bare string "too-large-cluster" with an EMPTY
   * debug message, matching Core's four call sites
   * (validation.cpp:1024, :1116, :1343, :1521):
   *
   *     state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "too-large-cluster", "");
   *
   * A new transaction may merge multiple existing clusters together when it spends
   * outputs from transactions in different clusters.
   */
  private checkClusterSizeLimit(
    parentTxids: Set<string>,
    newTxAdjWeight: number,
    excludeTxids?: Set<string>,
    newTxCount = 1,
  ): { valid: boolean; error?: string } {
    // `excludeTxids` is the set of txids that will be removed by this admission
    // (e.g. RBF conflicts and their descendants). They contribute zero to the
    // post-eviction cluster — mirrors Bitcoin Core's
    // `m_subpackage.m_changeset->CheckMemPoolPolicyLimits()` (validation.cpp:1023)
    // which evaluates limits against the staged-changeset state, not the
    // pre-eviction state. Without this, an RBF replacement is falsely rejected
    // when the conflicts it evicts inflate the cluster past MAX_CLUSTER_COUNT
    // or MAX_CLUSTER_SIZE_WEIGHT.
    const excluded = excludeTxids ?? new Set<string>();

    // Find all unique cluster roots that would be merged by adding this tx.
    const clusterRoots = new Set<string>();
    for (const parentTxidHex of parentTxids) {
      // Treat a parent that's being evicted as "not in the mempool" for cluster
      // purposes — its outputs come from chainstate post-eviction.
      if (excluded.has(parentTxidHex)) continue;
      if (this.entries.has(parentTxidHex)) {
        clusterRoots.add(this.clusters.find(parentTxidHex));
      }
    }

    // Accumulate the merged cluster's count and sigop-adjusted WEIGHT.
    // The running total is never divided or rounded — see clusterWeightContribution.
    // Walk only the members of the touched clusters. This used to scan the
    // WHOLE mempool calling find() on every entry — O(mempool) per admitted
    // tx, ~95% of accept CPU at 15k entries and the event-loop starver on the
    // live node (80k entries). membersOfRoot(r) is exactly
    // { id : find(id) === r }, so filtering it by `entries` gives the same
    // set the scan produced.
    let mergedCount = newTxCount; // the new tx(s): a package adds all of its members
    let mergedWeight = newTxAdjWeight;
    for (const root of clusterRoots) {
      for (const txidHex of this.clusters.membersOfRoot(root)) {
        const entry = this.entries.get(txidHex);
        if (entry === undefined) continue;
        if (excluded.has(txidHex)) continue;
        mergedCount += 1;
        mergedWeight += this.clusterWeightContribution(entry);
      }
    }

    // Gate 1: cluster count. Strict `>` — 64 accepts, 65 rejects.
    if (mergedCount > MAX_CLUSTER_COUNT) {
      return { valid: false, error: "too-large-cluster" };
    }

    // Gate 2: cluster weight. Strict `>` — 404,000 accepts, 404,001 rejects.
    if (mergedWeight > MAX_CLUSTER_SIZE_WEIGHT) {
      return { valid: false, error: "too-large-cluster" };
    }

    return { valid: true };
  }

  /** Record `entry`'s position in `entries` iteration order (before set). */
  private recordEntryOrder(txidHex: string, entry: MempoolEntry): void {
    const existing = this.entries.get(txidHex);
    const seq =
      existing !== undefined ? this.entryOrder.get(existing) : undefined;
    this.entryOrder.set(entry, seq ?? this.nextEntryOrder++);
  }

  /**
   * In-mempool members of the given union-find roots, in `entries` iteration
   * order: the same Set, in the same order, as
   * `for (id of entries) if (roots.has(find(id))) add(id)`, in O(cluster).
   * Falls back to that scan if an entry has no recorded order (an entry
   * placed into `entries` by something other than the two insertion sites).
   */
  private clusterMembersInEntryOrder(roots: Set<string>): Set<string> {
    const found: Array<{ seq: number; txidHex: string }> = [];
    let complete = true;
    outer: for (const root of roots) {
      for (const txidHex of this.clusters.membersOfRoot(root)) {
        const entry = this.entries.get(txidHex);
        if (entry === undefined) continue;
        const seq = this.entryOrder.get(entry);
        if (seq === undefined) {
          complete = false;
          break outer;
        }
        found.push({ seq, txidHex });
      }
    }
    const out = new Set<string>();
    if (!complete) {
      for (const txidHex of this.entries.keys()) {
        if (roots.has(this.clusters.find(txidHex))) out.add(txidHex);
      }
      return out;
    }
    found.sort((a, b) => a.seq - b.seq);
    for (const f of found) out.add(f.txidHex);
    return out;
  }

  /**
   * Add a transaction to the cluster structure.
   * Updates union-find and keeps clusterCache incrementally up-to-date when it
   * is already clean so steady-state admission at maxmempool does not trigger
   * an O(N) full rebuild on every transaction.
   */
  private addToCluster(txidHex: string, parentTxids: Set<string>): void {
    const inPoolParents: string[] = [];
    for (const parentTxidHex of parentTxids) {
      if (this.entries.has(parentTxidHex)) {
        inPoolParents.push(parentTxidHex);
      }
    }

    if (this.clusterCacheDirty || !this.entries.has(txidHex)) {
      for (const parentTxidHex of inPoolParents) {
        this.clusters.union(txidHex, parentTxidHex);
      }
      if (inPoolParents.length > 0) this.clusterJoinsSinceRebuild++;
      this.clusterCacheDirty = true;
      return;
    }

    if (inPoolParents.length === 0) {
      // Common singleton case: O(log N) heap insert, zero UnionFind allocation.
      this.buildCachedCluster(txidHex, new Set([txidHex]), true);
      return;
    }

    // Multi-tx join: replace only the affected parent clusters (<= 64 txs).
    const oldRoots = new Set<string>();
    for (const parentTxidHex of inPoolParents) {
      oldRoots.add(this.clusters.find(parentTxidHex));
    }
    for (const oldRoot of oldRoots) {
      const oldCluster = this.clusterCache.get(oldRoot);
      if (oldCluster) {
        this.clusterUsageCorrection -= coreClusterUsageCorrection(
          oldCluster.txids.size,
          oldCluster.linearization.chunks.length
        );
        this.clusterCache.delete(oldRoot);
      }
    }

    for (const parentTxidHex of inPoolParents) {
      this.clusters.union(txidHex, parentTxidHex);
    }
    const newRoot = this.clusters.find(txidHex);
    const txids = new Set<string>();
    for (const id of this.clusters.membersOfRoot(newRoot)) {
      if (this.entries.has(id)) {
        txids.add(id);
      }
    }
    this.buildCachedCluster(newRoot, txids, true);
  }

  /**
   * Build and cache a single cluster, updating entry scores, usage correction,
   * and optionally pushing its tail chunk onto the eviction min-heap.
   */
  private buildCachedCluster(
    clusterId: string,
    txids: Set<string>,
    pushToHeap: boolean
  ): Cluster {
    let cluster: Cluster;
    if (txids.size === 1) {
      const txidHex = txids.values().next().value as string;
      const entry = this.entries.get(txidHex)!;
      const modFee = this.getEntryModifiedFee(entry);
      const modRate = this.getEntryModifiedFeeRate(entry);
      const chunk: Chunk = {
        txids: new Set([txidHex]),
        totalFee: modFee,
        totalVsize: entry.vsize,
        feeRate: modRate,
      };
      cluster = {
        id: clusterId,
        txids,
        totalFee: entry.fee,
        totalVsize: entry.vsize,
        linearization: {
          chunks: [chunk],
          txToChunk: new Map([[txidHex, 0]]),
        },
      };
      entry.clusterId = clusterId;
      entry.miningScore = modRate;
    } else {
      const linearization = this.linearizeCluster(txids);
      let totalFee = 0n;
      let totalVsize = 0;
      for (const txidHex of txids) {
        const entry = this.entries.get(txidHex)!;
        totalFee += entry.fee;
        totalVsize += entry.vsize;
      }
      cluster = {
        id: clusterId,
        txids,
        totalFee,
        totalVsize,
        linearization,
      };
      for (let chunkIdx = 0; chunkIdx < linearization.chunks.length; chunkIdx++) {
        const chunk = linearization.chunks[chunkIdx];
        for (const txidHex of chunk.txids) {
          const entry = this.entries.get(txidHex);
          if (entry) {
            entry.clusterId = clusterId;
            entry.miningScore = chunk.feeRate;
          }
        }
      }
    }

    this.clusterCache.set(clusterId, cluster);
    this.clusterUsageCorrection += coreClusterUsageCorrection(
      txids.size,
      cluster.linearization.chunks.length
    );
    if (pushToHeap) {
      this.pushTailChunk(cluster);
    }
    return cluster;
  }

  private pushTailChunk(cluster: Cluster): void {
    const chunks = cluster.linearization.chunks;
    if (chunks.length === 0) return;
    const heap = this.tailChunkHeap;
    const feeRate = chunks[chunks.length - 1].feeRate;
    heap.push({ feeRate, clusterId: cluster.id, cluster });
    let i = heap.length - 1;
    while (i > 0) {
      const parent = (i - 1) >> 1;
      if (heap[parent].feeRate <= heap[i].feeRate) break;
      const tmp = heap[parent];
      heap[parent] = heap[i];
      heap[i] = tmp;
      i = parent;
    }
    if (heap.length > this.clusterCache.size * 4 + 1024) {
      this.rebuildTailChunkHeap();
    }
  }

  private siftDownTailChunk(i: number): void {
    const heap = this.tailChunkHeap;
    const n = heap.length;
    for (;;) {
      const left = (i << 1) + 1;
      const right = left + 1;
      let smallest = i;
      if (left < n && heap[left].feeRate < heap[smallest].feeRate) {
        smallest = left;
      }
      if (right < n && heap[right].feeRate < heap[smallest].feeRate) {
        smallest = right;
      }
      if (smallest === i) break;
      const tmp = heap[i];
      heap[i] = heap[smallest];
      heap[smallest] = tmp;
      i = smallest;
    }
  }

  private rebuildTailChunkHeap(): void {
    const heap: Array<{ feeRate: number; clusterId: string; cluster: Cluster }> = [];
    for (const cluster of this.clusterCache.values()) {
      const chunks = cluster.linearization.chunks;
      if (chunks.length === 0) continue;
      heap.push({
        feeRate: chunks[chunks.length - 1].feeRate,
        clusterId: cluster.id,
        cluster,
      });
    }
    this.tailChunkHeap = heap;
    for (let i = (heap.length >> 1) - 1; i >= 0; i--) {
      this.siftDownTailChunk(i);
    }
  }

  private popWorstCluster(): Cluster | null {
    const heap = this.tailChunkHeap;
    while (heap.length > 0) {
      const top = heap[0];
      const last = heap.pop()!;
      if (heap.length > 0) {
        heap[0] = last;
        this.siftDownTailChunk(0);
      }
      if (
        this.clusterCache.get(top.clusterId) === top.cluster &&
        top.cluster.linearization.chunks.length > 0
      ) {
        return top.cluster;
      }
    }
    return null;
  }

  /**
   * Rebuild the cluster cache from scratch.
   * Called lazily when cluster information is needed.
   */
  private rebuildClusterCache(): void {
    if (!this.clusterCacheDirty) return;

    this.clusterCache.clear();
    this.clusterUsageCorrection = 0;

    // Group transactions by cluster ID
    const clusterTxids = new Map<string, Set<string>>();
    for (const txidHex of this.entries.keys()) {
      const clusterId = this.clusters.find(txidHex);
      let set = clusterTxids.get(clusterId);
      if (!set) {
        set = new Set();
        clusterTxids.set(clusterId, set);
      }
      set.add(txidHex);
    }

    // Build cluster objects with linearization
    for (const [clusterId, txids] of clusterTxids) {
      this.buildCachedCluster(clusterId, txids, false);
    }

    this.rebuildTailChunkHeap();
    this.clusterJoinsSinceRebuild = 0;
    this.clusterCacheDirty = false;
  }

  /** Account for an entry entering the pool (Core addNewTransaction). */
  private trackEntryAdded(tx: Transaction, vsize: number): void {
    this.currentUsage += coreEntryUsage(tx);
    this.heapUsage += estimateEntryUsage(tx, vsize);
    // txns_randomized.emplace_back: libstdc++ doubles a full vector.
    if (this.txnsRandomizedSize === this.txnsRandomizedCapacity) {
      this.txnsRandomizedCapacity = Math.max(1, this.txnsRandomizedCapacity * 2);
    }
    this.txnsRandomizedSize++;
  }

  /** Account for an entry leaving the pool (Core removeUnchecked). */
  private trackEntryRemoved(tx: Transaction, vsize: number): void {
    this.currentUsage -= coreEntryUsage(tx);
    this.heapUsage -= estimateEntryUsage(tx, vsize);
    if (this.txnsRandomizedSize > 1) {
      this.txnsRandomizedSize--;
      if (this.txnsRandomizedSize * 2 < this.txnsRandomizedCapacity) {
        this.txnsRandomizedCapacity = this.txnsRandomizedSize; // shrink_to_fit
      }
    } else {
      this.txnsRandomizedSize = 0; // clear() keeps the capacity
    }
  }

  /**
   * Core's CTxMemPool::DynamicMemoryUsage() (txmempool.cpp:778). Rebuilds the
   * cluster cache when stale, so the TxGraph term is exact.
   */
  dynamicMemoryUsage(): number {
    this.rebuildClusterCache();
    return this.approxDynamicMemoryUsage();
  }

  /** DynamicMemoryUsage() with the cluster correction as of the last rebuild. */
  private approxDynamicMemoryUsage(): number {
    return (
      this.currentUsage +
      mallocUsage(CORE_TXNS_RANDOMIZED_ELEM * this.txnsRandomizedCapacity) +
      this.clusterUsageCorrection
    );
  }

  /** Exact limit test (Core TrimToSize's loop condition), plus the heap backstop. */
  private isOverLimit(): boolean {
    return (
      this.dynamicMemoryUsage() > this.maxSize ||
      this.currentSize > this.maxSize ||
      this.heapUsage > this.maxSize * HEAP_BACKSTOP_FACTOR
    );
  }

  /**
   * Cheap pre-check before evict(): true whenever isOverLimit() could be true.
   * Avoids re-linearizing every cluster on each admission; joining an existing
   * cluster can raise the correction by less than CLUSTER_JOIN_SLACK.
   */
  private mayBeOverLimit(): boolean {
    const slack = this.clusterCacheDirty ? CLUSTER_JOIN_SLACK * this.clusterJoinsSinceRebuild : 0;
    return (
      this.approxDynamicMemoryUsage() + slack > this.maxSize ||
      this.currentSize > this.maxSize ||
      this.heapUsage > this.maxSize * HEAP_BACKSTOP_FACTOR
    );
  }

  /**
   * Linearize a cluster: order transactions by optimal fee-rate chunks.
   *
   * This implements the greedy algorithm from Bitcoin Core's cluster_linearize.h:
   * 1. Start with the linearization in topological order
   * 2. Compute chunks by absorbing higher-feerate transactions into earlier chunks
   *
   * A chunk is a contiguous prefix of the linearization that forms a valid
   * topological ordering. Transactions in the same chunk get the same mining score
   * (the chunk's aggregate fee rate).
   */
  linearizeCluster(txids: Set<string>): Linearization {
    if (txids.size === 0) {
      return { chunks: [], txToChunk: new Map() };
    }

    // Order the cluster for chunking (Core cluster_linearize.h Linearize
    // targets the optimal linearization of the cluster).
    const topoOrder = this.ancestorSetOrder(txids);

    // Compute chunks using the greedy algorithm from Bitcoin Core
    // Each tx starts as its own chunk, then absorb higher-feerate chunks
    const chunks: Chunk[] = [];

    for (const txidHex of topoOrder) {
      const entry = this.entries.get(txidHex)!;

      // FIX-72: seed each tx's chunk with its MODIFIED fee (base +
      // prioritisetransaction delta), not the raw base fee. This single seed
      // feeds BOTH the mining score (entry.miningScore = chunk.feeRate at
      // rebuildClusterCache) AND the eviction pick (evict() scans the lowest
      // tail chunk of each cluster linearization), so the delta now drives
      // mining + eviction in-place — matching Core's UpdateModifiedFee +
      // SetTransactionFee (txmempool.cpp:636-643). For an un-prioritised tx
      // (delta 0) these equal entry.fee / entry.feeRate, so the chunk geometry
      // is byte-identical to before. NOTE: chunk merges below still aggregate
      // raw lastChunk.totalFee — multi-ancestor delta folding is W106 G8, a
      // deliberately separate follow-up.
      const seedFee = this.getEntryModifiedFee(entry);
      const newChunk: Chunk = {
        txids: new Set([txidHex]),
        totalFee: seedFee,
        totalVsize: entry.vsize,
        feeRate: this.getEntryModifiedFeeRate(entry),
      };

      // While the new chunk has a higher feerate than the last chunk, absorb it
      // This implements: while (!ret.empty() && new_chunk.feerate >> ret.back().feerate)
      while (chunks.length > 0 && this.compareFeeRate(newChunk, chunks[chunks.length - 1]) > 0) {
        const lastChunk = chunks.pop()!;
        // Merge lastChunk into newChunk
        for (const txid of lastChunk.txids) {
          newChunk.txids.add(txid);
        }
        newChunk.totalFee += lastChunk.totalFee;
        newChunk.totalVsize += lastChunk.totalVsize;
        newChunk.feeRate = Number(newChunk.totalFee) / newChunk.totalVsize;
      }

      chunks.push(newChunk);
    }

    // Build txToChunk map
    const txToChunk = new Map<string, number>();
    for (let i = 0; i < chunks.length; i++) {
      for (const txidHex of chunks[i].txids) {
        txToChunk.set(txidHex, i);
      }
    }

    return { chunks, txToChunk };
  }

  /**
   * Ancestor-set linearization order: repeatedly take the not-yet-placed
   * transaction whose not-yet-placed ancestor set has the highest feerate
   * (modified fees; ties: smaller set, then topological position) and emit
   * that set in topological order. It is topological, and optimal for tree-
   * shaped clusters (one parent with many children, a chain), where Core's
   * Linearize (cluster_linearize.h) reaches the same optimum. The plain
   * topological order it replaces put a parent's children in arrival order,
   * so a fan-out cluster chunked as one block where Core splits it.
   */
  private ancestorSetOrder(txids: Set<string>): string[] {
    const topo = this.topologicalSort(txids);
    if (topo.length <= 1) return topo;
    const pos = new Map<string, number>();
    topo.forEach((id, i) => pos.set(id, i));
    const ancestors = new Map<string, Set<string>>();
    for (const id of topo) {
      const set = new Set<string>([id]);
      for (const p of this.entries.get(id)!.dependsOn) {
        const pa = ancestors.get(p);
        if (pa) for (const a of pa) set.add(a);
      }
      ancestors.set(id, set);
    }
    const fee = new Map<string, bigint>();
    for (const id of topo) fee.set(id, this.getEntryModifiedFee(this.entries.get(id)!));
    const placed = new Set<string>();
    const out: string[] = [];
    while (out.length < topo.length) {
      let best: string | null = null;
      let bestFee = 0n;
      let bestSize = 0;
      for (const id of topo) {
        if (placed.has(id)) continue;
        let f = 0n;
        let sz = 0;
        for (const a of ancestors.get(id)!) {
          if (placed.has(a)) continue;
          f += fee.get(a)!;
          sz += this.entries.get(a)!.vsize;
        }
        if (best === null) {
          best = id;
          bestFee = f;
          bestSize = sz;
          continue;
        }
        const l = f * BigInt(bestSize);
        const r = bestFee * BigInt(sz);
        if (l > r || (l === r && sz < bestSize)) {
          best = id;
          bestFee = f;
          bestSize = sz;
        }
      }
      const set = Array.from(ancestors.get(best!)!).filter((a) => !placed.has(a));
      set.sort((a, b) => pos.get(a)! - pos.get(b)!);
      for (const a of set) {
        placed.add(a);
        out.push(a);
      }
    }
    return out;
  }

  /**
   * Compare two chunks by fee rate.
   * Returns > 0 if a has higher feerate, < 0 if b has higher, 0 if equal.
   * Uses cross-multiplication to avoid floating point issues.
   */
  private compareFeeRate(a: Chunk, b: Chunk): number {
    // a.feeRate > b.feeRate iff a.fee * b.size > b.fee * a.size
    const lhs = a.totalFee * BigInt(b.totalVsize);
    const rhs = b.totalFee * BigInt(a.totalVsize);
    if (lhs > rhs) return 1;
    if (lhs < rhs) return -1;
    return 0;
  }

  // ─── ImprovesFeerateDiagram helpers ────────────────────────────────────────

  /**
   * Produce the cumulative feerate diagram (list of {totalFee, totalSize}
   * points in ascending size order) from a linearized cluster.
   *
   * Sizes are sigop-adjusted WEIGHT, the TxGraph feerate size Core's
   * diagram is built from (txmempool.cpp ChangeSet::StageAddition), not the
   * ceilinged vsize: ceil(w/4) can turn a strict improvement into a loss.
   *
   * Each element is the *cumulative* fee and size at the end of that chunk
   * (i.e. the diagram is the staircase of chunk endpoints).
   *
   * Reference: bitcoin-core/src/util/feefrac.h / cluster_linearize.h —
   * FeeFrac-based cumulative diagram used by CompareChunks.
   */
  private linearizeVirtualCluster(
    virtualEntries: Map<string, { fee: bigint; size: number; dependsOn: Set<string> }>,
  ): Array<{ cumFee: bigint; cumSize: number }> {
    if (virtualEntries.size === 0) return [];

    // Topological sort using Kahn's algorithm over the virtual entries.
    const inDegree = new Map<string, number>();
    const children = new Map<string, Set<string>>();
    for (const txidHex of virtualEntries.keys()) {
      inDegree.set(txidHex, 0);
      children.set(txidHex, new Set());
    }
    for (const [txidHex, e] of virtualEntries) {
      for (const parentHex of e.dependsOn) {
        if (virtualEntries.has(parentHex)) {
          inDegree.set(txidHex, (inDegree.get(txidHex) ?? 0) + 1);
          children.get(parentHex)!.add(txidHex);
        }
      }
    }
    const queue: string[] = [];
    for (const [txidHex, deg] of inDegree) {
      if (deg === 0) queue.push(txidHex);
    }
    // Deterministic order: sort by feerate desc so high-feerate roots come first
    queue.sort((a, b) => {
      const ea = virtualEntries.get(a)!;
      const eb = virtualEntries.get(b)!;
      const lhs = ea.fee * BigInt(eb.size);
      const rhs = eb.fee * BigInt(ea.size);
      return lhs > rhs ? -1 : lhs < rhs ? 1 : 0;
    });
    const topoOrder: string[] = [];
    while (queue.length > 0) {
      const cur = queue.shift()!;
      topoOrder.push(cur);
      const sortedKids = Array.from(children.get(cur)!);
      for (const child of sortedKids) {
        const nd = (inDegree.get(child) ?? 0) - 1;
        inDegree.set(child, nd);
        if (nd === 0) queue.push(child);
      }
      queue.sort((a, b) => {
        const ea = virtualEntries.get(a)!;
        const eb = virtualEntries.get(b)!;
        const lhs = ea.fee * BigInt(eb.size);
        const rhs = eb.fee * BigInt(ea.size);
        return lhs > rhs ? -1 : lhs < rhs ? 1 : 0;
      });
    }

    // Greedy chunk-merging (same algorithm as linearizeCluster).
    interface VChunk { fee: bigint; size: number }
    const chunks: VChunk[] = [];
    const chunkMergeable = (a: VChunk, b: VChunk): boolean => {
      // a has higher feerate than b iff a.fee * b.size > b.fee * a.size
      return a.fee * BigInt(b.size) > b.fee * BigInt(a.size);
    };
    for (const txidHex of topoOrder) {
      const e = virtualEntries.get(txidHex)!;
      let cur: VChunk = { fee: e.fee, size: e.size };
      while (chunks.length > 0 && chunkMergeable(cur, chunks[chunks.length - 1])) {
        const last = chunks.pop()!;
        cur = { fee: cur.fee + last.fee, size: cur.size + last.size };
      }
      chunks.push(cur);
    }

    // Build cumulative diagram points (staircase endpoints).
    const diagram: Array<{ cumFee: bigint; cumSize: number }> = [];
    let cumFee = 0n;
    let cumSize = 0;
    for (const chunk of chunks) {
      cumFee += chunk.fee;
      cumSize += chunk.size;
      diagram.push({ cumFee, cumSize });
    }
    return diagram;
  }

  /**
   * Compare two feerate diagrams.
   *
   * Returns "better" if `after` strictly dominates `before` at every size
   * point, "worse" if `before` strictly dominates `after`, "equal" if they
   * are identical, or "incomparable" if neither dominates.
   *
   * Implements bitcoin-core/src/util/feefrac.cpp:10-73 (CompareChunks) in
   * terms of cumulative {cumFee, cumSize} staircase diagrams.
   *
   * The interpolation rule: given consecutive staircase endpoints A and B on
   * one side, the value at a size v ∈ (A.cumSize, B.cumSize) is linearly
   * interpolated along the line from A to B.  This is equivalent to checking
   * that each chunk-endpoint of one diagram lies above/on/below the piecewise-
   * linear "other" diagram.
   *
   * For the RBF gate we only need to know whether `after` strictly beats
   * `before` (i.e. the result is "better").
   */
  private compareFeeDiagrams(
    before: Array<{ cumFee: bigint; cumSize: number }>,
    after: Array<{ cumFee: bigint; cumSize: number }>,
  ): "better" | "worse" | "equal" | "incomparable" {
    // Walk both diagrams in tandem.  At each size boundary we interpolate the
    // value of the *other* diagram and compare.  Mirrors feefrac.cpp CompareChunks.

    let afterBetterSomewhere = false;
    let beforeBetterSomewhere = false;

    // Fee of `diag` at cumulative size `v` (linear interp), as an exact
    // fraction num/den: Core's CompareChunks compares FeeFracs by
    // cross-multiplication, and a truncating division here could hide a
    // strict improvement of less than one satoshi.
    type Frac = { num: bigint; den: bigint };
    const feeAt = (
      diag: Array<{ cumFee: bigint; cumSize: number }>,
      v: number,
    ): Frac => {
      if (diag.length === 0) return { num: 0n, den: 1n };
      // v beyond the last point → use the last fee (tail slope = 0)
      if (v >= diag[diag.length - 1].cumSize) return { num: diag[diag.length - 1].cumFee, den: 1n };
      // v before the first point → interpolate from origin (0,0)
      if (v <= 0) return { num: 0n, den: 1n };

      let prevFee = 0n;
      let prevSize = 0;
      for (const pt of diag) {
        if (pt.cumSize >= v) {
          // fee = prevFee + (v - prevSize) * (pt.cumFee - prevFee) / (pt.cumSize - prevSize)
          const dv = pt.cumSize - prevSize;
          if (dv === 0) return { num: pt.cumFee, den: 1n };
          const df = pt.cumFee - prevFee;
          return { num: prevFee * BigInt(dv) + BigInt(v - prevSize) * df, den: BigInt(dv) };
        }
        prevFee = pt.cumFee;
        prevSize = pt.cumSize;
      }
      return { num: diag[diag.length - 1].cumFee, den: 1n };
    };

    // Collect all unique size boundaries from both diagrams.
    const sizes = new Set<number>();
    for (const pt of before) sizes.add(pt.cumSize);
    for (const pt of after) sizes.add(pt.cumSize);

    for (const v of sizes) {
      const b = feeAt(before, v);
      const a = feeAt(after, v);
      const aFee = a.num * b.den;
      const bFee = b.num * a.den;
      if (aFee > bFee) afterBetterSomewhere = true;
      if (bFee > aFee) beforeBetterSomewhere = true;
      if (afterBetterSomewhere && beforeBetterSomewhere) return "incomparable";
    }

    if (afterBetterSomewhere && !beforeBetterSomewhere) return "better";
    if (beforeBetterSomewhere && !afterBetterSomewhere) return "worse";
    return "equal";
  }

  /**
   * Gate #8: ImprovesFeerateDiagram.
   *
   * Returns null if the replacement strictly improves the feerate diagram,
   * or an error string if it does not. `replacementSize` is the sigop-adjusted
   * weight of the replacement (the package's summed weight for package RBF);
   * mempool entries are sized the same way.
   *
   * Algorithm:
   *   1. Find all cluster txids that are in any cluster touched by a conflict.
   *   2. Build a "before" virtual-entries map from those txids.
   *   3. Build an "after" virtual-entries map: same minus conflicts, plus the
   *      replacement transaction (with the correct dependsOn set).
   *   4. Linearize both and compare diagrams.
   *
   * Reference: bitcoin-core/src/policy/rbf.cpp:127-138.
   */
  private improvesFeerateDiagram(
    replacementTxidHex: string,
    replacementFee: bigint,
    replacementSize: number,
    replacementParents: Set<string>,   // in-mempool parent txids (hex)
    conflictsToEvict: MempoolEntry[],
  ): string | null {
    // Collect all cluster roots touched by any conflict.
    const touchedClusterRoots = new Set<string>();
    for (const conflict of conflictsToEvict) {
      const conflictHex = conflict.txid.toString("hex");
      if (this.entries.has(conflictHex)) {
        touchedClusterRoots.add(this.clusters.find(conflictHex));
      }
    }

    // Gather all txids in those clusters.
    // Same O(cluster) member walk as checkClusterSizeLimit (was an
    // O(mempool) scan-and-find per RBF candidate). Members are then put back
    // into `entries` iteration order, which is the order the scan produced.
    const clusterTxids = this.clusterMembersInEntryOrder(touchedClusterRoots);

    if (clusterTxids.size === 0) return null; // nothing to compare

    const conflictSet = new Set<string>(conflictsToEvict.map((e) => e.txid.toString("hex")));

    // Build "before" virtual-entries from clusterTxids.
    type VEntry = { fee: bigint; size: number; dependsOn: Set<string> };
    const beforeMap = new Map<string, VEntry>();
    for (const txidHex of clusterTxids) {
      const entry = this.entries.get(txidHex)!;
      // dependsOn restricted to the cluster
      const deps = new Set<string>();
      for (const dep of entry.dependsOn) {
        if (clusterTxids.has(dep)) deps.add(dep);
      }
      beforeMap.set(txidHex, { fee: entry.fee, size: this.clusterWeightContribution(entry), dependsOn: deps });
    }

    // Build "after" virtual-entries: remove conflicts, add replacement.
    const afterMap = new Map<string, VEntry>();
    for (const [txidHex, e] of beforeMap) {
      if (!conflictSet.has(txidHex)) {
        afterMap.set(txidHex, e);
      }
    }
    // Replacement's dependsOn = parents that survive into afterMap.
    const replacementDeps = new Set<string>();
    for (const parentHex of replacementParents) {
      if (afterMap.has(parentHex)) replacementDeps.add(parentHex);
    }
    afterMap.set(replacementTxidHex, {
      fee: replacementFee,
      size: replacementSize,
      dependsOn: replacementDeps,
    });

    const beforeDiagram = this.linearizeVirtualCluster(beforeMap);
    const afterDiagram = this.linearizeVirtualCluster(afterMap);

    const cmp = this.compareFeeDiagrams(beforeDiagram, afterDiagram);
    if (cmp === "better" || cmp === "equal") {
      // "equal" is technically a non-improvement, but Core accepts ties
      // (std::is_gt — strictly greater is required).  We mirror that.
      if (cmp === "equal") {
        return "insufficient feerate: does not improve feerate diagram";
      }
      return null; // "better" → OK
    }
    return "insufficient feerate: does not improve feerate diagram";
  }

  /**
   * Topologically sort a set of transactions (parents before children).
   * Uses Kahn's algorithm.
   */
  private topologicalSort(txids: Set<string>): string[] {
    // Build in-degree counts and adjacency for the subset
    const inDegree = new Map<string, number>();
    const children = new Map<string, Set<string>>();

    for (const txidHex of txids) {
      inDegree.set(txidHex, 0);
      children.set(txidHex, new Set());
    }

    // Count in-degree (number of parents within the cluster)
    for (const txidHex of txids) {
      const entry = this.entries.get(txidHex)!;
      for (const parentTxidHex of entry.dependsOn) {
        if (txids.has(parentTxidHex)) {
          inDegree.set(txidHex, (inDegree.get(txidHex) || 0) + 1);
          children.get(parentTxidHex)!.add(txidHex);
        }
      }
    }

    // Start with nodes that have no in-cluster parents
    // Sort by ancestor count for deterministic ordering
    const queue: string[] = [];
    for (const [txidHex, degree] of inDegree) {
      if (degree === 0) {
        queue.push(txidHex);
      }
    }
    // Sort queue by ancestor count for consistent ordering
    queue.sort((a, b) => {
      const entryA = this.entries.get(a)!;
      const entryB = this.entries.get(b)!;
      return entryA.ancestorCount - entryB.ancestorCount;
    });

    const result: string[] = [];
    while (queue.length > 0) {
      const txidHex = queue.shift()!;
      result.push(txidHex);

      // Decrease in-degree for all children
      for (const childTxidHex of children.get(txidHex)!) {
        const newDegree = inDegree.get(childTxidHex)! - 1;
        inDegree.set(childTxidHex, newDegree);
        if (newDegree === 0) {
          queue.push(childTxidHex);
          // Re-sort to maintain consistent ordering
          queue.sort((a, b) => {
            const entryA = this.entries.get(a)!;
            const entryB = this.entries.get(b)!;
            return entryA.ancestorCount - entryB.ancestorCount;
          });
        }
      }
    }

    return result;
  }

  /**
   * Fee and size of the chunk a transaction sits in (Core
   * CTxMemPool::GetMainChunkFeerate, used by entryToJSON for `chunkweight`
   * and `fees.chunk`). Falls back to the tx alone if it is not in a cluster.
   */
  getMainChunkFeerate(txid: Buffer): { fee: bigint; size: number } {
    const txidHex = txid.toString("hex");
    const cluster = this.getCluster(txidHex);
    const idx = cluster?.linearization.txToChunk.get(txidHex);
    if (cluster && idx !== undefined) {
      const chunk = cluster.linearization.chunks[idx];
      // Core's chunk size is the sum of sigop-adjusted WEIGHTS (txgraph feerate
      // size), not vsize: summing the ceilinged vsize would over-count.
      let size = 0;
      for (const id of chunk.txids) {
        const e = this.entries.get(id);
        if (e) size += this.clusterWeightContribution(e);
      }
      return { fee: chunk.totalFee, size };
    }
    const entry = this.entries.get(txidHex);
    return {
      fee: entry ? entry.fee : 0n,
      size: entry ? this.clusterWeightContribution(entry) : 0,
    };
  }

  /**
   * Get the cluster containing a transaction.
   */
  getCluster(txidHex: string): Cluster | null {
    this.rebuildClusterCache();
    const clusterId = this.clusters.find(txidHex);
    return this.clusterCache.get(clusterId) || null;
  }

  /**
   * Get all clusters in the mempool.
   */
  getAllClusters(): Cluster[] {
    this.rebuildClusterCache();
    return Array.from(this.clusterCache.values());
  }

  /**
   * Get the mining score (chunk fee rate) for a transaction.
   * Returns the fee rate of the chunk this transaction belongs to in its cluster's linearization.
   */
  getMiningScore(txidHex: string): number {
    this.rebuildClusterCache();
    const entry = this.entries.get(txidHex);
    if (!entry) return 0;
    return entry.miningScore;
  }

  /**
   * Get transactions sorted by mining score (descending) for block template.
   * This respects chunk boundaries and topological ordering within clusters.
   */
  getTransactionsByMiningScore(): MempoolEntry[] {
    this.rebuildClusterCache();

    // Collect all chunks from all clusters
    const allChunks: { chunk: Chunk; clusterId: string }[] = [];
    for (const cluster of this.clusterCache.values()) {
      for (const chunk of cluster.linearization.chunks) {
        allChunks.push({ chunk, clusterId: cluster.id });
      }
    }

    // Sort chunks by fee rate descending
    allChunks.sort((a, b) => b.chunk.feeRate - a.chunk.feeRate);

    // Flatten into transaction entries, respecting topological order within chunks
    const result: MempoolEntry[] = [];
    for (const { chunk, clusterId } of allChunks) {
      // Get transactions in this chunk in topological order
      const chunkTxids = this.topologicalSort(chunk.txids);
      for (const txidHex of chunkTxids) {
        const entry = this.entries.get(txidHex);
        if (entry) {
          result.push(entry);
        }
      }
    }

    return result;
  }

  /**
   * Submit a package (Core ProcessNewPackage with test_accept=false, i.e.
   * MemPoolAccept::AcceptPackage, validation.cpp:1622).
   *
   * Each transaction is first tried on its own, exactly like a single
   * submission; one that is accepted is in the mempool and its fee is not
   * used again. Only a tx that failed for its feerate (Core
   * TX_RECONSIDERABLE) or for missing inputs (its parent is an earlier
   * package tx that failed on feerate) is retried, together with the other
   * retryable ones, as a package (acceptMultiple). Any other failure — a bad
   * signature, a consensus rule — cannot change in a package, so the package
   * stops there ("transaction failed") and the rest keep their own results.
   *
   * Hashes in the result are hex of the internal byte order, like getTxId.
   *
   * @param transactions - Array of transactions in topological order (parents before children)
   * @returns Package validation result with per-transaction results
   */
  async submitPackage(
    transactions: Transaction[],
    options?: { maxFeeRateSatPerVB?: number },
  ): Promise<PackageResult> {
    return this.withAtmpLock(() => this.submitPackageLocked(transactions, options));
  }

  private async submitPackageLocked(
    transactions: Transaction[],
    options?: { maxFeeRateSatPerVB?: number },
  ): Promise<PackageResult> {
    const txResults = new Map<string, PackageTxResult>();
    const replacedTxids: string[] = [];

    // Empty package
    if (transactions.length === 0) {
      return {
        result: PackageValidationResult.PCKG_POLICY,
        message: "package-empty",
        txResults,
        replacedTxids,
      };
    }

    // Single transaction with ephemeral dust cannot be accepted alone
    // It requires a child in the same package to spend the dust
    if (transactions.length === 1 && hasEphemeralDust(transactions[0])) {
      const { txid, wtxid } = txHashes(transactions[0]);
      txResults.set(wtxid, {
        txid,
        wtxid,
        accepted: false,
        error: "tx has ephemeral dust but no child spending it",
      });
      return {
        result: PackageValidationResult.PCKG_POLICY,
        message: "ephemeral-dust-no-child",
        txResults,
        replacedTxids,
      };
    }

    // Context-free checks: IsWellFormedPackage, then the child-with-parents
    // topology (Core's submitpackage RPC, mempool.cpp:1395, wants the tree
    // form: parents may not depend on each other). No tx is validated.
    if (transactions.length > 1) {
      const packageValidation = validatePackage(transactions);
      const policyError = !packageValidation.valid
        ? packageValidation.error!
        : !isChildWithParentsTree(transactions)
          ? "package topology disallowed. not child-with-parents or parents depend on each other."
          : undefined;
      if (policyError !== undefined) {
        for (const tx of transactions) {
          const { txid, wtxid } = txHashes(tx);
          txResults.set(wtxid, { txid, wtxid, accepted: false, error: "package-not-validated" });
        }
        return { result: PackageValidationResult.PCKG_POLICY, message: policyError, txResults, replacedTxids };
      }
    }

    const singleOptions: AcceptToMemoryPoolOptions = { maxFeeRateSatPerVB: options?.maxFeeRateSatPerVB };
    // Core results_final / individual_results_nonfinal.
    const finalResults = new Map<string, PackageTxResult>();
    const individualFailures = new Map<string, PackageTxResult>();
    let quitEarly = false;
    const toEvaluate: Transaction[] = [];

    for (const tx of transactions) {
      const { txid, wtxid } = txHashes(tx);
      const existing = this.entries.get(txid);
      if (existing) {
        const existingWtxid = getWTxId(existing.tx).toString("hex");
        finalResults.set(
          wtxid,
          existingWtxid === wtxid
            // Core MempoolTx: vsize and base fee, no effective feerate.
            ? { txid, wtxid, accepted: true, alreadyInMempool: true, vsize: existing.vsize, fee: existing.fee }
            // Same txid, different witness: Core swaps in the mempool tx.
            : { txid, wtxid, accepted: true, otherWtxid: existingWtxid },
        );
        continue;
      }

      const single = await this.addTransactionLocked(tx, singleOptions);
      if (single.accepted) {
        replacedTxids.push(...(single.replaced ?? []));
        finalResults.set(wtxid, individualSuccess(tx, single.fee!, single.vsize!));
        continue;
      }
      individualFailures.set(wtxid, { txid, wtxid, accepted: false, error: single.error });
      if (transactions.length === 1 || !isPackageRetryable(single.error)) {
        quitEarly = true;
      } else {
        toEvaluate.push(tx);
      }
    }

    // Core AcceptSubPackage(txns_package_eval): one tx is tried alone again,
    // more than one is validated as a package.
    let multi: PackageResult = {
      result: quitEarly ? PackageValidationResult.PCKG_TX : PackageValidationResult.PCKG_RESULT_UNSET,
      message: quitEarly ? "transaction failed" : "success",
      txResults: new Map(),
      replacedTxids: [],
    };
    if (!quitEarly && toEvaluate.length === 1) {
      const tx = toEvaluate[0];
      const { txid, wtxid } = txHashes(tx);
      const single = await this.addTransactionLocked(tx, singleOptions);
      if (single.accepted) {
        multi.txResults.set(wtxid, individualSuccess(tx, single.fee!, single.vsize!));
        multi.replacedTxids = single.replaced ?? [];
      } else {
        multi.result = PackageValidationResult.PCKG_TX;
        multi.message = "transaction failed";
        multi.txResults.set(wtxid, { txid, wtxid, accepted: false, error: single.error });
      }
    } else if (!quitEarly && toEvaluate.length > 1) {
      multi = await this.acceptMultiple(toEvaluate, {
        testAccept: false,
        packageFeerates: true,
        allowReplacement: true,
        maxFeeRateSatPerVB: options?.maxFeeRateSatPerVB,
      });
    }

    let result = multi.result;
    let message = multi.message;
    replacedTxids.push(...multi.replacedTxids);
    for (const tx of transactions) {
      const { txid, wtxid } = txHashes(tx);
      let r = multi.txResults.get(wtxid) ?? finalResults.get(wtxid) ?? individualFailures.get(wtxid);
      // Core: a member trimmed away by LimitMempoolSize after acceptance is
      // "mempool full" and fails the package.
      if (r !== undefined && r.accepted && !this.entries.has(txid)) {
        r = { txid, wtxid, accepted: false, error: "mempool full" };
        result = PackageValidationResult.PCKG_TX;
        message = "transaction failed";
      }
      if (r !== undefined) txResults.set(wtxid, r);
    }

    return { result, message, txResults, replacedTxids };
  }

  /**
   * testmempoolaccept of more than one transaction (Core ProcessNewPackage
   * with test_accept=true: AcceptMultipleTransactions with PackageTestAccept
   * args). Every tx is checked against the mempool plus the earlier package
   * txs, at its OWN feerate (no package feerate), without replacement, and
   * nothing is committed. A tx with no result was not reached.
   */
  async testAcceptPackage(transactions: Transaction[]): Promise<PackageResult> {
    return this.withAtmpLock(() =>
      this.acceptMultiple(transactions, {
        testAccept: true,
        packageFeerates: false,
        allowReplacement: false,
      }),
    );
  }

  /**
   * Core MemPoolAccept::AcceptMultipleTransactionsInternal
   * (validation.cpp:1432): PreChecks of every tx first, against a view that
   * holds the earlier members' outputs; then the package feerate, package
   * RBF, the cluster limit and ephemeral dust on the package as a whole;
   * then script checks in order; then (unless test-accept) submission.
   */
  private async acceptMultiple(
    transactions: Transaction[],
    args: {
      testAccept: boolean;
      packageFeerates: boolean;
      allowReplacement: boolean;
      maxFeeRateSatPerVB?: number;
    },
  ): Promise<PackageResult> {
    const txResults = new Map<string, PackageTxResult>();
    const replacedTxids: string[] = [];
    const stop = (result: PackageValidationResult, message: string): PackageResult => ({
      result,
      message,
      txResults,
      replacedTxids,
    });

    const wellFormed = validatePackage(transactions);
    if (!wellFormed.valid) {
      return stop(PackageValidationResult.PCKG_POLICY, wellFormed.error!);
    }

    type Member = {
      tx: Transaction;
      txid: string;
      wtxid: string;
      fee: bigint;
      vsize: number;
      adjWeight: number;
      mempoolParents: Set<string>;
      conflicts: MempoolEntry[];
      directConflicts: MempoolEntry[];
    };
    const members: Member[] = [];
    const coins = new Map<string, Transaction>();
    for (const tx of transactions) {
      const { txid, wtxid } = txHashes(tx);
      const pre = await this.addTransactionLocked(tx, {
        testAccept: true,
        inPackage: {
          coins,
          packageFeerates: args.packageFeerates,
          allowReplacement: args.allowReplacement,
          preChecksOnly: true,
        },
      });
      if (!pre.accepted) {
        txResults.set(wtxid, { txid, wtxid, accepted: false, error: pre.error });
        return stop(PackageValidationResult.PCKG_TX, "transaction failed");
      }
      // Core validation.cpp:1458: the caller's max feerate, per tx.
      if (
        args.maxFeeRateSatPerVB !== undefined &&
        args.maxFeeRateSatPerVB > 0 &&
        Number(pre.fee!) / pre.vsize! > args.maxFeeRateSatPerVB
      ) {
        txResults.set(wtxid, { txid, wtxid, accepted: false, error: "max feerate exceeded" });
        return stop(PackageValidationResult.PCKG_TX, "transaction failed");
      }
      members.push({
        tx,
        txid,
        wtxid,
        fee: pre.fee!,
        vsize: pre.vsize!,
        adjWeight: pre.adjWeight!,
        mempoolParents: pre.mempoolParents ?? new Set(),
        conflicts: pre.conflicts ?? [],
        directConflicts: pre.directConflicts ?? [],
      });
      coins.set(txid, tx);
    }

    // Core PackageTRUCChecks (validation.cpp:1480), once every member's
    // mempool parents and vsize are known and before anything is evicted
    // or inserted. PreChecks only saw MEMPOOL parents; here an in-package
    // parent counts too (once).
    for (const m of members) {
      const trucError = this.packageTrucError(m, transactions);
      if (trucError !== null) {
        return stop(PackageValidationResult.PCKG_POLICY, `TRUC-violation, ${trucError}`);
      }
    }

    let totalFee = 0n;
    let totalVsize = 0;
    let totalWeight = 0;
    for (const m of members) {
      totalFee += m.fee;
      totalVsize += m.vsize;
      totalWeight += m.adjWeight;
    }
    const allWtxids = members.map((m) => m.wtxid);
    const packageSuccess = (m: Member): PackageTxResult => ({
      txid: m.txid,
      wtxid: m.wtxid,
      accepted: true,
      vsize: m.vsize,
      fee: m.fee,
      effectiveFee: totalFee,
      effectiveVsize: totalVsize,
      effectiveFeeRate: Number(totalFee) / totalVsize,
      effectiveIncludes: allWtxids,
    });

    // Core CheckFeeRate on the package (validation.cpp:1507); the failure is
    // attributed to the child.
    if (args.packageFeerates) {
      const feeError = this.packageFeeRateError(totalVsize, totalFee);
      if (feeError !== null) {
        const child = members[members.length - 1];
        txResults.set(child.wtxid, { txid: child.txid, wtxid: child.wtxid, accepted: false, error: feeError });
        return stop(PackageValidationResult.PCKG_TX, "transaction failed");
      }
    }

    // Package RBF (Core PackageRBFChecks, validation.cpp:1037). Each
    // member's conflicts already include their descendants.
    const conflicts = new Map<string, MempoolEntry>();
    const directConflicts = new Map<string, MempoolEntry>();
    for (const m of members) {
      for (const c of m.conflicts) conflicts.set(c.txid.toString("hex"), c);
      for (const c of m.directConflicts) directConflicts.set(c.txid.toString("hex"), c);
    }
    const evicted = new Set(conflicts.keys());
    if (conflicts.size > 0) {
      const rbfError = this.packageRbfError(
        members,
        [...directConflicts.values()],
        [...conflicts.values()],
        totalFee,
        totalVsize,
        totalWeight,
      );
      if (rbfError !== null) return stop(PackageValidationResult.PCKG_POLICY, rbfError);
    }

    // Cluster limit on the package changeset (validation.cpp:1520).
    const mempoolParents = new Set<string>();
    for (const m of members) for (const p of m.mempoolParents) mempoolParents.add(p);
    if (!this.checkClusterSizeLimit(mempoolParents, totalWeight, evicted, members.length).valid) {
      return stop(PackageValidationResult.PCKG_POLICY, "too-large-cluster");
    }

    // Ephemeral dust must be spent within the package (validation.cpp:1526).
    const ephemeral = checkEphemeralSpends(transactions, this.entries);
    if (!ephemeral.valid) {
      const failed = members.find((m) => m.wtxid === ephemeral.failedWtxid) ?? members[members.length - 1];
      txResults.set(failed.wtxid, { txid: failed.txid, wtxid: failed.wtxid, accepted: false, error: ephemeral.error });
      return stop(PackageValidationResult.PCKG_TX, "unspent-dust");
    }

    // Script checks, in package order (validation.cpp:1536).
    const scriptCoins = new Map<string, Transaction>();
    for (const m of members) {
      const checked = await this.addTransactionLocked(m.tx, {
        testAccept: true,
        inPackage: {
          coins: scriptCoins,
          packageFeerates: args.packageFeerates,
          allowReplacement: args.allowReplacement,
        },
      });
      if (!checked.accepted) {
        txResults.set(m.wtxid, { txid: m.txid, wtxid: m.wtxid, accepted: false, error: checked.error });
        return stop(PackageValidationResult.PCKG_TX, "transaction failed");
      }
      scriptCoins.set(m.txid, m.tx);
      if (args.testAccept) {
        txResults.set(
          m.wtxid,
          args.packageFeerates ? packageSuccess(m) : individualSuccess(m.tx, m.fee, m.vsize),
        );
      }
    }
    if (args.testAccept) {
      return stop(PackageValidationResult.PCKG_RESULT_UNSET, "success");
    }

    // Submit in order. Parents are in the mempool by the time a child is
    // added; the package-level checks above stand in for the per-tx ones.
    const committed: Transaction[] = [];
    for (const m of members) {
      const added = await this.addTransactionLocked(m.tx, {
        inPackage: { coins: new Map(), packageFeerates: true, allowReplacement: true },
      });
      if (!added.accepted) {
        for (const tx of committed.reverse()) this.removeTransaction(getTxId(tx), true);
        txResults.set(m.wtxid, { txid: m.txid, wtxid: m.wtxid, accepted: false, error: added.error });
        return stop(PackageValidationResult.PCKG_MEMPOOL_ERROR, "submission failed");
      }
      committed.push(m.tx);
      replacedTxids.push(...(added.replaced ?? []));
    }
    for (const m of members) txResults.set(m.wtxid, packageSuccess(m));
    return stop(PackageValidationResult.PCKG_RESULT_UNSET, "success");
  }

  /**
   * Core CheckFeeRate(package_size, package_fee) (validation.cpp:699): the
   * rolling mempool minimum, then the static min relay fee. CFeeRate::GetFee
   * rounds up. Returns "reason: debug" or null.
   */
  private packageFeeRateError(vsize: number, fee: bigint): string | null {
    const mempoolRejectFee = Math.ceil((this.getMinFee() * vsize) / 1000);
    if (mempoolRejectFee > 0 && fee < BigInt(mempoolRejectFee)) {
      return `mempool min fee not met: ${fee} < ${mempoolRejectFee}`;
    }
    const minRelayFee = Math.ceil((Math.round(this.minFeeRate * 1000) * vsize) / 1000);
    if (fee < BigInt(minRelayFee)) {
      return `min relay fee not met: ${fee} < ${minRelayFee}`;
    }
    return null;
  }

  /**
   * Core MemPoolAccept::PackageRBFChecks (validation.cpp:1037) for a package
   * whose members conflict with the mempool. Returns the package state's
   * text ("reason, debug") or null when the replacement may go ahead.
   */
  private packageRbfError(
    members: Array<{ tx: Transaction; txid: string; fee: bigint; vsize: number; mempoolParents: Set<string> }>,
    directConflicts: MempoolEntry[],
    allConflicts: MempoolEntry[],
    totalFee: bigint,
    totalVsize: number,
    totalWeight: number,
  ): string | null {
    if (members.length !== 2 || !isChildWithParents(members.map((m) => m.tx))) {
      return "package RBF failed: package must be 1-parent-1-child";
    }
    if (members.some((m) => m.mempoolParents.size > 0)) {
      return "package RBF failed: new transaction cannot have mempool ancestors";
    }
    const [parent, child] = members;
    const childTxid = Buffer.from(child.txid, "hex").reverse().toString("hex");

    // Rule #5 on the aggregate DIRECT conflicts, counted in clusters
    // (GetEntriesForConflicts); their descendants are not capped again.
    const conflictClusters = this.uniqueClusterCount(directConflicts);
    if (conflictClusters > MAX_REPLACEMENT_CANDIDATES) {
      return `package RBF failed: too many potential replacements, rejecting replacement ${childTxid}; too many conflicting clusters (${conflictClusters} > ${MAX_REPLACEMENT_CANDIDATES})`;
    }

    // PaysForRBF over the whole package, attributed to the child.
    let conflictingFees = 0n;
    for (const c of allConflicts) conflictingFees += c.fee;
    if (totalFee < conflictingFees) {
      return `package RBF failed: insufficient anti-DoS fees, rejecting replacement ${childTxid}, less fees than conflicting txs; ${formatMoney(totalFee)} < ${formatMoney(conflictingFees)}`;
    }
    const relayFee = BigInt(Math.ceil(this.incrementalRelayFee * totalVsize));
    if (totalFee - conflictingFees < relayFee) {
      return `package RBF failed: insufficient anti-DoS fees, rejecting replacement ${childTxid}, not enough additional fees to relay; ${formatMoney(totalFee - conflictingFees)} < ${formatMoney(relayFee)}`;
    }

    // The two txs must be a chunk on their own: package feerate > parent's.
    if (totalFee * BigInt(parent.vsize) <= parent.fee * BigInt(totalVsize)) {
      return `package RBF failed: package feerate is less than or equal to parent feerate, package feerate ${feeRateString(totalFee, totalVsize)} <= parent feerate is ${feeRateString(parent.fee, parent.vsize)}`;
    }

    // No mempool ancestors, conflicts staged for removal: the new cluster is
    // the package alone.
    const evicted = new Set(allConflicts.map((c) => c.txid.toString("hex")));
    if (!this.checkClusterSizeLimit(new Set(), totalWeight, evicted, members.length).valid) {
      return "too-large-cluster";
    }

    // The package enters as one chunk at the package feerate, sized (like
    // every chunk of the diagram) by sigop-adjusted weight.
    const diagramError = this.improvesFeerateDiagram(child.txid, totalFee, totalWeight, new Set(), allConflicts);
    if (diagramError !== null) {
      return `package RBF failed: ${diagramError}`;
    }
    return null;
  }

  /**
   * Core PackageTRUCChecks (policy/truc_policy.cpp) for one package member:
   * the TRUC rules over its mempool parents AND its in-package parents
   * (earlier members it spends). Returns Core's debug text or null.
   */
  private packageTrucError(
    m: { tx: Transaction; txid: string; vsize: number; mempoolParents: Set<string> },
    pkg: Transaction[],
  ): string | null {
    const desc = (tx: Transaction) =>
      `${Buffer.from(getTxId(tx)).reverse().toString("hex")} (wtxid=${Buffer.from(getWTxId(tx)).reverse().toString("hex")})`;
    const self = desc(m.tx);
    const spent = new Set(m.tx.inputs.map((i) => i.prevOut.txid.toString("hex")));
    const inPackageParents: Transaction[] = [];
    for (const tx of pkg) {
      if (tx === m.tx) break;
      if (spent.has(getTxId(tx).toString("hex"))) inPackageParents.push(tx);
    }
    const mempoolParents: MempoolEntry[] = [];
    for (const p of m.mempoolParents) {
      const e = this.entries.get(p);
      if (e) mempoolParents.push(e);
    }

    if (m.tx.version !== TRUC_VERSION) {
      // Non-TRUC transactions cannot have TRUC parents.
      for (const p of [...mempoolParents.map((e) => e.tx), ...inPackageParents]) {
        if (p.version === TRUC_VERSION) {
          return `non-version=3 tx ${self} cannot spend from version=3 tx ${desc(p)}`;
        }
      }
      return null;
    }

    if (m.vsize > TRUC_MAX_VSIZE) {
      return `version=3 tx ${self} is too big: ${m.vsize} > ${TRUC_MAX_VSIZE} virtual bytes`;
    }
    if (mempoolParents.length + inPackageParents.length + 1 > TRUC_ANCESTOR_LIMIT) {
      return `tx ${self} would have too many ancestors`;
    }
    // ancestorCount includes the parent itself (Core GetAncestorCount).
    if (mempoolParents.length > 0 && mempoolParents[0].ancestorCount + inPackageParents.length + 1 > TRUC_ANCESTOR_LIMIT) {
      return `tx ${self} would have too many ancestors`;
    }
    if (mempoolParents.length + inPackageParents.length === 0) return null;

    if (m.vsize > TRUC_CHILD_MAX_VSIZE) {
      return `version=3 child tx ${self} is too big: ${m.vsize} > ${TRUC_CHILD_MAX_VSIZE} virtual bytes`;
    }
    // Exactly one parent, in the mempool or in the package.
    const parent =
      mempoolParents.length > 0
        ? { tx: mempoolParents[0].tx, hasMempoolDescendant: mempoolParents[0].descendantCount > 1 }
        : { tx: inPackageParents[0], hasMempoolDescendant: false };
    const parentTxid = getTxId(parent.tx).toString("hex");
    if (parent.tx.version !== TRUC_VERSION) {
      return `version=3 tx ${self} cannot spend from non-version=3 tx ${desc(parent.tx)}`;
    }
    for (const other of pkg) {
      if (other === m.tx) continue;
      for (const input of other.inputs) {
        const spends = input.prevOut.txid.toString("hex");
        // A sibling in the same package.
        if (spends === parentTxid) return `tx ${desc(parent.tx)} would exceed descendant count limit`;
        // This tx cannot have both a parent and an in-package child.
        if (spends === m.txid) return `tx ${desc(other)} would have too many ancestors`;
      }
    }
    if (parent.hasMempoolDescendant) {
      return `tx ${desc(parent.tx)} would exceed descendant count limit`;
    }
    return null;
  }
}

/** txid / wtxid hex, internal byte order. */
function txHashes(tx: Transaction): { txid: string; wtxid: string } {
  return { txid: getTxId(tx).toString("hex"), wtxid: getWTxId(tx).toString("hex") };
}

/** A tx accepted on its own: effective feerate is its own (Core m_wtxids_fee_calculations = {wtxid}). */
function individualSuccess(tx: Transaction, fee: bigint, vsize: number): PackageTxResult {
  const { txid, wtxid } = txHashes(tx);
  return {
    txid,
    wtxid,
    accepted: true,
    vsize,
    fee,
    effectiveFee: fee,
    effectiveVsize: vsize,
    effectiveFeeRate: Number(fee) / vsize,
    effectiveIncludes: [wtxid],
  };
}

/**
 * Whether a tx that failed on its own may still enter with the rest of its
 * package (Core AcceptPackage: TX_RECONSIDERABLE or TX_MISSING_INPUTS).
 * Reconsiderable are the feerate failures (CheckFeeRate) and the RBF fee
 * failures (ReplacementChecks "insufficient fee" / "replacement-failed").
 */
export function isPackageRetryable(error: string | undefined): boolean {
  if (error === undefined) return false;
  return (
    error.startsWith("min relay fee not met") ||
    error.startsWith("mempool min fee not met") ||
    error.startsWith("insufficient fee") ||
    error.startsWith("RBF incremental fee") ||
    // ReplacementChecks' diagram failure: TX_RECONSIDERABLE (validation.cpp).
    error.startsWith("replacement-failed") ||
    error.startsWith("bad-txns-inputs-missingorspent")
  );
}

/** Core CFeeRate::ToString(): "%d.%08d BTC/kvB" of GetFeePerK (rounded down). */
function feeRateString(fee: bigint, vsize: number): string {
  const perK = (fee * 1000n) / BigInt(vsize);
  return `${perK / 100_000_000n}.${(perK % 100_000_000n).toString().padStart(8, "0")} BTC/kvB`;
}

// ============================================================================
// Package Validation Functions
// ============================================================================

/**
 * Check if transactions are topologically sorted (parents before children).
 *
 * @param transactions - Array of transactions to check
 * @returns true if topologically sorted
 */
export function isTopoSortedPackage(transactions: Transaction[]): boolean {
  // Build a set of txids we've seen so far
  const seenTxids = new Set<string>();

  for (const tx of transactions) {
    const txid = getTxId(tx).toString("hex");

    // Check if any input spends a transaction that comes later
    for (const input of tx.inputs) {
      const parentTxid = input.prevOut.txid.toString("hex");
      // If the parent txid is in our set of txids for this package but not yet seen,
      // it means a parent appears after its child
      if (!seenTxids.has(parentTxid)) {
        // Check if this parent is in the package at all
        const parentInPackage = transactions.some(
          (t) => getTxId(t).toString("hex") === parentTxid
        );
        if (parentInPackage) {
          // Parent is in package but hasn't been processed yet = not topo sorted
          return false;
        }
      }
    }

    seenTxids.add(txid);
  }

  return true;
}

/**
 * Check if package has no conflicting transactions (no double-spends within package).
 *
 * @param transactions - Array of transactions to check
 * @returns true if consistent (no conflicts)
 */
export function isConsistentPackage(transactions: Transaction[]): boolean {
  const inputsSeen = new Set<string>();

  for (const tx of transactions) {
    // Empty inputs are not allowed for non-coinbase transactions
    if (tx.inputs.length === 0) {
      return false;
    }

    // Check for duplicate inputs within package
    for (const input of tx.inputs) {
      const outpointKey = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
      if (inputsSeen.has(outpointKey)) {
        // This input is spent by another transaction in the package
        return false;
      }
    }

    // Add all inputs from this transaction
    for (const input of tx.inputs) {
      const outpointKey = `${input.prevOut.txid.toString("hex")}:${input.prevOut.vout}`;
      inputsSeen.add(outpointKey);
    }
  }

  return true;
}

/**
 * Check if package is a child-with-parents structure.
 * The last transaction must be the child, and all other transactions must be parents of that child.
 *
 * @param transactions - Array of transactions to check
 * @returns true if child-with-parents structure
 */
export function isChildWithParents(transactions: Transaction[]): boolean {
  if (transactions.length < 2) {
    return false;
  }

  const child = transactions[transactions.length - 1];

  // Get all input txids of the child
  const childInputTxids = new Set<string>();
  for (const input of child.inputs) {
    childInputTxids.add(input.prevOut.txid.toString("hex"));
  }

  // Every other transaction must be a parent of the child
  for (let i = 0; i < transactions.length - 1; i++) {
    const txid = getTxId(transactions[i]).toString("hex");
    if (!childInputTxids.has(txid)) {
      return false;
    }
  }

  return true;
}

/**
 * Check if package is a child-with-parents tree structure.
 * Child-with-parents, plus parents don't depend on each other.
 *
 * @param transactions - Array of transactions to check
 * @returns true if child-with-parents tree structure
 */
export function isChildWithParentsTree(transactions: Transaction[]): boolean {
  if (!isChildWithParents(transactions)) {
    return false;
  }

  // Get set of parent txids
  const parentTxids = new Set<string>();
  for (let i = 0; i < transactions.length - 1; i++) {
    parentTxids.add(getTxId(transactions[i]).toString("hex"));
  }

  // Each parent must not have an input that is one of the other parents
  for (let i = 0; i < transactions.length - 1; i++) {
    const tx = transactions[i];
    for (const input of tx.inputs) {
      if (parentTxids.has(input.prevOut.txid.toString("hex"))) {
        return false;
      }
    }
  }

  return true;
}

/**
 * Validate a package of transactions.
 *
 * Checks:
 * 1. Package size limits (max 25 transactions, max 404,000 WU)
 * 2. No duplicate transactions
 * 3. Topological ordering (parents before children)
 * 4. No conflicting transactions (double-spends within package)
 *
 * @param transactions - Array of transactions to validate
 * @returns Validation result
 */
export function validatePackage(
  transactions: Transaction[]
): { valid: boolean; error?: string } {
  // Check transaction count
  if (transactions.length > MAX_PACKAGE_COUNT) {
    return {
      valid: false,
      error: "package-too-many-transactions",
    };
  }

  // Calculate total weight
  let totalWeight = 0;
  for (const tx of transactions) {
    totalWeight += getTxWeight(tx);
  }

  // Single transaction packages skip the weight check (reported on individual tx)
  if (transactions.length > 1 && totalWeight > MAX_PACKAGE_WEIGHT) {
    return {
      valid: false,
      error: "package-too-large",
    };
  }

  // Check for duplicate transactions
  const txids = new Set<string>();
  for (const tx of transactions) {
    const txid = getTxId(tx).toString("hex");
    if (txids.has(txid)) {
      return {
        valid: false,
        error: "package-contains-duplicates",
      };
    }
    txids.add(txid);
  }

  // Check topological ordering
  if (!isTopoSortedPackage(transactions)) {
    return {
      valid: false,
      error: "package-not-sorted",
    };
  }

  // Check for conflicts
  if (!isConsistentPackage(transactions)) {
    return {
      valid: false,
      error: "conflict-in-package",
    };
  }

  return { valid: true };
}

/**
 * Compute the package hash (for P2P relay).
 *
 * The package hash is SHA256 of the sorted wtxids concatenated together.
 *
 * @param transactions - Array of transactions
 * @returns 32-byte package hash
 */
export function getPackageHash(transactions: Transaction[]): Buffer {
  // Get all wtxids
  const wtxids = transactions.map((tx) => getWTxId(tx));

  // Sort wtxids lexicographically (comparing as byte arrays)
  wtxids.sort((a, b) => Buffer.compare(a, b));

  // Concatenate and hash
  const concat = Buffer.concat(wtxids);
  return sha256Hash(concat);
}
