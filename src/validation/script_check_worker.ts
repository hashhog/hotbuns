/**
 * Bun Worker entrypoint for CCheckQueue-style script verification.
 *
 * Each worker has its own JS isolate and therefore its own libsecp256k1
 * FFI handle (dlopen is not portable across workers). Receives a batch of
 * per-input jobs, runs verifyInputSignature, posts results.
 *
 * Do not import this file from the main thread — load it only via `new Worker`.
 *
 * Reference: bitcoin-core/src/checkqueue.h
 */

import {
	decodePackedBatchToNative,
	fromWireTx,
	fromWireUtxo,
	type DecodedNativeBatch,
	type WireBatch,
	type WireResultItem,
	type WorkerIn,
	type WorkerOut,
} from "./script_check_wire.js";
import {
	setInputSigCacheEnabled,
	type SigHashCache,
	type TaprootSigHashCache,
	verifyInputSignature,
} from "./tx.js";
import "../crypto/secp256k1_ffi.js";

// This isolate's sig cache is private and never re-queried for the same
// input (see setInputSigCacheEnabled); skip the per-input key build.
setInputSigCacheEnabled(false);

function runNativeBatch(msg: DecodedNativeBatch): void {
	try {
		const { txs, txUtxos, jobs } = msg;
		const caches = new Map<
			number,
			{ sig: SigHashCache; tap: TaprootSigHashCache }
		>();
		const results: WireResultItem[] = new Array(jobs.length);
		for (let i = 0; i < jobs.length; i++) {
			const job = jobs[i]!;
			let cache = caches.get(job.txi);
			if (!cache) {
				cache = { sig: {}, tap: {} };
				caches.set(job.txi, cache);
			}
			const tx = txs[job.txi]!;
			const utxos = txUtxos[job.txi] ?? [];
			const utxo = utxos[job.inputIndex]!;
			const result = verifyInputSignature(
				tx,
				job.inputIndex,
				utxo,
				cache.sig,
				utxos,
				cache.tap,
				job.flags,
			);
			results[i] = {
				jobIndex: i,
				valid: result.valid,
				inputIndex: result.inputIndex,
				error: result.error,
			};
		}
		postMessage({ kind: "result", id: msg.id, results } satisfies WorkerOut);
	} catch (e) {
		postMessage({
			kind: "crash",
			id: msg.id,
			error: e instanceof Error ? e.message : String(e),
		} satisfies WorkerOut);
	}
}

function runBatch(msg: WireBatch): void {
	try {
		runNativeBatch({
			id: msg.id,
			txs: msg.txs.map(fromWireTx),
			txUtxos: (msg.txUtxos ?? []).map((arr) => arr.map(fromWireUtxo)),
			jobs: msg.jobs,
		});
	} catch (e) {
		postMessage({
			kind: "crash",
			id: msg.id,
			error: e instanceof Error ? e.message : String(e),
		} satisfies WorkerOut);
	}
}

self.onmessage = (ev: MessageEvent<WorkerIn | ArrayBuffer>) => {
	const data = ev.data;
	if (data instanceof ArrayBuffer) {
		runNativeBatch(decodePackedBatchToNative(data));
		return;
	}
	if (!data || data.kind === "stop") {
		return;
	}
	if (data.kind !== "batch") {
		return;
	}
	runBatch(data);
};

postMessage({ kind: "ready" } satisfies WorkerOut);
