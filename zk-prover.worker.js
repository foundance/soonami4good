/**
 * @file zk-prover.worker.js
 * @notice Web Worker that generates the Groth16 zk-email ballot proof off the UI thread.
 *
 * Message in:  { action: "PROVE", payload: { artifacts, input, allowSimulation, ... } }
 *   artifacts: { snarkjsUrl, wasmUrl, zkeyUrl }  compiled circuit + FINAL phase-2 zkey
 *   input:     circuit input object (zk-email/circuits/scripts/inputs.js buildCircuitInput(), built
 *              from the relay's raw headers). It contains the voter secret and the claim blinding:
 *              it must stay in this browser. Never post it to a server or a remote prover, or the
 *              anonymous ballot becomes linkable to its seat.
 *   publicSignals[0] is the nullifier; [2] is the DKIM key-set root for an anonymous ballot and the
 *   key hash for a named one (contracts/IGroth16Verifier.sol DKIM_KEY_ID).
 * Messages out:
 *   { type: "PROGRESS", percent, stage, text }
 *   { type: "SUCCESS", simulated: false, elapsedMs, data: { proof, publicSignals } }
 *   { type: "SUCCESS", simulated: true,  elapsedMs, data: { proof: null, publicSignals: null } }   DEMO ONLY
 *   { type: "ERROR", error }
 *
 * Honesty rule: without real artifacts this worker CANNOT prove anything. It only returns a
 * clearly flagged `simulated: true` result when the caller explicitly sets allowSimulation
 * (demo builds). Simulated output carries no proof, no public signals and no nullifier, and the app's
 * proof gate (zk-email/client/src/proof-gate.js) never lets it seal a ballot.
 */

function progress(percent, stage, text) {
  self.postMessage({ type: "PROGRESS", percent, stage, text });
}

async function realProve(artifacts, input) {
  if (!artifacts.snarkjsUrl || !artifacts.wasmUrl || !artifacts.zkeyUrl) {
    throw new Error("prover artifacts incomplete (need snarkjsUrl, wasmUrl, zkeyUrl)");
  }
  if (!input) throw new Error("circuit input missing");
  progress(10, "init", "Loading snarkjs and circuit artifacts...");
  importScripts(artifacts.snarkjsUrl); // defines self.snarkjs
  if (!self.snarkjs) throw new Error("snarkjs failed to load");
  progress(30, "prove", "Computing witness and Groth16 proof (this can take a while)...");
  const { proof, publicSignals } = await self.snarkjs.groth16.fullProve(input, artifacts.wasmUrl, artifacts.zkeyUrl);
  if (!Array.isArray(publicSignals) || publicSignals.length !== 12) {
    throw new Error(`unexpected public signal count ${publicSignals && publicSignals.length} (expected 12)`);
  }
  return { proof, publicSignals };
}

// A simulated result carries no proof points, no public signals and no nullifier: nothing in it can be
// mistaken for, or published as, a proof. The app's gate (zk-email/client/src/proof-gate.js) reports it
// as proof_status "simulated" and never lets it seal a ballot.
function simulate(payload) {
  return { proof: null, publicSignals: null, lane: payload.chosenLane };
}

self.onmessage = async function (e) {
  const { action, payload = {} } = e.data || {};
  if (action !== "PROVE") return;
  const start = performance.now();
  try {
    if (payload.artifacts) {
      const data = await realProve(payload.artifacts, payload.input);
      const elapsedMs = Math.round(performance.now() - start);
      self.postMessage({ type: "SUCCESS", simulated: false, percent: 100, stage: "complete", elapsedMs, text: `Proof generated in ${(elapsedMs / 1000).toFixed(1)}s`, data });
      return;
    }
    if (!payload.allowSimulation) {
      throw new Error("no prover artifacts configured; real proving is unavailable in this build");
    }
    progress(50, "demo", "DEMO build: simulating proof generation (no real proof)...");
    await new Promise(r => setTimeout(r, 800));
    const elapsedMs = Math.round(performance.now() - start);
    self.postMessage({ type: "SUCCESS", simulated: true, percent: 100, stage: "complete", elapsedMs, text: "DEMO: simulated proof (no real proof generated)", data: simulate(payload) });
  } catch (err) {
    self.postMessage({ type: "ERROR", error: (err && err.message) || "Web Worker proving error" });
  }
};
