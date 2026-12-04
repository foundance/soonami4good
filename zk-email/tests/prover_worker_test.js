// zk-prover.worker.js honesty rules (first production slice, item 1): without artifacts it cannot prove,
// it simulates only when the caller allows it, and a simulated result carries no proof points and no
// nullifier. The real path returns snarkjs' { proof, publicSignals } untouched with simulated: false.
// The worker runs here in a vm sandbox with a fake `self`. Run: node tests/prover_worker_test.js
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const WORKER = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "zk-prover.worker.js");
const source = fs.readFileSync(WORKER, "utf8");

function runWorker(payload, { snarkjs } = {}) {
  return new Promise((resolve) => {
    const messages = [];
    const self = {
      postMessage(msg) {
        messages.push(msg);
        if (msg.type === "SUCCESS" || msg.type === "ERROR") resolve({ final: msg, messages });
      },
    };
    const sandbox = {
      self,
      performance,
      crypto: globalThis.crypto,
      setTimeout,
      importScripts() {
        if (snarkjs) self.snarkjs = snarkjs;
      },
    };
    vm.createContext(sandbox);
    vm.runInContext(source, sandbox, { filename: "zk-prover.worker.js" });
    self.onmessage({ data: { action: "PROVE", payload } });
  });
}

const artifacts = { snarkjsUrl: "snarkjs.min.js", wasmUrl: "c.wasm", zkeyUrl: "c.zkey" };
const realProof = { pi_a: ["1", "2", "1"], pi_b: [["3", "4"], ["5", "6"], ["1", "0"]], pi_c: ["7", "8", "1"], protocol: "groth16" };

test("simulation only when allowed, and a simulated result has no proof and no nullifier", async () => {
  const refused = await runWorker({ chosenLane: "sci" });
  assert.equal(refused.final.type, "ERROR");
  assert.match(refused.final.error, /no prover artifacts configured/);

  const sim = await runWorker({ chosenLane: "sci", allowSimulation: true });
  assert.equal(sim.final.type, "SUCCESS");
  assert.equal(sim.final.simulated, true);
  assert.equal(sim.final.data.proof, null);
  assert.equal(sim.final.data.publicSignals, null);
  assert.ok(!("nullifier" in sim.final.data), "no random nullifier");
  assert.match(sim.final.text, /simulated/i);
});

test("real path: needs an input, returns the snarkjs proof untouched and refuses a wrong signal count", async () => {
  const noInput = await runWorker({ artifacts, allowSimulation: true });
  assert.equal(noInput.final.type, "ERROR", "artifacts present: never falls back to simulation");
  assert.match(noInput.final.error, /circuit input missing/);

  const signals = Array.from({ length: 12 }, (_, i) => String(i + 1));
  const snarkjs = { groth16: { fullProve: async () => ({ proof: realProof, publicSignals: signals }) } };
  const ok = await runWorker({ artifacts, input: { x: 1 } }, { snarkjs });
  assert.equal(ok.final.type, "SUCCESS");
  assert.equal(ok.final.simulated, false);
  // The exact objects snarkjs returned (no placeholder proof points, no rewritten signals).
  assert.equal(ok.final.data.proof, realProof);
  assert.equal(ok.final.data.publicSignals, signals);
  assert.deepEqual(Object.keys(ok.final.data).sort(), ["proof", "publicSignals"]);

  const short = { groth16: { fullProve: async () => ({ proof: realProof, publicSignals: signals.slice(1) }) } };
  const bad = await runWorker({ artifacts, input: { x: 1 } }, { snarkjs: short });
  assert.equal(bad.final.type, "ERROR");
  assert.match(bad.final.error, /public signal count 11/);
});
