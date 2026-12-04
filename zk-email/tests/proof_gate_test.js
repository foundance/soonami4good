// Proof honesty (first production slice, item 1): a simulated proof can never enable sealing, and nothing
// simulated is reported as verified. client/src/proof-gate.js is what Scientific_Vote_App.html runs in
// completeVerification() and again in the seal handler. The browser test (tests/app/app.browser.test.mjs)
// checks the same rule end to end in the real page (tests/app/app.browser.test.mjs at the repository root).
// Run: node tests/proof_gate_test.js   (part of `npm test`)

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  canSeal, checkPublicSignals, evaluateProverResult, isSnarkjsGroth16Proof, PROOF_STATUS, REQUIRED_EXPECTATIONS, SIGNAL, toSolidityProof,
} from "../client/src/proof-gate.js";

const proof = {
  pi_a: ["1", "2", "1"],
  pi_b: [["3", "4"], ["5", "6"], ["1", "0"]],
  pi_c: ["7", "8", "1"],
  protocol: "groth16",
  curve: "bn128",
};
const NULLIFIER = 123456789n;
const expected = {
  panelMerkleRoot: 0x1d8fn,
  voterPkLimbs: [11n, 12n, 13n, 14n],
  publicSeatId: 0,
  coiFlag: 1,
  electionEpoch: 202610,
  chainId: 11155111,
  verifyingContract: 0x34a1d3fff3958843c43ad80f30b94c510645c316n,
  dkimKeyIds: [0xd1cn],
};
function signals(over = {}) {
  const s = Array(12).fill("0");
  s[SIGNAL.NULLIFIER] = NULLIFIER.toString();
  s[SIGNAL.PANEL_MERKLE_ROOT] = (0x1d8fn).toString();
  s[SIGNAL.DKIM_KEY_ID] = (0xd1cn).toString();
  [11n, 12n, 13n, 14n].forEach((v, i) => (s[SIGNAL.VOTER_PK_X_HI + i] = v.toString()));
  s[SIGNAL.PUBLIC_SEAT_ID] = "0";
  s[SIGNAL.COI_FLAG] = "1";
  s[SIGNAL.ELECTION_EPOCH] = "202610";
  s[SIGNAL.CHAIN_ID] = "11155111";
  s[SIGNAL.VERIFYING_CONTRACT] = (0x34a1d3fff3958843c43ad80f30b94c510645c316n).toString();
  for (const [k, v] of Object.entries(over)) s[k] = v;
  return s;
}
const acceptAll = async () => true;

test("a simulated prover result can never enable sealing, whatever else it carries", async () => {
  const simulatedResults = [
    null,
    undefined,
    {},
    { simulated: true },
    { simulated: true, proof, publicSignals: signals() }, // looks real but is flagged simulated
    { simulated: "false", proof, publicSignals: signals() }, // only the boolean false counts as real
    { simulated: 0, proof, publicSignals: signals() },
    { proof, publicSignals: signals() }, // flag missing: treated as simulated
    // The old demo worker shape: random hex "proof" and a random nullifier.
    { simulated: true, proof: { a: ["0x1", "0x2"], b: [["0x3", "0x4"], ["0x5", "0x6"]], c: ["0x7", "0x8"] }, nullifier: "0xabc" },
  ];
  for (const r of simulatedResults) {
    const v = await evaluateProverResult(r, { verify: acceptAll, expected });
    assert.equal(v.proof_status, PROOF_STATUS.SIMULATED, JSON.stringify(r));
    assert.equal(v.accepted, false);
    assert.equal(canSeal(v), false);
    assert.notEqual(v.proof_status, "verified");
    assert.equal(v.nullifier, undefined, "a simulated result yields no nullifier");
  }
});

test("a real-looking result is rejected without a complete proof, a local verifier, a passing verify or matching signals", async () => {
  const cases = [
    [{ simulated: false, proof: null, publicSignals: signals() }, acceptAll, /no complete Groth16 proof/],
    [{ simulated: false, proof: { ...proof, pi_c: ["7", "8"] }, publicSignals: signals() }, acceptAll, /no complete Groth16 proof/],
    [{ simulated: false, proof: { ...proof, protocol: "plonk" }, publicSignals: signals() }, acceptAll, /no complete Groth16 proof/],
    [{ simulated: false, proof, publicSignals: signals().slice(0, 11) }, acceptAll, /12 decimal public signals/],
    [{ simulated: false, proof, publicSignals: signals() }, undefined, /no local verifier/],
    [{ simulated: false, proof, publicSignals: signals() }, async () => false, /rejected the proof/],
    [{ simulated: false, proof, publicSignals: signals() }, async () => "true", /rejected the proof/], // only boolean true
    [{ simulated: false, proof, publicSignals: signals() }, async () => { throw new Error("bad vkey"); }, /local verification failed: bad vkey/],
    [{ simulated: false, proof, publicSignals: signals({ [SIGNAL.PANEL_MERKLE_ROOT]: "1" }) }, acceptAll, /panel Merkle root/],
    [{ simulated: false, proof, publicSignals: signals({ [SIGNAL.COI_FLAG]: "0" }) }, acceptAll, /lane/],
    [{ simulated: false, proof, publicSignals: signals({ [SIGNAL.PUBLIC_SEAT_ID]: "42" }) }, acceptAll, /public seat id/],
    [{ simulated: false, proof, publicSignals: signals({ [SIGNAL.VOTER_PK_Y_LO]: "99" }) }, acceptAll, /voter key/],
    [{ simulated: false, proof, publicSignals: signals({ [SIGNAL.CHAIN_ID]: "1" }) }, acceptAll, /chain id/],
    [{ simulated: false, proof, publicSignals: signals({ [SIGNAL.DKIM_KEY_ID]: "5" }) }, acceptAll, /DKIM key id/],
  ];
  for (const [result, verify, reason] of cases) {
    const v = await evaluateProverResult(result, { verify, expected });
    assert.equal(v.proof_status, PROOF_STATUS.REJECTED, String(reason));
    assert.match(v.reason, reason);
    assert.equal(canSeal(v), false);
  }
});

test("only a real, locally verified proof with matching signals can seal; it uses the real proof and publicSignals[0]", async () => {
  let calls = 0;
  const verify = async (ps, p) => {
    calls++;
    assert.deepEqual(ps, signals());
    assert.equal(p, proof);
    return true;
  };
  const v = await evaluateProverResult({ simulated: false, proof, publicSignals: signals() }, { verify, expected });
  assert.equal(calls, 1);
  assert.equal(v.proof_status, PROOF_STATUS.VERIFIED_LOCALLY);
  assert.equal(v.accepted, true);
  assert.equal(canSeal(v), true);
  assert.equal(v.proof, proof);
  assert.equal(BigInt(v.nullifier), NULLIFIER, "nullifier is publicSignals[0], not a random value");
  assert.equal(canSeal({ ...v, proof_status: "verified" }), false, "there is no plain 'verified' status");
  assert.equal(canSeal({ ...v, proof_status: PROOF_STATUS.SIMULATED }), false);
});

test("a demo or draft panel (no registry, root or chain configured) cannot accept even a real, verified proof", async () => {
  const result = { simulated: false, proof, publicSignals: signals() };
  for (const key of REQUIRED_EXPECTATIONS) {
    for (const blank of [null, undefined]) {
      const v = await evaluateProverResult(result, { verify: acceptAll, expected: { ...expected, [key]: blank } });
      assert.equal(v.proof_status, PROOF_STATUS.REJECTED, key);
      assert.match(v.reason, new RegExp(`does not define ${key}`));
      assert.equal(canSeal(v), false);
    }
  }
  const none = await evaluateProverResult(result, { verify: acceptAll });
  assert.equal(none.proof_status, PROOF_STATUS.REJECTED, "no expectations at all: fail closed");
  // Zero is a real value (anonymous seat 0, lane 0), not a missing one.
  const lane0 = await evaluateProverResult(
    { simulated: false, proof, publicSignals: signals({ [SIGNAL.COI_FLAG]: "0" }) },
    { verify: acceptAll, expected: { ...expected, coiFlag: 0, publicSeatId: 0 } },
  );
  assert.equal(lane0.proof_status, PROOF_STATUS.VERIFIED_LOCALLY);
});

test("helpers: proof shape, signal checks, Solidity calldata order", () => {
  assert.ok(isSnarkjsGroth16Proof(proof));
  assert.ok(!isSnarkjsGroth16Proof({ pi_a: ["0x1", "2", "1"], pi_b: proof.pi_b, pi_c: proof.pi_c }), "decimal strings only");
  assert.deepEqual(checkPublicSignals(signals(), expected), []);
  assert.deepEqual(checkPublicSignals(signals(), {}), [], "no expectations, only the shape is checked");
  const sol = toSolidityProof(proof);
  assert.deepEqual(sol.b[0].map(BigInt), [4n, 3n], "G2 coordinates are swapped for the EVM pairing precompile");
  assert.deepEqual(sol.a.map(BigInt), [1n, 2n]);
});
