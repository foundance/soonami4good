// The browser enrolment screen computes Poseidon(1, voterSecret) with client/src/poseidon-t3.js (no bundler).
// It must equal what the circuit, inputs.js and the coordinator compute, or an enrolled voter's leaf
// would not match their proof. Run: npm run test:fast
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildPoseidon } from "circomlibjs";
import { enrollSubject as refEnrollSubject, F, identityCommitment as refIdentityCommitment, newVoterSecret } from "../scripts/inputs.js";
import { poseidon2 } from "../../client/src/poseidon-t3.js";
import { enrollSubject, identityCommitment } from "../../client/src/enrolment.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("client Poseidon(2) equals circomlibjs on edge cases and random field elements", async () => {
  const poseidon = await buildPoseidon();
  const R = poseidon.F.p;
  const inputs = [[0n, 0n], [1n, 2n], [R - 1n, R - 1n], [R, 0n], [R + 5n, 7n]];
  for (let i = 0; i < 40; i++) inputs.push([newVoterSecret(), newVoterSecret()]);
  for (const [a, b] of inputs) assert.equal(poseidon2([a, b]), F(poseidon, [a % R, b % R]), `${a}, ${b}`);
  assert.throws(() => poseidon2([1n]), /exactly 2 inputs/);
});

test("client identity commitment and ENROLL subject equal circuits/scripts/inputs.js", async () => {
  const poseidon = await buildPoseidon();
  for (let i = 0; i < 25; i++) {
    const s = newVoterSecret();
    const c = identityCommitment(s);
    assert.equal(c, refIdentityCommitment(poseidon, s));
    assert.equal(enrollSubject(c), refEnrollSubject(refIdentityCommitment(poseidon, s)));
  }
});

test("the generated client Poseidon file is up to date with circomlibjs", () => {
  const out = execFileSync(process.execPath, [path.join(root, "scripts", "gen-client-poseidon.js"), "--check"], { cwd: root, encoding: "utf8" });
  assert.match(out, /up to date/);
});
