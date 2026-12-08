// Generates REAL Groth16 proofs with the dev-only zkey and writes a Solidity fixture consumed by
// test/EndToEndProof.t.sol, which verifies them through PanelRegistry.claimAndCastBallot.
//
// Two claims by the SAME enrolled voter (seat 7), each with its own voter key and blinding:
//   1. an anonymous ballot (publicSeatId = 0)
//   2. a named ballot (publicSeatId = 7)
// Both proofs are valid and carry the same nullifier, so the registry must accept the first and
// reject the second (double voting, SV-20).
//
// The verifyingContract signal must equal the address the Foundry test deploys PanelRegistry at:
// test contract 0x7FA9385bE102ac3EAc297483Dd6233D62b3e1496, nonce 1 = verifier, nonce 2 = registry.
// chainId = 31337 (Foundry default).
//
// Usage: node scripts/dev-e2e.js [--build <dir>]                 (needs dev_final.zkey from dev-setup.js)
//        node scripts/dev-e2e.js [--build <dir>] --witness-only  (no zkey: only checks both witnesses and nullifiers)
//   --build (or SV_BUILD_DIR): the directory dev-setup.js used (default zk-email/circuits/build).
//   --single-thread: prove in the main thread (snarkjs prover option singleThread). Slower, but it avoids the
//   copies of each multiexp chunk that the default worker threads (one per CPU) hold, which ran out of memory
//   on a machine with about 13 GB free.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { buildPoseidon } from "circomlibjs";
import { WitnessCalculatorBuilder } from "circom_runtime";
import * as snarkjs from "snarkjs";
import { ethers } from "ethers";
import { renderFixture } from "./e2e-fixture.js";
import { CIRCUIT_ROOT as root, peakMemory, rehearsalArgs } from "./dev-rehearsal.js";
import {
  buildCircuitInput, buildDkimKeyTree, buildPanelTree, bytesToBigInt, claimSubject, dkimKeyHash, identityCommitment,
  newClaimBlinding, newVoterSecret, toJsonInput, voterPubkeyLimbs,
} from "./inputs.js";

const { values, wasm: WASM, zkey: ZKEY, vkey: VKEY } = rehearsalArgs({
  "witness-only": { type: "boolean" },
  "single-thread": { type: "boolean" },
});
const witnessOnly = Boolean(values["witness-only"]);
const proverOptions = { singleThread: Boolean(values["single-thread"]) };

const FORGE_TEST_CONTRACT = "0x7FA9385bE102ac3EAc297483Dd6233D62b3e1496";
const REGISTRY = ethers.utils.getContractAddress({ from: FORGE_TEST_CONTRACT, nonce: 2 });
const CHAIN_ID = 31337n;
const EPOCH = 202610n;
const SEAT = 7n;
const ADDRESS = "alice@example.edu";

const poseidon = await buildPoseidon();
const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
const modulus = bytesToBigInt(Buffer.from(publicKey.export({ format: "jwk" }).n, "base64url"));
const other = crypto.generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
const otherModulus = bytesToBigInt(Buffer.from(other.publicKey.export({ format: "jwk" }).n, "base64url"));
const dkimTree = buildDkimKeyTree(poseidon, [dkimKeyHash(poseidon, modulus), dkimKeyHash(poseidon, otherModulus)]);

const voterSecret = newVoterSecret();
const panelTree = buildPanelTree(poseidon, [
  { seatId: 3n, coiFlag: 0n, address: "bob@example.edu", idCommitment: identityCommitment(poseidon, newVoterSecret()) },
  { seatId: SEAT, coiFlag: 0n, address: ADDRESS, idCommitment: identityCommitment(poseidon, voterSecret) },
]);

function claimFor(publicSeatId) {
  const p256 = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const voterRaw = p256.publicKey.export({ format: "der", type: "spki" }).subarray(-65);
  const claim = {
    voterPubkey: voterPubkeyLimbs(voterRaw), publicSeatId, coiFlag: 0n,
    electionEpoch: EPOCH, chainId: CHAIN_ID, verifyingContract: BigInt(REGISTRY), blinding: newClaimBlinding(),
  };
  const headers =
    `from:Alice Example <${ADDRESS}>\r\n` +
    `to:verify-${crypto.randomBytes(16).toString("hex")}@verify.example.org\r\n` +
    `subject:${claimSubject(poseidon, claim)}\r\n` +
    `dkim-signature:v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.edu; s=sel; h=from:to:subject; bh=AAAA; b=`;
  const signature = bytesToBigInt(crypto.sign("sha256", Buffer.from(headers, "latin1"), privateKey));
  const input = buildCircuitInput(poseidon, {
    signedHeaders: headers, signature, modulus, fromAddress: ADDRESS, seatId: SEAT, voterSecret, panelTree, dkimTree, claim,
  });
  return { input, voterRaw };
}

const anon = claimFor(0n);
const named = claimFor(SEAT);

async function witnessSignals(input) {
  const wc = await WitnessCalculatorBuilder(fs.readFileSync(WASM));
  const w = await wc.calculateWitness(toJsonInput(input), true);
  return w.slice(1, 13).map(BigInt);
}
const wa = await witnessSignals(anon.input);
const wn = await witnessSignals(named.input);
if (wa[0] !== wn[0]) throw new Error("same voter must get the same nullifier for both claims");
if (wa[7] !== 0n || wn[7] !== SEAT) throw new Error("unexpected publicSeatId");
if (wa[2] !== dkimTree.root || wn[2] !== dkimKeyHash(poseidon, modulus)) throw new Error("unexpected dkimKeyId");
console.log("witnesses OK; shared nullifier", wa[0].toString());
if (witnessOnly) process.exit(0);

const vkey = JSON.parse(fs.readFileSync(VKEY, "utf8"));
async function prove(input) {
  console.time("fullProve");
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(toJsonInput(input), WASM, ZKEY, undefined, undefined, proverOptions);
  console.timeEnd("fullProve");
  if (!(await snarkjs.groth16.verify(vkey, publicSignals, proof))) throw new Error("proof does not verify in JS");
  const [a, b, c, pub] = JSON.parse("[" + (await snarkjs.groth16.exportSolidityCallData(proof, publicSignals)) + "]");
  return { a, b, c, pub };
}
const pa = await prove(anon.input);
const pn = await prove(named.input);

const sol = renderFixture({
  registry: REGISTRY, panelRoot: panelTree.root, epoch: EPOCH, dkimRoot: dkimTree.root,
  dkimHash: dkimKeyHash(poseidon, modulus), seat: SEAT,
  anon: { ...pa, voterRaw: anon.voterRaw },
  named: { ...pn, voterRaw: named.voterRaw },
});
const out = path.resolve(root, "..", "test", "fixtures", "DevE2EFixture.sol");
fs.writeFileSync(out, sol);
// Activate the Foundry end-to-end test now that its fixtures exist.
const tmpl = path.resolve(root, "..", "test", "fixtures", "EndToEndProof.t.sol.template");
fs.copyFileSync(tmpl, path.resolve(root, "..", "test", "EndToEndProof.t.sol"));
console.log("proofs verified in JS; wrote", out, "registry", REGISTRY, "; run `forge test --match-contract EndToEnd` in zk-email/");
console.log("peak memory (max RSS)", peakMemory());
// snarkjs keeps its curve's worker threads alive; every file is written, so end the process here.
process.exit(0);
