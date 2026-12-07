// The browser enrolment screen computes Poseidon(1, voterSecret) with client/src/poseidon-t3.js (no bundler).
// It must equal what the circuit, inputs.js and the coordinator compute, or an enrolled voter's leaf
// would not match their proof. Run: npm run test:fast
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildPoseidon } from "circomlibjs";
import {
  buildCircuitInput, buildDkimKeyTree, buildPanelTree, bytesToBigInt, claimSubject, dkimKeyHash, enrollSubject as refEnrollSubject, F,
  identityCommitment as refIdentityCommitment, newClaimBlinding, newVoterSecret, toJsonInput, voterPubkeyLimbs,
} from "../scripts/inputs.js";
import { poseidon2 } from "../../client/src/poseidon-t3.js";
import { poseidon as widePoseidon, poseidonHash, SUPPORTED_INPUT_COUNTS } from "../../client/src/poseidon-wide.js";
import { dkimSignedData } from "../../client/src/dkim-canonical.js";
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

test("the generated client Poseidon files are up to date with circomlibjs", () => {
  const out = execFileSync(process.execPath, [path.join(root, "scripts", "gen-client-poseidon.js"), "--check"], { cwd: root, encoding: "utf8" });
  assert.match(out, /poseidon-t3\.js is up to date/);
  assert.match(out, /poseidon-wide\.js is up to date/);
});

test("client Poseidon for 2, 3, 4, 6, 9 and 10 inputs (poseidon-wide.js) equals circomlibjs", async () => {
  const poseidon = await buildPoseidon();
  const R = poseidon.F.p;
  for (const n of SUPPORTED_INPUT_COUNTS) {
    const cases = [Array(n).fill(0n), Array.from({ length: n }, (_, i) => BigInt(i + 1)), Array(n).fill(R - 1n), Array(n).fill(R + 3n)];
    for (let k = 0; k < 5; k++) cases.push(Array.from({ length: n }, () => newVoterSecret()));
    for (const c of cases) assert.equal(poseidonHash(c), F(poseidon, c.map((x) => x % R)), `${n} inputs`);
  }
  assert.equal(widePoseidon.F.toObject(widePoseidon([1n, 2n])), poseidon2([1n, 2n]), "the same Poseidon(2) as the enrolment screen");
  assert.throws(() => poseidonHash([1n, 2n, 3n, 4n, 5n]), /no Poseidon for 5 inputs/);
});

test("browser input path (canonicaliser bytes, client Poseidon, inputs.js) builds the same circuit input as Node", async () => {
  // circuits/test/circuit.test.js shows, at witness level, that this input satisfies the circuit.
  const poseidon = await buildPoseidon();
  const rsa = () => {
    const k = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    return { privateKey: k.privateKey, modulus: bytesToBigInt(Buffer.from(k.publicKey.export({ format: "jwk" }).n, "base64url")) };
  };
  const [edu, other] = [rsa(), rsa()];
  const secret = newVoterSecret();
  const seats = [
    { seatId: 7n, coiFlag: 0n, address: "alice@example.edu", idCommitment: refIdentityCommitment(poseidon, secret) },
    { seatId: 3n, coiFlag: 0n, address: "bob@other.edu", idCommitment: 0n },
    { seatId: 2n, coiFlag: 1n, address: "carol@corp.example", idCommitment: 0n },
  ];
  const p256 = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const claim = {
    voterPubkey: voterPubkeyLimbs(p256.publicKey.export({ format: "der", type: "spki" }).subarray(-65)),
    publicSeatId: 0n, coiFlag: 0n, electionEpoch: 202610n, chainId: 11155111n,
    verifyingContract: 0x34a1d3fff3958843c43ad80f30b94c510645c316n, blinding: newClaimBlinding(),
  };
  const subject = claimSubject(poseidon, claim);
  assert.equal(claimSubject(widePoseidon, claim), subject);
  const unsigned = [
    "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.edu;",
    " s=sel; h=from:to:subject; bh=AAAA; b=",
    "From: Alice <alice@example.edu>",
    "To: verify-00112233445566778899aabbccddeeff@verify.example.org",
    `Subject: ${subject}`,
    "",
    "",
  ].join("\r\n");
  const b64 = crypto.sign("sha256", Buffer.from(dkimSignedData(unsigned).signedHeaders, "latin1"), edu.privateKey).toString("base64");
  const parsed = dkimSignedData(unsigned.replace("; b=\r\n", `; b=${b64}\r\n`));

  const build = (pos) =>
    toJsonInput(buildCircuitInput(pos, {
      signedHeaders: parsed.signedHeaders, signature: parsed.signatureBigInt, modulus: edu.modulus, fromAddress: parsed.fromAddress,
      seatId: 7n, voterSecret: secret, claim,
      panelTree: buildPanelTree(pos, seats),
      dkimTree: buildDkimKeyTree(pos, [edu, other].map((k) => dkimKeyHash(pos, k.modulus))),
    }));
  assert.deepEqual(build(widePoseidon), build(poseidon));
});

test("the browser claim (client/src/claim.js) has the Subject inputs.js computes, and one blinding per binding", async () => {
  const poseidon = await buildPoseidon();
  const { buildClaim, ClaimBook, subjectFor, voterKeyLimbs } = await import("../../client/src/claim.js");
  const p256 = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const raw = p256.publicKey.export({ format: "der", type: "spki" }).subarray(-65);
  const pubkeyHex = "0x" + Buffer.from(raw).toString("hex");
  assert.deepEqual(voterKeyLimbs(pubkeyHex), voterPubkeyLimbs(raw));
  const fields = { pubkeyHex, publicSeatId: 0, coiFlag: 0, electionEpoch: 202610, chainId: 11155111, verifyingContract: "0x34A1D3fff3958843C43aD80F30b94c510645C316" };
  const claim = buildClaim(fields);
  assert.equal(subjectFor(claim), claimSubject(poseidon, claim), "client Poseidon(10) equals circomlibjs");
  assert.match(subjectFor(claim), /^SV-AI-2026-CLAIM:[0-9a-f]{64}$/);
  assert.equal(claim.verifyingContract, 0x34a1d3fff3958843c43ad80f30b94c510645c316n);

  const book = new ClaimBook();
  const a = book.claimFor(fields);
  assert.equal(book.claimFor({ ...fields }).subject, a.subject, "the same binding keeps its blinding");
  const named = book.claimFor({ ...fields, publicSeatId: 7 });
  assert.notEqual(named.subject, a.subject);
  assert.notEqual(named.claim.blinding, a.claim.blinding, "a new binding gets a fresh blinding");
  assert.equal(book.bySubject(` ${a.subject} `).claim, a.claim, "an arriving email finds its claim by Subject");
  assert.equal(book.bySubject("SV-AI-2026-CLAIM:" + "0".repeat(64)), null);
  assert.equal(book.size, 2);
  assert.throws(() => buildClaim({ ...fields, chainId: null }), /no deployed PanelRegistry/);
  assert.throws(() => buildClaim({ ...fields, coiFlag: 2 }), /coiFlag must be 0 or 1/);
  assert.throws(() => buildClaim({ ...fields, pubkeyHex: "0x02" }), /uncompressed P-256/);
});
