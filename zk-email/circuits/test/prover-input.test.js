// The circuit input assembled in the browser (client/src/prover-input.js) from public data only: the claim
// email, the panel's audit lists, the DKIM key-hash list and the key snapshot (DNS records). It must equal the
// input the coordinator's tooling (inputs.js with circomlibjs) builds from the private seat list, and every
// inconsistent or foreign input must be refused before proving. The witness-level check (this input satisfies
// the compiled circuit) is in circuit.test.js. Run: npm run test:fast
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { buildPoseidon } from "circomlibjs";
import {
  buildCircuitInput, buildDkimKeyTree, buildPanelTree, bytesToBigInt, claimSubject, dkimKeyHash, identityCommitment, newVoterSecret,
  toJsonInput,
} from "../scripts/inputs.js";
import { poseidon as widePoseidon } from "../../client/src/poseidon-wide.js";
import { buildClaim } from "../../client/src/claim.js";
import { dkimSignedData } from "../../client/src/dkim-canonical.js";
import { buildProverInput, dkimKeySet, panelTreeFromAuditList } from "../../client/src/prover-input.js";

// A local test chain and a test registry address: nothing is deployed there.
const SCOPE = { electionEpoch: 202610, chainId: 31337, verifyingContract: "0x00000000000000000000000000000000000000aa" };

function rsaKey(domain, selector, modulusLength = 2048) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength, publicExponent: 65537 });
  const modulus = bytesToBigInt(Buffer.from(publicKey.export({ format: "jwk" }).n, "base64url"));
  const record = `v=DKIM1; k=rsa; p=${publicKey.export({ type: "spki", format: "der" }).toString("base64")}`;
  return { domain, selector, privateKey, modulus, record };
}
const p256Hex = () => "0x" + Buffer.from(crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "der", type: "spki" }).subarray(-65)).toString("hex");

// A claim email as the institution's server signs it (relaxed/relaxed, folded signature), received with a
// transport header; optionally with another signature (the mail provider's) first, or an extra signed header.
function signedEmail({ key, from, subject, before = [], pad = 0 }) {
  const unsigned = [
    "Received: from mail.example.edu by mx.verify.example.org; Tue, 8 Dec 2026 09:00:01 +0000",
    ...before,
    `DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=${key.domain}; s=${key.selector};`,
    ` h=From:To:Subject:Date${pad ? ":X-Pad" : ""}; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=`,
    `From: Voter <${from}>`,
    "To: verify-00112233445566778899aabbccddeeff@verify.example.org",
    `Subject: ${subject}`,
    "Date: Tue, 8 Dec 2026 09:00:00 +0000",
    ...(pad ? [`X-Pad: ${"a".repeat(pad)}`] : []),
    "",
    "",
  ].join("\r\n");
  const { signedHeaders } = dkimSignedData(unsigned, { select: (s) => s.domain === key.domain });
  const b64 = crypto.sign("sha256", Buffer.from(signedHeaders, "latin1"), key.privateKey).toString("base64");
  return unsigned.replace("; b=\r\n", `; b=${b64.slice(0, 70)}\r\n\t${b64.slice(70)}\r\n`);
}

let fixturePromise;
function fixture() {
  return (fixturePromise ??= (async () => {
    const ref = await buildPoseidon();
    const edu = rsaKey("example.edu", "sel1");
    const corp = rsaKey("corp.example", "s2024");
    const provider = rsaKey("provider.example", "p1");
    const unlisted = rsaKey("example.edu", "old");
    const aliceSecret = newVoterSecret();
    // The coordinator's seat list (private: addresses). alice enrolled; dave did not; carol is in lane 1.
    const seats = [
      { seatId: 7n, coiFlag: 0n, address: "alice@example.edu", idCommitment: identityCommitment(ref, aliceSecret) },
      { seatId: 5n, coiFlag: 0n, address: "dave@example.edu", idCommitment: 0n },
      { seatId: 7n, coiFlag: 1n, address: "carol@corp.example", idCommitment: identityCommitment(ref, newVoterSecret()) },
    ];
    const panel = buildPanelTree(ref, seats);
    const hashes = [edu, corp].map((k) => dkimKeyHash(ref, k.modulus));
    const dkimTree = buildDkimKeyTree(ref, hashes);
    // What the panel publishes (JSON, decimal strings), pinned by the manifest.
    const published = {
      auditList: JSON.parse(JSON.stringify(toJsonInput(panel.publicList))),
      keyHashes: hashes.map(String),
      keySnapshot: [edu, corp].map(({ domain, selector, record }) => ({ domain, selector, record })),
      expected: { panelMerkleRoot: "0x" + panel.root.toString(16), dkimKeySetRoot: dkimTree.root.toString() },
    };
    // What the browser rebuilds from it, with the client Poseidon.
    const panelTree = panelTreeFromAuditList(widePoseidon, published.auditList);
    const keySet = dkimKeySet(widePoseidon, published);
    return { ref, edu, corp, provider, unlisted, aliceSecret, panel, dkimTree, published, panelTree, keySet };
  })());
}

/** The coordinator-side reference: inputs.js with circomlibjs over the private panel tree. */
function referenceInput(fx, { raw, key, fromAddress, seatId, voterSecret, claim }) {
  const d = dkimSignedData(raw, { select: (s) => s.domain === key.domain && s.selector === key.selector });
  return buildCircuitInput(fx.ref, {
    signedHeaders: d.signedHeaders, signature: d.signatureBigInt, modulus: key.modulus, fromAddress,
    seatId, voterSecret, panelTree: fx.panel, dkimTree: fx.dkimTree, claim,
  });
}

test("the browser rebuilds the panel root and the DKIM key-set root from the published lists", async () => {
  const fx = await fixture();
  assert.equal(fx.panelTree.root, fx.panel.root);
  assert.equal(fx.keySet.tree.root, fx.dkimTree.root);
  assert.equal(fx.keySet.keyFor("EXAMPLE.edu", "SEL1").modulus, fx.edu.modulus, "DNS names compare without case");
  assert.equal(fx.keySet.keyFor("example.edu", "old"), null);

  const list = fx.published.auditList;
  const tampered = list.map((e) => (e.seatId === "5" ? { ...e, idCommitment: "12345" } : e));
  assert.throws(() => panelTreeFromAuditList(widePoseidon, tampered), /published leaf of seat 5 in lane 0 does not match its fields/);
  assert.throws(() => panelTreeFromAuditList(widePoseidon, [...list, { ...list[0] }]), /appears twice in lane/);
  assert.throws(() => panelTreeFromAuditList(widePoseidon, [...list, { ...list[0], seatId: "9", leaf: undefined }]), /one address holds two seats in lane 0/);
  assert.throws(() => panelTreeFromAuditList(widePoseidon, [{ ...list[0], seatId: "512" }]), /outside 1\.\.511/);
  assert.throws(() => panelTreeFromAuditList(widePoseidon, []), /empty/);

  const snap = (extra) => ({ keyHashes: fx.published.keyHashes, keySnapshot: [...fx.published.keySnapshot, extra] });
  const { domain, selector, record } = fx.unlisted;
  assert.throws(() => dkimKeySet(widePoseidon, snap({ domain, selector, record })), /not on the DKIM key-hash allow-list/);
  const small = rsaKey("small.example", "s", 1024);
  assert.throws(() => dkimKeySet(widePoseidon, snap({ domain: small.domain, selector: small.selector, record: small.record })), /1024-bit key .* the circuit verifies 2048-bit RSA keys/);
  assert.throws(() => dkimKeySet(widePoseidon, snap({ ...fx.published.keySnapshot[0] })), /appears twice/);
});

test("an anonymous claim of an enrolled seat: the browser builds the coordinator's circuit input from public data", async () => {
  const fx = await fixture();
  const claim = buildClaim({ pubkeyHex: p256Hex(), publicSeatId: 0, coiFlag: 0, ...SCOPE });
  const raw = signedEmail({ key: fx.edu, from: "alice@example.edu", subject: claimSubject(fx.ref, claim) });
  const got = await buildProverInput(widePoseidon, { raw, claim, panelTree: fx.panelTree, keySet: fx.keySet, voterSecret: fx.aliceSecret, expected: fx.published.expected });
  assert.equal(got.seatId, 7n);
  assert.equal(got.enrolled, true);
  assert.equal(got.domain, "example.edu");
  assert.equal(got.input.dkimKeyId, fx.dkimTree.root, "anonymous: the key-set root, not the key");
  const ref = referenceInput(fx, { raw, key: fx.edu, fromAddress: "alice@example.edu", seatId: 7n, voterSecret: fx.aliceSecret, claim });
  assert.deepEqual(toJsonInput(got.input), toJsonInput(ref));
});

test("a named claim of a seat that did not enrol, with the mail provider's signature first: the panel's key is selected", async () => {
  const fx = await fixture();
  const claim = buildClaim({ pubkeyHex: p256Hex(), publicSeatId: 5, coiFlag: 0, ...SCOPE });
  const subject = claimSubject(fx.ref, claim);
  // The provider signs too (a valid signature with a key that is not on the panel's list).
  const providerSig = signedEmail({ key: fx.provider, from: "dave@example.edu", subject }).split("\r\n").filter((l, i, all) => {
    const start = all.findIndex((x) => x.startsWith("DKIM-Signature:"));
    return i >= start && i < start + 3;
  });
  const raw = signedEmail({ key: fx.edu, from: "dave@example.edu", subject, before: providerSig });
  assert.equal(dkimSignedData(raw).dkim.domain, "provider.example", "the provider's signature comes first");
  const got = await buildProverInput(widePoseidon, { raw, claim, panelTree: fx.panelTree, keySet: fx.keySet, voterSecret: null, expected: fx.published.expected });
  assert.equal(got.domain, "example.edu");
  assert.equal(got.enrolled, false);
  assert.equal(got.input.enrolled, 0);
  assert.equal(got.input.dkimKeyId, got.keyHash, "named: the key hash");
  const ref = referenceInput(fx, { raw, key: fx.edu, fromAddress: "dave@example.edu", seatId: 5n, voterSecret: null, claim });
  assert.deepEqual(toJsonInput(got.input), toJsonInput(ref));
});

test("inconsistent, foreign or changed inputs are refused before proving", async () => {
  const fx = await fixture();
  const base = { panelTree: fx.panelTree, keySet: fx.keySet, voterSecret: fx.aliceSecret, expected: fx.published.expected };
  const anon = buildClaim({ pubkeyHex: p256Hex(), publicSeatId: 0, coiFlag: 0, ...SCOPE });
  const subject = claimSubject(fx.ref, anon);
  const raw = signedEmail({ key: fx.edu, from: "alice@example.edu", subject });
  const refuse = (args, re) => assert.rejects(() => buildProverInput(widePoseidon, { ...base, raw, claim: anon, ...args }), re);

  await refuse({ expected: { ...fx.published.expected, panelMerkleRoot: "1" } }, /audit lists do not rebuild the panel root in the manifest/);
  await refuse({ expected: { ...fx.published.expected, dkimKeySetRoot: "1" } }, /does not rebuild the key-set root in the manifest/);
  await refuse({ raw: signedEmail({ key: fx.unlisted, from: "alice@example.edu", subject }) }, /no DKIM signature of this email was made with a key on the panel's allow-list/);
  await refuse({ raw: raw.replace("09:00:00 +0000", "09:00:09 +0000") }, /does not verify: the email was changed after it was signed/);
  await refuse({ claim: buildClaim({ pubkeyHex: p256Hex(), publicSeatId: 0, coiFlag: 0, ...SCOPE }) }, /Subject is not this claim/);
  await refuse({ raw: signedEmail({ key: fx.edu, from: "Alice@example.edu", subject }) }, /Alice@example\.edu holds no seat in lane 0 .*compared exactly/);
  const lane1 = buildClaim({ pubkeyHex: p256Hex(), publicSeatId: 0, coiFlag: 1, ...SCOPE });
  await refuse({ claim: lane1, raw: signedEmail({ key: fx.edu, from: "alice@example.edu", subject: claimSubject(fx.ref, lane1) }) }, /holds no seat in lane 1/);
  const wrongSeat = buildClaim({ pubkeyHex: p256Hex(), publicSeatId: 9, coiFlag: 0, ...SCOPE });
  await refuse({ claim: wrongSeat, raw: signedEmail({ key: fx.edu, from: "alice@example.edu", subject: claimSubject(fx.ref, wrongSeat) }) }, /discloses seat 9, but alice@example\.edu holds seat 7/);
  await refuse({ voterSecret: null }, /this seat is enrolled: restore your voter secret/);
  await refuse({ voterSecret: newVoterSecret() }, /not the one enrolled for this seat/);
  await refuse({ raw: signedEmail({ key: fx.edu, from: "dave@example.edu", subject }), voterSecret: null }, /did not enrol, so it can only vote named/);
  await refuse({ raw: signedEmail({ key: fx.edu, from: "alice@example.edu", subject, pad: 800 }) }, /the signed headers are \d+ bytes; the circuit takes at most 1024/);
  await refuse({ claim: null }, /no claim for this email/);
});
