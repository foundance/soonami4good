// Fast tests (no compiled circuit needed) for the anonymity design:
// nullifier formulas, panel and DKIM key-set trees, enrolment verification, voter-secret backup.
// Run: npm test   (or: node --test test/panel.test.js)

import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { buildPoseidon } from "circomlibjs";
import {
  buildDkimKeyTree, buildPanelTree, bytesToBigInt, claimCommitment, dkimKeyHash, enrollSubject, enrolledNullifier,
  identityCommitment, newClaimBlinding, newVoterSecret, panelLeafIndex, unenrolledNullifier, F, FIELD_R, PARAMS, TAGS,
} from "../scripts/inputs.js";
import {
  applyEnrollments, enrolmentWindowFromManifest, enrollmentRecord, extractFromAddress, kycGate, verifyEnrollment,
} from "../scripts/panel.js";
import { decodeBackupCode, encodeBackupCode, generateVoterSecret } from "../../client/src/voter-identity.js";

const SCOPE = { electionEpoch: 202610n, chainId: 11155111n, verifyingContract: 0x34a1d3fff3958843c43ad80f30b94c510645c316n };
let poseidonPromise;
const getPoseidon = () => (poseidonPromise ??= buildPoseidon());

function rsaKey() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
  return { privateKey, modulus: bytesToBigInt(Buffer.from(publicKey.export({ format: "jwk" }).n, "base64url")) };
}

// ------------------------------------------------------------------------------- the linkage

test("pre-fix seat nullifier is linkable by enumerating seats; the voter-secret nullifier is not", async () => {
  const poseidon = await getPoseidon();
  const seats = Array.from({ length: 300 }, (_, i) => BigInt(i + 1));
  const victim = 137n;
  const scope = [0n, SCOPE.electionEpoch, SCOPE.chainId, SCOPE.verifyingContract];

  // Before the fix: nullifier = Poseidon(seatId, coiFlag, epoch, chainId, contract), all public data.
  const oldNullifier = F(poseidon, [victim, ...scope]);
  const found = seats.find((s) => F(poseidon, [s, ...scope]) === oldNullifier);
  assert.equal(found, victim, "an observer recovers the seat of a pre-fix anonymous ballot");

  // After the fix: the observer additionally knows every seat's public identity commitment.
  const secrets = new Map(seats.map((s) => [s, newVoterSecret()]));
  const commitments = new Map(seats.map((s) => [s, identityCommitment(poseidon, secrets.get(s))]));
  const nullifier = enrolledNullifier(poseidon, { voterSecret: secrets.get(victim), coiFlag: 0n, ...SCOPE });
  for (const s of seats) {
    for (const guess of [s, commitments.get(s)]) {
      assert.notEqual(F(poseidon, [TAGS.NULLIFIER_ENROLLED, guess, ...scope]), nullifier);
    }
    assert.notEqual(F(poseidon, [s, ...scope]), nullifier);
    assert.notEqual(unenrolledNullifier(poseidon, { seatId: s, coiFlag: 0n, ...SCOPE }), nullifier);
  }
  // Holder of the secret: always the same nullifier for this lane and election, a different one elsewhere.
  assert.equal(enrolledNullifier(poseidon, { voterSecret: secrets.get(victim), coiFlag: 0n, ...SCOPE }), nullifier);
  assert.notEqual(enrolledNullifier(poseidon, { voterSecret: secrets.get(victim), coiFlag: 0n, ...SCOPE, electionEpoch: 202704n }), nullifier);
});

test("nullifier domains are separated: a voter secret equal to a seat number cannot collide with that seat", async () => {
  const poseidon = await getPoseidon();
  const a = enrolledNullifier(poseidon, { voterSecret: 5n, coiFlag: 0n, ...SCOPE });
  const b = unenrolledNullifier(poseidon, { seatId: 5n, coiFlag: 0n, ...SCOPE });
  assert.notEqual(a, b);
  assert.notEqual(identityCommitment(poseidon, 5n), F(poseidon, [5n, 0n]));
});

test("claim commitment refuses a missing blinding and hides the claim behind it", async () => {
  const poseidon = await getPoseidon();
  const claim = { voterPubkey: [1n, 2n, 3n, 4n], publicSeatId: 0n, coiFlag: 0n, ...SCOPE };
  assert.throws(() => claimCommitment(poseidon, claim), /blinding/);
  const c1 = claimCommitment(poseidon, { ...claim, blinding: newClaimBlinding() });
  const c2 = claimCommitment(poseidon, { ...claim, blinding: newClaimBlinding() });
  assert.notEqual(c1, c2, "same public claim, fresh blinding: unlinkable commitments");
});

test("voter secrets and blindings are non-zero 248-bit field elements", () => {
  for (let i = 0; i < 32; i++) {
    const s = newVoterSecret();
    assert.ok(s > 0n && s < 1n << 248n && s < FIELD_R);
    const c = generateVoterSecret();
    assert.ok(c > 0n && c < 1n << 248n);
  }
});

// ------------------------------------------------------------------------------- trees

test("panel tree: leaf index = lane * 512 + seatId, per-lane seat numbers, enrolment flag, audit list", async () => {
  const poseidon = await getPoseidon();
  const c = identityCommitment(poseidon, newVoterSecret());
  const d = identityCommitment(poseidon, newVoterSecret());
  const panel = buildPanelTree(poseidon, [
    { seatId: 7n, coiFlag: 0n, address: "alice@example.edu", idCommitment: c },
    { seatId: 5n, coiFlag: 0n, address: "dave@example.edu" },
    { seatId: 7n, coiFlag: 1n, address: "carol@corp.example", idCommitment: d }, // same number, other lane
  ]);
  assert.equal(panelLeafIndex(7n, 0n), 7);
  assert.equal(panelLeafIndex(7n, 1n), 519);
  const leafOf = (seat, lane) => panel.publicList.find((e) => e.seatId === seat && e.coiFlag === lane).leaf;
  assert.equal(panel.leaves[7], leafOf(7n, 0n));
  assert.equal(panel.leaves[5], leafOf(5n, 0n));
  assert.equal(panel.leaves[519], leafOf(7n, 1n));
  assert.equal(panel.leaves.filter((x) => x !== 0n).length, 3, "exactly one leaf per (lane, seat)");
  assert.deepEqual(panel.publicList.map((e) => [e.coiFlag, e.seatId, e.enrolled]), [[0n, 5n, false], [0n, 7n, true], [1n, 7n, true]]);
  assert.throws(() => panelLeafIndex(512n, 0n), /outside 1\.\.511/);
  assert.throws(() => panelLeafIndex(0n, 1n), /outside 1\.\.511/);
  assert.throws(() => panelLeafIndex(1n, 2n), /coiFlag/);
  // The per-lane seat cap is the full lane capacity of the depth-10 tree (contract MAX_PANEL_SEATS = 511).
  assert.ok(PARAMS.maxSeatId === 511 && PARAMS.maxSeatId === 2 ** (PARAMS.merkleDepth - 1) - 1);
});

test("panel tree refuses layouts that would allow a second ballot per lane or a shared secret", async () => {
  const poseidon = await getPoseidon();
  const c = identityCommitment(poseidon, newVoterSecret());
  const ok = { seatId: 7n, coiFlag: 0n, address: "alice@example.edu", idCommitment: c };
  const cases = [
    [[ok, { ...ok, address: "alice2@example.edu", idCommitment: 0n }], /duplicate seat 7 in lane 0/],
    [[ok, { seatId: 8n, coiFlag: 0n, address: "alice@example.edu" }], /address already holds a seat in lane 0/],
    // One mailbox in another case: two seats, two nullifiers, if it were let through.
    [[ok, { seatId: 8n, coiFlag: 0n, address: "Alice@Example.edu" }], /address already holds a seat in lane 0/],
    // Two people sharing one secret, in the same lane or across lanes.
    [[ok, { seatId: 8n, coiFlag: 0n, address: "bob@example.edu", idCommitment: c }], /already used by another address/],
    [[ok, { seatId: 8n, coiFlag: 1n, address: "bob@example.edu", idCommitment: c }], /already used by another address/],
    [[{ ...ok, seatId: 0n }], /outside 1\.\.511/],
    [[{ ...ok, seatId: 512n }], /outside 1\.\.511/], // needs a deeper tree (circuit change, new ceremony)
    [[{ ...ok, coiFlag: 2n }], /coiFlag/],
    [[{ ...ok, idCommitment: FIELD_R }], /outside the field/],
    [[{ ...ok, address: "Alice <alice@example.edu>" }], /invalid address/],
  ];
  for (const [seats, err] of cases) assert.throws(() => buildPanelTree(poseidon, seats), err);
  assert.throws(() => buildPanelTree(poseidon, [ok], PARAMS.merkleDepth, 512), /does not fit/);
  // The same address may hold one seat per lane, with the same commitment (the nullifier includes the lane).
  const both = buildPanelTree(poseidon, [ok, { seatId: 8n, coiFlag: 1n, address: "alice@example.edu", idCommitment: c }]);
  assert.equal(both.publicList.length, 2);
  // Seat numbers are per lane: seat 7 may exist in both lanes.
  buildPanelTree(poseidon, [ok, { seatId: 7n, coiFlag: 1n, address: "carol@corp.example" }]);
});

test("panel lists are not capped at 300: a lane holds up to 511 seats without a circuit change", async () => {
  const poseidon = await getPoseidon();
  // 511 academics in lane 0 (the full lane) and 400 stakeholders in lane 1.
  const seats = [
    ...Array.from({ length: 511 }, (_, i) => ({ seatId: BigInt(i + 1), coiFlag: 0n, address: `a${i + 1}@uni.example` })),
    ...Array.from({ length: 400 }, (_, i) => ({ seatId: BigInt(i + 1), coiFlag: 1n, address: `s${i + 1}@corp.example` })),
  ];
  const panel = buildPanelTree(poseidon, seats);
  assert.equal(panel.publicList.length, 911);
  assert.equal(panel.leaves[panelLeafIndex(511n, 0n)], panel.publicList.find((e) => e.coiFlag === 0n && e.seatId === 511n).leaf);
  assert.equal(panel.leaves[panelLeafIndex(400n, 1n)], panel.publicList.find((e) => e.coiFlag === 1n && e.seatId === 400n).leaf);
  // Seat 512 would need a deeper tree (circuit change and a new trusted setup).
  assert.throws(() => buildPanelTree(poseidon, [...seats, { seatId: 512n, coiFlag: 1n, address: "x@corp.example" }]), /outside 1\.\.511/);
});

test("DKIM key-set tree: root independent of input order; refuses duplicates and empty sets", async () => {
  const poseidon = await getPoseidon();
  const hashes = [11n, 22n, 33n];
  const t1 = buildDkimKeyTree(poseidon, hashes);
  const t2 = buildDkimKeyTree(poseidon, [33n, 11n, 22n]);
  assert.equal(t1.root, t2.root);
  assert.deepEqual(t1.proofFor(22n), t2.proofFor(22n));
  assert.throws(() => t1.proofFor(44n), /not in the allow-listed key set/);
  assert.throws(() => buildDkimKeyTree(poseidon, [11n, 11n]), /duplicate/);
  assert.throws(() => buildDkimKeyTree(poseidon, []), /empty/);
  assert.throws(() => buildDkimKeyTree(poseidon, [0n]), /outside the field/);
});

// ------------------------------------------------------------------------------- enrolment

function enrolmentFixture(poseidon) {
  const edu = rsaKey();
  const rogue = rsaKey(); // allow-listed for another institution
  const dkimKeys = [
    { domain: "example.edu", selector: "sel", keyHash: dkimKeyHash(poseidon, edu.modulus) },
    { domain: "rogue.example", selector: "s1", keyHash: dkimKeyHash(poseidon, rogue.modulus) },
  ];
  const seats = [
    { seatId: 7n, coiFlag: 0n, address: "alice@example.edu" },
    { seatId: 8n, coiFlag: 0n, address: "bob@cs.example.edu" },
    { seatId: 9n, coiFlag: 0n, address: "twice@example.edu" },
    { seatId: 10n, coiFlag: 1n, address: "twice@example.edu" },
    { seatId: 11n, coiFlag: 0n, address: "dup@example.edu" }, // a broken provisional list: two seats, one lane
    { seatId: 12n, coiFlag: 0n, address: "dup@example.edu" },
  ];
  const secret = newVoterSecret();
  const idCommitment = identityCommitment(poseidon, secret);
  function record({ subject = enrollSubject(idCommitment), from = "Alice <alice@example.edu>", d = "example.edu", s = "sel", key = edu, extra = "", t } = {}) {
    const signedHeaders =
      `from:${from}\r\n` + extra +
      `to:verify-00112233445566778899aabbccddeeff@verify.example.org\r\n` +
      `subject:${subject}\r\n` +
      `dkim-signature:v=1; a=rsa-sha256; c=relaxed/relaxed; d=${d}; s=${s}; ${t === undefined ? "" : `t=${t}; `}h=from:to:subject; bh=AAAA; b=`;
    const signature = bytesToBigInt(crypto.sign("sha256", Buffer.from(signedHeaders, "latin1"), key.privateKey));
    return { signedHeaders, signature, modulus: key.modulus };
  }
  return { edu, rogue, dkimKeys, seats, secret, idCommitment, record };
}

test("enrolment: a DKIM-signed ENROLL email from the seat's address yields its identity commitment", async () => {
  const poseidon = await getPoseidon();
  const fx = enrolmentFixture(poseidon);
  const e = verifyEnrollment(poseidon, fx.record(), fx);
  assert.deepEqual([e.address, e.idCommitment, e.seats], ["alice@example.edu", fx.idCommitment, [{ seatId: 7n, coiFlag: 0n }]]);
  // Relaxed alignment: a subdomain of the signing domain is accepted.
  const sub = verifyEnrollment(poseidon, fx.record({ from: "bob@cs.example.edu" }), fx);
  assert.deepEqual(sub.seats, [{ seatId: 8n, coiFlag: 0n }]);
  // One address with a seat in each lane: the commitment applies to both seats.
  const both = verifyEnrollment(poseidon, fx.record({ from: "twice@example.edu" }), fx);
  assert.deepEqual(both.seats, [{ seatId: 9n, coiFlag: 0n }, { seatId: 10n, coiFlag: 1n }]);
});

test("enrolment: rejects forged, misaligned, ambiguous and malformed enrolments", async () => {
  const poseidon = await getPoseidon();
  const fx = enrolmentFixture(poseidon);
  const tampered = fx.record();
  tampered.signedHeaders = tampered.signedHeaders.replace("alice@", "alicf@");
  const cases = [
    [tampered, /does not verify|holds no seat/],
    [{ ...fx.record(), signature: fx.record().signature + 1n }, /does not verify/],
    // A rogue institution's allow-listed key signing for alice: d= must align with the From domain.
    [fx.record({ d: "rogue.example", s: "s1", key: fx.rogue }), /not aligned/],
    // Claimed selector belongs to example.edu but the modulus is the rogue key.
    [fx.record({ key: fx.rogue }), /does not match the allow-listed key/],
    [fx.record({ s: "unknown" }), /no allow-listed DKIM key/],
    [fx.record({ subject: "SV-AI-2026-CLAIM:" + fx.idCommitment.toString(16).padStart(64, "0") }), /Subject must be exactly/],
    [fx.record({ subject: enrollSubject(fx.idCommitment) + " please" }), /Subject must be exactly/],
    [fx.record({ subject: "SV-AI-2026-ENROLL:" + "f".repeat(64) }), /outside the field/],
    [fx.record({ from: "mallory@example.edu" }), /holds no seat/],
    [fx.record({ from: "dup@example.edu" }), /two seats in one lane/],
    [fx.record({ extra: "from:Mallory <mallory@example.edu>\r\n" }), /exactly one From/],
    [fx.record({ extra: "auto-submitted:auto-replied\r\n" }), /automatic replies cannot enrol/],
  ];
  for (const [rec, err] of cases) assert.throws(() => verifyEnrollment(poseidon, rec, fx), err);
});

test("enrolment window: the signed DKIM t= must fall inside it, so old enrolment emails cannot be replayed", async () => {
  const poseidon = await getPoseidon();
  const fx = enrolmentFixture(poseidon);
  const window = { notBefore: 1_790_000_000, notAfter: 1_791_000_000 };
  const e = verifyEnrollment(poseidon, fx.record({ t: 1_790_500_000 }), { ...fx, window });
  assert.equal(e.idCommitment, fx.idCommitment);
  assert.throws(() => verifyEnrollment(poseidon, fx.record({ t: 1_700_000_000 }), { ...fx, window }), /outside the enrolment window/);
  assert.throws(() => verifyEnrollment(poseidon, fx.record(), { ...fx, window }), /t= timestamp is required/);
  // t= is covered by the signature: editing it breaks the RSA check.
  const edited = fx.record({ t: 1_700_000_000 });
  edited.signedHeaders = edited.signedHeaders.replace("t=1700000000", "t=1790500000");
  assert.throws(() => verifyEnrollment(poseidon, edited, { ...fx, window }), /does not verify/);
});

test("enrolment: conflicting commitments for one seat need a human decision; seats without one stay named-only", async () => {
  const poseidon = await getPoseidon();
  const fx = enrolmentFixture(poseidon);
  const e = verifyEnrollment(poseidon, fx.record(), fx);
  const merged = applyEnrollments(fx.seats, [e, e]); // a repeated identical email is fine
  assert.equal(merged.find((s) => s.seatId === 7n).idCommitment, fx.idCommitment);
  assert.equal(merged.find((s) => s.seatId === 8n).idCommitment, 0n);
  const other = { ...e, idCommitment: identityCommitment(poseidon, newVoterSecret()) };
  assert.throws(() => applyEnrollments(fx.seats, [e, other]), /conflicting enrolments for seat 7 in lane 0/);
  // An address with a seat in each lane: both seats get the commitment, and the result is a valid tree.
  const provisional = fx.seats.filter((s) => s.address !== "dup@example.edu");
  const twiceSubject = enrollSubject(identityCommitment(poseidon, newVoterSecret()));
  const both = verifyEnrollment(poseidon, fx.record({ from: "twice@example.edu", subject: twiceSubject }), fx);
  const panelSeats = applyEnrollments(provisional, [e, both]);
  assert.deepEqual(panelSeats.filter((s) => s.idCommitment !== 0n).map((s) => [s.coiFlag, s.seatId]), [[0n, 7n], [0n, 9n], [1n, 10n]]);
  buildPanelTree(poseidon, panelSeats);
  // A panellist who copies alice's published commitment into their own ENROLL email is refused at the tree.
  const copied = verifyEnrollment(poseidon, fx.record({ from: "twice@example.edu" }), fx);
  assert.throws(() => buildPanelTree(poseidon, applyEnrollments(provisional, [e, copied])), /already used by another address/);
  // The list changed after verification (seat 7 reassigned): the commitment must not move with the seat.
  const reassigned = provisional.map((s) => (s.seatId === 7n ? { ...s, address: "bob2@example.edu" } : s));
  assert.throws(() => applyEnrollments(reassigned, [e]), /not held by alice@example\.edu/);
});

test("KYC placement (v1): the gate is a no-op, fails closed if a policy requires KYC, and stays out of the public list", async () => {
  const poseidon = await getPoseidon();
  const fx = enrolmentFixture(poseidon);
  const e = verifyEnrollment(poseidon, fx.record(), fx);
  assert.deepEqual(kycGate(e), { status: "not_required", provider: null, checkedAt: null });
  assert.deepEqual(kycGate(e, { required: false, provider: null }), { status: "not_required", provider: null, checkedAt: null });
  // No provider exists in v1: a policy that requires KYC must not silently pass.
  assert.throws(() => kycGate(e, { required: true, provider: "any" }), /no KYC provider is implemented/);
  assert.throws(() => applyEnrollments(fx.seats, [e], { kycPolicy: { required: true, provider: "any" } }), /no KYC provider/);
  // Coordinator-private record with the optional KYC fields; applyEnrollments accepts it unchanged.
  const rec = enrollmentRecord(e);
  assert.deepEqual(
    [rec.kyc_status, rec.kyc_provider, rec.kyc_reference_hash, rec.kyc_checked_at],
    ["not_required", null, null, null],
  );
  const merged = applyEnrollments(fx.seats.filter((s) => s.address !== "dup@example.edu"), [rec], { kycPolicy: { required: false, provider: null } });
  const panel = buildPanelTree(poseidon, merged);
  // The public audit list never carries KYC data next to a commitment.
  for (const entry of panel.publicList) {
    assert.deepEqual(Object.keys(entry).sort(), ["addrHash", "coiFlag", "enrolled", "idCommitment", "leaf", "seatId"]);
  }
});

test("enrolment window comes from the panel manifest (owner decision), not from code", () => {
  assert.equal(enrolmentWindowFromManifest({ enrolment: { window: { opens_at: null, closes_at: null } } }), null);
  assert.equal(enrolmentWindowFromManifest({}), null);
  assert.deepEqual(
    enrolmentWindowFromManifest({ enrolment: { window: { opens_at: "2026-12-10T00:00:00Z", closes_at: "2026-12-24T23:59:59+00:00" } } }),
    { notBefore: 1796860800, notAfter: 1798156799 },
  );
  assert.throws(() => enrolmentWindowFromManifest({ enrolment: { window: { opens_at: "2026-12-10T00:00:00Z", closes_at: null } } }), /both/);
  assert.throws(() => enrolmentWindowFromManifest({ enrolment: { window: { opens_at: "2026-12-10", closes_at: "2026-12-24" } } }), /ISO 8601/);
  assert.throws(() => enrolmentWindowFromManifest({ enrolment: { window: { opens_at: "2026-12-24T00:00:00Z", closes_at: "2026-12-10T00:00:00Z" } } }), /closes before/);
});

test("From address extraction matches the circuit's reveal (angle brackets or bare)", () => {
  assert.equal(extractFromAddress("Alice Example <alice@example.edu>"), "alice@example.edu");
  assert.equal(extractFromAddress("alice@example.edu"), "alice@example.edu");
  assert.throws(() => extractFromAddress("Alice Example"), /cannot parse/);
});

// ------------------------------------------------------------------------------- client backup code

test("voter-secret backup code round-trips and catches typos", async () => {
  const s = generateVoterSecret();
  const code = await encodeBackupCode(s);
  assert.match(code, /^svs1:[0-9a-f]{62}:[0-9a-f]{8}$/);
  assert.equal(await decodeBackupCode(code), s);
  assert.equal(await decodeBackupCode(`  ${code.toUpperCase()} `), s);
  const typo = code.slice(0, 10) + (code[10] === "0" ? "1" : "0") + code.slice(11);
  await assert.rejects(() => decodeBackupCode(typo), /checksum mismatch/);
  await assert.rejects(() => decodeBackupCode("svs1:abc"), /not a voter-secret backup code/);
});

test("inputs.js can run in the browser: no Buffer, no node: imports, and its byte helpers match Node's", async () => {
  const fs = await import("node:fs");
  const src = fs.readFileSync(new URL("../scripts/inputs.js", import.meta.url), "utf8");
  assert.doesNotMatch(src, /\bBuffer\b/, "the browser has no Buffer");
  assert.doesNotMatch(src, /from "node:/, "no Node built-in imports");
  const { stringBytes } = await import("../scripts/inputs.js");
  const header = "from:Alice <alice@example.edu>\r\nsubject:SV-AI-2026-CLAIM:00ff\r\ndkim-signature:v=1; b=";
  assert.deepEqual(stringBytes(header, "latin1"), [...Buffer.from(header, "latin1")]);
  const umlaut = "j" + String.fromCharCode(0xfc) + "rgen@uni.example";
  assert.deepEqual(stringBytes(umlaut, "utf8"), [...Buffer.from(umlaut, "utf8")]);
  assert.deepEqual(stringBytes(umlaut, "latin1"), [...Buffer.from(umlaut, "latin1")]);
  assert.throws(() => stringBytes(String.fromCharCode(0x100), "latin1"), /one byte per character/);
  assert.equal(bytesToBigInt(Buffer.from("00ff10", "hex")), 0xff10n);
  assert.equal(bytesToBigInt(new Uint8Array([1, 0])), 256n);
  assert.equal(bytesToBigInt([]), 0n);
});
