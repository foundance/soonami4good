// Enrolment screen logic (first production slice, item 3): mandatory backup, local storage per enrolment
// scope, restore from a backup code, ENROLL subject, configurable enrolment window.
// client/src/enrolment.js is what Scientific_Vote_App.html runs; the browser test repeats the round trip
// with real IndexedDB. The Poseidon values are checked against circomlibjs in
// circuits/test/client-poseidon.test.js.
// Run: node tests/enrolment_test.js   (part of `npm test`)

import { test } from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import {
  beginEnrolment, confirmEnrolment, describeSecret, enrolmentScope, enrolmentWindowStatus, enrollSubject, ENROLL_PREFIX,
  identityCommitment, loadEnrolment, restoreFromBackup,
} from "../client/src/enrolment.js";
import { encodeBackupCode, generateVoterSecret } from "../client/src/voter-identity.js";
import { WebCryptoKeyManager } from "../client/src/webcrypto-key-manager.js";

if (!globalThis.crypto) globalThis.crypto = webcrypto;

async function device() {
  const km = new WebCryptoKeyManager("https://relay.example.test", { keyScope: "enrolment" });
  await km.openStore(); // Node has no IndexedDB: in-memory store, one per simulated device
  assert.equal(km.keyPair, null, "opening the store must not mint a voter key");
  return km;
}
const SCOPE = enrolmentScope("ai-2026-q4", 202610);

test("enrolment backup round-trips: generate, confirm the code, store, reload, restore on another device", async () => {
  const phone = await device();
  const pending = await beginEnrolment();
  assert.match(pending.backupCode, /^svs1:[0-9a-f]{62}:[0-9a-f]{8}$/);
  assert.equal(await phone.loadVoterSecret(SCOPE), null, "nothing is stored before the backup is confirmed");

  // Mandatory backup: wrong or mistyped codes are refused and store nothing.
  const other = await encodeBackupCode(generateVoterSecret());
  await assert.rejects(() => confirmEnrolment(phone, SCOPE, pending, other), /different secret/);
  const typo = pending.backupCode.slice(0, 12) + (pending.backupCode[12] === "a" ? "b" : "a") + pending.backupCode.slice(13);
  await assert.rejects(() => confirmEnrolment(phone, SCOPE, pending, typo), /checksum mismatch/);
  await assert.rejects(() => confirmEnrolment(phone, SCOPE, pending, ""), /not a voter-secret backup code/);
  assert.equal(await phone.loadVoterSecret(SCOPE), null);

  // The voter re-types the code (spacing and case do not matter).
  const confirmed = await confirmEnrolment(phone, SCOPE, pending, ` ${pending.backupCode.toUpperCase()} `);
  assert.equal(await phone.loadVoterSecret(SCOPE), pending.secret);
  assert.deepEqual(await loadEnrolment(phone, SCOPE), confirmed);
  assert.equal(confirmed.idCommitment, identityCommitment(pending.secret));
  assert.equal(confirmed.subject, ENROLL_PREFIX + confirmed.idCommitment.toString(16).padStart(64, "0"));
  assert.ok(!JSON.stringify(confirmed, (_, v) => (typeof v === "bigint" ? v.toString() : v)).includes(pending.secret.toString()), "no secret in the result");

  // Another device (or cleared storage) restores the same secret from the backup code alone.
  const laptop = await device();
  assert.equal(await loadEnrolment(laptop, SCOPE), null);
  const restored = await restoreFromBackup(laptop, SCOPE, pending.backupCode);
  assert.deepEqual(restored, confirmed);
  assert.equal(await laptop.loadVoterSecret(SCOPE), pending.secret);

  // A device never silently swaps one enrolled secret for another.
  const second = await beginEnrolment();
  await assert.rejects(() => confirmEnrolment(laptop, SCOPE, second, second.backupCode), /already holds a different voter secret/);
  await assert.rejects(() => restoreFromBackup(laptop, SCOPE, second.backupCode), /already holds a different voter secret/);
  await restoreFromBackup(laptop, SCOPE, second.backupCode, { replace: true });
  assert.equal(await laptop.loadVoterSecret(SCOPE), second.secret);
  // Scopes are separate: another panel round on the same device is untouched.
  assert.equal(await laptop.loadVoterSecret(enrolmentScope("ai-2027-q2", 202704)), null);
});

test("ENROLL subject is the v1 protocol format the worker and the coordinator accept", async () => {
  const s = generateVoterSecret();
  const { subject, idCommitmentHex } = describeSecret(s);
  assert.match(subject, /^SV-AI-2026-ENROLL:[0-9a-f]{64}$/);
  assert.equal(subject.slice(ENROLL_PREFIX.length), idCommitmentHex.slice(2));
  const km = await device();
  const mail = km.buildMailtoChallenge({ recipientDomain: "verify.example.org", subject });
  assert.match(mail.recipient, /^verify-[0-9a-f]{32}@verify\.example\.org$/);
  assert.ok(mail.mailtoUrl.includes(encodeURIComponent(subject)));
  assert.throws(() => enrollSubject(0n), /non-zero/);
  assert.throws(() => identityCommitment(0n), /non-zero/);
});

test("enrolment window and scope come from the manifest, with no hard-coded dates", () => {
  const now = Date.parse("2026-12-15T12:00:00Z");
  assert.equal(enrolmentWindowStatus(null, now).state, "unset");
  assert.equal(enrolmentWindowStatus({ opens_at: null, closes_at: null }, now).state, "unset");
  assert.equal(enrolmentWindowStatus({ opens_at: "2026-12-10T00:00:00Z", closes_at: "2026-12-24T00:00:00Z" }, now).state, "open");
  assert.equal(enrolmentWindowStatus({ opens_at: "2026-12-20T00:00:00Z", closes_at: "2026-12-24T00:00:00Z" }, now).state, "not_open");
  assert.equal(enrolmentWindowStatus({ opens_at: "2026-12-01T00:00:00Z", closes_at: "2026-12-05T00:00:00Z" }, now).state, "closed");
  assert.equal(enrolmentWindowStatus({ opens_at: "2026-12-24T00:00:00Z", closes_at: "2026-12-10T00:00:00Z" }, now).state, "invalid");
  assert.equal(enrolmentWindowStatus({ opens_at: "not a date", closes_at: "2026-12-10T00:00:00Z" }, now).state, "invalid");
  assert.equal(SCOPE, "ai-2026-q4:202610");
  assert.throws(() => enrolmentScope("../etc", 202610), /invalid panel id/);
  assert.throws(() => enrolmentScope("ai-2026-q4", "2026x"), /invalid election epoch/);
});
