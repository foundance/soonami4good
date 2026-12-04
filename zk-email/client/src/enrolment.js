/**
 * Enrolment in the voter's browser, before the panel root is frozen.
 * Design: zk-email/docs/10_ANONYMITY_AND_ENROLLMENT.md section 3.1. Local only: nothing here talks to a server.
 *
 *   1. beginEnrolment()      fresh voter secret s (voter-identity.js) and its backup code `svs1:...`.
 *                            Nothing is stored yet.
 *   2. confirmEnrolment()    the voter re-enters the backup code (mandatory backup: an enrolled voter
 *                            who loses s cannot vote at all). Only then is s stored on this device,
 *                            per enrolment scope, through WebCryptoKeyManager.storeVoterSecret().
 *   3. describeSecret()      identity commitment Poseidon(1, s) and the ENROLL Subject the voter mails
 *                            from the panel address: `SV-AI-2026-ENROLL:<64 hex>`.
 *   restoreFromBackup()      put a backed-up secret on another device (or back after clearing storage).
 *
 * The secret never leaves the device. The commitment is public by design (it goes into the panel list).
 */
import { FIELD_R, poseidon2 } from "./poseidon-t3.js";
import { decodeBackupCode, encodeBackupCode, generateVoterSecret } from "./voter-identity.js";

/** Protocol v1 constant, same as circuits/scripts/inputs.js ENROLL_PREFIX (not panel-specific). */
export const ENROLL_PREFIX = "SV-AI-2026-ENROLL:";
/** Poseidon domain tag of the identity commitment (circuits/scripts/inputs.js TAGS.IDENTITY). */
export const IDENTITY_TAG = 1n;

const PANEL_ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;

function assertSecret(secret) {
  const s = BigInt(secret);
  if (s <= 0n || s >= FIELD_R) throw new Error("voter secret must be a non-zero field element");
  return s;
}

/** Public identity commitment Poseidon(1, s) that the panel list records for an enrolled seat. */
export function identityCommitment(secret) {
  return poseidon2([IDENTITY_TAG, assertSecret(secret)]);
}

/** Subject of the enrolment email: `SV-AI-2026-ENROLL:<64 hex identity commitment>`. */
export function enrollSubject(commitment) {
  const c = BigInt(commitment);
  if (c <= 0n || c >= FIELD_R) throw new Error("identity commitment must be a non-zero field element");
  return ENROLL_PREFIX + c.toString(16).padStart(64, "0");
}

/** Commitment and Subject for a secret (no secret material in the result). */
export function describeSecret(secret) {
  const idCommitment = identityCommitment(secret);
  return { idCommitment, idCommitmentHex: "0x" + idCommitment.toString(16).padStart(64, "0"), subject: enrollSubject(idCommitment) };
}

/**
 * Enrolment scope used for local storage: `${panelId}:${electionEpoch}` (the contract does not exist yet
 * at enrolment time). One secret per panel and election round: never reuse a secret across rounds.
 */
export function enrolmentScope(panelId, electionEpoch) {
  if (!PANEL_ID_RE.test(String(panelId))) throw new Error("invalid panel id");
  const epoch = String(electionEpoch);
  if (!/^[0-9]{1,12}$/.test(epoch)) throw new Error("invalid election epoch");
  return `${panelId}:${epoch}`;
}

/**
 * State of the enrolment window from the panel manifest (`enrolment.window`, ISO 8601 strings).
 * "unset" while the owner has not decided the dates. The coordinator only accepts enrolment emails whose
 * signed DKIM t= falls inside the window (circuits/scripts/panel.js verifyEnrollment), so an email sent
 * before the window opens is refused.
 */
export function enrolmentWindowStatus(window, now = Date.now()) {
  if (!window || (window.opens_at == null && window.closes_at == null)) return { state: "unset", opensAt: null, closesAt: null };
  const opensAt = Date.parse(window.opens_at);
  const closesAt = Date.parse(window.closes_at);
  if (!Number.isFinite(opensAt) || !Number.isFinite(closesAt) || opensAt >= closesAt) return { state: "invalid", opensAt: null, closesAt: null };
  if (now < opensAt) return { state: "not_open", opensAt, closesAt };
  if (now > closesAt) return { state: "closed", opensAt, closesAt };
  return { state: "open", opensAt, closesAt };
}

/** Step 1: a fresh secret and its backup code. Keep `pending` in memory only until confirmEnrolment(). */
export async function beginEnrolment() {
  const secret = generateVoterSecret();
  return { secret, backupCode: await encodeBackupCode(secret) };
}

/**
 * Step 2 (mandatory backup): the voter re-enters the backup code. The secret is stored only if the typed
 * code decodes to exactly this enrolment's secret. Refuses to overwrite a different secret already stored
 * for the scope (that would silently orphan an enrolment that may already be in the panel list).
 */
export async function confirmEnrolment(keyManager, scope, pending, typedCode) {
  if (!pending || typeof pending.secret !== "bigint") throw new Error("no enrolment in progress");
  const typed = await decodeBackupCode(typedCode);
  if (typed !== pending.secret) throw new Error("this backup code belongs to a different secret; copy the code shown above");
  const existing = await keyManager.loadVoterSecret(scope);
  if (existing !== null && existing !== pending.secret) {
    throw new Error("this device already holds a different voter secret for this panel; restore or keep that one");
  }
  await keyManager.storeVoterSecret(scope, pending.secret);
  return describeSecret(pending.secret);
}

/** Restore a backed-up secret on this device. Set `replace` to overwrite a different stored secret. */
export async function restoreFromBackup(keyManager, scope, code, { replace = false } = {}) {
  const secret = await decodeBackupCode(code);
  const existing = await keyManager.loadVoterSecret(scope);
  if (existing !== null && existing !== secret && !replace) {
    throw new Error("this device already holds a different voter secret for this panel");
  }
  await keyManager.storeVoterSecret(scope, secret);
  return describeSecret(secret);
}

/** Commitment and Subject of the secret stored for `scope`, or null if this device has not enrolled. */
export async function loadEnrolment(keyManager, scope) {
  const secret = await keyManager.loadVoterSecret(scope);
  return secret === null ? null : describeSecret(secret);
}
