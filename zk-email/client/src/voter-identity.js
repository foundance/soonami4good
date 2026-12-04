/**
 * Voter secret for unlinkable anonymous ballots.
 * Design: zk-email/docs/10_ANONYMITY_AND_ENROLLMENT.md
 *
 * Generated once, in the voter's browser, during enrolment (before the panel root is frozen).
 *   - The public panel list records only the identity commitment Poseidon(1, secret).
 *   - A ballot's nullifier is Poseidon(2, secret, lane, epoch, chainId, contract).
 * Anyone holding the secret can link this voter's anonymous ballot to their seat. So:
 *   - never send it to a server (the Groth16 prover runs in the browser);
 *   - keep an offline backup (backup code below): without the secret an enrolled seat cannot vote;
 *   - use a fresh secret for every election.
 * Poseidon is not bundled here. The prover bundle (circomlibjs + circuits/scripts/inputs.js)
 * computes identityCommitment() and enrollSubject() from the secret.
 */

export const SECRET_BYTES = 31; // 248 bits, always below the BN254 scalar field order
export const BACKUP_PREFIX = "svs1";
const BACKUP_RE = /^svs1:([0-9a-f]{62}):([0-9a-f]{8})$/;

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return toHex(new Uint8Array(digest));
}

function secretHex(secret) {
  const s = BigInt(secret);
  if (s <= 0n || s >= 1n << BigInt(SECRET_BYTES * 8)) throw new Error("voter secret out of range");
  return s.toString(16).padStart(SECRET_BYTES * 2, "0");
}

/** Fresh voter secret from the platform CSPRNG (crypto.getRandomValues). */
export function generateVoterSecret() {
  const bytes = new Uint8Array(SECRET_BYTES);
  crypto.getRandomValues(bytes);
  const s = BigInt("0x" + toHex(bytes));
  if (s === 0n) throw new Error("CSPRNG returned zero");
  return s;
}

/** Human-copyable backup: `svs1:<62 hex>:<8 hex checksum>`. The checksum catches typos, it is not a MAC. */
export async function encodeBackupCode(secret) {
  const hex = secretHex(secret);
  const check = (await sha256Hex(`${BACKUP_PREFIX}:${hex}`)).slice(0, 8);
  return `${BACKUP_PREFIX}:${hex}:${check}`;
}

/** Inverse of encodeBackupCode. Ignores whitespace and case; throws on a bad checksum. */
export async function decodeBackupCode(code) {
  const m = String(code || "").replace(/\s+/g, "").toLowerCase().match(BACKUP_RE);
  if (!m) throw new Error("not a voter-secret backup code (expected svs1:<62 hex>:<8 hex>)");
  const check = (await sha256Hex(`${BACKUP_PREFIX}:${m[1]}`)).slice(0, 8);
  if (check !== m[2]) throw new Error("backup code checksum mismatch (typo?)");
  const s = BigInt("0x" + m[1]);
  if (s === 0n) throw new Error("voter secret out of range");
  return s;
}
