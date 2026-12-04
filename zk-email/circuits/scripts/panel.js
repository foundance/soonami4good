// Coordinator tooling for the enrolment phase, which runs BEFORE the panel root is frozen and
// PanelRegistry is deployed. See zk-email/docs/10_ANONYMITY_AND_ENROLLMENT.md.
//
// Each panellist generates a voter secret in their browser and mails
//   Subject: SV-AI-2026-ENROLL:<64 hex identity commitment>
// from their panel address through the existing verify-<challenge>@ worker and relay flow.
// The browser exports the DKIM-signed header block it received, and the coordinator verifies it here.
// The checks mirror what the ballot circuit checks for a claim (RSA-SHA256 over the canonical signed
// header block, key hash in the allow-list, From address in the panel). They also add the
// From-domain / DKIM d= alignment that the circuit does not enforce.
//
// Input records use the same canonical header block the circuit consumes. Production enrolment must
// produce that block with the same DKIM canonicaliser as the browser prover, or re-verify the raw
// message with a full DKIM implementation.
import crypto from "node:crypto";
import { ENROLL_PREFIX, FIELD_R, dkimKeyHash } from "./inputs.js";

const ENROLL_SUBJECT_RE = new RegExp(`^${ENROLL_PREFIX}([0-9a-f]{64})$`);

/** Split a relaxed-canonical signed header block into [name, value] pairs. */
export function headerLines(signedHeaders) {
  if (typeof signedHeaders !== "string" || signedHeaders.length === 0) throw new Error("empty header block");
  return signedHeaders.split("\r\n").map((line) => {
    const i = line.indexOf(":");
    if (i <= 0) throw new Error(`malformed header line: ${JSON.stringify(line.slice(0, 40))}`);
    const name = line.slice(0, i);
    if (name !== name.toLowerCase() || /\s/.test(name)) throw new Error(`header name not relaxed-canonical: ${name}`);
    return [name, line.slice(i + 1)];
  });
}

/** DKIM tag-list (RFC 6376 3.2), e.g. "v=1; a=rsa-sha256; d=example.edu". */
export function parseDkimTags(value) {
  const tags = {};
  for (const part of value.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    if (k) tags[k] = part.slice(i + 1).replace(/\s+/g, "");
  }
  return tags;
}

/** Address the circuit's FromAddrRegex reveals: the <...> part, or a bare address. */
export function extractFromAddress(fromValue) {
  const angle = fromValue.match(/<([^<>\s]+@[^<>\s]+)>\s*$/);
  if (angle) return angle[1];
  const bare = fromValue.trim();
  if (/^[^\s<>@]+@[^\s<>@]+$/.test(bare)) return bare;
  throw new Error("cannot parse From address");
}

function rsaPublicKey(modulus) {
  let hex = BigInt(modulus).toString(16);
  if (hex.length % 2) hex = "0" + hex;
  return crypto.createPublicKey({ key: { kty: "RSA", n: Buffer.from(hex, "hex").toString("base64url"), e: "AQAB" }, format: "jwk" });
}

function bigintToBytes(x, len) {
  const hex = BigInt(x).toString(16).padStart(len * 2, "0");
  if (hex.length > len * 2) throw new Error("value too large");
  return Buffer.from(hex, "hex");
}

/**
 * Verify one enrolment record.
 * record:   { signedHeaders, signature (bigint), modulus (bigint) }
 * dkimKeys: [{ domain, selector, keyHash }]  allow-listed keys from the DNS snapshot
 * seats:    [{ seatId, coiFlag, address }]   provisional panel list (at most one seat per address and lane)
 * window:   optional { notBefore, notAfter } in unix seconds (the enrolment window). When given, the
 *           signed DKIM t= timestamp must be present and inside it, so an old enrolment email (held by
 *           a mail admin or the relay, say) cannot be replayed into a later enrolment.
 * Returns { address, idCommitment, seats: [{ seatId, coiFlag }], dkimDomain, dkimSelector }. The
 * commitment applies to every seat the address holds (one per lane at most; the nullifier includes
 * the lane, so one secret still gives one ballot per lane). Throws on any failure.
 */
export function verifyEnrollment(poseidon, record, { dkimKeys, seats, window }) {
  const lines = headerLines(record.signedHeaders);
  const named = (n) => lines.filter(([k]) => k === n);
  const froms = named("from");
  const subjects = named("subject");
  const sigs = named("dkim-signature");
  // One of each, so a second injected From/Subject cannot be the one that gets checked.
  if (froms.length !== 1) throw new Error("enrolment must have exactly one From header");
  if (subjects.length !== 1) throw new Error("enrolment must have exactly one Subject header");
  if (sigs.length !== 1 || lines[lines.length - 1][0] !== "dkim-signature") {
    throw new Error("signed block must end with exactly one DKIM-Signature header");
  }
  // An automatic reply can echo a Subject someone else chose (the worker also refuses these).
  if (named("auto-submitted").some(([, v]) => v.trim().toLowerCase() !== "no")) {
    throw new Error("automatic replies cannot enrol");
  }

  const tags = parseDkimTags(sigs[0][1]);
  if (tags.v !== "1" || tags.a !== "rsa-sha256") throw new Error("DKIM signature must be v=1, a=rsa-sha256");
  if (tags.b !== "") throw new Error("b= must be empty in the signed header block");
  const signed = (tags.h || "").toLowerCase().split(":");
  if (!signed.includes("from") || !signed.includes("subject")) throw new Error("DKIM h= must cover from and subject");
  const d = (tags.d || "").toLowerCase();
  const sel = tags.s || "";
  if (!d || !sel) throw new Error("DKIM d= and s= are required");
  if (window) {
    const t = /^\d{1,12}$/.test(tags.t || "") ? Number(tags.t) : NaN;
    if (!Number.isFinite(t)) throw new Error("DKIM t= timestamp is required inside an enrolment window");
    if (t < window.notBefore || t > window.notAfter) throw new Error(`DKIM t=${tags.t} is outside the enrolment window`);
  }

  const key = dkimKeys.find((k) => k.domain.toLowerCase() === d && k.selector === sel);
  if (!key) throw new Error(`no allow-listed DKIM key for ${sel}._domainkey.${d}`);
  if (BigInt(key.keyHash) !== dkimKeyHash(poseidon, record.modulus)) {
    throw new Error(`modulus does not match the allow-listed key for ${sel}._domainkey.${d}`);
  }
  const modulusBytes = Math.ceil(BigInt(record.modulus).toString(16).length / 2);
  const ok = crypto.verify(
    "sha256",
    Buffer.from(record.signedHeaders, "latin1"),
    rsaPublicKey(record.modulus),
    bigintToBytes(record.signature, modulusBytes),
  );
  if (!ok) throw new Error("DKIM RSA signature does not verify");

  const address = extractFromAddress(froms[0][1]);
  const fromDomain = address.slice(address.lastIndexOf("@") + 1).toLowerCase();
  // Alignment: the signing domain must be the From domain or a parent of it. The circuit cannot
  // check this, so it is enforced here, where the identity commitment is accepted.
  if (fromDomain !== d && !fromDomain.endsWith("." + d)) {
    throw new Error(`DKIM d=${d} is not aligned with From domain ${fromDomain}`);
  }

  const m = subjects[0][1].match(ENROLL_SUBJECT_RE);
  if (!m) throw new Error(`Subject must be exactly ${ENROLL_PREFIX}<64 lower-case hex>`);
  const idCommitment = BigInt("0x" + m[1]);
  if (idCommitment === 0n || idCommitment >= FIELD_R) throw new Error("identity commitment outside the field");

  const matches = seats.filter((s) => s.address === address);
  if (matches.length === 0) throw new Error(`address ${address} holds no seat`);
  const lanes = new Set(matches.map((s) => BigInt(s.coiFlag)));
  if (lanes.size !== matches.length) throw new Error(`address ${address} holds two seats in one lane; enrolment is ambiguous`);
  return {
    address,
    idCommitment,
    seats: matches.map((s) => ({ seatId: BigInt(s.seatId), coiFlag: BigInt(s.coiFlag) })),
    dkimDomain: d,
    dkimSelector: sel,
  };
}

/**
 * Merge verified enrolments into the provisional seat list (seats without one get idCommitment 0,
 * i.e. named ballots only). Two different commitments for one seat need a human decision (one may
 * come from someone who briefly controlled the mailbox), so they are refused, not overwritten.
 * Each enrolled seat must still be held by the address that enrolled it: if the list changed after
 * verification, re-verify instead of moving a commitment to someone else's seat.
 */
export function applyEnrollments(seats, enrollments) {
  const slot = (s) => `${BigInt(s.coiFlag)}:${BigInt(s.seatId)}`;
  const holder = new Map(seats.map((s) => [slot(s), s.address]));
  const bySeat = new Map();
  for (const e of enrollments) {
    const c = BigInt(e.idCommitment);
    for (const s of e.seats) {
      const key = slot(s);
      if (holder.get(key) !== e.address) {
        throw new Error(`seat ${s.seatId} in lane ${s.coiFlag} is not held by ${e.address} in this list: re-verify the enrolment`);
      }
      if (bySeat.has(key) && bySeat.get(key) !== c) {
        throw new Error(`conflicting enrolments for seat ${s.seatId} in lane ${s.coiFlag}: resolve with the panellist out of band`);
      }
      bySeat.set(key, c);
    }
  }
  return seats.map((s) => ({ ...s, idCommitment: bySeat.get(slot(s)) ?? 0n }));
}
