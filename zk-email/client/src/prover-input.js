/**
 * The circuit input, assembled in the browser from the claim email and public panel data only.
 *
 * Inputs (nothing here is fetched; the caller passes what the panel published, pinned by the manifest):
 *   - raw:          the claim email as received (bytes or text), with the institution's DKIM-Signature;
 *   - claim:        the claim its Subject commits to (claim.js ClaimBook: voter key, seat disclosure, lane,
 *                   election, chain, registry and the blinding that never left this tab);
 *   - auditEntries: the panel's audit lists (inputs.js buildPanelTree().publicList as JSON: seatId, coiFlag,
 *                   addrHash, idCommitment, leaf), every lane, so the whole panel tree is rebuilt here;
 *   - keyHashes:    the published DKIM key-hash allow-list (manifest config.dkim_key_hashes);
 *   - keySnapshot:  every allow-listed key as published in DNS: [{ domain, selector, record }] with record the
 *                   TXT value ("v=DKIM1; k=rsa; p=..."), so the modulus is read here, not asked for;
 *   - voterSecret:  the enrolled voter secret (from the backup code), or null for a seat that did not enrol;
 *   - expected:     the manifest's panel_merkle_root and dkim_key_set_root.
 * Asking a server for one seat's Merkle path or one institution's key would tell it who is about to vote, so
 * both trees are rebuilt from the full lists, and both roots must equal the manifest's before anything is
 * proven. The DKIM signature is checked with WebCrypto first, so a broken email fails in milliseconds, not
 * after minutes of proving.
 *
 * The returned input contains the voter secret and the claim blinding: it must stay in this browser (the
 * prover worker), never be posted anywhere.
 */

import {
  buildCircuitInput, buildDkimKeyTree, buildMerkleTree, dkimKeyHash, F, FIELD_R, fromAddrHash, identityCommitment,
  claimSubject, panelLeafIndex, PARAMS, sha256Pad, stringBytes,
} from "../../circuits/scripts/inputs.js";
import { dkimSignedData, rsaPublicKeyFromDkimRecord, verifyDkimSignature } from "./dkim-canonical.js";

const toBig = (x, what) => {
  if (typeof x === "bigint") return x;
  if ((typeof x === "number" && Number.isSafeInteger(x)) || (typeof x === "string" && /^(0x[0-9a-fA-F]+|[0-9]+)$/.test(x))) return BigInt(x);
  throw new Error(`${what} must be an integer (number, decimal or 0x string)`);
};

/**
 * The panel tree rebuilt from the published audit lists. Every leaf is recomputed from (seatId, coiFlag,
 * addrHash, idCommitment) and must equal the published leaf; the rules of buildPanelTree() that can be checked
 * without addresses are checked again (seat range, lane, one leaf per lane and seat, one seat per address hash
 * in a lane, commitments in the field). Returns the tree and the parsed entries.
 */
export function panelTreeFromAuditList(poseidon, auditEntries, { depth = PARAMS.merkleDepth, maxSeatId = PARAMS.maxSeatId } = {}) {
  if (!Array.isArray(auditEntries) || auditEntries.length === 0) throw new Error("the audit list is empty");
  const leaves = Array(1 << depth).fill(0n);
  const slots = new Set();
  const addrs = new Set();
  const entries = auditEntries.map((e, i) => {
    const where = `audit list entry ${i}`;
    if (!e || typeof e !== "object") throw new Error(`${where} must be an object`);
    const seatId = toBig(e.seatId, `${where}: seatId`);
    const coiFlag = toBig(e.coiFlag, `${where}: coiFlag`);
    const addrHash = toBig(e.addrHash, `${where}: addrHash`);
    const idCommitment = toBig(e.idCommitment ?? 0, `${where}: idCommitment`);
    if (seatId < 1n || seatId > BigInt(maxSeatId)) throw new Error(`${where}: seat ${seatId} outside 1..${maxSeatId}`);
    if (coiFlag !== 0n && coiFlag !== 1n) throw new Error(`${where}: coiFlag must be 0 or 1`);
    for (const [k, v] of [["addrHash", addrHash], ["idCommitment", idCommitment]]) {
      if (v < 0n || v >= FIELD_R) throw new Error(`${where}: ${k} outside the field`);
    }
    const slot = `${coiFlag}:${seatId}`;
    if (slots.has(slot)) throw new Error(`${where}: seat ${seatId} appears twice in lane ${coiFlag}`);
    slots.add(slot);
    const laneAddr = `${coiFlag}:${addrHash}`;
    if (addrs.has(laneAddr)) throw new Error(`${where}: one address holds two seats in lane ${coiFlag}`);
    addrs.add(laneAddr);
    const leaf = F(poseidon, [seatId, coiFlag, addrHash, idCommitment]);
    if (e.leaf !== undefined && e.leaf !== null && toBig(e.leaf, `${where}: leaf`) !== leaf) {
      throw new Error(`${where}: the published leaf of seat ${seatId} in lane ${coiFlag} does not match its fields`);
    }
    leaves[panelLeafIndex(seatId, coiFlag, depth)] = leaf;
    return { seatId, coiFlag, addrHash, idCommitment, enrolled: idCommitment !== 0n, leaf };
  });
  return { ...buildMerkleTree(poseidon, leaves, depth), entries };
}

/**
 * The DKIM key set: the tree over the published key hashes, and the snapshot's keys by domain and selector.
 * Every snapshot key must be a 2048-bit RSA key with exponent 65537 (what the circuit verifies) whose hash is on
 * the allow-list; a snapshot key that is not listed means the two published files disagree, and is refused.
 */
export function dkimKeySet(poseidon, { keyHashes, keySnapshot }) {
  if (!Array.isArray(keyHashes)) throw new Error("the DKIM key-hash list must be an array");
  const tree = buildDkimKeyTree(poseidon, keyHashes.map((h, i) => toBig(h, `DKIM key hash ${i}`)));
  const listed = new Set(tree.keyHashes.map(String));
  if (!Array.isArray(keySnapshot) || keySnapshot.length === 0) throw new Error("the DKIM key snapshot is empty");
  const byName = new Map();
  for (const [i, k] of keySnapshot.entries()) {
    const where = `DKIM key snapshot entry ${i}`;
    if (!k || typeof k.domain !== "string" || typeof k.selector !== "string" || typeof k.record !== "string") {
      throw new Error(`${where} needs domain, selector and record`);
    }
    const name = `${k.selector.toLowerCase()}._domainkey.${k.domain.toLowerCase()}`;
    if (byName.has(name)) throw new Error(`${where}: ${name} appears twice`);
    const key = rsaPublicKeyFromDkimRecord(k.record);
    if (key.bits !== 2048 || key.exponent !== 65537n) {
      throw new Error(`${where}: ${name} is a ${key.bits}-bit key with exponent ${key.exponent}; the circuit verifies 2048-bit RSA keys with exponent 65537`);
    }
    const keyHash = dkimKeyHash(poseidon, key.modulus);
    if (!listed.has(String(keyHash))) throw new Error(`${where}: ${name} is not on the DKIM key-hash allow-list`);
    byName.set(name, { domain: k.domain.toLowerCase(), selector: k.selector.toLowerCase(), modulus: key.modulus, keyHash });
  }
  return {
    tree,
    keyFor(domain, selector) {
      return byName.get(`${String(selector).toLowerCase()}._domainkey.${String(domain).toLowerCase()}`) || null;
    },
  };
}

/**
 * The circuit input for this claim email, or an Error that says what is missing or wrong. Async because the DKIM
 * signature is checked with WebCrypto. Returns { input, seatId, enrolled, keyHash, domain, selector }.
 */
export async function buildProverInput(poseidon, { raw, claim, panelTree, keySet, voterSecret = null, expected = {} }) {
  if (!claim) throw new Error("no claim for this email");
  // The panel and key-set roots the published lists rebuild must be the ones the manifest (and the registry) use.
  if (expected.panelMerkleRoot != null && panelTree.root !== toBig(expected.panelMerkleRoot, "panel_merkle_root")) {
    throw new Error("the audit lists do not rebuild the panel root in the manifest");
  }
  if (expected.dkimKeySetRoot != null && keySet.tree.root !== toBig(expected.dkimKeySetRoot, "dkim_key_set_root")) {
    throw new Error("the DKIM key-hash list does not rebuild the key-set root in the manifest");
  }

  // The signature made with a key of the snapshot (an email can carry the institution's and the provider's).
  let email;
  try {
    email = dkimSignedData(raw, { select: (sig) => sig.algorithm === "rsa-sha256" && Boolean(keySet.keyFor(sig.domain, sig.selector)) });
  } catch (err) {
    if (/no usable rsa-sha256/.test(err.message)) throw new Error("no DKIM signature of this email was made with a key on the panel's allow-list");
    throw err;
  }
  const key = keySet.keyFor(email.dkim.domain, email.dkim.selector);
  if (!(await verifyDkimSignature(email, { modulus: key.modulus }))) {
    throw new Error(`the DKIM signature of ${email.dkim.domain} does not verify: the email was changed after it was signed`);
  }

  const subject = claimSubject(poseidon, claim);
  if (String(email.subject || "").trim() !== subject) throw new Error("the email's Subject is not this claim");
  const headerBytes = stringBytes(email.signedHeaders, "latin1");
  try {
    sha256Pad(headerBytes, PARAMS.maxHeadersLength);
  } catch {
    throw new Error(`the signed headers are ${headerBytes.length} bytes; the circuit takes at most ${PARAMS.maxHeadersLength} after SHA-256 padding`);
  }
  if (!email.fromAddress || stringBytes(email.fromAddress, "utf8").length > PARAMS.maxEmailLength) {
    throw new Error(`the From address must be 1 to ${PARAMS.maxEmailLength} bytes`);
  }

  // The seat of the From address in the claim's lane (exact address, as the circuit hashes it).
  const addrHash = fromAddrHash(poseidon, email.fromAddress);
  const lane = BigInt(claim.coiFlag);
  const seat = panelTree.entries.find((e) => e.coiFlag === lane && e.addrHash === addrHash);
  if (!seat) throw new Error(`${email.fromAddress} holds no seat in lane ${lane} of the published audit list (the address is compared exactly)`);
  const publicSeatId = BigInt(claim.publicSeatId);
  if (publicSeatId !== 0n && publicSeatId !== seat.seatId) {
    throw new Error(`this claim discloses seat ${publicSeatId}, but ${email.fromAddress} holds seat ${seat.seatId}`);
  }
  let secret = null;
  if (seat.enrolled) {
    if (voterSecret === null || voterSecret === undefined) throw new Error("this seat is enrolled: restore your voter secret from the backup code first");
    secret = toBig(voterSecret, "voter secret");
    if (identityCommitment(poseidon, secret) !== seat.idCommitment) throw new Error("this voter secret is not the one enrolled for this seat");
  } else if (publicSeatId === 0n) {
    throw new Error("this seat did not enrol, so it can only vote named (with its seat disclosed)");
  }

  const input = buildCircuitInput(poseidon, {
    signedHeaders: email.signedHeaders,
    signature: email.signatureBigInt,
    modulus: key.modulus,
    fromAddress: email.fromAddress,
    seatId: seat.seatId,
    voterSecret: secret,
    panelTree,
    dkimTree: keySet.tree,
    claim,
  });
  return { input, seatId: seat.seatId, enrolled: seat.enrolled, keyHash: key.keyHash, domain: key.domain, selector: key.selector };
}
