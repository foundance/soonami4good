/**
 * DKIM header canonicalisation for the browser prover (RFC 6376, sections 3.4, 3.5, 3.7 and 5.4).
 *
 * The circuit (circom/email_ballot_verifier.circom, EmailVerifier with the body hash ignored) checks an
 * RSA-2048/SHA-256 signature over the exact bytes the mail server signed: the header fields named in the
 * DKIM-Signature's h= tag, canonicalised and in h= order, followed by the canonicalised DKIM-Signature field
 * itself with an empty b= value and no trailing CRLF. The relay forwards the claim email's headers verbatim
 * (a server-side re-canonicalisation would break the signature), so the browser rebuilds those bytes here and
 * hands them to the input builder (circuits/scripts/inputs.js buildCircuitInput, `signedHeaders`).
 *
 * Only "relaxed" header canonicalisation yields what the circuit's regexes read (lower-case `from:` and
 * `subject:` at line starts); a "simple" signature is parsed and can be verified, but dkimSignedData refuses it
 * for the circuit unless `allowSimple` is set. No dependencies; strings are "binary strings" (one character per
 * byte) so non-ASCII header bytes survive unchanged. Works in the browser and in Node (globalThis.crypto).
 */

const CRLF = "\r\n";

/** One character per byte. A string input is taken as UTF-8 text (what the relay and a file reader give). */
export function toBinaryString(input) {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input instanceof Uint8Array ? input : new Uint8Array(input);
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return s;
}

/** The bytes of a binary string. */
export function binaryToBytes(s) {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c > 0xff) throw new Error("not a binary string");
    out[i] = c;
  }
  return out;
}

/**
 * Splits the header block of a message (or a bare header block) into fields. `raw` is the message as bytes
 * (Uint8Array, exact) or as text (a string is encoded as UTF-8, which is how the relay and a file reader decode
 * it). Line ends are normalised to CRLF first (a saved .eml may use LF). Each field keeps its raw text, folding
 * included, with its final CRLF.
 */
export function splitHeaderFields(raw) {
  const text = toBinaryString(raw).replace(/\r?\n/g, CRLF);
  const end = text.indexOf(CRLF + CRLF);
  const block = end >= 0 ? text.slice(0, end + 2) : text.endsWith(CRLF) ? text : text + CRLF;
  const fields = [];
  const lines = block.split(CRLF).slice(0, -1);
  // An mbox export starts with a "From sender date" separator line, which is not a header field.
  if (lines.length && /^From [^:]*\S/.test(lines[0]) && !/^From[ \t]*:/.test(lines[0])) lines.shift();
  for (const line of lines) {
    if (line === "") break;
    if (/^[ \t]/.test(line)) {
      if (!fields.length) throw new Error("the header block starts with a continuation line");
      fields[fields.length - 1].raw += line + CRLF;
      continue;
    }
    const colon = line.indexOf(":");
    if (colon <= 0) throw new Error("malformed header field (no name)");
    const name = line.slice(0, colon).replace(/[ \t]+$/, "");
    if (!/^[\x21-\x39\x3b-\x7e]+$/.test(name)) throw new Error("malformed header field name");
    fields.push({ name, lname: name.toLowerCase(), raw: line + CRLF });
  }
  return fields;
}

/** "relaxed" header canonicalisation of one raw field (RFC 6376, 3.4.2). Returns "name:value\r\n". */
export function canonicalizeRelaxed(rawField) {
  const colon = rawField.indexOf(":");
  const name = rawField.slice(0, colon).replace(/[ \t]+$/, "").toLowerCase();
  const value = rawField
    .slice(colon + 1)
    .replace(/\r\n$/, "")
    .replace(/\r\n(?=[ \t])/g, "")
    .replace(/[ \t]+/g, " ")
    .replace(/^ /, "")
    .replace(/ $/, "");
  return `${name}:${value}${CRLF}`;
}

/** "simple" header canonicalisation (RFC 6376, 3.4.1): the field exactly as it was. */
export function canonicalizeSimple(rawField) {
  return rawField.endsWith(CRLF) ? rawField : rawField + CRLF;
}

/** Parses a DKIM tag-list (RFC 6376, 3.2): tag=value pairs separated by ";", with folding whitespace. */
export function parseTagList(value) {
  const tags = new Map();
  for (const spec of value.split(";")) {
    const t = spec.replace(/\r\n(?=[ \t])/g, "").trim();
    if (t === "") continue;
    const eq = t.indexOf("=");
    if (eq <= 0) throw new Error("malformed DKIM tag-list");
    const name = t.slice(0, eq).trim();
    if (!/^[A-Za-z][A-Za-z0-9_]*$/.test(name)) throw new Error("malformed DKIM tag name");
    if (tags.has(name)) throw new Error(`duplicate DKIM tag ${name}`);
    tags.set(name, t.slice(eq + 1).trim());
  }
  return tags;
}

/** The parsed DKIM-Signature of a raw field. Unknown tags are ignored; required ones are checked. */
export function parseDkimSignature(rawField) {
  const tags = parseTagList(rawField.slice(rawField.indexOf(":") + 1));
  for (const t of ["v", "a", "b", "bh", "d", "h", "s"]) {
    if (!tags.has(t)) throw new Error(`DKIM-Signature has no ${t}= tag`);
  }
  if (tags.get("v") !== "1") throw new Error("DKIM-Signature version must be 1");
  const [header = "simple", body = "simple"] = (tags.get("c") || "simple/simple").toLowerCase().split("/");
  if (!["simple", "relaxed"].includes(header) || !["simple", "relaxed"].includes(body)) throw new Error("unknown DKIM canonicalisation");
  const h = tags.get("h").split(":").map((x) => x.replace(/[ \t\r\n]+/g, "").toLowerCase()).filter(Boolean);
  if (!h.includes("from")) throw new Error("the DKIM signature does not cover From:");
  const t = tags.has("t") ? Number(tags.get("t")) : null;
  const x = tags.has("x") ? Number(tags.get("x")) : null;
  return {
    algorithm: tags.get("a").toLowerCase(),
    canonicalization: { header, body },
    domain: tags.get("d").toLowerCase(),
    selector: tags.get("s"),
    headers: h,
    bodyHash: tags.get("bh").replace(/[ \t\r\n]+/g, ""),
    signatureB64: tags.get("b").replace(/[ \t\r\n]+/g, ""),
    identity: tags.get("i") || null,
    timestamp: Number.isSafeInteger(t) ? t : null,
    expires: Number.isSafeInteger(x) ? x : null,
    tags,
  };
}

/** The raw DKIM-Signature field with the value of its b= tag deleted (RFC 6376, 3.5 and 3.7). */
export function withEmptySignature(rawField) {
  const m = /(^[^:]*:|;)([ \t\r\n]*)b([ \t\r\n]*)=/.exec(rawField);
  if (!m) throw new Error("DKIM-Signature has no b= tag");
  const start = m.index + m[0].length;
  const rest = rawField.slice(start);
  const next = rest.indexOf(";");
  const tail = next >= 0 ? rest.slice(next) : rest.endsWith(CRLF) ? CRLF : "";
  return rawField.slice(0, start) + tail;
}

/**
 * Picks the fields named in h=, in h= order; each name takes the last instance not used yet (bottom-up), and a
 * name with no instance left contributes nothing (RFC 6376, 5.4.2). `exclude` is the signature field itself.
 */
export function selectSignedFields(fields, names, exclude) {
  const used = new Set(exclude ? [exclude] : []);
  const out = [];
  for (const name of names) {
    for (let i = fields.length - 1; i >= 0; i--) {
      if (fields[i].lname === name && !used.has(fields[i])) {
        used.add(fields[i]);
        out.push(fields[i]);
        break;
      }
    }
  }
  return out;
}

function base64ToBytes(b64) {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) throw new Error("malformed base64");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** The address of a From: value: inside the last <...>, or the bare address. */
export function addressOf(fromValue) {
  const angle = fromValue.match(/<([^<>\s]+@[^<>\s]+)>\s*$/);
  if (angle) return angle[1];
  const bare = fromValue.trim().match(/^([^\s<>@]+@[^\s<>@]+)$/);
  if (bare) return bare[1];
  throw new Error("cannot read the address in From:");
}

/**
 * The exact signed bytes of one DKIM signature on a message, for the circuit and for local verification.
 *   select(sig) chooses the signature (default: the first rsa-sha256 one). A real message often carries several
 *   (the institution's, and its mail provider's), so the prover should select the one whose d= is the domain of
 *   the panel address and whose key is in the published key set, e.g. `(sig) => sig.domain === "uni.example"`.
 *   allowSimple lets a "simple" header canonicalisation through (the circuit cannot read it).
 * Returns { signedHeaders (binary string), signature (Uint8Array), signatureBigInt, dkim (parsed tags),
 *           fromAddress, subject } where fromAddress and subject are read from the signed (canonical) fields.
 */
export function dkimSignedData(raw, { select = (sig) => sig.algorithm === "rsa-sha256", allowSimple = false } = {}) {
  const fields = splitHeaderFields(raw);
  const candidates = fields.filter((f) => f.lname === "dkim-signature");
  if (!candidates.length) throw new Error("the email has no DKIM-Signature");
  let field = null;
  let dkim = null;
  for (const f of candidates) {
    let parsed;
    try {
      parsed = parseDkimSignature(f.raw);
    } catch {
      continue;
    }
    if (select(parsed)) {
      field = f;
      dkim = parsed;
      break;
    }
  }
  if (!dkim) throw new Error("no usable rsa-sha256 DKIM-Signature");
  if (dkim.algorithm !== "rsa-sha256") throw new Error("only rsa-sha256 DKIM signatures are supported");
  if (dkim.canonicalization.header !== "relaxed" && !allowSimple) {
    throw new Error("this mail server signs with simple header canonicalisation; the circuit reads relaxed only");
  }
  const canon = dkim.canonicalization.header === "relaxed" ? canonicalizeRelaxed : canonicalizeSimple;
  const signed = selectSignedFields(fields, dkim.headers, field);
  const sigField = canon(withEmptySignature(field.raw)).replace(/\r\n$/, "");
  const signedHeaders = signed.map((f) => canon(f.raw)).join("") + sigField;
  const signature = base64ToBytes(dkim.signatureB64);
  const lineOf = (name) => {
    const f = signed.find((x) => x.lname === name);
    return f ? canonicalizeRelaxed(f.raw).replace(/\r\n$/, "").slice(name.length + 1) : null;
  };
  const from = lineOf("from");
  let hex = "";
  for (const b of signature) hex += b.toString(16).padStart(2, "0");
  return {
    signedHeaders,
    signature,
    signatureBigInt: hex ? BigInt("0x" + hex) : 0n,
    dkim,
    fromAddress: from === null ? null : addressOf(from),
    subject: lineOf("subject"),
  };
}

// ---- RSA public keys of DKIM records ---------------------------------------------------------------------

function derLength(bytes, pos) {
  let len = bytes[pos];
  if (len < 0x80) return [len, pos + 1];
  const n = len & 0x7f;
  if (n === 0 || n > 4) throw new Error("unsupported DER length");
  len = 0;
  for (let i = 0; i < n; i++) len = len * 256 + bytes[pos + 1 + i];
  return [len, pos + 1 + n];
}

function derNext(bytes, pos, tag) {
  if (bytes[pos] !== tag) throw new Error(`unexpected DER tag ${bytes[pos]}, expected ${tag}`);
  const [len, start] = derLength(bytes, pos + 1);
  if (start + len > bytes.length) throw new Error("truncated DER");
  return { start, end: start + len };
}

function derInt(bytes, item) {
  let hex = "";
  for (let i = item.start; i < item.end; i++) hex += bytes[i].toString(16).padStart(2, "0");
  return BigInt("0x" + (hex || "0"));
}

/** Modulus and exponent of an RSA SubjectPublicKeyInfo (DER) or a bare PKCS#1 RSAPublicKey. */
export function rsaPublicKeyFromDer(der) {
  const bytes = der instanceof Uint8Array ? der : new Uint8Array(der);
  const outer = derNext(bytes, 0, 0x30);
  let pos = outer.start;
  let key = null;
  if (bytes[pos] === 0x30) {
    // SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING { RSAPublicKey } }
    const alg = derNext(bytes, pos, 0x30);
    const oid = derNext(bytes, alg.start, 0x06);
    const rsaOid = "2a864886f70d010101";
    let oidHex = "";
    for (let i = oid.start; i < oid.end; i++) oidHex += bytes[i].toString(16).padStart(2, "0");
    if (oidHex !== rsaOid) throw new Error("not an RSA public key");
    const bits = derNext(bytes, alg.end, 0x03);
    key = derNext(bytes, bits.start + 1, 0x30); // skip the unused-bits byte
  } else {
    key = outer;
  }
  const n = derNext(bytes, key.start, 0x02);
  const e = derNext(bytes, n.end, 0x02);
  const modulus = derInt(bytes, n);
  return { modulus, exponent: derInt(bytes, e), bits: modulus.toString(2).length };
}

/** The RSA key of a DKIM DNS TXT record ("v=DKIM1; k=rsa; p=<base64 SubjectPublicKeyInfo>"). */
export function rsaPublicKeyFromDkimRecord(txt) {
  const tags = parseTagList(String(txt));
  if ((tags.get("k") || "rsa").toLowerCase() !== "rsa") throw new Error("not an RSA DKIM key");
  const p = (tags.get("p") || "").replace(/[ \t\r\n]+/g, "");
  if (!p) throw new Error("the DKIM key is revoked (empty p=)");
  return rsaPublicKeyFromDer(base64ToBytes(p));
}

function bigIntToB64url(x) {
  let hex = x.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  let bin = "";
  for (let i = 0; i < hex.length; i += 2) bin += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16));
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Verifies the RSASSA-PKCS1-v1_5 SHA-256 signature over the signed header bytes with WebCrypto, before any proof
 * is attempted. `key`: { modulus, exponent = 65537n } (bigints).
 */
export async function verifyDkimSignature({ signedHeaders, signature }, { modulus, exponent = 65537n }, { subtle = globalThis.crypto.subtle } = {}) {
  const jwk = { kty: "RSA", n: bigIntToB64url(modulus), e: bigIntToB64url(exponent), alg: "RS256", ext: true };
  const key = await subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  return subtle.verify("RSASSA-PKCS1-v1_5", key, signature, binaryToBytes(signedHeaders));
}
