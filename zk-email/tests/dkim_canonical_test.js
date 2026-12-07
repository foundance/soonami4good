// DKIM header canonicalisation in the browser (client/src/dkim-canonical.js), the first piece of the real proof
// path: the circuit verifies the mail server's RSA signature over exactly these bytes.
//   - An independent vector: RFC 8463, Appendix A.3, a real rsa-sha256 DKIM signature (oversigned headers,
//     folded tags, a second ed25519 signature) checked with the RFC's published test key (public part only,
//     tests/fixtures/rfc8463-test-key.json; the RFC's secret keys are not copied).
//   - RFC 6376, section 3.4.5: the canonicalisation example, character for character.
//   - Bottom-up header selection and nonexistent headers, against a hand-written expected block.
// The witness-level check (canonicalised bytes into the compiled circuit) is in circuits/test/circuit.test.js.
// Run: node tests/dkim_canonical_test.js   (part of `npm test`)
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  canonicalizeRelaxed, canonicalizeSimple, dkimSignedData, parseDkimSignature, rsaPublicKeyFromDkimRecord, splitHeaderFields,
  verifyDkimSignature, withEmptySignature,
} from "../client/src/dkim-canonical.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const RFC_MESSAGE = new Uint8Array(fs.readFileSync(path.join(here, "fixtures", "rfc8463-signed-message.eml")));
const RFC_KEY = JSON.parse(fs.readFileSync(path.join(here, "fixtures", "rfc8463-test-key.json"), "utf8"));
const CRLF = "\r\n";

test("RFC 8463 A.3: the rsa-sha256 signature verifies over the canonicalised headers", async () => {
  const key = rsaPublicKeyFromDkimRecord(RFC_KEY.record);
  assert.equal(key.bits, 1024);
  assert.equal(key.exponent, 65537n);
  const d = dkimSignedData(RFC_MESSAGE);
  assert.equal(d.dkim.algorithm, "rsa-sha256", "the ed25519 signature listed first is skipped");
  assert.equal(d.dkim.selector, "test");
  assert.equal(d.dkim.domain, "football.example.com");
  assert.equal(d.dkim.timestamp, 1528637909);
  assert.deepEqual(d.dkim.headers, ["from", "to", "subject", "date", "message-id", "from", "subject", "date"]);
  assert.equal(
    d.signedHeaders,
    "from:Joe SixPack <joe@football.example.com>\r\n" +
      "to:Suzie Q <suzie@shopping.example.net>\r\n" +
      "subject:Is dinner ready?\r\n" +
      "date:Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n" +
      "message-id:<20030712040037.46341.5F8J@football.example.com>\r\n" +
      "dkim-signature:v=1; a=rsa-sha256; c=relaxed/relaxed; d=football.example.com; i=@football.example.com; q=dns/txt; s=test; " +
      "t=1528637909; h=from : to : subject : date : message-id : from : subject : date; bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=; b=",
    "the oversigned from, subject and date add nothing; the field being verified ends without CRLF",
  );
  assert.equal(d.fromAddress, "joe@football.example.com");
  assert.equal(d.subject, "Is dinner ready?");
  assert.equal(d.signature.length, 128);
  assert.equal(await verifyDkimSignature(d, key), true);

  // The same message saved with LF line ends, or decoded to text, gives the same bytes.
  const lf = new TextDecoder().decode(RFC_MESSAGE).replace(/\r\n/g, "\n");
  assert.equal(dkimSignedData(lf).signedHeaders, d.signedHeaders);
  // Any change to a signed header breaks the signature.
  const tampered = new TextDecoder().decode(RFC_MESSAGE).replace("Subject: Is dinner ready?", "Subject: Is lunch ready?");
  assert.equal(await verifyDkimSignature(dkimSignedData(tampered), key), false);
  // An mbox export adds a "From sender date" separator line first; it is not a header field.
  const mbox = ["From joe@football.example.com Fri Jul 11 21:00:37 2003", new TextDecoder().decode(RFC_MESSAGE)].join(String.fromCharCode(13, 10));
  assert.equal(await verifyDkimSignature(dkimSignedData(mbox), key), true);
  // Unsigned headers can change freely (a relay or the receiving server adds some).
  const relayed = "Received: from mx.example (mx.example [192.0.2.1])\r\n\tby verify.example.org; Mon, 7 Dec 2026 10:00:00 +0000\r\n" + new TextDecoder().decode(RFC_MESSAGE);
  assert.equal(await verifyDkimSignature(dkimSignedData(relayed), key), true);
});

test("RFC 6376 section 3.4.5: relaxed and simple header canonicalisation of the example", () => {
  const fields = splitHeaderFields("A: X\r\nB : Y\t\r\n\tZ  \r\n\r\nbody");
  assert.deepEqual(fields.map((f) => f.raw), ["A: X\r\n", "B : Y\t\r\n\tZ  \r\n"]);
  assert.equal(fields.map((f) => canonicalizeRelaxed(f.raw)).join(""), "a:X\r\nb:Y Z\r\n");
  assert.equal(fields.map((f) => canonicalizeSimple(f.raw)).join(""), "A: X\r\nB : Y\t\r\n\tZ  \r\n");
  assert.equal(canonicalizeRelaxed("SUBJECT \t:  Hello \t world  \r\n  folded\tline \r\n"), "subject:Hello world folded line\r\n");
});

test("bottom-up selection: the last unused instance per h= name, nothing for a name with no instance left", async () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const unsigned = [
    "Received: from a.example by b.example",
    "From: First <first@example.edu>",
    "X-Dup: one",
    "X-Dup:   two  ",
    "Subject: Test",
    "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.edu; s=sel;",
    "\th=from:x-dup:x-dup:x-dup:subject; bh=AAAA; b=",
    "",
    "",
  ].join(CRLF);
  // Written out by hand: x-dup "two" (the last) first, then "one"; the third x-dup is nonexistent.
  const expected =
    "from:First <first@example.edu>\r\nx-dup:two\r\nx-dup:one\r\nsubject:Test\r\n" +
    "dkim-signature:v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.edu; s=sel; h=from:x-dup:x-dup:x-dup:subject; bh=AAAA; b=";
  const sig = crypto.sign("sha256", Buffer.from(expected, "latin1"), privateKey).toString("base64");
  const raw = unsigned.replace("bh=AAAA; b=\r\n", `bh=AAAA; b=${sig.slice(0, 50)}\r\n ${sig.slice(50, 200)}\r\n\t${sig.slice(200)}\r\n`);
  const d = dkimSignedData(raw);
  assert.equal(d.signedHeaders, expected);
  const jwk = publicKey.export({ format: "jwk" });
  const modulus = BigInt("0x" + Buffer.from(jwk.n, "base64url").toString("hex"));
  assert.equal(await verifyDkimSignature(d, { modulus }), true);
  assert.equal(d.signatureBigInt, BigInt("0x" + Buffer.from(sig, "base64").toString("hex")));
  // The circuit reads lower-case "from:" and "subject:" at line starts in these bytes.
  assert.match(d.signedHeaders, /(^|\r\n)from:/);
  assert.match(d.signedHeaders, /\r\nsubject:/);
});

test("b= removal leaves bh= alone, wherever b= sits; malformed or unsuitable signatures are refused", () => {
  assert.equal(withEmptySignature("DKIM-Signature: b=abc; bh=xyz; v=1\r\n"), "DKIM-Signature: b=; bh=xyz; v=1\r\n");
  assert.equal(withEmptySignature("DKIM-Signature: v=1; bh=xyz;\r\n b=ab\r\n cd\r\n"), "DKIM-Signature: v=1; bh=xyz;\r\n b=\r\n");
  assert.throws(() => withEmptySignature("DKIM-Signature: v=1; bh=xyz\r\n"), /no b= tag/);

  const base = "From: a <a@example.edu>\r\nSubject: s\r\n";
  const sig = (tags) => `${base}DKIM-Signature: ${tags}\r\n\r\n`;
  assert.throws(() => dkimSignedData(base + "\r\n"), /no DKIM-Signature/);
  assert.throws(() => dkimSignedData(sig("v=1; a=rsa-sha1; c=relaxed/relaxed; d=x.example; s=s; h=from; bh=A; b=B")), /no usable rsa-sha256/);
  assert.throws(() => dkimSignedData(sig("v=1; a=rsa-sha256; c=simple/simple; d=x.example; s=s; h=from; bh=A; b=B")), /simple header canonicalisation/);
  assert.equal(dkimSignedData(sig("v=1; a=rsa-sha256; c=simple/simple; d=x.example; s=s; h=from; bh=A; b=QUJD"), { allowSimple: true }).signedHeaders,
    "From: a <a@example.edu>\r\nDKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d=x.example; s=s; h=from; bh=A; b=");
  assert.throws(() => parseDkimSignature("DKIM-Signature: v=1; a=rsa-sha256; d=x.example; s=s; h=subject; bh=A; b=B\r\n"), /does not cover From/);
  assert.throws(() => parseDkimSignature("DKIM-Signature: v=1; v=1; a=rsa-sha256\r\n"), /duplicate DKIM tag/);
  assert.throws(() => parseDkimSignature("DKIM-Signature: v=2; a=rsa-sha256; d=x; s=s; h=from; bh=A; b=B\r\n"), /version must be 1/);
  assert.throws(() => splitHeaderFields(" folded\r\nFrom: a\r\n"), /continuation line/);
  assert.throws(() => rsaPublicKeyFromDkimRecord("v=DKIM1; k=rsa; p="), /revoked/);
  assert.throws(() => rsaPublicKeyFromDkimRecord("v=DKIM1; k=ed25519; p=AAAA"), /not an RSA DKIM key/);
});

test("non-ASCII header bytes survive: text input is read as UTF-8, bytes are taken as they are", () => {
  const text = "From: J\u00fcrgen <j@example.edu>\r\nDKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.edu; s=s; h=from; bh=A; b=QUJD\r\n\r\n";
  const fromText = dkimSignedData(text).signedHeaders;
  const fromBytes = dkimSignedData(new TextEncoder().encode(text)).signedHeaders;
  assert.equal(fromText, fromBytes);
  assert.ok(fromText.startsWith("from:J\u00c3\u00bcrgen <j@example.edu>\r\n"), "one character per UTF-8 byte (the bytes the server signed)");
});

test("with several rsa-sha256 signatures (institution and mail provider), the prover selects by d=", () => {
  const raw = [
    "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=provider.example; s=p1; h=from:subject; bh=A; b=QUFB",
    "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.edu; s=s1; h=from:subject; bh=A; b=QkJC",
    "From: A <a@example.edu>",
    "Subject: x",
    "",
    "",
  ].join("\r\n");
  assert.equal(dkimSignedData(raw).dkim.domain, "provider.example", "default: the first rsa-sha256 signature");
  const own = dkimSignedData(raw, { select: (sig) => sig.algorithm === "rsa-sha256" && sig.domain === "example.edu" });
  assert.equal(own.dkim.selector, "s1");
  assert.ok(own.signedHeaders.endsWith("d=example.edu; s=s1; h=from:subject; bh=A; b="));
  assert.ok(!own.signedHeaders.includes("provider.example"), "the other signature is not part of these signed bytes");
});
