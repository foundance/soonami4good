// Unit tests for the Cloudflare Email Worker (relayer/cloudflare/worker.js).
// Run: node tests/worker_test.js
import assert from "node:assert/strict";
import worker, { checkEnv, isAutoReply, parseRecipient, readHeaderBlock } from "../relayer/cloudflare/worker.js";

const SECRET = "x".repeat(64);
const CID = "00112233445566778899aabbccddeeff";
const ENV = { WORKER_SECRET: SECRET, BACKEND_API_URL: "https://relay.example.test", MAIL_DOMAIN: "verify.example.org" };

const HEADERS =
  "DKIM-Signature: v=1; a=rsa-sha256; d=example.edu; s=sel; h=from:to:subject; bh=x; b=y\r\n" +
  "From: Alice <alice@example.edu>\r\n" +
  `To: verify-${CID}@verify.example.org\r\n` +
  "Subject: SV-AI-2026-CLAIM:abc\r\n";
const RAW = HEADERS + "\r\nsecret body that must never leave the worker\r\n";

function streamOf(text, chunk = 7) {
  const bytes = new TextEncoder().encode(text);
  let i = 0;
  return new ReadableStream({
    pull(c) {
      if (i >= bytes.length) return c.close();
      c.enqueue(bytes.slice(i, i + chunk));
      i += chunk;
    },
  });
}

function message(to, raw = RAW) {
  return { to, raw: streamOf(raw), rejected: null, setReject(r) { this.rejected = r; } };
}

let calls = [];
function mockFetch(status) {
  calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return new Response("{}", { status });
  };
}

let passed = 0;
async function t(name, fn) {
  await fn();
  passed++;
  console.log(`ok - ${name}`);
}

await t("checkEnv fails closed", () => {
  assert.match(checkEnv({ ...ENV, WORKER_SECRET: undefined }), /WORKER_SECRET/);
  assert.match(checkEnv({ ...ENV, WORKER_SECRET: "short" }), /WORKER_SECRET/);
  assert.match(checkEnv({ ...ENV, BACKEND_API_URL: "https://relayer.rationalprocess.eth.limo" }), /gateway/);
  assert.match(checkEnv({ ...ENV, BACKEND_API_URL: "http://relay.example.test" }), /https/);
  assert.match(checkEnv({ ...ENV, MAIL_DOMAIN: "" }), /MAIL_DOMAIN/);
  assert.equal(checkEnv(ENV), null);
});

await t("parseRecipient enforces 128-bit id and domain", () => {
  assert.equal(parseRecipient(`verify-${CID}@verify.example.org`, ENV.MAIL_DOMAIN), CID);
  assert.equal(parseRecipient(`Verify-${CID.toUpperCase()}@VERIFY.example.org`, ENV.MAIL_DOMAIN), CID);
  assert.equal(parseRecipient("verify-9f3c4b8a2d10@verify.example.org", ENV.MAIL_DOMAIN), null);
  assert.equal(parseRecipient(`verify-${CID}@evil.example`, ENV.MAIL_DOMAIN), null);
});

await t("readHeaderBlock strips body (chunked input)", async () => {
  const h = await readHeaderBlock(streamOf(RAW, 5));
  assert.equal(h, HEADERS);
  assert.ok(!h.includes("secret body"));
});

await t("readHeaderBlock rejects oversized headers", async () => {
  assert.equal(await readHeaderBlock(streamOf("X: " + "a".repeat(200), 16), 64), null);
});

await t("forwards headers only, with secret header", async () => {
  mockFetch(202);
  const m = message(`verify-${CID}@verify.example.org`);
  await worker.email(m, ENV);
  assert.equal(m.rejected, null);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `https://relay.example.test/api/v1/challenge/push/${CID}`);
  assert.equal(calls[0].init.headers["X-Worker-Secret"], SECRET);
  assert.equal(calls[0].init.body, HEADERS);
});

await t("misconfigured worker rejects and does not call relay", async () => {
  mockFetch(202);
  const m = message(`verify-${CID}@verify.example.org`);
  await worker.email(m, { ...ENV, WORKER_SECRET: "" });
  assert.ok(m.rejected);
  assert.equal(calls.length, 0);
});

await t("unsigned mail is rejected", async () => {
  mockFetch(202);
  const m = message(`verify-${CID}@verify.example.org`, "From: a@b\r\nSubject: x\r\n\r\nbody");
  await worker.email(m, ENV);
  assert.match(m.rejected, /DKIM/);
  assert.equal(calls.length, 0);
});

await t("automatic replies are rejected (they can echo a Subject chosen by someone else)", async () => {
  mockFetch(202);
  for (const extra of ["Auto-Submitted: auto-replied\r\n", "X-Autoreply: yes\r\n", "Precedence: auto_reply\r\n"]) {
    const m = message(`verify-${CID}@verify.example.org`, extra + RAW);
    await worker.email(m, ENV);
    assert.match(m.rejected, /Automatic replies/);
  }
  assert.equal(calls.length, 0);
  // Ordinary mail: "Auto-Submitted: no" and Exchange's X-Auto-Response-Suppress are not auto-replies.
  assert.equal(isAutoReply("Auto-Submitted: no\r\nX-Auto-Response-Suppress: All\r\n" + HEADERS), false);
  const ok = message(`verify-${CID}@verify.example.org`, "X-Auto-Response-Suppress: All\r\n" + RAW);
  await worker.email(ok, ENV);
  assert.equal(ok.rejected, null);
  assert.equal(calls.length, 1);
});

await t("relay error bounces the mail", async () => {
  mockFetch(500);
  const m = message(`verify-${CID}@verify.example.org`);
  await worker.email(m, ENV);
  assert.ok(m.rejected);
  mockFetch(409);
  const m2 = message(`verify-${CID}@verify.example.org`);
  await worker.email(m2, ENV);
  assert.match(m2.rejected, /already used/);
});

console.log(`\n${passed} worker tests passed`);
