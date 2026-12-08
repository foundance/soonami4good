# 05. Relayer & DKIM Infrastructure

## 1. Out-of-Band Challenge Interception Architecture

The ingestion pipeline pairs a lightweight serverless edge email worker with an Actix-Web broker to handle inbound `mailto:` challenges without running a persistent mail server.

Files:
- **Cloudflare Email Worker:** [worker.js](file:///d:/workspace/dapp/zk-circuit/zk-email/relayer/cloudflare/worker.js)
- **Actix-Web Broker & DNSSEC Service:** [main.rs](file:///d:/workspace/dapp/zk-circuit/zk-email/relayer/src/main.rs)

```
[University Mail System]
           │
           ▼
[Cloudflare Email Worker]
  • Intercepts verify-<challenge_id>@<MAIL_DOMAIN> (dedicated mail domain; ENS names cannot receive mail)
  • Strips private email body text (privacy preservation)
  • Extracts RFC 5322 headers + DKIM-Signature
           │
           ▼ (HTTPS POST with X-Worker-Secret)
[Actix-Web Broker]
  • One-shot hand-off: queues until the browser subscribes, delivers once, expires after 10 min
           │
           ▼ (SSE /api/v1/challenge/stream/{challenge_id})
[Scientist Browser]
```

---

## 2. Cloudflare Email Worker Specification

Source of truth: [`relayer/cloudflare/worker.js`](../relayer/cloudflare/worker.js), tests in
[`tests/worker_test.js`](../tests/worker_test.js). The worker:

* **fails closed**: rejects mail if `WORKER_SECRET` (>= 32 chars), `BACKEND_API_URL` (https, not an
  `eth.limo`/`eth.link` gateway) or `MAIL_DOMAIN` are missing;
* accepts only `verify-<32-64 hex>@<MAIL_DOMAIN>` (128-bit challenge minimum);
* forwards **only the header block** (<= 64 KB, stream-safe UTF-8 decoding) and rejects unsigned mail;
* bounces the message if the relay is unreachable, errors, or reports the challenge as already used.

Configuration (never commit secret values):

```bash
cd zk-email/relayer/cloudflare
# [vars] in wrangler.toml: BACKEND_API_URL=https://relay.<your-domain>, MAIL_DOMAIN=<verification mail domain>
npx wrangler login && npx wrangler whoami        # the Cloudflare account that owns the mail domain
npx wrangler secret put WORKER_SECRET --env=""   # same value as the relay's WORKER_SECRET (hidden prompt)
npx wrangler deploy --env=""                     # owner sign-off required; --env production for the prod worker
```

---

## 3. Relay (Actix-Web) Endpoints

Source of truth: [`relayer/src/main.rs`](../relayer/src/main.rs) (`cargo test` runs its unit tests).

* Startup **refuses to run** without `WORKER_SECRET` (>= 32 chars); there is no default.
* `POST /api/v1/challenge/push/{id}`: requires `X-Worker-Secret` (constant-time comparison), 32-64 hex id,
  header block <= 64 KB. Returns `200 delivered`, `202 queued`, or `409 rejected` (duplicate email).
* `GET /api/v1/challenge/stream/{id}`: SSE, exactly one event: `received` (with verbatim `raw_headers`),
  `timeout` (180 s, reconnect to keep waiting) or `error`. One listener per challenge.
* `GET /api/v1/dnssec/snapshot/{domain}/{selector}`: DKIM TXT lookup. It does **not** claim DNSSEC
  validation (the resolver cannot report proof status); trust comes from the on-chain DKIM allow-list.
* `GET /health`.
* Env: `WORKER_SECRET` (required), `BIND_ADDR` (default `0.0.0.0:8088`), `CORS_ALLOWED_ORIGINS`
  (comma-separated; unset = any origin for GET only). Terminate TLS in front (e.g. `https://relay.soonami.io`).
* Headers are forwarded verbatim. DKIM canonicalisation happens in the browser input generator,
  because a server-side re-canonicalisation would break the signature. The canonicaliser is
  `zk-email/client/src/dkim-canonical.js` (2026-12-07): it rebuilds the exact signed bytes (relaxed header
  canonicalisation, h= fields bottom-up, the DKIM-Signature with an empty b= and no trailing CRLF), checks the
  RSA signature with WebCrypto, and refuses rsa-sha1 and "simple" header canonicalisation (the circuit reads
  relaxed only). Tests: RFC 8463's published signature (`zk-email/tests/dkim_canonical_test.js`) and a
  witness-level test against the compiled circuit (`circuits/test/circuit.test.js`).

---

## 4. University DKIM Key Fragmentation & DNSSEC Verification

### 4.1 Key Size Fragmentation
An audit of university domains reveals three operational tiers:
1. **Google Workspace / Microsoft 365 Academic Domains (e.g., `mit.edu`, `stanford.edu`):** Use standardized 2048-bit RSA keys.
2. **Autonomous Computer Science Departments (e.g., `cs.cmu.edu`, `inf.ethz.ch`):** Often employ 4096-bit RSA keys or custom selectors.
3. **Legacy Departmental MTAs:** A small minority retain legacy 1024-bit RSA keys.

The circuit repository accommodates key lengths dynamically using templated chunk sizes (32 limbs for 2048-bit, 64 limbs for 4096-bit).

### 4.2 DNSSEC Trust Chain Snapshotting (Permanence Guarantee)
Universities rotate DKIM keys on a 6- to 12-month schedule. If an old key is deleted from live DNS, external verification of the 2026 election would fail in 2028.

**Solution:** The broker utilizes `hickory-resolver` with `validate = true` to verify the full DNSSEC signature chain from the ICANN root down to the target `_domainkey` record:
1. Queries the DNSKEY and RRSIG records for the TLD (`.edu`, `.ac.uk`, `.ca`).
2. Validates the DS (Delegation Signer) record linking parent to child zones.
3. Snapshots the verified public modulus $N$, DNSSEC proof blob, and timestamp into the immutable IPFS election bundle.
