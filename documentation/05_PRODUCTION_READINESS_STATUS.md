# 05. Production Readiness Status

**As of 2026-12-08, branch `dev`.** This page reflects the code. Where documents 01-04 or
`zk-email/docs/*` describe deployed infrastructure, audits, ceremonies or passing end-to-end flows,
treat them as the *target design*, not the current state.

## Summary

| Component | State | Evidence |
|---|---|---|
| Relay (`zk-email/relayer`, Rust/Actix) | **Code-ready, not deployed.** Fails closed without `WORKER_SECRET`, constant-time auth, one-shot delivery, 128-bit challenges (unchanged). Account module (`src/accounts`, enabled by `MONGODB_URI`): **Google sign-in** for a recoverable profile (OIDC authorization code flow with PKCE run by the relay, which holds the client secret; scope `openid` only; the ID token's RS256 signature, issuer, audience, expiry and nonce are checked; only an HMAC of the Google account number is stored, never an email address, name or domain; see `zk-email/docs/13_GOOGLE_SIGN_IN_AND_RECOVERY.md`), passkeys (WebAuthn ES256; a further passkey can be added to a profile; Google can be linked to a passkey profile and unlinked only while another method remains), MongoDB profiles, sessions stored only as token hashes, invitation codes stored as SHA-256, invited roles with a permitted voting weight enforced by a pledge counter and a per-invitation gas switch (think tanks), a no-op KYC hook before every pledge, account CORS restricted to `CORS_ALLOWED_ORIGINS`. **Cast queue and ballot board** (`src/casts`, enabled by `CAST_QUEUE_DB_PATH`, its own database, refuses any request with an account token): sponsored ballots wait for the DAO vault's batch, self-paid ones are reported with their transaction; every check of `claimAndCastBallot` except the Groth16 proof is done on arrival; per-lane counts, decided receipts and on-chain ballots for the live results (`zk-email/docs/14_GAS_POLICY_VAULT_AND_RESULTS.md`). No collection field or request field for seats, commitments, nullifiers or ballots next to an account, and no emails or times. | `cargo test`: 80/80 |
| Cloudflare Email Worker (`relayer/cloudflare`) | **Code-ready, not deployed.** No secrets in `wrangler.toml`; placeholder hostnames. Refuses automatic replies. | `npm test` (worker): 9/9 |
| Mail domain | **Missing.** `rationalprocess.eth` cannot receive mail. Needs a dedicated domain or subdomain. | - |
| Relay hostname | **Missing.** `*.eth.limo` cannot host a server. Placeholder `relay.soonami.io`. | - |
| Circuit (`zk-email/circuits`) | **Rewritten; compiles** (native circom 2.2.3: 2,120,335 non-linear + 1,010,432 linear constraints, 12 public signals). Anonymous ballots are unlinkable (voter-secret nullifier, private DKIM key, blinded claim; see `zk-email/docs/10_ANONYMITY_AND_ENROLLMENT.md`). Named ballots publish the DKIM key hash, as before. Panel leaves sit at `coiFlag * 512 + seatId` (seat numbers per lane, as in `PanelRegistry`). **No trusted setup** (needs 2^22 ptau). | `npm test` (circuits, 2026-12-08): 54/54 = 27 fast tests (design, client Poseidon for every width, browser input path equals Node, the browser claim Subject, the browser input assembled from the published lists equals the coordinator's and refuses inconsistent input) + 27 circuit tests (26 witness-level + 1 source sanity check: valid named, anonymous, not-enrolled and per-lane claims; a raw signed email canonicalised in the browser; the input the browser assembles from the published lists alone; unlinkability; two-lane voter; double voting; DKIM signal per ballot type; 17 rejection tests, each pinned to the constraint that must fail); `SV_R1CS_CHECK=1` on the honest witness passed earlier |
| Groth16 verifier | **None.** The old one was forgeable and was removed. `UnconfiguredGroth16Verifier` rejects everything. | `forge test`: `VerifierForgery.t.sol` |
| `PanelRegistry` | **Logic tested with mocks**, 12-signal layout, chain/contract binding, Safe-governed DKIM key hashes (named ballots) and key-set roots (anonymous ballots). `MAX_PANEL_SEATS` raised from 300 to 511 (the lane capacity of the depth-10 panel tree; a contract change, no circuit change, no new trusted setup). Not meaningful on any network until a real verifier exists. | `forge test`: 24/24 (+2 forgery tests); the new test pins the selectors and the exact calldata bytes the app and the vault submitter encode in JavaScript |
| Deploy script | `script/DeployPanelRegistry.s.sol`. It refuses to run without a snarkjs-exported verifier. | `forge script` (sim) fails closed |
| `deploy-all.js` | **Simulation only** (no network calls). It refuses non-dry-run mode. | - |
| Client library (`zk-email/client/src`) | `BallotBox`: one voter key per election and lane; the bundle keeps only `{ proof, publicSignals }` and must match the declared seat disclosure, lane and key; anonymous bundles carry no creation time. Used by the app: `proof-gate.js` (proof honesty), `enrolment.js` + `poseidon-t3.js` (enrolment in the browser, checked against circomlibjs), `poseidon-wide.js` (generated Poseidon for the 2, 3, 4, 6, 9 and 10 inputs the input builder hashes, checked against circomlibjs), `relay-account.js` (passkey and Google sign-in, the redirect round trip bound to the tab, a further passkey, unlink), `cast-submission.js` (submission by who pays the gas; `claimAndCastBallot` encoder; receipts looked up locally; the self-paid wallet path over EIP-1193), `results-tally.js` (results by academics, think tanks and the public, labelled by source), `kyc-hook.js` (no-op KYC checkpoint), `dkim-canonical.js` (DKIM header canonicalisation for the browser prover: the exact bytes the mail server signed, checked against RFC 8463's published rsa-sha256 signature and, at witness level, against the compiled circuit), `claim.js` (the claim Subject in the browser: the blinded commitment to the ballot key, seat disclosure, lane, election and registry, one blinding per binding for the tab), `prover-input.js` (the circuit input assembled in the browser from the claim email and public data only: the panel tree rebuilt from the audit lists, the key set from the key-hash list and a snapshot of the keys' DNS records, both roots checked against the manifest, the signing key chosen from the snapshot and its signature checked with WebCrypto before proving, the seat found by the From address; it equals the coordinator's input and satisfies the circuit at witness level). | `npm test` (zk-email): all suites pass; `npm run test:fast` (circuits): 27/27 |
| Browser app | **Demo prover; honest gate.** Agreed flow: 1 sign in (required; Google or passkey on the relay; a recovery card asks passkey-only members to link Google, and tells everyone that the voter secret is restored from the backup code, not from the profile; a labelled local preview only when the manifest has no relay), 2 vote, 3 seal and cast (rows for who pays the gas and for the no-op KYC hook), then the results. A ballot seals only with a proof that is not simulated, is a real snarkjs proof, passes `snarkjs.groth16.verify` locally and matches the ballot (unchanged). After sealing, sponsored ballots go to the cast queue for the DAO vault's batch and self-paid ones are sent from the member's wallet; the receipt follows them (queued, submitted, on-chain, confirmed). In this build no queue, vault or registry exists, so the sealed bundle is downloaded, and the app says so. The results step is public and shows academics, think tanks and the public with a labelled source (relay ballot board, or local sample data). Statements, lanes and seat lists come from the panel manifest (`?panel=`). Enrolment screen as before. With a PanelRegistry in the manifest the claim Subject is the real blinded commitment (`claim.js`), and the mail links carry it; panels without one keep the labelled DEMO Subject. A dropped signed `.eml` is canonicalised in the browser, its DKIM signature reported (domain, selector, signed From and Subject) and its Subject matched to the claims shown in the tab, without a proof. The browser input path exists: the canonicaliser, `circuits/scripts/inputs.js` (no Node-only API any more), `poseidon-wide.js` and `prover-input.js` build the same circuit input as the Node tooling from public data only, and the circuit accepts it at witness level. When a panel has published its audit lists, DKIM key-hash list, key snapshot and roots, the app turns a dropped claim email for this ballot into that circuit input in the browser (whole lists pinned by SHA-256, both roots checked, the voter secret read from this device) and, once the manifest pins the proving artifacts, hands it to the prover worker; a real input is never simulated. Without artifacts the app says that nothing was proven. Real proving needs the artifacts of the trusted setup. | `npm run test:app`: 16/16 in headless Edge/Chrome, including the real claim Subject on a panel with a test registry, a claim email turned into a circuit input in the browser from a panel's published lists (and refused for a seat without enrolment, an address without a seat, a key outside the snapshot, a changed email), a dropped signed `.eml` read in the browser and matched to its claim, Google sign-in through the real relay against a local stand-in for Google, recovery on a new browser context, and a sponsored ballot that is tallied only after the vault submitter reports it |
| Panel manifest (`panels/`) | **v1**: JSON schema, validator, example `ai-2026-q4` (demo data), Simon's selection placeholder, enrolment window, disclosure and submission policies, **`gas_policy`** (academics and think tanks sponsored, the public self-paid; vault placeholder with batch cadence), `kyc_policy.required = false`. `config.dkim_key_snapshot` (new, null in the example): the DNS records of the listed DKIM keys, from which the browser reads the signing key itself. `make-invites.mjs --gas self_paid` switches think-tank invitations to self-paid. | `npm run test:panels`: 8/8 |
| Google OAuth client | **Missing (owner).** No client id or secret exists. The relay reads `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` (relay only), `GOOGLE_REDIRECT_URIS` and `GOOGLE_SUBJECT_KEY`; `zk-email/.env.example` has placeholders only. Without them the app shows Google sign-in as not configured and offers passkeys. | e2e test against a local stand-in for Google |
| DAO vault and sponsored gas | **Placeholder.** `gas_policy.vault.address` and `chain_id` are null: no Safe is created, nothing is funded. `zk-email/vault/vault-batch.mjs` turns the relay's queue into a Safe Transaction Builder batch for review (it never signs or sends) and reports outcomes back. | `vault_batch_test.js`: 3/3; e2e test |
| Website (`rational-process-web`) | **The AI panel leads both pages**: its five statements word for word from the panel manifest, how they are answered, who answers and the panel status, right after the hero. The hero has a labelled navigation to the statements, the voting app, live results and enrolment (relative `./app/?panel=ai-2026-q4` links); a skip link leads to the statements. Contract-address slots for the Sepolia testnet and mainnet (PanelRegistry, Groth16Verifier, DAO vault) come from one file, `rational-process-web/deployments.json`, and are all "not yet deployed" because nothing has been broadcast. `npm run web:sync` writes the generated regions of both pages; protocol detail is one short plain-language section that links to the code. | `npm run test:web`: 18/18 (statements equal the manifest, hero navigation, contract slots, no invented address, pages in sync with their sources, website and manifest name the same contracts) |
| CI | `.github/workflows/ci.yml` on push and pull request to `dev`: circuit fast tests, zk-email tests, panels, website, app browser tests (with the relay binary; passkey and Google sign-in, cast queue, live results), `forge test`, `cargo test`. No secrets (the Google and vault values in tests are throw-away placeholders made in the test process), no deploy, no ptau download. | GitHub Actions run 47314993881 on `16448cd` (2026-12-04): 3/3 jobs passed; the run for this update is recorded in the pass report |
| IPFS / ENS / Safe | Not started in this branch. Wait for team sign-off. | - |

## Security notes

* **Rotate secrets.** Earlier commits on `master` contain hardcoded relay-secret values in
  `wrangler.toml`, the relay Dockerfile, `docker-compose.yml`, `.env.example` and the relay source. They are
  in published git history, so treat them as compromised. Generate a new value
  (`openssl rand -hex 32`) and set it only via `wrangler secret put` / a git-ignored `.env`.
* **Old verifier was forgeable.** Its verifying key used α=2·G1, β=γ=G2, δ=−G2. With δ=−γ, the proof
  (A=α, B=β, C=vk_x) verifies for **any** public inputs. `test/VerifierForgery.t.sol` demonstrates it.
* **Anonymous ballots were linkable to their seat** (fixed on `dev` 2026-12-04, SV-20). Paths:
  - the public-data nullifier, which could be enumerated;
  - the public DKIM key hash, which reveals the institution;
  - an unblinded Subject commitment, which links the claim email to the ballot;
  - a seat id and institution domain in client and app payloads (and, in the app, the stakeholder
    disclosure, device details and exact sealing time);
  - one voter key reused across elections, or across the two lanes of one election.

  The fix needs an **enrolment phase** before deployment, in which each panellist registers
  `Poseidon(1, voterSecret)` by DKIM-signed email. Residual risks (timing, network metadata, small
  anonymity sets) are listed in `zk-email/docs/10_ANONYMITY_AND_ENROLLMENT.md`.

## Dev deployment on Hetzner (2026-12-09)

This is a **dev / showcase** deployment on the Hetzner host that already serves rationalprocess.soonami.io. It is not a production election, and it does not include a merge to master, a non-demo Sepolia broadcast, or mainnet.

| Step | State on 2026-12-09 |
|---|---|
| relay.soonami.io DNS | Dedicated A 5.222.21.159 and AAAA 2a01:4f9:c012:8bd::1, so the name no longer falls through the wildcard to 217.160.5.215. |
| TLS for relay.soonami.io | Let's Encrypt certificate issued (expires 2027-03-09). nginx proxies HTTPS to 127.0.0.1:8088. Until the relay container is up, HTTPS returns 502. |
| MongoDB account store | Running as zk-mongo (mongo:6.0), loopback 127.0.0.1:27017 only, WiredTiger cache 0.25 GB, memory limit 384 MB. IPFS is not started on this 1 GB host. |
| Relay and auth container | Not running yet. Image build failed on rust:1.85-bookworm because mongodb 3.10 needs rustc 1.88 or newer. Rebuilding with rust:1.93-bookworm. |
| App wiring | Live panel manifest config.relay_url is still null, so the app still offers the labelled local preview. Point it at https://relay.soonami.io only after the relay answers /health. Keep status demo. |
| Cloudflare Email Worker | Script zk-email-verifier-worker is uploaded. Vars: BACKEND_API_URL=https://relay.soonami.io, MAIL_DOMAIN=soonami4good.org. Email Routing is enabled on soonami4good.org with a catch-all to the worker. Apex MX for soonami.io stays Google (smtp.google.com). WORKER_SECRET is not set on the worker yet, so it fails closed. |
| Google OAuth client | Still missing. Redirect URI to register: https://rationalprocess.soonami.io/app/. GOOGLE_SUBJECT_KEY is generated on the server and held aside until the client exists. Passkeys can run without Google. |
## Path to production (each step needs owner sign-off where marked)

1. Merge `dev` after review.
2. **[owner]** Choose the relay hostname (e.g. `relay.soonami.io`) and deploy the relay behind TLS.
2a. **[owner]** Google sign-in: Google Cloud consent screen (External, In production, scope `openid` only), an
   OAuth client of type "Web application" whose authorized redirect URI is the app's exact address, then
   `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URIS` and `GOOGLE_SUBJECT_KEY` on the relay
   (doc 13, section 4). Back up `GOOGLE_SUBJECT_KEY` with the account database.
2b. **[owner]** Cast queue: a host, ideally operated apart from the account relay (doc 14, section 6), with
   `CAST_QUEUE_DB_PATH`, `CAST_PANEL_MANIFESTS` and `VAULT_SUBMITTER_SECRET`; then the manifest's
   `policies.submission.mode: "relayer"` and `relayer_url`.
3. **[owner]** Choose a dedicated verification mail domain, set up Email Routing to the worker,
   `wrangler secret put WORKER_SECRET`, then `wrangler deploy`.
4. Measure real institutional DKIM header sizes and adjust `maxHeadersLength` (currently 1024 B);
   test with real mail from target institutions (Gmail/Exchange/Postfix signers).
5. **[owner + contributors]** Run the phase-2 trusted setup with at least 2 independent contributors
   and a public beacon (runbook: `zk-email/docs/12_TRUSTED_SETUP_RUNBOOK.md`; run it on E: or another machine). Export `contracts/Groth16Verifier.sol`. Run it on the circuit as of this page.
   Any later circuit change invalidates the setup.
5a. **[owner]** Enrolment phase (`zk-email/docs/10_ANONYMITY_AND_ENROLLMENT.md`):
   - set the enrolment window and the channel for enrolment evidence;
   - make the voter-secret backup mandatory in the app;
   - verify enrolments with `circuits/scripts/panel.js`;
   - publish the panel audit list and root, and let voters check their commitment;
   - publish the DKIM key-hash list and its root (`DKIM_KEY_HASHES`, `DKIM_KEY_ROOTS`) for the Safe to
     approve together, with a snapshot of the listed keys' DNS records (`config.dkim_key_snapshot`), so the
     browser reads the signing key without asking a server for it (`client/src/prover-input.js`);
   - pass the enrolment window to `verifyEnrollment()` (signed DKIM `t=`).
6. Add a Foundry test with a real proof. Then `forge script` against a Sepolia **fork** (no broadcast).
7. **[owner]** Sepolia broadcast (Safe as treasury), end-to-end staging with real institutional mail.
7a. **[owner]** Create and fund the DAO vault (a Safe), set `gas_policy.vault.address` and `chain_id`, and run
   `zk-email/vault/vault-batch.mjs` on the batch cadence: export, simulate each call, execute from the Safe,
   report the outcome. Only then list the deployed addresses on the website: `rational-process-web/deployments.json`,
   then `npm run web:sync` (both pages carry the same JSON block and table; see `rational-process-web/README.md`).
8. **[owner + team]** Decide on IPFS pinning and the ENS contenthash, and on submitting anonymous ballots through a relayer or fresh accounts (on-chain sender metadata).
