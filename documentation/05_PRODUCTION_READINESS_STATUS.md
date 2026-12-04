# 05. Production Readiness Status

**As of 2026-12-04, branch `dev`.** This page reflects the code. Where documents 01-04 or
`zk-email/docs/*` describe deployed infrastructure, audits, ceremonies or passing end-to-end flows,
treat them as the *target design*, not the current state.

## Summary

| Component | State | Evidence |
|---|---|---|
| Relay (`zk-email/relayer`, Rust/Actix) | **Code-ready, not deployed.** Fails closed without `WORKER_SECRET`, constant-time auth, one-shot delivery, 128-bit challenges. | `cargo test`: 6/6 |
| Cloudflare Email Worker (`relayer/cloudflare`) | **Code-ready, not deployed.** No secrets in `wrangler.toml`; placeholder hostnames. Refuses automatic replies. | `npm test` (worker): 9/9 |
| Mail domain | **Missing.** `rationalprocess.eth` cannot receive mail. Needs a dedicated domain or subdomain. | - |
| Relay hostname | **Missing.** `*.eth.limo` cannot host a server. Placeholder `relay.soonami.io`. | - |
| Circuit (`zk-email/circuits`) | **Rewritten; compiles** (native circom 2.2.3: 2,120,335 non-linear + 1,010,432 linear constraints, 12 public signals). Anonymous ballots are unlinkable (voter-secret nullifier, private DKIM key, blinded claim; see `zk-email/docs/10_ANONYMITY_AND_ENROLLMENT.md`). Named ballots publish the DKIM key hash, as before. Panel leaves sit at `coiFlag * 512 + seatId` (seat numbers per lane, as in `PanelRegistry`). **No trusted setup** (needs 2^22 ptau). | `npm test` (circuits): 38/38 = 13 fast design tests + 25 circuit tests (24 witness-level + 1 source sanity check: valid named, anonymous, not-enrolled and per-lane claims; unlinkability; two-lane voter; double voting; DKIM signal per ballot type; 17 rejection tests, each pinned to the constraint that must fail); `SV_R1CS_CHECK=1` on the honest witness passes |
| Groth16 verifier | **None.** The old one was forgeable and was removed. `UnconfiguredGroth16Verifier` rejects everything. | `forge test`: `VerifierForgery.t.sol` |
| `PanelRegistry` | **Logic tested with mocks**, 12-signal layout, chain/contract binding, Safe-governed DKIM key hashes (named ballots) and key-set roots (anonymous ballots). Not meaningful on any network until a real verifier exists. | `forge test`: 21/21 (+2 forgery tests) |
| Deploy script | `script/DeployPanelRegistry.s.sol`. It refuses to run without a snarkjs-exported verifier. | `forge script` (sim) fails closed |
| `deploy-all.js` | **Simulation only** (no network calls). It refuses non-dry-run mode. | - |
| Client library (`zk-email/client/src`) | `BallotBox`: one voter key per election and lane; the bundle keeps only `{ proof, publicSignals }` and must match the declared seat disclosure, lane and key; anonymous bundles carry no creation time. Not used by the demo app yet. | `npm test`: `ballot_box_anonymity_test.js` 4/4 |
| Browser app | **Demo.** The prover is simulated and labelled as such; it never claims "verified". The real prover path needs circuit artifacts, an input builder and an enrolment screen (voter secret + backup). One voter key per lane. Anonymous bundles no longer carry the seat's institution, the stakeholder disclosure, device details, the sealing time or the verification method. The app has no stakeholder seat list yet (lane-1 ballots use `publicSeatId = 0`). | - |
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

## Path to production (each step needs owner sign-off where marked)

1. Merge `dev` after review.
2. **[owner]** Choose the relay hostname (e.g. `relay.soonami.io`) and deploy the relay behind TLS.
3. **[owner]** Choose a dedicated verification mail domain, set up Email Routing to the worker,
   `wrangler secret put WORKER_SECRET`, then `wrangler deploy`.
4. Measure real institutional DKIM header sizes and adjust `maxHeadersLength` (currently 1024 B);
   test with real mail from target institutions (Gmail/Exchange/Postfix signers).
5. **[owner + contributors]** Run the phase-2 trusted setup with at least 2 independent contributors
   and a public beacon. Export `contracts/Groth16Verifier.sol`. Run it on the circuit as of this page.
   Any later circuit change invalidates the setup.
5a. **[owner]** Enrolment phase (`zk-email/docs/10_ANONYMITY_AND_ENROLLMENT.md`):
   - set the enrolment window and the channel for enrolment evidence;
   - make the voter-secret backup mandatory in the app;
   - verify enrolments with `circuits/scripts/panel.js`;
   - publish the panel audit list and root, and let voters check their commitment;
   - publish the DKIM key-hash list and its root (`DKIM_KEY_HASHES`, `DKIM_KEY_ROOTS`) for the Safe to
     approve together;
   - pass the enrolment window to `verifyEnrollment()` (signed DKIM `t=`).
6. Add a Foundry test with a real proof. Then `forge script` against a Sepolia **fork** (no broadcast).
7. **[owner]** Sepolia broadcast (Safe as treasury), end-to-end staging with real institutional mail.
8. **[owner + team]** Decide on IPFS pinning and the ENS contenthash, and on submitting anonymous ballots through a relayer or fresh accounts (on-chain sender metadata).
