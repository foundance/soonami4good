# 05. Production Readiness Status

**As of 2026-12-03, branch `dev`.** This page reflects the code. Where documents 01-04 or
`zk-email/docs/*` describe deployed infrastructure, audits, ceremonies or passing end-to-end flows,
treat them as the *target design*, not the current state.

## Summary

| Component | State | Evidence |
|---|---|---|
| Relay (`zk-email/relayer`, Rust/Actix) | **Code-ready, not deployed.** Fails closed without `WORKER_SECRET`, constant-time auth, one-shot delivery, 128-bit challenges. | `cargo test`: 6/6 |
| Cloudflare Email Worker (`relayer/cloudflare`) | **Code-ready, not deployed.** No secrets in `wrangler.toml`; placeholder hostnames. | `npm test` (worker): 8/8 |
| Mail domain | **Missing.** `rationalprocess.eth` cannot receive mail. Needs a dedicated domain or subdomain. | - |
| Relay hostname | **Missing.** `*.eth.limo` cannot host a server. Placeholder `relay.soonami.io`. | - |
| Circuit (`zk-email/circuits`) | **Rewritten; compiles** (native circom 2.2.3: 2,116,666 non-linear + 1,005,919 linear constraints, 12 public signals). **No trusted setup** (needs 2^22 ptau). | `npm test` (circuits): 9/9 witness tests (1 valid named, 1 anonymous, 7 attack cases rejected) |
| Groth16 verifier | **None.** The old one was forgeable and was removed. `UnconfiguredGroth16Verifier` rejects everything. | `forge test`: `VerifierForgery.t.sol` |
| `PanelRegistry` | **Logic tested with mocks**, 12-signal layout, chain/contract binding. Not meaningful on any network until a real verifier exists. | `forge test`: 17/17 |
| Deploy script | `script/DeployPanelRegistry.s.sol`. It refuses to run without a snarkjs-exported verifier. | `forge script` (sim) fails closed |
| `deploy-all.js` | **Simulation only** (no network calls). It refuses non-dry-run mode. | - |
| Browser app | **Demo.** The prover is simulated and labelled as such; it never claims "verified". The real prover path needs circuit artifacts. | - |
| IPFS / ENS / Safe | Not started in this branch. Wait for team sign-off. | - |

## Security notes

* **Rotate secrets.** Earlier commits on `master` contain hardcoded relay-secret values in
  `wrangler.toml`, the relay Dockerfile, `docker-compose.yml`, `.env.example` and the relay source. They are
  in published git history, so treat them as compromised. Generate a new value
  (`openssl rand -hex 32`) and set it only via `wrangler secret put` / a git-ignored `.env`.
* **Old verifier was forgeable.** Its verifying key used α=2·G1, β=γ=G2, δ=−G2. With δ=−γ, the proof
  (A=α, B=β, C=vk_x) verifies for **any** public inputs. `test/VerifierForgery.t.sol` demonstrates it.
* **Anonymous ballots are linkable** with the current nullifier design (see `circuits/README.md`).

## Path to production (each step needs owner sign-off where marked)

1. Merge `dev` after review.
2. **[owner]** Choose the relay hostname (e.g. `relay.soonami.io`) and deploy the relay behind TLS.
3. **[owner]** Choose a dedicated verification mail domain, set up Email Routing to the worker,
   `wrangler secret put WORKER_SECRET`, then `wrangler deploy`.
4. Measure real institutional DKIM header sizes and adjust `maxHeadersLength` (currently 1024 B);
   test with real mail from target institutions (Gmail/Exchange/Postfix signers).
5. **[owner + contributors]** Run the phase-2 trusted setup with at least 2 independent contributors
   and a public beacon. Export `contracts/Groth16Verifier.sol`.
6. Add a Foundry test with a real proof. Then `forge script` against a Sepolia **fork** (no broadcast).
7. **[owner]** Sepolia broadcast (Safe as treasury), end-to-end staging with real institutional mail.
8. **[owner + team]** Decide on the anonymity design, IPFS pinning and the ENS contenthash.
