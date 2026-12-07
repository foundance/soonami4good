# 14. Gas policy, the DAO vault, receipts and live results

**Status: 2026-12-07, branch `dev`. Implemented and tested with placeholders. Nothing is deployed, no Safe
exists, nothing is funded and no transaction has been sent to Sepolia or mainnet.**

Code: manifest `gas_policy` (`panels/panel-manifest.mjs`, schema, `panels/ai-2026-q4/manifest.json`);
invitation switch (`panels/make-invites.mjs --gas self_paid`, relay `invitations.gas`); relay cast queue and
ballot board (`zk-email/relayer/src/casts/`); browser client (`zk-email/client/src/cast-submission.js`,
`results-tally.js`); vault submitter (`zk-email/vault/vault-batch.mjs`); app step 3, receipt and results tab.
Tests: `cargo test` (`casts::*`), `zk-email/tests/cast_submission_test.js`, `results_tally_test.js`,
`vault_batch_test.js`, `forge test` (`test_SelectorsAndCalldataUsedByTheAppAndTheVault` pins the selectors and
the exact calldata bytes the JavaScript encoder produces), `npm run test:panels`, and
`tests/app/app-google.browser.test.mjs` (a sponsored cast is pending until the vault submitter reports it, then
it is tallied in the live results).

## 1. Who pays the gas

| Tier | Invited | Default | Switch (team-controlled) |
|---|---|---|---|
| Academics | yes | **sponsored**: the DAO vault pays | none in v1 (no pay-yourself option for invited academics) |
| Think tanks | yes (some may request inclusion) | **sponsored** | per invitation: `panels/make-invites.mjs --role think_tank --gas self_paid`; or for every think tank of a panel: `gas_policy.roles.think_tank.mode = "self_paid"` |
| Public | no | **self-paid**, always in v1 | none |

The manifest (`gas_policy`) holds the role defaults and the vault:

```jsonc
"gas_policy": {
  "roles": { "academic": { "mode": "sponsored" }, "think_tank": { "mode": "sponsored" }, "public": { "mode": "self_paid" } },
  "vault": { "kind": "safe", "address": null, "chain_id": null, "batch_cadence": "daily" }   // placeholders
}
```

The validator refuses `public` other than `self_paid`, `academic` other than `sponsored`, a vault chain that
differs from `config.chain_id`, `policies.submission.mode: "direct"` while a role is sponsored, and a frozen panel
with sponsored roles but no vault address or no relayer. The relay stores the per-invitation switch with the
invitation and copies it to the membership (`memberships.gas`: `role_default` or `self_paid`); the app resolves a
member's mode with `gasModeFor(manifest, role, membership.gas)`.

## 2. Sponsored: signed payload in, vault submission later

1. The member seals (local P-256 signature, proof verified locally, doc 11) and one unit is pledged.
2. The app POSTs the sealed cast to the panel's cast queue, `policies.submission.relayer_url`
   (`POST /api/v1/casts/{panel_id}`), **without any account token**. The body is the calldata of
   `PanelRegistry.claimAndCastBallot` (proof, 12 public inputs, voter key, r, s), the ballot hash and the ballot
   payload. The receipt says "Queued for the DAO vault".
3. The relay checks everything the contract checks except the Groth16 proof (it holds no verification key):
   12 canonical decimal inputs below the BN254 field modulus; this panel's chain id, contract, epoch (and root,
   once set); lane flag 0 or 1; seat at most 511, and seat 0 exactly when the ballot is anonymous; the voter key
   is a P-256 point whose limbs are inputs 3 to 6; the ballot hash is SHA-256 of the payload's canonical JSON
   (byte-identical to the app's `canonicalJson`, pinned by a cross-language test vector); r and s in range with
   low s; the P-256 signature over the 213 domain-separated bytes; the lane is sponsored by the manifest. One
   cast per nullifier and panel; at most 4096 per panel.
4. On its batch cadence the **vault submitter** runs
   `VAULT_SUBMITTER_SECRET=... node zk-email/vault/vault-batch.mjs export --relay <url> --panel <id> --out <dir>`.
   It pulls the queue (`GET /api/v1/vault/{panel_id}/queue`, secret in `X-Vault-Secret`), ABI-encodes one
   `claimAndCastBallot` call per cast (selector `0xe8824778`) and writes a Safe Transaction Builder batch (to the
   registry, value 0) plus the nullifiers in batch order. It never signs, never broadcasts and needs no key. It
   refuses while the vault or the registry is a placeholder (`--allow-placeholder` writes a review-only file
   marked "PLACEHOLDER: do not execute").
5. The vault's owners simulate every call (one reverting call reverts a whole MultiSend batch, so a failing
   ballot is left out and reported as rejected) and execute the batch from the Safe: that is an owner go-step.
6. `vault-batch.mjs report --results <file>` posts the outcome (`submitted` with the transaction hash, or
   `rejected`) to `POST /api/v1/vault/{panel_id}/results`. The ballot then appears in the receipts list and in
   the live results.

The vault pays and cannot change a ballot: the proof binds the voter key and seat disclosure, and the voter's
signature binds the ballot hash, chain, contract, epoch, nullifier, seat and lane.

## 3. Self-paid: the voter's wallet, at once

The receipt offers "Pay the gas and submit from my wallet" (a click, so the wallet can ask). The app checks the
wallet is on the panel's chain, sends `claimAndCastBallot` from it (`eth_sendTransaction`), follows the
transaction (`eth_getTransactionReceipt`), and "Check the receipt" reads `nullifierToBallotHash(nullifier)` back
from the contract (`eth_call`, selector `0x77bb20b7`) and compares it with the ballot hash: "Confirmed on-chain".
The app then reports the cast to the board with its transaction hash (`gas: "self_paid"`, status `reported`);
the vault submitter's next run checks it on-chain and reports `confirmed`, and it counts in the board's results.

In this build the panel has no deployed `PanelRegistry` (`config.chain_id` and `registry_address` are null), so
the app says "chain not connected" and the sealed bundle is downloaded instead. Nothing invents chain data.

## 4. Receipts without revealing which ballot is yours

The receipt states are `not_submitted`, `queued`, `submitted` (vault), `tx_sent`, `on_chain`, `confirmed`
(self-paid) and `rejected`. A voter never asks the board about one nullifier: `GET /api/v1/casts/{panel_id}/receipts`
returns every decided outcome (submitted, confirmed, rejected), sorted by nullifier, and the app (or the bundle
inspector, for a dropped `.ebundle.json`) looks the nullifier up locally. Queued and reported casts are not listed
one by one: a list that grows as ballots arrive would time-stamp each anonymous ballot.

## 5. Live results by group

The results step is public (no sign-in needed; `?view=results` opens it) and shows three groups named from the
manifest: the lanes, labelled after the invited roles whose default lane they are (academics, think tanks, the
public). The source is always labelled:

| Source | When | What is shown |
|---|---|---|
| On-chain | a deployed registry and a chain connection | not available in this build (no RPC, nothing deployed) |
| Relay ballot board | the manifest has a cast queue (`policies.submission.mode: "relayer"`) | per group: recorded ballots (vault-submitted, or self-paid and checked) and pending ones (queued for the vault's batch, or reported and not yet checked); distributions, medians, weighted medians and abstentions from the published payloads; "No ballots are recorded yet" instead of sample data while none is recorded |
| Local only | no board and no chain | the labelled sample data of the design preview; the member's own sealed position is marked |

`GET /api/v1/casts/{panel_id}` gives the counts, `GET /api/v1/casts/{panel_id}/ballots` the on-chain ballots with
their payloads (calldata removed, sorted by nullifier). The official tally still verifies every ballot on-chain
(`nullifierToBallotHash`). Gasless results lag until the vault's batch, as agreed.

## 6. Privacy and integrity limits (read before going live)

1. **The cast queue sees where a ballot comes from.** A cast POST reveals its IP address and time to whoever runs
   the queue. If the same host also serves the account endpoints, the operator can match a pledge (account) with
   the cast that follows it seconds later, and so learn which account cast which ballot. The code joins nothing
   and stores no IP or time, but that is network metadata. Mitigations: run the cast queue on a separately
   operated host (`policies.submission.relayer_url` may differ from `config.relay_url`), keep no access logs,
   and members who need more can use Tor or a VPN for the cast. A client-side delay before the cast POST is not
   implemented.
2. **Self-paid ballots name a wallet.** The paying address is on-chain with the ballot. An anonymous ballot paid
   from a wallet known to belong to the member is linkable to them. Use a fresh wallet funded without a link, or
   accept the link. Mixing sponsored and self-paid ballots in one lane shrinks the anonymity set of each group.
3. **The per-invitation switch is applied by the app.** The queue enforces only the lane-level policy from the
   manifest (it never sees an account). A modified client of a self-paid think tank could still ask the vault to
   sponsor its single ballot (bounded by the nullifier: one ballot per voter and lane).
4. **No Groth16 check at the queue.** Junk casts with consistent but false proofs can be queued (up to 4096 per
   panel); the vault's simulation drops them before anything is paid. Flooding is a denial-of-service risk until
   the queue verifies proofs with the panel's verification key or a proxy rate-limits it.
5. **Pending counts are live.** The board publishes per-lane counts as casts arrive (when a ballot was queued, not
   which one). Payloads are published only after submission, sorted by nullifier, so the batch hides arrival order.
6. **Live results during the voting window** can influence later voters. The brief asks for them; the reveal date
   (`results.reveal_at`) is kept for the calendar entry only.

## 7. Placeholders and owner steps

* Vault: `gas_policy.vault.address` and `chain_id` are null. Owner: create the Safe (signers, threshold), fund it,
  set both in the manifest. Not done here: no Safe, no faucet, no funding.
* Registry and chain: `config.chain_id`, `registry_address` and the verifier are null until the trusted setup and
  a deployment (doc 12, documentation/05).
* Cast queue: `policies.submission.mode` is `download_bundle` and `relayer_url` null in the demo manifest. Owner:
  choose the host (ideally operated apart from the account relay), set `CAST_QUEUE_DB_PATH`,
  `CAST_PANEL_MANIFESTS` and `VAULT_SUBMITTER_SECRET` there, then set `mode: "relayer"` and `relayer_url`.
* Batch cadence: `daily` by default (`hourly`, `daily`, `weekly` or `manual`).
* Later options: Groth16 verification at the queue, a client-side random delay before the cast, ERC-4337
  paymaster instead of a Safe batch, blind pledge tokens (doc 11, section 3).
