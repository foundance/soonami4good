# Panel manifests (v1)

One versioned manifest per panel and election round: `panels/<panel_id>/manifest.json`. The app loads it
with `Scientific_Vote_App.html?panel=<panel_id>` (default `ai-2026-q4`) and renders the statements, the
lanes and both lanes' seat lists from it; nothing panel-specific is hard-coded in the app. A manifest that
fails validation is refused and nothing is shown.

| File | Purpose |
|---|---|
| `panel-manifest.v1.schema.json` | JSON Schema (structure, for editors). |
| `panel-manifest.mjs` | The enforcing validator, also used by the app; it checks rules a schema cannot express. |
| `validate-manifests.mjs` | Validates every `panels/*/manifest.json` (CI). |
| `make-invites.mjs` | Coordinator helper: invitation codes and the relay's hash file (doc 11). |
| `ai-2026-q4/manifest.json` | Example. **Demo data**: fictional people, `example.org` domains, no deployment. |

Run the checks from the repository root: `npm run test:panels`.

## Status

| `status` | Meaning |
|---|---|
| `demo` | Design review only. Seat lists and config are placeholders. The app shows a demo label. |
| `draft` | Real panel in preparation; config may still be incomplete. |
| `frozen` | Ready for voting. Needs every `config` value (chain id, registry and verifier addresses, panel and DKIM key-set roots, relay URL, mail domain), non-demo seat lists with a pinned `audit_list`, and the enrolment window. |

A proof can only be accepted against a panel whose config defines the registry, chain, roots and the DKIM
key ids (`zk-email/client/src/proof-gate.js REQUIRED_EXPECTATIONS`), so a demo or draft manifest can never
seal a ballot, even with a real proof.

## Fields

| Field | Notes |
|---|---|
| `manifest_version`, `revision` | `1`; bump `revision` for every change of a published manifest. The app records the manifest's SHA-256 and revision in each ballot. |
| `panel_id`, `title`, `topic`, `description`, `intro` | `panel_id` matches the directory name and `^[a-z0-9][a-z0-9-]{0,63}$`. |
| `election_epoch` | Part of every nullifier and claim. |
| `protocol` | v1 protocol constants, the same for every panel: `claim_subject_prefix: "SV-AI-2026-CLAIM:"`, `enroll_subject_prefix: "SV-AI-2026-ENROLL:"`. See "Subject prefix" below. |
| `config` | Deployment values, `null` until known: `chain_id`, `registry_address`, `verifier_address`, `panel_merkle_root`, `dkim_key_set_root`, `dkim_key_hashes` (`{href, sha256}`: a JSON array of the allow-listed DKIM key hashes as strings), `dkim_key_snapshot` (`{href, sha256}`: a JSON array `[{domain, selector, record}]` with the DNS TXT record of every listed key, so the browser reads the signing key itself instead of asking a server for one institution's key; every key in it must be on the hash list), `voting_closes_at`, `relay_url` (https; http only for localhost), `mail_domain` (the verification mail domain; never an ENS name), `artifacts` (`wasm_url`, `zkey_url`, `vkey_url`, `snarkjs_url`, each pinned by SHA-256; all or none). While no artifacts are set the app runs the labelled demo prover, which can never seal. |
| `answer_format` | v1: positions 1 to 10, weights `none sl mod con str`. |
| `questions` | 1 to 50 statements `{id, text}`; ids are unique. Questions live here, so a new topic or new wording needs no circuit change. |
| `lanes` | `sci` (coi_flag 0) and `stk` (coi_flag 1) are in the circuit and each names a seat list; `gen` (general public) is outside the circuit and must be marked `demo` until personhood is designed. |
| `seat_lists` | Per lane: `status` (`demo`, `provisional`, `frozen`), `source`, `audit_list` (`{href, sha256}`, required when frozen) and public `entries`. |
| `invited_roles` | `academic`, `think_tank`, `public`, each with `permitted_weight` (vote units per panel; default 1) and `default_lane`. Enforced by the relay pledge counter (`ROLE_WEIGHTS` must match). |
| `selection` | Slot for Simon's selection result (below). |
| `enrolment` | `window.opens_at`, `window.closes_at` (ISO 8601 with a time zone, both or neither) and `evidence_channel`. |
| `policies` | `stakeholder_disclosure` and `submission` (below). |
| `kyc_policy` | Placement only: `{ "required": false, "provider": null }` in v1 (doc 11, section 6). |
| `results` | `reveal_at` (calendar entry in the app; `null` until set) and `sample_data` (the results tab shows sample data until the reveal). |

### Seat lists and seat numbers

Seats are numbered **per lane, from 1** (`seat_id`); the app uses `seat_id` everywhere (`?seat=<seat_id>`),
never a list index. Entries are public: `seat_id`, `display_name`, optional `institution`, `mail_domain`,
`orcid`. The validator refuses mail addresses, commitments, secrets and nullifiers in entries. The audit list
(lane, seat, address hash, identity commitment, leaf; `inputs.js buildPanelTree().publicList`) is a separate,
pinned file produced after enrolment: a JSON array of `{seatId, coiFlag, addrHash, idCommitment, enrolled, leaf}` with the numbers as decimal strings (`inputs.js toJsonInput()`), one file per lane. The app rebuilds the panel tree from the lists of every lane and the key set from `dkim_key_hashes` and `dkim_key_snapshot`, and builds a ballot's circuit input only when both roots equal `config.panel_merkle_root` and `config.dkim_key_set_root` (`zk-email/client/src/prover-input.js`).

**No 300 cap.** A lane holds up to **511 seats**. The panel tree has depth 10 and puts a seat at leaf index
`coi_flag * 512 + seat_id`, and the circuit constrains `1 <= seat_id < 512`, so 511 is the lane capacity
without any circuit change. In this slice the off-chain caps were raised to 511 (`inputs.js
PARAMS.maxSeatId`, this validator and schema, the app) and so was the contract constant
`PanelRegistry.MAX_PANEL_SEATS` (300 to 511; it bounds named seat ids and the scientific ballot count). That is
a contract change, not a circuit change, so it needs no new trusted setup. **More than 511 seats in one lane
needs a deeper tree: a circuit change and a new trusted setup.**

## Simon's selection result (placeholder)

"Simon's algorithm" is the **selection of the invited academics**. Simon provides the code and its output;
the OpenAlex description in older documents may differ from his final version and must not be treated as
final. Until his result arrives, the manifest carries a placeholder:

```json
"selection": {
  "status": "placeholder",
  "algorithm": "simon-selection",
  "source": null,
  "version": null,
  "produced_at": null,
  "entries": [],
  "list_ref": null,
  "notes": "..."
}
```

When the result is provided:

| Field | Rule |
|---|---|
| `status` | `"provided"` |
| `source` | Repository or archive the result came from (required). |
| `version` | Tag or commit of the selection code (required). |
| `produced_at` | ISO 8601 time of the run (required). |
| `entries` | Inline list, or `[]` when `list_ref` is used. Each entry: `rank` (unique integer from 1), `display_name`, optional `institution`, `mail_domain`, `orcid`, `openalex_id`, `lane_hint` (`sci`, `stk` or `null`), `score`. No mail addresses, commitments or secrets: the manifest is public. |
| `list_ref` | `{href, sha256}` of a JSON file holding the same entry objects, for long lists. |

Import steps: run Simon's code; export the ranked list without mail addresses; record it in `selection`
(provenance plus `entries` or a pinned `list_ref`); have the coordinator derive the per-lane seat lists from it
(public entries in `seat_lists`, mail addresses only in the coordinator's private list); bump `revision`; run
`npm run test:panels`. The root is built later from the private list and the enrolments with `buildPanelTree()`.
The list length is not capped at 300.

## Enrolment window

The dates are an **owner decision** and come only from `enrolment.window`; they are not hard-coded. The app
shows the window on the enrolment screen (not set, opens at, open until, closed) and blocks new secrets after
it closes. The coordinator passes the same window to `verifyEnrollment()` with
`enrolmentWindowFromManifest(manifest)` (`zk-email/circuits/scripts/panel.js`), so an enrolment email whose
signed DKIM `t=` is outside it is refused. `evidence_channel` (how signed enrolment headers reach the
coordinator) is still an owner decision.

## Policies

**Stakeholder disclosure** (`policies.stakeholder_disclosure.mode`, owner decision):

* `named_ballots_only` (default): a named stakeholder ballot publishes the organisation, role and financial
  interest; an anonymous one does not, because those details identify the person.
* `every_ballot`: every stakeholder ballot publishes its disclosure, so **stakeholder ballots cannot be
  anonymous**. The app then disables the anonymity switch in the stakeholder lane.

**Submission** (`policies.submission`): `mode` is `download_bundle` (the sealed bundle is only downloaded;
the demo manifest), `relayer` (sponsored ballots go to the cast queue at `relayer_url`, self-paid ones are sent
from the voter's wallet; doc 14) or `direct` (every ballot self-paid; refused while a role is sponsored);
`relayer_url`, which may be a separately operated host from `config.relay_url` (doc 14, section 6); `delay`
(`min_hours`, `max_hours`, `batch`). The point is to submit ballots without leaking who sent them and when, so
the on-chain sender and time do not point to the voter or to the moment of sealing (doc 11, section 3, limit 2).
No relayer is deployed and nothing is broadcast.

## Gas policy

`gas_policy` says who pays a ballot's gas (doc 14, `zk-email/docs/14_GAS_POLICY_VAULT_AND_RESULTS.md`):

```jsonc
"gas_policy": {
  "roles": {
    "academic":   { "mode": "sponsored" },   // v1: always sponsored (no pay-yourself option)
    "think_tank": { "mode": "sponsored" },   // default; "self_paid" switches every think tank of the panel
    "public":     { "mode": "self_paid" }    // v1: the public always pays its own gas
  },
  "vault": { "kind": "safe", "address": null, "chain_id": null, "batch_cadence": "daily" }
}
```

* **Sponsored**: the voter signs, the sealed ballot goes to the cast queue (`policies.submission.relayer_url`,
  mode `relayer`), and the DAO vault (a Safe) submits queued ballots on its `batch_cadence` (`hourly`, `daily`,
  `weekly` or `manual`) and pays the gas. Results for those ballots lag until the batch runs.
* **Self-paid**: the voter's own wallet sends the ballot on-chain at once.
* **The team's switch for one think tank**: `node panels/make-invites.mjs --panel <id> --role think_tank --gas
  self_paid --count <n> --out-dir <private dir>` marks those invitations self-paid; the relay keeps the switch
  with the invitation and the membership. Only think-tank invitations can be switched in v1.
* The vault is a placeholder (`address` and `chain_id` null) until the owner creates and funds the Safe; its
  `chain_id` must equal `config.chain_id`. A frozen panel with sponsored roles needs the vault address and chain
  id, and `policies.submission.mode: "relayer"`; `"direct"` is refused while any role is sponsored.

## Subject prefix and reuse across panels

Keep `SV-AI-2026-CLAIM:` (and `SV-AI-2026-ENROLL:`) as **v1 protocol constants for every panel**, whatever
the topic. The claim prefix is compiled into the circuit: changing it needs a circuit change and a new trusted
setup. Panels are told apart by their `PanelRegistry` address, which is part of every nullifier and claim:
deploy **one `PanelRegistry` per panel and election round**, with its own root and lists, and keep the
questions in the versioned manifest. A new topic then needs a new manifest and a new registry, not a new
circuit.
