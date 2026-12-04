# 10. Anonymity and Enrolment

**Status (2026-12-04, branch `dev`).** Implemented in the circuit, `PanelRegistry`, the client library, the
demo app and the tests. The circuit compiles and passes its witness tests. There is still no trusted setup
and no real Groth16 verifier (see `documentation/05_PRODUCTION_READINESS_STATUS.md`). Enrolment is a new
step before deployment. Its dates and the channel for collecting enrolment evidence need an owner decision.

## 1. Goal

1. **Unlinkability.** An observer sees a published ballot, its 12 public signals and the public panel list.
   For an anonymous ballot (`publicSeatId = 0`), they must not be able to tell which seat cast it.
2. **One ballot per voter.** An eligible voter can still have at most one counted ballot per lane
   (`coiFlag`) and election.
3. **No weaker checks.** DKIM, sender eligibility, and the binding of a ballot to chain, contract, lane
   and voter key stay at least as strong as before.

## 2. How the previous design linked ballots to seats

These findings apply to the circuit at commit `73b9251`, plus the client and app code at `e154ea0`.

| Path | What leaked | Who could link |
|---|---|---|
| Nullifier `Poseidon(seatId, coiFlag, epoch, chainId, contract)` | Every input except `seatId` is a public signal, and `seatId < 1024`. Hashing every seat and comparing finds the seat. | Anyone |
| Public signal `dkimPubkeyHash` | The DKIM key identifies the institution or its mail provider. The panel list gives each seat's institution. | Anyone. This fully identifies a voter who is the only panellist at their institution, and narrows everyone else to their colleagues. |
| Subject `Poseidon(voterPk, publicSeatId, coiFlag, epoch, chainId, contract)`, no randomness | Recomputable from a published ballot's public signals, then matched to the claim email's `From:` | Anyone who saw the email: both mail systems, Cloudflare, the relay operator |
| `client/src/ballot-box.js` | Signed the real `seat_id` into the ballot payload, and attached whatever the prover pipeline returned as `zk_proof` (the circuit input holds the seat, the email and, now, the voter secret) | Anyone who sees the payload |
| `client/src/webcrypto-key-manager.js` | Reused one stored voter key for every election. The voter key is a public signal, so a named ballot in one election identifies an anonymous ballot cast with the same key in another. The same holds within one election for a voter with a seat in each lane. | Anyone |
| `Scientific_Vote_App.html` bundle | Wrote the seat's institution domain (`dnssec_snapshot.domain`) into anonymous ballots. Also signed into them: the stakeholder disclosure (organisation and role), passkey/device details and the exact sealing time. The DEMO subject carried the seat number. | Anyone who sees the bundle (the subject: the mail path) |

The prior report named only the first path. `circuits/test/panel.test.js` reproduces the enumeration
attack on the old nullifier formula.

## 3. Design

### 3.1 Enrolment (before the panel root is frozen)

1. The coordinator publishes the provisional panel list. Each seat has a lane, a seat number within that
   lane (1..300, as `PanelRegistry.isCohortSeatClaimed` and `MAX_PANEL_SEATS`), and the address as the
   mail server emits it.
2. The panellist opens the app. The browser generates a voter secret `s` (248 random bits; see
   `client/src/voter-identity.js`), keeps it in local storage only, and shows a backup code
   (`svs1:<62 hex>:<checksum>`).
3. From the panel address, the voter emails `verify-<challenge>@<mail domain>` with
   `Subject: SV-AI-2026-ENROLL:<64 hex of Poseidon(1, s)>`. The existing Cloudflare worker and relay
   deliver the DKIM-signed headers back to the browser. They need no change, because neither looks at
   the Subject.
4. The browser hands the signed header block to the coordinator. The coordinator runs
   `circuits/scripts/panel.js`. `verifyEnrollment()` checks:
   - the RSA-SHA256 signature, using the same check the circuit applies to a claim;
   - that the key matches the DNS-snapshot key for the signature's `d=` and `s=`;
   - that `d=` is the From domain or a parent of it (alignment, which the circuit cannot check);
   - exactly one From, one Subject, and one DKIM-Signature (the last header);
   - the exact ENROLL subject;
   - that the address holds a seat, and at most one per lane. One enrolment covers the address's seat
     in each lane: the nullifier includes the lane, so one secret still gives one ballot per lane.

   `applyEnrollments()` refuses two different commitments for one (lane, seat). That conflict needs a
   human decision, because one of the two may come from someone who briefly controlled the mailbox.
5. `circuits/scripts/inputs.js buildPanelTree()` builds the final tree:
   - leaf at index `coiFlag * 512 + seatId` = `Poseidon(seatId, coiFlag, Poseidon(packed address), idCommitment)`;
   - `idCommitment = Poseidon(1, s)` for an enrolled seat and `0` for a seat that did not enrol.

   It refuses a seat number outside 1..300 (a named ballot for a higher seat would revert on-chain), the
   same (lane, seat) twice, an address holding two seats in one lane, and a commitment shared by two
   different addresses (for example, someone who copied another panellist's published commitment).
6. Publish the root together with the audit list (`publicList`: lane, seat, address hash, commitment,
   leaf) and the enrolment evidence. Each voter checks that their commitment is in the list. Then deploy
   `PanelRegistry` with that root. The root is immutable.

### 3.2 Voting

The voter emails `Subject: SV-AI-2026-CLAIM:<64 hex>`. The hex is the commitment
`Poseidon(voterPk[0..3], publicSeatId, coiFlag, epoch, chainId, contract, blinding)`, where `blinding`
is fresh, random and private. The browser proves, without revealing the email, the address, the seat,
the DKIM key, `s` or `blinding`:

1. **DKIM.** RSA-2048/SHA-256 verifies over the signed headers, under a key whose hash is a leaf of the
   DKIM key-set tree with public root `dkimKeyRoot`.
2. **Membership.** The leaf at index `coiFlag * 512 + seatId` contains the From address and the
   `idCommitment`. The Merkle path directions are the 9 bits of `seatId` followed by the lane bit, and
   `seatId < 512` is enforced, so a seat number cannot reach into the other lane's subtree.
3. **Authorisation.** The Subject is exactly the claim commitment above.
4. **Seat disclosure.** `publicSeatId` is either `0` or `seatId`.
5. **Voter secret.** If the seat enrolled, `idCommitment = Poseidon(1, s)`. If it did not, the ballot
   must be named (`publicSeatId = seatId`).
6. **Nullifier.**
   - Enrolled seat: `Poseidon(2, s, coiFlag, epoch, chainId, contract)`.
   - Seat that did not enrol: `Poseidon(3, seatId, coiFlag, epoch, chainId, contract)`. This value is
     public by construction, which is why such seats may only vote named.

`PanelRegistry` checks that the root, epoch, chain and contract are its own and that `dkimKeyRoot` is a
Safe-approved key-set root. It then checks the P-256 ballot signature and the Groth16 proof, and rejects
spent nullifiers.

### 3.3 Public signals (same count and order as before)

| idx | signal | change |
|---|---|---|
| 0 | `nullifier` (output) | Derived from the voter secret (or from the seat, for seats that did not enrol) |
| 1 | `panelMerkleRoot` | The tree now commits to identity commitments; leaves sit at `coiFlag * 512 + seatId` |
| 2 | `dkimKeyRoot` | Was `dkimPubkeyHash`. Now the root of the allow-listed key set, not the key |
| 3-6 | voter P-256 key (4 x 128-bit limbs) | unchanged (the client now uses one key per election and lane) |
| 7 | `publicSeatId` | unchanged (`0` = anonymous; otherwise the seat number within its lane) |
| 8 | `coiFlag` (lane) | unchanged |
| 9-11 | `electionEpoch`, `chainId`, `verifyingContract` | unchanged |

The 12-signal verifier ABI is unchanged (`contracts/IGroth16Verifier.sol`). `PublicSignals.SEAT_NULLIFIER`
became `NULLIFIER`, and `DKIM_PUBKEY_HASH` became `DKIM_KEY_ROOT`. In `PanelRegistry`:
- `isValidDkimKeyHash` became `isValidDkimKeyRoot`;
- `setDkimKeyHashes` became `setDkimKeyRoots`;
- the constructor and `script/DeployPanelRegistry.s.sol` (`DKIM_KEY_ROOTS`) now take key-set roots.

The per-lane leaf position needs no contract change: `isCohortSeatClaimed[coiFlag][publicSeatId]` and
`MAX_PANEL_SEATS = 300` already treat seat numbers as per lane. (The first draft of this fix bound the leaf
to a global `seatId`, which would have left lane-1 seats unable to cast a named ballot.)

### 3.4 What the published ballot bundle may contain

The circuit keeps the seat out of the public signals. The bundle must not put it back:

- `client/src/ballot-box.js` keeps only `{ proof, publicSignals }` of the prover output. It refuses to
  finalise if the proof's `publicSeatId`, lane or voter key differs from what the ballot declares (for
  example, the voter switched to anonymous after proving a named claim). An anonymous payload carries
  no timestamp, and the bundle no `created_at`.
- The voter key is stored per election and lane (`voterKeyScope()`).
- `Scientific_Vote_App.html`: an anonymous ballot carries no institution domain, no stakeholder
  disclosure, no passkey/device details and no sealing time.

## 4. Why the fix is sound

### 4.1 Unlinkability

Take an anonymous ballot from an enrolled seat and walk through its public signals:

- **The same for every voter:** `panelMerkleRoot` and `dkimKeyRoot` (the same tree for every voter and
  institution), `publicSeatId = 0`, and the lane (public by design).
- **Fresh per election and lane:** the voter key, generated by the browser.
- **Constants:** epoch, chain and contract.
- **Voter-specific:** only the nullifier.

The nullifier is `Poseidon(2, s, ...)` of a 248-bit secret that appears in no public data. The panel list
publishes `Poseidon(1, s)`. Linking the two needs `s`. That would mean inverting Poseidon or telling its
output apart from random, which is the same assumption Semaphore relies on. The tags, and the different
input counts (Poseidon with 2, 4 and 6 inputs uses different permutation widths), keep the identity
commitment, the panel leaf, the two nullifier forms and the Merkle nodes apart.

The proof itself is zero-knowledge, and the claim Subject is a commitment with fresh blinding. So the
email, the relay and the chain see nothing that ties the ballot to an address.

A voter with a seat in each lane gets two nullifiers, `Poseidon(2, s, 0, ...)` and `Poseidon(2, s, 1, ...)`.
Without `s` they are unrelated values. With one voter key per lane, a named ballot in one lane gives no
handle on an anonymous ballot in the other.

**Anonymity set:** the enrolled seats of that lane that have not cast a named ballot.

**Evidence** (`circuits/test/circuit.test.js`):
- "(a)": two anonymous ballots from different seats, institutions and DKIM keys publish identical signals
  except the nullifier; no public panel value (seat, leaf position, address hash, leaf, commitment) or
  DKIM key hash appears among the signals; every seat-by-seat derivation from public data misses the
  nullifier, including the old formula; only `s` reproduces it; the Subject cannot be recomputed without
  the blinding;
- "(a)+(b)": a voter's named ballot in lane 1 and anonymous ballot in lane 0 share only the
  election-wide signals;
- `tests/ballot_box_anonymity_test.js`: the anonymous bundle contains no seat, no prover input (secret,
  blinding, headers, address) and no creation time; per-lane voter keys.

### 4.2 Double voting

1. **One leaf per (lane, seat).** The Merkle path directions are the bits of `seatId` and the lane, and
   `seatId < 512`. A second leaf for the same (lane, seat) anywhere else in the tree, including the
   other lane's subtree, cannot be used, even if someone manages to insert one. This matters because an
   enrolled nullifier depends on the secret, not the seat: a second leaf with another commitment would
   otherwise give a second nullifier.
2. **One secret per enrolled leaf.** Another `s'` with `Poseidon(1, s') = idCommitment` would be a
   Poseidon collision.
3. **One nullifier per voter, lane and election.** The enrolled nullifier depends only on `s` and the
   scope. It does not change with the voter key, the blinding, the email, or a named versus anonymous
   ballot.
4. **No switching forms.**
   - An enrolled seat cannot pose as not enrolled: with `enrolled = 0` the leaf would contain `0` and
     not match the tree.
   - A seat that did not enrol cannot claim a secret: `Poseidon(1, s) = 0` is infeasible.
   - Tags 2 and 3 keep the two nullifier forms from colliding, even if a voter picks `s = seatId`.
5. **On-chain checks.** `isNullifierSpent` rejects the second ballot. `isCohortSeatClaimed` still blocks a
   second named claim.
6. **Remaining assumption (same as before).** The panel list gives a person at most one seat per lane.
   `buildPanelTree` refuses one address holding two seats in a lane, and the published list can be
   audited. A person with two addresses on the list is an eligibility error the circuit cannot see.

**Evidence:**
- `circuit.test.js` "(b)" tests: the same nullifier for a named and an anonymous claim with different
  voter keys; one nullifier per lane for a two-lane voter; rejection of posing as not enrolled, a wrong
  secret, a duplicate leaf (same lane or the other lane's subtree), a lane switch onto the other lane's
  seat with the same number, and a seat number that overflows into the lane bit. Each rejection is pinned
  to the circuit constraint that must fail;
- `test/PanelRegistryTest.t.sol` `test_SameVoterCannotVoteTwiceAcrossNamedAndAnonymous`;
- `test/fixtures/EndToEndProof.t.sol.template` `test_SameVoterAnonymousThenNamedIsRejected`, which uses
  real proofs once the dev pipeline is run.

### 4.3 DKIM, eligibility and binding

- **DKIM.** In-circuit verification is unchanged (RSA-2048/SHA-256 over the signed headers). The
  allow-list moved from "the contract checks the key hash" to "the circuit proves the key hash is in a
  Safe-approved set". The set of acceptable keys is the same. The RSA verifier range-checks the modulus
  limbs (`@zk-email/circuits` `lib/rsa.circom`), so the PoseidonLarge key hash pins one modulus.
  - Trade-off: on-chain observers can no longer see which key a ballot used. That is required for
    anonymity.
  - If a key later turns out to be compromised, revoke every root that contains it
    (`setDkimKeyRoots(..., false)`). Ballots already cast under that root cannot be singled out.
- **Eligibility.** The From address must still be in the panel leaf. An enrolled seat also needs `s`.
  The circuit still does not bind the DKIM signing domain to the From domain (a known limitation). But a
  foreign allow-listed key can no longer vote for an enrolled seat, because it lacks the secret, and
  enrolment checks `d=` alignment.
- **Binding.** The claim commitment still binds voter key, `publicSeatId`, lane, epoch, chain and
  contract. Adding a blinding does not weaken binding (Poseidon collision resistance). The nullifier binds
  lane, epoch, chain and contract. The contract checks chain, contract, epoch and root as before. Tests:
  key substitution, chain or contract replay, and blinding mismatch are all rejected.

## 5. Operational requirements

- **Close enrolment before deployment.** `panelMerkleRoot` is immutable. Re-enrolment (for example after
  a lost secret) is only possible before the freeze.
- **Back up the voter secret.** An enrolled voter who loses `s` cannot vote at all, not even named. A
  secret-free named fallback for an enrolled seat would give that voter a second nullifier. Make the
  backup step mandatory in the UI.
- **Fresh per election.** Use a fresh voter secret per election, and a fresh voter key per election and
  lane (`BallotBox.voterKeyScope()`).
- **Prove in the browser.** The circuit input contains `s` and the blinding (`zk-prover.worker.js`). Never
  use a remote prover, and never publish the circuit input.
- **DKIM key-set roots.**
  - Publish the sorted key-hash list.
  - Safe signers recompute the root before approving it, and only approve a root of the full current
    set (a root of a subset identifies the institutions in it).
  - Clients always prove against the newest root.
  - Revoke superseded roots once clients have switched. Each extra valid root splits the anonymity set
    by which root a ballot used.
- **Show the anonymity set.** Before an anonymous ballot is cast, the app should show its size (enrolled
  seats in the lane that have not voted named).
- **Stakeholder disclosure (owner decision).** The app now withholds the stakeholder disclosure from
  anonymous ballots, because organisation and role identify people. If every stakeholder ballot must
  carry its disclosure, stakeholder ballots cannot be anonymous.

## 6. Residual risks (outside what the circuit can fix)

- **Network and timing metadata.** The mail path and relay see when a claim email was sent. The chain
  sees when a ballot was cast and from which account. Submit through a relayer or a fresh account, and
  delay or batch submissions.
- **Participation is visible on the mail path.** Mail systems learn that a panellist sent a claim email,
  but not the ballot. If only a few panellists send claims, that narrows the set.
- **Small anonymity sets.** These come from low enrolment or many named ballots in a lane.
- **Ballot content.** Free-text rationales can identify their author.
- **Device or XSS compromise.** This exposes `s`, so anonymity is lost. It does not allow voting without
  the mailbox.
- **Coordinator integrity.** The coordinator could omit or swap a commitment; voters detect this by
  checking the published list before the freeze. The coordinator could also add fake seats, as before.
- **Address hashes are unsalted.** The panel list (and every leaf) lets anyone confirm a guessed address.
  That concerns the panel list's privacy, not ballot linkage.
- **Trusted setup.** Soundness of the whole system still depends on an honest multi-party phase-2
  ceremony, which has not been run.

## 7. Tests

| Suite | Covers |
|---|---|
| `circuits/test/panel.test.js` (fast, no build) | Old enumeration attack vs new nullifier; domain separation; blinding; per-lane leaf positions and tree validation (seat range, duplicates, shared secrets); DKIM key-set tree; enrolment verification incl. misaligned `d=`, forged, ambiguous and copied enrolments, two-lane addresses; backup code |
| `circuits/test/circuit.test.js` (needs `npm run compile`) | Valid named, anonymous and not-enrolled claims, and per-lane seat numbers; (a) unlinkability; (a)+(b) two-lane voter; (b) double voting; DKIM key not in set; replay, key substitution, blinding mismatch, ENROLL email reused as a claim, tampering. Every rejection is pinned to its constraint |
| `tests/ballot_box_anonymity_test.js` | Client bundle: no seat, prover input or creation time in anonymous bundles; per-lane voter keys; refuses a proof that discloses another seat, lane or key |
| `test/PanelRegistryTest.t.sol` | Same nullifier rejected across named and anonymous ballots and voter keys; DKIM key-set root rotation and revocation by the Safe |
| `test/fixtures/EndToEndProof.t.sol.template` | Real-proof version (after `dev-setup.js` and `dev-e2e.js`): same voter's second ballot rejected; tampered signals fail the pairing |
