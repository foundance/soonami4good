# Scientific Vote ballot circuit

`circom/email_ballot_verifier.circom` is the zk-email circuit behind `PanelRegistry.claimAndCastBallot`.
It replaces an earlier draft that did not compile and was unsound (seat, cohort and voter key were
free witnesses not bound to the signed email; the regex helpers only checked that a prefix existed).
Since 2026-12-04 an anonymous ballot can no longer be linked to its seat. Design, threat model and
residual risks: [`docs/10_ANONYMITY_AND_ENROLLMENT.md`](../docs/10_ANONYMITY_AND_ENROLLMENT.md).

## What the circuit proves

Without revealing the email, the voter's address, the seat (for anonymous ballots), the institution's
DKIM key, the voter secret or the Subject blinding:

1. **DKIM.** An RSA-2048 / SHA-256 signature over the DKIM-canonicalised signed header block verifies
   under a key with `PoseidonLarge(121,17)` hash `keyHash`. The public signal `dkimKeyId` is, for an
   anonymous ballot, the root of a DKIM key-set tree (depth 12) that has `keyHash` as a leaf (the key
   stays private), and for a named ballot `keyHash` itself, as before. The contract checks it against
   its Safe-governed allow-list of key-set roots (anonymous) or key hashes (named). The body-hash check
   is disabled because the Cloudflare worker discards bodies.
2. **Membership.** The panel tree (depth 10) holds, at leaf index `coiFlag * 512 + seatId`, the leaf
   `Poseidon(seatId, coiFlag, Poseidon(packBytes(address)), idCommitment)` for the signed `From:`
   address. Seat numbers are per lane (1..511, the lane capacity, as `PanelRegistry.MAX_PANEL_SEATS`;
   300 until 2026-12-04). The Merkle
   path directions are the 9 bits of `seatId` followed by the lane bit, so each (lane, seat) has
   exactly one leaf.
3. **Authorisation.** The signed `Subject:` starts with `SV-AI-2026-CLAIM:` followed by the canonical
   64-hex encoding of
   `Poseidon(voterPk[0..3], publicSeatId, coiFlag, electionEpoch, chainId, verifyingContract, claimBlinding)`.
   The mailbox owner therefore authorised this voter key, lane, epoch, chain and contract. The private
   random `claimBlinding` means nobody who sees the email can recompute it from a published ballot.
4. **Seat disclosure.** `publicSeatId ∈ {0, seatId}`: either a named ballot or an anonymous one (seat 0).
5. **Voter secret.** For an enrolled seat, `idCommitment = Poseidon(1, voterSecret)` and the prover knows
   `voterSecret`. A seat that did not enrol has `idCommitment = 0` and may only cast a named ballot.
6. **Nullifier.**
   - Enrolled seat: `nullifier = Poseidon(2, voterSecret, coiFlag, electionEpoch, chainId, verifyingContract)`.
     It cannot be computed from public data, and it is the same for all of the voter's claims in a lane
     and election.
   - Seat that did not enrol: `nullifier = Poseidon(3, seatId, coiFlag, electionEpoch, chainId, verifyingContract)`.

Voters enrol before the panel root is frozen: they mail `SV-AI-2026-ENROLL:<hex of Poseidon(1, secret)>`
through the same worker and relay. The coordinator verifies enrolments with `scripts/panel.js` and
builds the tree with `scripts/inputs.js` `buildPanelTree()` (see the design doc). An address that
holds a seat in each lane enrols once; the commitment applies to both seats, and the nullifier
includes the lane.

### Public signals (snarkjs order)

The order must match `contracts/IGroth16Verifier.sol` → `PublicSignals`:

| idx | signal | idx | signal |
|---|---|---|---|
| 0 | nullifier (output) | 7 | publicSeatId |
| 1 | panelMerkleRoot | 8 | coiFlag |
| 2 | dkimKeyId (key-set root if anonymous, key hash if named) | 9 | electionEpoch |
| 3-6 | voterPubkey X hi, X lo, Y hi, Y lo (128-bit limbs) | 10 | chainId |
| | | 11 | verifyingContract |

`test/circuit.test.js` asserts this layout against the witness.

### Known limitations

- **Enrolment is a new operational phase.** It must close before deployment (the root is immutable). An
  enrolled voter who loses their secret cannot vote, not even named, so the app must enforce a backup.
- **Exact address match.** The From address is hashed exactly as signed and is case-sensitive.
  The tree builder must use the form the mail server emits.
- **No in-circuit domain binding.** The circuit does not bind the DKIM signing domain to the From
  domain beyond the allow-list. Enrolment checks `d=` alignment off-chain. An enrolled seat also needs
  the voter secret, so a foreign allow-listed key alone cannot vote for it. A seat that did not enrol
  votes named, and its ballot publishes the key hash, so a foreign key remains publicly visible there
  (as before the anonymity fix), but it is not prevented.
- **Header size.** Signed headers are capped at 1024 bytes after SHA padding. Exchange/Outlook
  signatures can exceed that; measure real institutional mail before fixing the parameter.
- **Metadata.** Timing, network and on-chain sender metadata are outside the circuit (see the design doc).
- `circuits/noir/` is an unmaintained experiment and is not wired to the contracts.

## Toolchain (project-local, nothing global)

```bash
cd zk-email/circuits
npm ci                 # snarkjs, circomlib, circomlibjs, @zk-email/* (and circom2, see note)
# Native circom, installed into ./.tools (git-ignored); ~2 min with a Rust toolchain:
cargo install --locked --git https://github.com/iden3/circom --tag v2.2.3 --root ./.tools circom
npm run compile        # -> build/email_ballot_verifier.{r1cs,sym} + build/email_ballot_verifier_js/*.wasm
npm test               # fast design tests + witness-level tests (valid claims, unlinkability,
                       # double voting, attack cases); npm run test:fast skips the circuit
SV_R1CS_CHECK=1 npm test   # additionally checks the valid witness against the r1cs (slow)
```

Note: the npm `circom2` (WASM) compiler runs out of memory on this circuit. wasm32 is capped at
4 GB (observed 2026-12-03 after ~20 min). Use the native binary.

## Trusted setup → real verifier (NOT done yet)

Groth16 needs a circuit-specific phase-2 ceremony. A single-party setup is only acceptable for
testnet rehearsals. Production needs at least two independent contributors and a public beacon,
and the transcript must be published.

```bash
cd zk-email/circuits/build
node --max-old-space-size=16000 ../node_modules/snarkjs/build/cli.cjs r1cs info email_ballot_verifier.r1cs
                                                          # 3,130,767 constraints (2026-12-08) -> needs 2^22
# Phase 1: reuse the public PSE Perpetual Powers of Tau. Verify its hash against PSE's published
# list before use. (The Hermez/zkevm Google bucket returned 403 on 2026-12-03.)
curl -LO https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_22.ptau   # ~4.8 GB
# Phase 2
npx snarkjs groth16 setup email_ballot_verifier.r1cs ppot_0080_22.ptau sv_0000.zkey
npx snarkjs zkey contribute sv_0000.zkey sv_0001.zkey --name="contributor 1" -e="$(openssl rand -hex 32)"
npx snarkjs zkey contribute sv_0001.zkey sv_0002.zkey --name="contributor 2" -e="<independent entropy>"
npx snarkjs zkey beacon sv_0002.zkey sv_final.zkey <public beacon hex, e.g. a future block hash> 10 -n="final beacon"
npx snarkjs zkey verify email_ballot_verifier.r1cs ppot_0080_22.ptau sv_final.zkey
npx snarkjs zkey export verificationkey sv_final.zkey verification_key.json
npx snarkjs zkey export solidityverifier sv_final.zkey ../../contracts/Groth16Verifier.sol
```

Then, from `zk-email/`:

```bash
forge test                                  # PanelRegistry constructor probes the new verifier's ABI
npm test                                    # integration test switches to checking the real verifier
```

A dev-only pipeline check exists: `node scripts/dev-setup.js <ptau> [--build <dir>]` (single contributor,
NOT a trusted setup; writes `test/fixtures/DevSetupGroth16Verifier.sol`) then
`node scripts/dev-e2e.js [--build <dir>]` (two real proofs by the same enrolled voter, anonymous then named
-> `test/fixtures/DevE2EFixture.sol`; the Foundry test expects the second to be rejected).
`node scripts/dev-e2e.js --witness-only` checks the inputs without a zkey. The generated fixtures are
git-ignored and must never be committed.

`--build` (or `SV_BUILD_DIR`) is a directory holding the compiled circuit (`email_ballot_verifier.r1cs` and
`email_ballot_verifier_js/`); the dev zkey (several GB) and its verification key are written there, so they
can stay off a full drive. The default is `build/`. The circuit is too large for Node's default heap, so run
every snarkjs step with a larger one, for example:

```bash
node --max-old-space-size=16000 scripts/dev-setup.js E:/zk-circuit-ceremony/ptau/ppot_0080_22.ptau --build E:/zk-circuit-ceremony/build
node --max-old-space-size=16000 scripts/dev-e2e.js --build E:/zk-circuit-ceremony/build --single-thread
```

On a machine with about 13 GB free, the default multi-thread prover ran out of memory
(`DataCloneError` while posting multiexp chunks to worker threads). `--single-thread` proves in the
main thread: slower, but it finished in about 10 minutes with a 5.3 GiB peak. Both scripts print the
zkey size, the time of each step and the peak memory. Measured results and the procedure used:
[`docs/12_TRUSTED_SETUP_RUNBOOK.md`](../docs/12_TRUSTED_SETUP_RUNBOOK.md).

Before any testnet deployment, add a Foundry test that verifies a proof generated with
`snarkjs groth16 fullprove` from `test/circuit.test.js`'s fixture (use `snarkjs zkey export soliditycalldata`).
Pass `chainId`/`verifyingContract` values that match the test deployment.
