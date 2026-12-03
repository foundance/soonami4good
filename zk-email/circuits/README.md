# Scientific Vote ballot circuit

`circom/email_ballot_verifier.circom` is the zk-email circuit behind `PanelRegistry.claimAndCastBallot`.
It replaces an earlier draft that did not compile and was unsound (seat, cohort and voter key were
free witnesses not bound to the signed email; the regex helpers only checked that a prefix existed).

## What the circuit proves

Without revealing the email or the voter's address:

1. **DKIM.** An RSA-2048 / SHA-256 signature over the DKIM-canonicalised signed header block verifies
   under a key whose `PoseidonLarge(121,17)` hash is the public `dkimPubkeyHash`. The contract checks
   this hash against its allow-list. The body-hash check is disabled because the Cloudflare worker
   discards bodies.
2. **Membership.** The signed `From:` address is in the panel tree at leaf
   `Poseidon(seatId, coiFlag, Poseidon(packBytes(address)))` (depth 10, Poseidon(2) nodes).
3. **Authorisation.** The signed `Subject:` starts with `SV-AI-2026-CLAIM:` followed by the canonical
   64-hex encoding of
   `Poseidon(voterPk[0..3], publicSeatId, coiFlag, electionEpoch, chainId, verifyingContract)`.
   This means the mailbox owner authorised this voter key, lane, epoch, chain and contract.
4. **Seat disclosure.** `publicSeatId ∈ {0, seatId}`: either a named ballot, or seat 0 (see limitations).
5. **Nullifier.** `seatNullifier = Poseidon(seatId, coiFlag, electionEpoch, chainId, verifyingContract)`.

### Public signals (snarkjs order)

The order must match `contracts/IGroth16Verifier.sol` → `PublicSignals`:

| idx | signal | idx | signal |
|---|---|---|---|
| 0 | seatNullifier (output) | 7 | publicSeatId |
| 1 | panelMerkleRoot | 8 | coiFlag |
| 2 | dkimPubkeyHash | 9 | electionEpoch |
| 3-6 | voterPubkey X hi, X lo, Y hi, Y lo (128-bit limbs) | 10 | chainId |
| | | 11 | verifyingContract |

`test/circuit.test.js` asserts this layout against the witness.

### Known limitations (owner decision needed)

- **Anonymous ballots are linkable.** The nullifier depends only on public data, so anyone can
  enumerate the ≤1024 seats and link a `publicSeatId = 0` ballot to its seat. Real anonymity needs
  a voter-held secret committed in the leaf (Semaphore-style identity commitment). That is a protocol
  change for the panel-registration process.
- **Exact address match.** The From address is hashed exactly as signed and is case-sensitive.
  The tree builder must use the form the mail server emits.
- **No domain binding.** Nothing binds the DKIM signing domain to the From domain beyond the
  allow-list. Only allow-list institutional keys.
- **Header size.** Signed headers are capped at 1024 bytes after SHA padding. Exchange/Outlook
  signatures can exceed that; measure real institutional mail before fixing the parameter.
- `circuits/noir/` is an unmaintained experiment and is not wired to the contracts.

## Toolchain (project-local, nothing global)

```bash
cd zk-email/circuits
npm ci                 # snarkjs, circomlib, circomlibjs, @zk-email/* (and circom2, see note)
# Native circom, installed into ./.tools (git-ignored); ~2 min with a Rust toolchain:
cargo install --locked --git https://github.com/iden3/circom --tag v2.2.3 --root ./.tools circom
npm run compile        # -> build/email_ballot_verifier.{r1cs,sym} + build/email_ballot_verifier_js/*.wasm
npm test               # witness-level tests: one valid claim + 8 attack cases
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
npx snarkjs r1cs info email_ballot_verifier.r1cs          # 3,122,585 constraints (2026-12-03) -> needs 2^22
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

A dev-only pipeline check exists: `node scripts/dev-setup.js <ptau>` (single contributor, NOT a
trusted setup; writes `test/fixtures/DevSetupGroth16Verifier.sol`) then `node scripts/dev-e2e.js`
(real proof -> `test/fixtures/DevE2EFixture.sol`).

Before any testnet deployment, add a Foundry test that verifies a proof generated with
`snarkjs groth16 fullprove` from `test/circuit.test.js`'s fixture (use `snarkjs zkey export soliditycalldata`).
Pass `chainId`/`verifyingContract` values that match the test deployment.
