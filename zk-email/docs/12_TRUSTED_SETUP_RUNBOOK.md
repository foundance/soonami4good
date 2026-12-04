# 12. Trusted setup runbook (Groth16 phase 2)

**Status: 2026-12-04. Not run.** No ceremony has been held, no production or development zkey exists, and the
phase-1 file has not been downloaded in full. This page is the runbook for when the owner gives the go. The
commands are in `zk-email/circuits/README.md`, section "Trusted setup".

## Rules

1. **Production needs at least two independent contributors and a public beacon.** Each contributor runs on
   their own machine with their own entropy and destroys it afterwards. With two or more honest-but-unknown
   contributors plus a beacon, one honest participant is enough for soundness.
2. **A development rehearsal is not a trusted setup.** `node scripts/dev-setup.js` makes a single-contributor
   zkey to test the pipeline. Its verifier (`test/fixtures/DevSetupGroth16Verifier.sol`) is git-ignored and
   renamed so the deploy script cannot use it. It must never back a live election.
3. **Freeze the circuit first.** Any change to the R1CS invalidates the setup (section "What forces a new
   ceremony").
4. **Publish the transcript**: hashes of every input and output, the contributors' attestations and the beacon.

## Machine and disk

On DESKTOP-KM4EUM8 (checked 2026-12-04) the repository drive **D: had about 8.5 GB free**; C: about 25 GB;
**E: about 35 GB**. The phase-1 file is **about 4.8 GB**, the circuit's `.r1cs` about 484 MB and its `.wasm`
about 21 MB; the phase-2 zkey size is not known yet (measure it in the rehearsal). **Run the ceremony on E:
or on another machine**, not on D:. Keep the build directory outside the repository or rely on the existing
`.gitignore` (`*.ptau`, `*.zkey`, `*.r1cs`, `*.wasm`, `**/build/`). About 32 GB RAM is available on that machine.

## Steps

**0. Freeze and record the circuit.** Confirm no circuit change is planned (subject prefix, tree depths 10 and
12, `maxHeadersLength` 1024, `maxSubjectLength` 128, public signals). Record SHA-256 of
`circuits/circom/email_ballot_verifier.circom`, the compiled `.r1cs` and `.wasm`, and the git commit.

**1. Phase 1 (reused, not circuit specific).** The circuit has 3,130,764 constraints, so it needs 2^22. Use the
PSE Perpetual Powers of Tau file `ppot_0080_22.ptau` (about 4.8 GB). Verify its hash against PSE's published
list before use. A partial download (about 136 MB) under `zk-email/circuits/build/ptau/` is not usable until
it is complete and verified.

**2. Development rehearsal (allowed without the production go, still on E: or another machine).**
`node scripts/dev-setup.js <ptau>` then `node scripts/dev-e2e.js`; activate the end-to-end Foundry test
locally. Measure and record: zkey size, setup time, `fullProve` time and peak memory in Node and in a browser
worker. These numbers decide whether browser proving is practical.

**3. Production phase 2 (owner go).**
`snarkjs groth16 setup` (initial zkey), then one `snarkjs zkey contribute` per contributor, each on a separate
machine, passing the zkey from one to the next; then `snarkjs zkey beacon` with a public value announced in
advance (for example the hash of a future Ethereum block); then `snarkjs zkey verify` against the `.r1cs` and
the ptau. Publish the hash of every intermediate zkey.

**4. Export.** `snarkjs zkey export verificationkey` (verification_key.json, for the app's local check and for
auditors) and `snarkjs zkey export solidityverifier` to `zk-email/contracts/Groth16Verifier.sol` with contract
name `Groth16Verifier`. Check that it has no `isPlaceholderVerifier` and takes `uint256[12]`.

**5. Wire up and test.** `forge test` (the `PanelRegistry` constructor probes the verifier), the real
end-to-end proof test, `npm test`. Put the artifact URLs and SHA-256 values in the panel manifest
(`config.artifacts`: wasm, zkey, vkey, snarkjs); the app loads the verification key and snarkjs with
Subresource Integrity and verifies every proof locally before sealing.

## What forces a new ceremony

Any change to the R1CS: editing `email_ballot_verifier.circom`; its template parameters (header length 1024,
tree depths 10 and 12, subject length 128); the hard-coded subject prefix `SV-AI-2026-CLAIM:`; adding a public
signal (for example a panel id); more than 511 seats per lane (deeper panel tree); or a library upgrade that
changes the generated constraints. Changes to contracts (including `PanelRegistry.MAX_PANEL_SEATS` up to 511),
the app, the relay, the worker, `panel.js` or `inputs.js` logic do not. Before each release, compare the
`.r1cs` SHA-256 with the one in the ceremony transcript.

## Owner decisions still open

Who the independent contributors are; which beacon and when it is announced; which machine (E: or another);
the date; where the transcript and artifacts are published.
