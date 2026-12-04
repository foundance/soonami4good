# 03. Circuit Architecture & Formal Constraints

## 1. Circuit Overview

The ZK-Email verification circuit parses RFC 5322 email headers and proves four statements in zero knowledge:
1. **Header Integrity:** The raw header bytes hash to the value signed by the institutional RSA key.
2. **Signature Authenticity:** The RSA PKCS#1 v1.5 signature is valid against the university's public modulus $N$.
3. **Identity Binding:** The extracted `From:` header matches the committed email address for `seat_id`, and `Subject:` holds a blinded commitment to the ephemeral `voter_pubkey`, `publicSeatId`, `coi_flag`, epoch, chain and contract.
4. **Cohort Membership:** The leaf at index `coi_flag * 512 + seat_id` (seat numbers are per lane) exists in the published `panel_merkle_root`.
5. **Unlinkable Nullifier:** The nullifier derives from the voter secret enrolled in that leaf, and the DKIM key is proven to be in the allow-listed key set without being revealed. See [10_ANONYMITY_AND_ENROLLMENT.md](10_ANONYMITY_AND_ENROLLMENT.md).

Implementation paths:
- **Groth16 / SnarkJS (Circom 2.1+):** [email_ballot_verifier.circom](file:///d:/workspace/dapp/zk-circuit/zk-email/circuits/circom/email_ballot_verifier.circom)
- **UltraHonk / Barretenberg (Noir):** [main.nr](file:///d:/workspace/dapp/zk-circuit/zk-email/circuits/noir/src/main.nr)

---

## 2. Circuit Parameters & Signal Interface

Implemented interface of `circuits/circom/email_ballot_verifier.circom` (2026-12-04). Public signals appear in snarkjs order: the output first, then the public inputs in declaration order. They must match `contracts/IGroth16Verifier.sol` `PublicSignals`.

| Signal | Direction | Visibility | Constraints & Description |
|:---|:---|:---|:---|
| `nullifier` | Output | **Public** [0] | `Poseidon(2, voterSecret, coiFlag, epoch, chainId, contract)`; `Poseidon(3, seatId, ...)` for a seat that did not enrol. |
| `panelMerkleRoot` | Input | **Public** [1] | Root of the final panel tree (depth 10, leaf index = `coiFlag * 512 + seatId`; seat numbers are per lane). |
| `dkimKeyId` | Input | **Public** [2] | Anonymous ballot: root of the allow-listed DKIM key set (depth 12); the key itself is private. Named ballot: the key's PoseidonLarge hash, as before. |
| `voterPubkey[4]` | Input | **Public** [3..6] | Ephemeral P-256 key, 4 x 128-bit limbs (X hi, X lo, Y hi, Y lo). |
| `publicSeatId` | Input | **Public** [7] | `seatId` for a named ballot, `0` for an anonymous one. |
| `coiFlag` | Input | **Public** [8] | Lane ($0 = \text{Vote 1}, 1 = \text{Vote 2}$). |
| `electionEpoch`, `chainId`, `verifyingContract` | Input | **Public** [9..11] | Election scope; checked on-chain. |
| `emailHeader[1024]`, `emailHeaderLength` | Input | **Private** | Canonicalized signed header block, SHA-256 padded. |
| `pubkey[17]`, `signature[17]` | Input | **Private** | RSA-2048 modulus and signature, 121-bit limbs. |
| `dkimPathElements[12]`, `dkimPathIndices[12]` | Input | **Private** | Membership of the key hash in the DKIM key set. |
| `fromEmailIndex`, `subjectIndex` | Input | **Private** | Regex reveal offsets. |
| `claimBlinding` | Input | **Private** | Random blinding of the Subject commitment. |
| `seatId`, `enrolled`, `voterSecret` | Input | **Private** | Seat number within the lane (1..511), enrolment flag (fixed by the leaf), voter secret. |
| `panelPathElements[10]` | Input | **Private** | Merkle siblings; the path directions are the 9 bits of `seatId`, then `coiFlag`. |

---

## 3. Mathematical & Cryptographic Constraints

### 3.1 RSA BigInt Verification (PKCS#1 v1.5)
Let $N$ be the 2048-bit RSA modulus and $e = 65537$. The signature $S$ is verified over message digest $H = \text{SHA256}(\text{rawHeaders})$:

$$S^e \equiv \text{EMSA-PKCS1-v1_5-ENCODE}(H) \pmod N$$

In Circom, arithmetic over large numbers outside the BN254 scalar field is computed using the `BigMod` and `RSAVerify64` modules with 64-bit chunking (32 chunks for 2048-bit keys, 64 chunks for 4096-bit keys).

### 3.2 Canonicalization & CRLF Injection Mitigation
Audits of ZK-Email implementations (e.g., Consensys Diligence review of `zk-email-noir`) identified header injection vulnerabilities when regex engines fail to strictly delimit boundaries.
- **Vulnerability:** An attacker crafts injected headers (`From: <malicious@attacker.com>\r\nFrom: <victim@mit.edu>`).
- **Mitigation:** The regex compiler strictly verifies that `From:` and `Subject:` are prefixed by CRLF (`\r\n`) or the start-of-buffer boundary. The circuit does **not** compare the `From:` domain with the `d=` tag. Enrolment checks that alignment off-chain (`circuits/scripts/panel.js`), and an enrolled seat also needs its voter secret.

### 3.3 Merkle Inclusion Verification
For each level $k \in [0..9]$ (depth 10), with $\text{indices}[k]$ = bit $k$ of `seatId` for $k \le 8$ and $\text{indices}[9]$ = `coiFlag`, so the leaf must sit at index `coiFlag * 512 + seatId`, the parent hash is computed conditionally:
$$\text{left}_k = \text{indices}[k] \cdot (\text{elements}[k] - \text{current}_k) + \text{current}_k$$
$$\text{right}_k = \text{indices}[k] \cdot (\text{current}_k - \text{elements}[k]) + \text{elements}[k]$$
$$\text{current}_{k+1} = \text{Poseidon}(\text{left}_k, \text{right}_k)$$
$$\text{current}_{10} \equiv \text{panelMerkleRoot}$$
