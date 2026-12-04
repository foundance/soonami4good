/**
 * Scientific Vote Ballot Box Module
 * Connects the in-browser WebCrypto identity, the 5 AI statements ballot state,
 * and the ZK-Email seat claiming flow with complete EIP-712 domain separation.
 *
 * Anonymity (zk-email/docs/10_ANONYMITY_AND_ENROLLMENT.md): an anonymous ballot's bundle carries
 * nothing that names its seat. Concretely:
 *   - the voter key is a public signal, so there is one key per election AND lane (voterKeyScope());
 *     a key shared by a named ballot in one lane and an anonymous ballot in the other would link them;
 *   - only { proof, publicSignals } of the prover output is kept (the circuit input holds the seat,
 *     the email, the voter secret and the blinding, and must never be published);
 *   - the public signals must match the declared seat disclosure, lane and voter key;
 *   - anonymous ballots carry no creation time, which would undo delayed or batched submission.
 * Decide named or anonymous before anything leaves the device: the nullifier is the same for both, so
 * a named submission that becomes public (mempool, a reverted transaction, a shared bundle) links this
 * lane's nullifier and voter key to the seat, and a later anonymous ballot in that lane is linkable.
 */

import { WebCryptoKeyManager } from "./webcrypto-key-manager.js";

const N_PUBLIC_SIGNALS = 12; // contracts/IGroth16Verifier.sol
// Indices into publicSignals (contracts/IGroth16Verifier.sol PublicSignals).
const SIG = Object.freeze({ NULLIFIER: 0, VOTER_PK: 3, PUBLIC_SEAT_ID: 7, COI_FLAG: 8 });

/** [X hi, X lo, Y hi, Y lo] 128-bit limbs of an uncompressed P-256 key given as hex (04 || X || Y). */
function pubkeyLimbs(pubkeyHex) {
  const hex = String(pubkeyHex || "").replace(/^0x/, "");
  if (!/^04[0-9a-fA-F]{128}$/.test(hex)) throw new Error("voter key must be a 65-byte uncompressed P-256 key");
  const x = BigInt("0x" + hex.slice(2, 66));
  const y = BigInt("0x" + hex.slice(66, 130));
  const m = (1n << 128n) - 1n;
  return [x >> 128n, x & m, y >> 128n, y & m];
}

export class BallotBox {
  constructor(config = {}) {
    this.panelId = config.panelId || "ai-2026-q4";
    this.merkleRoot = config.merkleRoot || "0x2e1a49f8749bc67265aef4023dc8104523a";
    this.chainId = config.chainId || 1; // 1 = Mainnet, 11155111 = Sepolia
    this.verifyingContract = config.verifyingContract || "0x1234567890123456789012345678901234567890";
    this.electionEpoch = config.electionEpoch || 202610;
    const brokerUrl = config.brokerUrl || "http://localhost:8088";
    this.keyManagerFactory = config.keyManagerFactory || ((keyScope) => new WebCryptoKeyManager(brokerUrl, { keyScope }));

    this.seatId = null;
    this.coiDeclared = false;
    this.anonymous = false;
    this.verificationProof = null;
    this.answers = {};

    this.keyScope = this.voterKeyScope();
    this.keyManager = this.keyManagerFactory(this.keyScope);
    this.keyReady = false;
  }

  /**
   * Storage scope of the voter key: one key per election and lane. The key is a public signal of the
   * ballot; reusing it across elections or across the two lanes would link those ballots.
   */
  voterKeyScope(coiDeclared = this.coiDeclared) {
    return `${this.chainId}:${String(this.verifyingContract).toLowerCase()}:${this.electionEpoch}:lane${coiDeclared ? 1 : 0}`;
  }

  async init() {
    await this.ensureVoterKey();
    console.log(`[BallotBox] Initialized with voter pubkey: ${this.keyManager.pubkeyHex}`);
  }

  /**
   * Loads or creates the voter key for the current election and lane and returns it (hex). The claim
   * Subject commits to this key, so compute it after setIdentityBinding().
   */
  async ensureVoterKey() {
    const scope = this.voterKeyScope();
    if (scope !== this.keyScope) {
      this.keyScope = scope;
      this.keyManager = this.keyManagerFactory(scope);
      this.keyReady = false;
    }
    if (!this.keyReady) {
      await this.keyManager.init();
      this.keyReady = true;
    }
    return this.keyManager.pubkeyHex;
  }

  /**
   * Sets the voter's position and weight on a statement
   */
  recordAnswer(statementId, position, weight) {
    if (position < 1 || position > 10) {
      throw new Error("Position must be an integer between 1 and 10");
    }
    const validWeights = ["none", "sl", "mod", "con", "str"];
    if (!validWeights.includes(weight)) {
      throw new Error(`Invalid weight: ${weight}`);
    }

    this.answers[statementId] = {
      pos: weight === "none" ? null : Number(position),
      wt: weight,
      timestamp: Math.floor(Date.now() / 1000)
    };
  }

  /**
   * Sets the declared seat ID (numbered within the lane), Conflict of Interest flag (lane) and whether
   * the ballot is anonymous. The seat stays local: an anonymous ballot publishes publicSeatId = 0 and
   * needs the voter secret enrolled for this seat (zk-email/docs/10_ANONYMITY_AND_ENROLLMENT.md).
   * Changing the lane switches to that lane's voter key (see ensureVoterKey()).
   */
  setIdentityBinding(seatId, coiDeclared, anonymous = false) {
    this.seatId = Number(seatId);
    this.coiDeclared = Boolean(coiDeclared);
    this.anonymous = Boolean(anonymous);
  }

  /** Seat number as published: 0 for an anonymous ballot. */
  get publicSeatId() {
    return this.anonymous ? 0 : this.seatId;
  }

  /**
   * Initiates the mailto: flow.
   * @param subject claim Subject from the prover bundle (circuits/scripts/inputs.js claimSubject()),
   *        computed with this.publicSeatId, the lane, the key from ensureVoterKey() and a fresh
   *        private blinding.
   */
  prepareEmailClaim({ recipientDomain, subject }) {
    if (this.seatId === null) {
      throw new Error("Seat ID must be selected before initiating claim.");
    }
    return this.keyManager.buildMailtoChallenge({ recipientDomain, subject });
  }

  /**
   * Attach the proof returned by the ZK-Email prover: snarkjs `{ proof, publicSignals }`.
   * Everything else is dropped. The circuit input in particular (seat, email, voter secret, blinding)
   * must never reach the published bundle.
   */
  setVerificationProof(proofData) {
    const { proof, publicSignals } = proofData || {};
    if (!proof || !proof.pi_a || !proof.pi_b || !proof.pi_c) {
      throw new Error("expected a snarkjs Groth16 proof { pi_a, pi_b, pi_c }");
    }
    if (!Array.isArray(publicSignals) || publicSignals.length !== N_PUBLIC_SIGNALS) {
      throw new Error(`expected ${N_PUBLIC_SIGNALS} public signals (contracts/IGroth16Verifier.sol)`);
    }
    const str = (v) => BigInt(v).toString();
    this.verificationProof = {
      proof: {
        pi_a: proof.pi_a.map(str),
        pi_b: proof.pi_b.map((row) => row.map(str)),
        pi_c: proof.pi_c.map(str),
        protocol: "groth16",
        curve: "bn128"
      },
      publicSignals: publicSignals.map(str)
    };
  }

  /** The proof must disclose exactly what this ballot declares: seat (or 0), lane and voter key. */
  _checkProofMatchesBinding() {
    const pub = this.verificationProof.publicSignals.map(BigInt);
    if (pub[SIG.PUBLIC_SEAT_ID] !== BigInt(this.publicSeatId)) {
      throw new Error(
        this.anonymous
          ? "proof discloses a seat but the ballot is anonymous: re-prove with publicSeatId = 0"
          : "proof's publicSeatId does not match the declared seat"
      );
    }
    if (pub[SIG.COI_FLAG] !== (this.coiDeclared ? 1n : 0n)) {
      throw new Error("proof's lane (coiFlag) does not match the declared lane");
    }
    const limbs = pubkeyLimbs(this.keyManager.pubkeyHex);
    if (limbs.some((x, i) => pub[SIG.VOTER_PK + i] !== x)) {
      throw new Error("proof is bound to another voter key than this election and lane's key");
    }
  }

  /**
   * Assembles, canonicalizes, signs, and bundles the complete ballot
   * Enforces EIP-712-style domain separation to prevent cross-chain/cross-election replay attacks.
   */
  async finalizeBallotBundle() {
    if (!this.verificationProof) {
      throw new Error("Cannot finalize ballot: ZK verification proof missing.");
    }
    await this.ensureVoterKey();
    this._checkProofMatchesBinding();

    // EIP-712 Domain Separator bindings
    const domainSeparator = {
      name: "ScientificVoteBallotBox",
      version: "1.0.0",
      chainId: this.chainId,
      verifyingContract: this.verifyingContract,
      merkleRoot: this.merkleRoot,
      electionEpoch: this.electionEpoch
    };

    const ballotPayload = {
      domain: domainSeparator,
      panel: this.panelId,
      // Never the private seat: an anonymous ballot must not carry anything that names its seat.
      public_seat_id: this.publicSeatId,
      anonymous: this.anonymous,
      coi_declared: this.coiDeclared,
      voter_pubkey: this.keyManager.pubkeyHex,
      votes: Object.entries(this.answers)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([id, ans]) => ({
          id,
          pos: ans.pos,
          wt: ans.wt
        }))
    };
    // An exact creation time would tie an anonymous ballot to the moment its claim email was sent.
    if (!this.anonymous) ballotPayload.timestamp = Math.floor(Date.now() / 1000);

    const signedBallot = await this.keyManager.signBallot(ballotPayload);

    const electionBundle = {
      version: "1.0.0",
      module: "zk-email-ballot-box",
      domain: domainSeparator,
      merkle_root: this.merkleRoot,
      nullifier: this.verificationProof.publicSignals[SIG.NULLIFIER],
      ballot: signedBallot,
      zk_proof: this.verificationProof
    };
    if (!this.anonymous) electionBundle.created_at = new Date().toISOString();

    return electionBundle;
  }
}
