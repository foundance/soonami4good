/**
 * Submission of a sealed ballot, by who pays the gas (panel manifest gas_policy; panels/panel-manifest.mjs gasModeFor).
 *
 *   sponsored  invited academics, and think tanks unless switched: the cast goes to the panel's cast queue
 *              (manifest policies.submission.relayer_url). The DAO vault submits queued casts on its batch
 *              cadence and pays the gas. The vault cannot alter a ballot: the proof and the voter's P-256
 *              signature bind it. Until the batch runs, the receipt says "queued" and results lag.
 *   self_paid  the public, and any self-paid invitation: the voter's own wallet (EIP-1193 provider) sends
 *              PanelRegistry.claimAndCastBallot and pays the gas. The receipt follows the transaction, the
 *              ballot hash stored for the nullifier is read back from the chain, and the cast is reported to
 *              the board so it can count once checked.
 *
 * No request here carries an account token: a ballot is never linked to the signed-in profile. Receipts are
 * checked by downloading the panel's whole receipt list and looking the nullifier up locally, so the board
 * never learns which ballot a visitor is interested in.
 * Server side: zk-email/relayer/src/casts. Vault side: zk-email/vault/vault-batch.mjs.
 * Design: zk-email/docs/14_GAS_POLICY_VAULT_AND_RESULTS.md.
 */

/** Function selectors of PanelRegistry (pinned by zk-email/test/PanelRegistryTest.t.sol). */
export const SELECTORS = Object.freeze({
  // claimAndCastBallot(uint256[2],uint256[2][2],uint256[2],uint256[12],bytes,bytes32,bytes32,bytes32)
  claimAndCastBallot: "0xe8824778",
  // nullifierToBallotHash(uint256)
  nullifierToBallotHash: "0x77bb20b7",
});

/** Receipt states, in the order a ballot moves through them. */
export const RECEIPT = Object.freeze({
  NOT_SUBMITTED: "not_submitted", // sealed; this panel has no submission path configured (bundle download only)
  QUEUED: "queued", // sponsored: waiting for the DAO vault's next batch
  SUBMITTED: "submitted", // sponsored: the vault sent it (transaction hash)
  TX_SENT: "tx_sent", // self-paid: sent from the voter's wallet, not mined yet
  ON_CHAIN: "on_chain", // self-paid: mined
  CONFIRMED: "confirmed", // the chain stores this ballot hash for the nullifier
  REJECTED: "rejected", // the vault's simulation, the chain or the board refused it
});

const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const DECIMAL = /^(0|[1-9][0-9]{0,77})$/;

function word(v) {
  const n = typeof v === "bigint" ? v : DECIMAL.test(String(v)) || /^0x[0-9a-fA-F]+$/.test(String(v)) ? BigInt(v) : null;
  if (n === null || n < 0n || n >= 1n << 256n) throw new Error(`not a uint256: ${String(v).slice(0, 20)}`);
  return n.toString(16).padStart(64, "0");
}

function bytes32(v) {
  if (!HEX32.test(String(v))) throw new Error("expected 0x and 64 hex digits");
  return String(v).slice(2).toLowerCase();
}

/**
 * ABI-encoded call data of PanelRegistry.claimAndCastBallot(proofA, proofB, proofC, publicInputs, voterPubkey,
 * ballotHash, ballotSigR, ballotSigS), from the queue's calldata shape (see castFromBundle).
 */
export function encodeClaimAndCastBallot(calldata, ballotHash) {
  const { proof, public_inputs: inputs, voter_pubkey: pubkey, ballot_sig_r: r, ballot_sig_s: s } = calldata;
  if (!Array.isArray(inputs) || inputs.length !== 12) throw new Error("expected 12 public inputs");
  const key = String(pubkey).replace(/^0x/, "").toLowerCase();
  if (!/^04[0-9a-f]{128}$/.test(key)) throw new Error("voter key must be a 65-byte uncompressed P-256 point");
  const head = [
    ...proof.a.map(word),
    ...proof.b.flat().map(word),
    ...proof.c.map(word),
    ...inputs.map(word),
    word(24 * 32), // offset of the bytes argument: 24 head words (8 proof, 12 inputs, offset, hash, r, s)
    bytes32(ballotHash),
    bytes32(r),
    bytes32(s),
  ];
  if (head.length !== 24) throw new Error("malformed proof");
  const tail = [word(65), key.padEnd(192, "0")];
  return SELECTORS.claimAndCastBallot + head.join("") + tail.join("");
}

/** Call data of PanelRegistry.nullifierToBallotHash(nullifier). */
export function encodeNullifierToBallotHash(nullifier) {
  return SELECTORS.nullifierToBallotHash + word(nullifier);
}

/** The cast the queue accepts (relayer/src/casts/validate.rs CastRequest), from a sealed bundle (ebundle.v2). */
export function castFromBundle(bundle, { gas, txHash = null } = {}) {
  if (!bundle || bundle.sealed !== true || bundle.proof_status !== "verified_locally" || !bundle.onchain_calldata) {
    throw new Error("only a sealed ballot with a locally verified proof can be submitted");
  }
  if (gas !== "sponsored" && gas !== "self_paid") throw new Error("gas must be sponsored or self_paid");
  if (gas === "self_paid" && !HEX32.test(String(txHash))) throw new Error("a self-paid cast needs its transaction hash");
  const c = bundle.onchain_calldata;
  const cast = {
    gas,
    ballot_hash: bundle.ballot_hash,
    ballot_payload: bundle.ballot_payload,
    calldata: {
      public_inputs: c.public_inputs,
      proof: c.proof,
      voter_pubkey: c.voter_pubkey_65b,
      ballot_sig_r: c.ballot_sig_r,
      ballot_sig_s: c.ballot_sig_s,
    },
  };
  if (gas === "self_paid") cast.tx_hash = String(txHash).toLowerCase();
  return cast;
}

export class CastQueueError extends Error {
  constructor(status, message, body = null) {
    super(message);
    this.name = "CastQueueError";
    this.status = status;
    this.body = body;
  }
}

/** Client of the cast queue and ballot board (/api/v1/casts). Never sends credentials or an account token. */
export class CastQueue {
  constructor(baseUrl, { fetch: fetchImpl } = {}) {
    if (!baseUrl) throw new Error("no cast queue URL configured (manifest policies.submission.relayer_url)");
    this.baseUrl = String(baseUrl).replace(/\/+$/, "");
    this.fetch = fetchImpl || ((...a) => globalThis.fetch(...a));
  }

  async _call(method, path, body) {
    const headers = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const res = await this.fetch(this.baseUrl + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "omit",
      cache: "no-store",
    });
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    if (!res.ok) throw new CastQueueError(res.status, (data && data.error) || `cast queue error ${res.status}`, data);
    return data;
  }

  /** Queues a sponsored cast or reports a self-paid one. */
  submit(panelId, cast) {
    return this._call("POST", `/api/v1/casts/${encodeURIComponent(panelId)}`, cast);
  }

  /** Gas policy, vault and per-lane counts by status. */
  summary(panelId) {
    return this._call("GET", `/api/v1/casts/${encodeURIComponent(panelId)}`);
  }

  /** Every decided outcome (submitted, confirmed, rejected), sorted by nullifier. */
  receipts(panelId) {
    return this._call("GET", `/api/v1/casts/${encodeURIComponent(panelId)}/receipts`);
  }

  /** On-chain ballots with their payloads (input of the live results). */
  ballots(panelId) {
    return this._call("GET", `/api/v1/casts/${encodeURIComponent(panelId)}/ballots`);
  }

  /**
   * This ballot's decided outcome, found by downloading every receipt of the panel and searching locally (the
   * board is never asked about one nullifier). null while the cast is still queued or reported.
   */
  async findReceipt(panelId, nullifier) {
    const want = String(nullifier).toLowerCase();
    const { receipts } = await this.receipts(panelId);
    return (receipts || []).find((r) => String(r.nullifier).toLowerCase() === want) || null;
  }
}

/**
 * Sends PanelRegistry.claimAndCastBallot from the voter's wallet (self-paid). `provider` is an EIP-1193
 * provider (window.ethereum). Refuses a wallet on another chain. Returns { from, txHash }.
 */
export async function submitSelfPaid({ provider, chainId, registry, calldata, ballotHash }) {
  if (!provider || typeof provider.request !== "function") throw new Error("no wallet found: a self-paid ballot needs a browser wallet to pay the gas");
  if (!Number.isInteger(chainId) || !/^0x[0-9a-fA-F]{40}$/.test(String(registry))) throw new Error("this panel has no deployed PanelRegistry yet (chain not connected)");
  const walletChain = await provider.request({ method: "eth_chainId" });
  if (BigInt(walletChain) !== BigInt(chainId)) throw new Error(`switch your wallet to chain ${chainId} (it is on ${BigInt(walletChain)})`);
  const [from] = await provider.request({ method: "eth_requestAccounts" });
  if (!from) throw new Error("the wallet returned no account");
  const txHash = await provider.request({
    method: "eth_sendTransaction",
    params: [{ from, to: registry, data: encodeClaimAndCastBallot(calldata, ballotHash), value: "0x0" }],
  });
  if (!HEX32.test(String(txHash))) throw new Error("the wallet returned no transaction hash");
  return { from, txHash: String(txHash).toLowerCase() };
}

/** Polls eth_getTransactionReceipt until the transaction is mined (or the timeout). Returns the receipt or null. */
export async function waitForReceipt(provider, txHash, { pollMs = 3000, timeoutMs = 10 * 60 * 1000, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), now = () => Date.now() } = {}) {
  const end = now() + timeoutMs;
  for (;;) {
    const receipt = await provider.request({ method: "eth_getTransactionReceipt", params: [txHash] });
    if (receipt) return receipt;
    if (now() >= end) return null;
    await sleep(pollMs);
  }
}

/** True when the chain stores `ballotHash` for `nullifier` (PanelRegistry.nullifierToBallotHash). */
export async function confirmOnChain(provider, registry, nullifier, ballotHash) {
  const out = await provider.request({ method: "eth_call", params: [{ to: registry, data: encodeNullifierToBallotHash(nullifier) }, "latest"] });
  return typeof out === "string" && out.length === 66 && out.toLowerCase() === String(ballotHash).toLowerCase();
}

/** What the receipt tab shows for a state: a short label, a sentence, and whether results may still lag. */
export function describeReceipt(state, { cadence = null, txHash = null, chainConnected = false } = {}) {
  const tx = txHash ? ` Transaction ${txHash}.` : "";
  switch (state) {
    case RECEIPT.QUEUED:
      return { label: "Queued for the DAO vault", pending: true, text: `Your sealed ballot is stored in the cast queue. The DAO vault pays the gas and submits queued ballots ${cadence ? `on its ${cadence} batch` : "in its next batch"}, so it appears in the results after that. Check the receipt again later.` };
    case RECEIPT.SUBMITTED:
      return { label: "Submitted by the DAO vault", pending: !chainConnected, text: `The vault submitted your ballot.${tx}` };
    case RECEIPT.TX_SENT:
      return { label: "Sent from your wallet", pending: true, text: `You paid the gas. Waiting for the transaction to be mined.${tx}` };
    case RECEIPT.ON_CHAIN:
      return { label: "Stored on-chain", pending: false, text: `Your transaction is mined.${tx} Confirm the receipt to read your ballot hash back from the contract.` };
    case RECEIPT.CONFIRMED:
      return { label: "Confirmed on-chain", pending: false, text: `PanelRegistry stores your ballot hash for your nullifier.${tx}` };
    case RECEIPT.REJECTED:
      return { label: "Not accepted", pending: false, text: `The ballot was not accepted on-chain.${tx} Your sealed bundle is still valid evidence of what you sealed; contact the coordinator.` };
    default:
      return { label: "Not submitted", pending: false, text: "This panel has no submission path configured yet (no cast queue, or no deployed PanelRegistry), so the sealed bundle is only downloaded. Nothing was sent on-chain." };
  }
}
