// DAO vault submitter: the "vault submission later" half of gasless voting. Dry by design.
//
//   VAULT_SUBMITTER_SECRET=... node zk-email/vault/vault-batch.mjs export --relay <url> --panel <panel_id> --out <dir>
//       Pulls the relay's queue (sponsored casts waiting for the vault, self-paid reports to check), encodes one
//       PanelRegistry.claimAndCastBallot call per queued cast, and writes for review:
//         <panel>-vault-batch.safe.json        a Safe Transaction Builder batch (to: the registry, value 0, data)
//         <panel>-vault-batch.nullifiers.json  the nullifier of each transaction, in batch order, plus the
//                                              self-paid reports that need an on-chain check
//       Batch order is the relay's (sorted by nullifier), so it says nothing about when ballots arrived.
//   VAULT_SUBMITTER_SECRET=... node zk-email/vault/vault-batch.mjs report --relay <url> --panel <panel_id> --results <file>
//       Reports outcomes back: [{ "nullifier": "0x..", "status": "submitted" | "rejected" | "confirmed", "tx_hash": "0x.." }].
//
// This script never signs, never broadcasts and needs no private key. The vault (a Safe) owners review the batch,
// simulate every call (one reverting call reverts a whole MultiSend batch, so failing ballots must be left out
// and reported as rejected), and execute it in the Safe interface; that is an owner go-step, not done here.
// It refuses to export while the manifest's vault or PanelRegistry is a placeholder (null address or chain id),
// unless --allow-placeholder, which marks the file "PLACEHOLDER: do not execute".
// Design: zk-email/docs/14_GAS_POLICY_VAULT_AND_RESULTS.md.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { encodeClaimAndCastBallot } from "../client/src/cast-submission.js";

const PANEL_ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const HEX32 = /^0x[0-9a-f]{64}$/;

async function call(fetchImpl, relay, secret, method, apiPath, body) {
  const res = await fetchImpl(String(relay).replace(/\/+$/, "") + apiPath, {
    method,
    headers: { Accept: "application/json", "X-Vault-Secret": secret, ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  if (!res.ok) throw new Error(`relay ${method} ${apiPath}: ${res.status} ${(data && data.error) || ""}`.trim());
  return data;
}

/**
 * Builds the Safe batch from the relay's queue answer (GET /api/v1/vault/{panel}/queue). Pure; exported for tests.
 * Returns { safeBatch, nullifiers, reports, placeholder }.
 */
export function buildVaultBatch(queue, { allowPlaceholder = false, now = Date.now() } = {}) {
  const vault = queue.vault || {};
  const placeholder = !vault.address || !vault.chain_id || !queue.registry_address || !queue.chain_id;
  if (placeholder && !allowPlaceholder) {
    throw new Error("the vault or PanelRegistry is still a placeholder (manifest gas_policy.vault and config): nothing to execute. Use --allow-placeholder for a review-only file.");
  }
  if (!placeholder && Number(vault.chain_id) !== Number(queue.chain_id)) throw new Error("the vault and the PanelRegistry are on different chains");
  const transactions = [];
  const nullifiers = [];
  for (const c of queue.casts || []) {
    if (!HEX32.test(String(c.nullifier))) throw new Error("malformed nullifier in the queue");
    transactions.push({ to: queue.registry_address, value: "0", data: encodeClaimAndCastBallot(c.calldata, c.ballot_hash), contractMethod: null, contractInputsValues: null });
    nullifiers.push(c.nullifier);
  }
  const safeBatch = {
    version: "1.0",
    chainId: String(queue.chain_id ?? "unknown"),
    createdAt: now,
    meta: {
      name: `${placeholder ? "PLACEHOLDER: do not execute. " : ""}Scientific Vote ballots for ${queue.panel_id}`,
      description: `${transactions.length} sponsored PanelRegistry.claimAndCastBallot call(s), paid by the DAO vault. Simulate each call before executing; leave out any that reverts and report it as rejected.`,
      createdFromSafeAddress: vault.address || "",
    },
    transactions,
  };
  return { safeBatch, nullifiers, reports: queue.reports || [], placeholder };
}

/** Validates outcome entries before they are reported to the relay. */
export function checkResults(results) {
  if (!Array.isArray(results) || results.length === 0) throw new Error("results must be a non-empty array");
  for (const r of results) {
    if (!HEX32.test(String(r.nullifier))) throw new Error("each result needs a lower-case 0x nullifier");
    if (!["submitted", "rejected", "confirmed"].includes(r.status)) throw new Error("status must be submitted, rejected or confirmed");
    if (r.status === "submitted" && !/^0x[0-9a-fA-F]{64}$/.test(String(r.tx_hash))) throw new Error("a submitted ballot needs its transaction hash");
  }
  return results.map((r) => ({ nullifier: r.nullifier, status: r.status, ...(r.tx_hash ? { tx_hash: r.tx_hash } : {}) }));
}

export async function exportBatch({ relay, panel, secret, outDir, allowPlaceholder = false, fetch: fetchImpl = globalThis.fetch }) {
  if (!PANEL_ID_RE.test(String(panel))) throw new Error("invalid panel id");
  if (!secret) throw new Error("set VAULT_SUBMITTER_SECRET");
  const queue = await call(fetchImpl, relay, secret, "GET", `/api/v1/vault/${panel}/queue`);
  const built = buildVaultBatch(queue, { allowPlaceholder });
  fs.mkdirSync(outDir, { recursive: true });
  const safePath = path.join(outDir, `${panel}-vault-batch.safe.json`);
  const listPath = path.join(outDir, `${panel}-vault-batch.nullifiers.json`);
  fs.writeFileSync(safePath, JSON.stringify(built.safeBatch, null, 2) + "\n");
  fs.writeFileSync(listPath, JSON.stringify({ panel_id: panel, placeholder: built.placeholder, nullifiers: built.nullifiers, self_paid_reports_to_check: built.reports }, null, 2) + "\n");
  return { ...built, safePath, listPath };
}

export async function reportResults({ relay, panel, secret, results, fetch: fetchImpl = globalThis.fetch }) {
  if (!PANEL_ID_RE.test(String(panel))) throw new Error("invalid panel id");
  if (!secret) throw new Error("set VAULT_SUBMITTER_SECRET");
  return call(fetchImpl, relay, secret, "POST", `/api/v1/vault/${panel}/results`, { results: checkResults(results) });
}

const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) {
  const arg = (name) => {
    const i = process.argv.indexOf(name);
    return i > 0 ? process.argv[i + 1] : undefined;
  };
  const cmd = process.argv[2];
  const relay = arg("--relay");
  const panel = arg("--panel");
  const secret = process.env.VAULT_SUBMITTER_SECRET;
  try {
    if (cmd === "export" && relay && panel && arg("--out")) {
      const r = await exportBatch({ relay, panel, secret, outDir: arg("--out"), allowPlaceholder: process.argv.includes("--allow-placeholder") });
      console.log(`${r.safeBatch.transactions.length} call(s) for review: ${r.safePath}`);
      console.log(`nullifiers in batch order and ${r.reports.length} self-paid report(s) to check: ${r.listPath}`);
      if (r.placeholder) console.log("PLACEHOLDER: the vault or PanelRegistry is not deployed. Do not execute.");
    } else if (cmd === "report" && relay && panel && arg("--results")) {
      const results = JSON.parse(fs.readFileSync(arg("--results"), "utf8"));
      const r = await reportResults({ relay, panel, secret, results });
      console.log(`updated ${r.updated}; refused ${r.refused.length}`);
    } else {
      console.error("usage: vault-batch.mjs export --relay <url> --panel <id> --out <dir> [--allow-placeholder]\n       vault-batch.mjs report --relay <url> --panel <id> --results <file.json>");
      process.exit(2);
    }
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
}
