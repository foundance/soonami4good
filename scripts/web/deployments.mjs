// The smart-contract addresses the website shows: the model behind rational-process-web/deployments.json, the one
// source for both pages. A slot stays null until the contract is deployed and verified on the block explorer.
// Pure functions, no I/O.

/** Networks the site lists, in page order. The chain id and explorer of each are fixed. */
export const NETWORKS = Object.freeze([
  Object.freeze({ key: "sepolia", chain_id: 11155111, explorer: "https://sepolia.etherscan.io/address/" }),
  Object.freeze({ key: "mainnet", chain_id: 1, explorer: "https://etherscan.io/address/" }),
]);

/** Contract slots per network, in page order. */
export const CONTRACT_KEYS = Object.freeze(["panel_registry", "groth16_verifier", "dao_vault"]);

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const sameKeys = (o, keys) => isObj(o) && Object.keys(o).join() === keys.join();

/** Every problem with a deployments object (empty when it is valid). */
export function validateDeployments(d) {
  const errors = [];
  if (!sameKeys(d, ["note", "networks"])) return ["deployments must have exactly the fields note and networks"];
  if (typeof d.note !== "string" || !d.note.trim()) errors.push("note must be a non-empty string");
  if (!sameKeys(d.networks, NETWORKS.map((n) => n.key))) {
    errors.push(`networks must be exactly ${NETWORKS.map((n) => n.key).join(", ")}, in this order`);
    return errors;
  }
  for (const n of NETWORKS) {
    const net = d.networks[n.key];
    if (!sameKeys(net, ["label", "chain_id", "explorer", "contracts"])) {
      errors.push(`${n.key} must have exactly the fields label, chain_id, explorer and contracts`);
      continue;
    }
    if (typeof net.label !== "string" || !net.label.trim()) errors.push(`${n.key}.label must be a non-empty string`);
    if (net.chain_id !== n.chain_id) errors.push(`${n.key}.chain_id must be ${n.chain_id}`);
    if (net.explorer !== n.explorer) errors.push(`${n.key}.explorer must be ${n.explorer}`);
    if (!sameKeys(net.contracts, CONTRACT_KEYS)) {
      errors.push(`${n.key}.contracts must be exactly ${CONTRACT_KEYS.join(", ")}, in this order`);
      continue;
    }
    for (const c of CONTRACT_KEYS) {
      const v = net.contracts[c];
      if (v !== null && !(typeof v === "string" && ADDRESS_RE.test(v))) errors.push(`${n.key}.contracts.${c} must be null or a 0x address`);
    }
  }
  return errors;
}

/** The configured (non-null) addresses: [{ network, contract, address }]. Assumes valid deployments. */
export function configuredAddresses(d) {
  const out = [];
  for (const n of NETWORKS) {
    for (const c of CONTRACT_KEYS) {
      const address = d.networks[n.key].contracts[c];
      if (address) out.push({ network: n.key, contract: c, address });
    }
  }
  return out;
}

/**
 * Disagreements between the site and a panel manifest. Where the manifest names a chain the site lists, its
 * PanelRegistry and verifier (config) and its DAO vault (gas_policy.vault, when on that chain) must be the
 * addresses the site shows for that network, so the website and the voting app never point at different contracts.
 */
export function manifestMismatches(d, manifest) {
  const errors = [];
  const pairs = [
    { chainId: manifest.config.chain_id, contract: "panel_registry", value: manifest.config.registry_address, field: "config.registry_address" },
    { chainId: manifest.config.chain_id, contract: "groth16_verifier", value: manifest.config.verifier_address, field: "config.verifier_address" },
    { chainId: manifest.gas_policy.vault.chain_id, contract: "dao_vault", value: manifest.gas_policy.vault.address, field: "gas_policy.vault.address" },
  ];
  for (const p of pairs) {
    const n = NETWORKS.find((x) => x.chain_id === p.chainId);
    if (!n) continue;
    const site = d.networks[n.key].contracts[p.contract];
    if (String(site ?? "").toLowerCase() !== String(p.value ?? "").toLowerCase()) {
      errors.push(`${manifest.panel_id}: ${p.field} (${p.value ?? "null"}) differs from the site's ${n.key}.${p.contract} (${site ?? "null"})`);
    }
  }
  return errors;
}
