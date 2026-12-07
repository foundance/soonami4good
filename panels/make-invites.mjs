// Coordinator helper: invitation codes for one panel and invited role (academic, think_tank, public).
//
//   node panels/make-invites.mjs --panel ai-2026-q4 --role academic --count 120 --out-dir <private dir>
//   node panels/make-invites.mjs --panel ai-2026-q4 --role think_tank --gas self_paid --count 3 --out-dir <private dir>
//
// Writes two files:
//   <panel>-<role>-invites-PRIVATE.txt  one code per line. The coordinator mails one code to each invited
//                                       address. Keep it private: never commit it, never give it to the relay.
//   <panel>-<role>-invites.json         SHA-256 of each code with the panel and role: the relay's INVITES_FILE
//                                       (zk-email/docs/11_ACCOUNTS_PLEDGES_AND_PRIVACY.md). No email addresses.
// --gas self_paid (think tanks only in v1) is the team's switch for invitations whose holders pay their own
// gas; without it the panel manifest's gas_policy decides (think tanks sponsored by the DAO vault by default).
// The relay maps a redeemed code to the role's permitted voting weight (ROLE_WEIGHTS). Codes carry 128 bits
// of randomness, so guessing one is infeasible. Whoever holds both the private file and the mailing list
// can link a code to a person; the relay operator should not hold them.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ROLES = Object.freeze(["academic", "think_tank", "public"]);
export const GAS_SWITCHES = Object.freeze(["role_default", "self_paid"]);
const PANEL_ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;

/** Fresh codes and the relay's hash file for them. `gas: "self_paid"` (think tanks only) marks invitations
 *  whose holders pay their own gas. */
export function makeInvites({ panelId, role, count, gas = "role_default" }) {
  if (!PANEL_ID_RE.test(String(panelId))) throw new Error("invalid panel id");
  if (!ROLES.includes(role)) throw new Error(`role must be one of ${ROLES.join(", ")}`);
  if (!Number.isInteger(count) || count < 1 || count > 100_000) throw new Error("count must be an integer in 1..100000");
  if (!GAS_SWITCHES.includes(gas)) throw new Error(`gas must be one of ${GAS_SWITCHES.join(", ")}`);
  if (gas === "self_paid" && role !== "think_tank") throw new Error("--gas self_paid is for think_tank invitations only in v1 (academics are sponsored, the public always pays)");
  const codes = Array.from({ length: count }, () => `svi1-${crypto.randomBytes(16).toString("hex")}`);
  const invitations = codes.map((code) => ({
    code_sha256: crypto.createHash("sha256").update(code).digest("hex"),
    panel_id: panelId,
    role,
    ...(gas === "self_paid" ? { gas } : {}),
  }));
  return { codes, file: { invitations } };
}

const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) {
  const arg = (name) => {
    const i = process.argv.indexOf(name);
    return i > 0 ? process.argv[i + 1] : undefined;
  };
  const panelId = arg("--panel");
  const role = arg("--role");
  const count = Number(arg("--count"));
  const outDir = arg("--out-dir");
  const gas = arg("--gas") || "role_default";
  if (!panelId || !role || !outDir) {
    console.error("usage: node panels/make-invites.mjs --panel <panel_id> --role academic|think_tank|public [--gas self_paid] --count <n> --out-dir <private dir>");
    process.exit(2);
  }
  const { codes, file } = makeInvites({ panelId, role, count, gas });
  fs.mkdirSync(outDir, { recursive: true });
  const tag = gas === "self_paid" ? `${role}-self-paid` : role;
  const privatePath = path.join(outDir, `${panelId}-${tag}-invites-PRIVATE.txt`);
  const relayPath = path.join(outDir, `${panelId}-${tag}-invites.json`);
  if (fs.existsSync(privatePath) || fs.existsSync(relayPath)) {
    console.error(`refusing to overwrite ${privatePath} or ${relayPath}`);
    process.exit(1);
  }
  fs.writeFileSync(privatePath, codes.join("\n") + "\n", { mode: 0o600 });
  fs.writeFileSync(relayPath, JSON.stringify(file, null, 2) + "\n");
  console.log(`${codes.length} codes: ${privatePath} (PRIVATE: mail out, never commit)`);
  console.log(`relay INVITES_FILE: ${relayPath} (hashes, panel, role${gas === "self_paid" ? " and the self-paid switch" : ""} only)`);
}
