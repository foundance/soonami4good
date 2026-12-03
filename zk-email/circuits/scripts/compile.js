// Compile the ballot circuit.
// Prefers a project-local native circom (./.tools/bin/circom), built without touching global state:
//   cargo install --locked --git https://github.com/iden3/circom --tag v2.2.3 --root ./.tools circom
// Falls back to the npm WASM build (circom2), which runs OUT OF MEMORY on this circuit
// (wasm32 is capped at 4 GB; RSA-2048 + SHA-256 over 1 KB of headers needs more).
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const out = path.join(root, "build");
mkdirSync(out, { recursive: true });
const src = path.join(root, "circom", "email_ballot_verifier.circom");
const args = [src, "--r1cs", "--wasm", "--sym", "-l", path.join(root, "node_modules"), "-o", out];
if (process.env.CIRCOM_OPT) args.push(`--${process.env.CIRCOM_OPT}`); // e.g. O1 for faster dev builds

const native = ["circom.exe", "circom"].map(b => path.join(root, ".tools", "bin", b)).find(existsSync);
if (native) {
  execFileSync(native, args, { stdio: "inherit", cwd: root });
} else {
  console.warn("WARNING: native circom not found in .tools/bin; falling back to circom2 (WASM), which is expected to OOM.");
  const bin = path.join(root, "node_modules", "circom2", "cli.js");
  execFileSync(process.execPath, ["--max-old-space-size=24000", bin, ...args], { stdio: "inherit", cwd: root });
}
