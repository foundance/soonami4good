// Shared by the development rehearsal scripts (dev-setup.js, dev-e2e.js). NOT a trusted setup.
// Where the build is, so the multi-GB zkeys can live on another drive (for example E:\zk-circuit-ceremony\build),
// and what a run cost (file sizes, peak memory) for the rehearsal record.
import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { fileURLToPath } from "node:url";

export const CIRCUIT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const CIRCUIT = "email_ballot_verifier";

/**
 * Command line of a rehearsal script. The build directory is `--build <dir>`, else the SV_BUILD_DIR environment
 * variable, else zk-email/circuits/build. It holds the compiled circuit (<CIRCUIT>.r1cs and
 * <CIRCUIT>_js/<CIRCUIT>.wasm); the dev zkey and its verification key are written next to them.
 */
export function rehearsalArgs(options = {}) {
  const { values, positionals } = parseArgs({ options: { build: { type: "string" }, ...options }, allowPositionals: true });
  const build = path.resolve(values.build ?? process.env.SV_BUILD_DIR ?? path.join(CIRCUIT_ROOT, "build"));
  return {
    values,
    positionals,
    build,
    r1cs: path.join(build, `${CIRCUIT}.r1cs`),
    wasm: path.join(build, `${CIRCUIT}_js`, `${CIRCUIT}.wasm`),
    zkey: path.join(build, "dev_final.zkey"),
    vkey: path.join(build, "dev_verification_key.json"),
  };
}

const GIB = 1024 ** 3;
const gib = (bytes) => `${(bytes / GIB).toFixed(2)} GiB`;

/** "1.23 GiB (1320702443 bytes)" */
export function sizeOf(file) {
  const { size } = fs.statSync(file);
  return `${gib(size)} (${size} bytes)`;
}

/** Peak resident memory of this process so far, snarkjs worker threads included (Node's maxRSS). */
export function peakMemory() {
  return gib(process.resourceUsage().maxRSS * 1024);
}
