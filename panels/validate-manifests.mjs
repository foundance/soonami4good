// CI and local check: validates every panels/<panel_id>/manifest.json (or the paths given) with
// panels/panel-manifest.mjs, and checks that the directory name equals panel_id.
// Usage: node panels/validate-manifests.mjs [manifest.json ...]
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { validatePanelManifest } from "./panel-manifest.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const files = process.argv.slice(2).length
  ? process.argv.slice(2)
  : fs.readdirSync(here, { withFileTypes: true })
      .filter((d) => d.isDirectory() && fs.existsSync(path.join(here, d.name, "manifest.json")))
      .map((d) => path.join(here, d.name, "manifest.json"));

let failed = 0;
for (const file of files) {
  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (err) {
    console.error(`FAIL ${file}: ${err.message}`);
    failed++;
    continue;
  }
  const { errors, warnings } = validatePanelManifest(manifest);
  const dir = path.basename(path.dirname(path.resolve(file)));
  if (manifest.panel_id !== dir) errors.push(`panel_id ${manifest.panel_id} does not match its directory ${dir}`);
  for (const w of warnings) console.warn(`warn ${file}: ${w}`);
  if (errors.length) {
    failed++;
    for (const e of errors) console.error(`FAIL ${file}: ${e}`);
  } else {
    console.log(`ok   ${file}`);
  }
}
if (files.length === 0) {
  console.error("no panel manifests found");
  process.exit(1);
}
process.exit(failed ? 1 : 0);
