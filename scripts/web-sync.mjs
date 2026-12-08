// Rewrites the generated regions of the rational-process-web pages from their sources: the panel statements and the
// hero navigation from panels/<panel_id>/manifest.json, the contract addresses from
// rational-process-web/deployments.json. Everything outside the generated regions stays hand-written.
//
//   npm run web:sync                     rewrite both pages
//   node scripts/web-sync.mjs --check    exit 1 if a page is out of date (nothing is written)
import { SITE, loadSources, readPage, renderRegions, syncPage, writePage } from "./web/site.mjs";

const check = process.argv.includes("--check");
const sources = loadSources();
let stale = 0;
for (const page of SITE.pages) {
  const { text, eol } = readPage(page);
  const next = syncPage(text, renderRegions(sources, SITE, page));
  if (next === text) {
    console.log(`up to date  ${SITE.dir}/${page}`);
  } else if (check) {
    stale++;
    console.error(`OUT OF DATE ${SITE.dir}/${page}: run npm run web:sync`);
  } else {
    writePage(page, next, eol);
    console.log(`rewrote     ${SITE.dir}/${page}`);
  }
}
if (stale) process.exit(1);
