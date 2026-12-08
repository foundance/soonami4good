// rational-process-web: the panel statements are the main content and come from the panel manifest, the hero leads
// to the statements (voting app CTA in the top nav), and the Sepolia testnet and mainnet contract slots say "not deployed" until a real deployment
// (no address is invented). The generated regions of every site page must match their sources (npm run web:sync).
// No browser needed. Run from the repository root: npm run test:web
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { QUESTIONS_HERO_PAGES, SITE, REPO_ROOT, loadSources, readPage, renderRegions, syncPage } from "../../scripts/web/site.mjs";
import { configuredAddresses, manifestMismatches, validateDeployments } from "../../scripts/web/deployments.mjs";
import { appHref, renderContracts } from "../../scripts/web/render.mjs";
import { readRegion, regionNames, replaceRegion } from "../../scripts/web/regions.mjs";

const sources = loadSources();
const { manifest, deployments } = sources;
const APP = "./app/?panel=ai-2026-q4";
const read = (page) => readPage(page).text;
const hrefs = (html) => [...html.matchAll(/href="([^"]*)"/g)].map((m) => m[1].replace(/&amp;/g, "&"));
const decode = (s) => s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, "&");
const element = (html, re) => {
  const m = html.match(re);
  assert.ok(m, `missing ${re}`);
  return m[0];
};
const copy = (v) => JSON.parse(JSON.stringify(v));

test("the site presents the panel of the manifest, and its app links stay relative", () => {
  assert.equal(SITE.panelId, manifest.panel_id);
  assert.equal(appHref(SITE), APP);
  assert.equal(appHref(SITE, "results"), `${APP}&view=results`);
});

for (const page of SITE.pages) {
  test(`${page}: the panel statements are the main content, word for word from the manifest`, () => {
    const html = read(page);
    const main = html.indexOf('<main id="main">');
    assert.ok(main > html.indexOf("</header>"), "a main landmark after the hero");
    assert.ok(html.indexOf("</main>") > main, "the main landmark is closed");
    const first = html.slice(main).match(/<section[^>]*>/)[0];
    assert.match(first, /\sid="questions"/, "the statements are the first section of the main content");
    const section = element(html, /<section[^>]*\sid="questions"[\s\S]*?<\/section>/);
    assert.match(section, /aria-labelledby="questions-title"/);
    assert.match(section, new RegExp(`<h2 class="disp" id="questions-title">[^<]*${manifest.topic}[^<]*</h2>`), "the heading names the topic");
    const items = [...section.matchAll(/<li class="statement" id="statement-([^"]+)" data-question-id="([^"]+)">\s*<span[^>]*>[^<]*<\/span>\s*<p class="statement-text">([^<]*)<\/p>/g)];
    assert.deepEqual(items.map((m) => m[2]), manifest.questions.map((q) => q.id), "every statement, in the manifest's order");
    assert.deepEqual(items.map((m) => decode(m[3])), manifest.questions.map((q) => q.text), "the manifest's exact wording");
    for (const m of items) assert.equal(m[1], m[2], "each statement can be linked to by its id");
    const all = [...html.matchAll(/class="statement-text"/g)];
    assert.equal(all.length, manifest.questions.length, "no other statement text anywhere on the page");
    for (const lane of manifest.lanes) assert.ok(section.includes(lane.title), `who answers: ${lane.title}`);
    assert.ok(hrefs(section).includes(APP), "the statements lead into the voting app");
  });

  test(`${page}: the hero offers accessible navigation to the statements (voting app CTA is only in the top nav)`, () => {
    const html = read(page);
    assert.match(html, /<body>\s*<a class="skip-link" href="#questions">[^<]+<\/a>/, "a skip link is the first thing in the page");
    const hero = element(html, /<header class="hero[^"]*"[^>]*>[\s\S]*?<\/header>/);
    const nav = element(hero, /<nav class="hero-nav" aria-label="[^"]+">[\s\S]*?<\/nav>/);
    const links = [...nav.matchAll(/<a [^>]*href="([^"]*)"[^>]*>([^<]*)<\/a>/g)].map((m) => ({ href: m[1].replace(/&amp;/g, "&"), text: m[2].trim() }));
    assert.deepEqual(links.map((l) => l.href), ["#questions", `${APP}&view=enrol`]);
    for (const l of links) assert.ok(l.text.length > 3, `link ${l.href} has a descriptive text`);
    assert.match(nav, /<ul>[\s\S]*<\/ul>/, "the links are a list, announced with their count");
    assert.equal(links.filter((l) => l.href === APP).length, 0, "hero does not duplicate the Voting app primary CTA");
    assert.doesNotMatch(nav, /class="btn[^"]*"[^>]*href="\.\/app\//, "no voting-app button in the hero");
    const labels = [...html.matchAll(/<nav [^>]*aria-label="([^"]+)"/g)].map((m) => m[1]);
    assert.equal(new Set(labels).size, labels.length, `every navigation landmark has its own label: ${labels.join(", ")}`);
    assert.equal([...html.matchAll(/<nav(?![^>]*aria-label=)[^>]*>/g)].length, 0, "no unlabelled navigation landmark");
  });

  test(`${page}: the header keeps one Voting app CTA; statements and contracts stay reachable`, () => {
    const html = read(page);
    const nav = element(html, /<nav class="top-actions"[\s\S]*?<\/nav>/);
    const links = hrefs(nav);
    for (const target of ["#questions", APP, "#contracts"]) assert.ok(links.includes(target), `header links to ${target}`);
    const primary = [...nav.matchAll(/<a class="btn[^"]*" href="([^"]*)"/g)].map((m) => m[1].replace(/&amp;/g, "&"));
    assert.deepEqual(primary, [APP], "exactly one primary button in the top nav: Voting app");
    assert.equal(links.filter((h) => h === APP).length, 1, "Voting app href appears once in the top nav");
    assert.ok(hrefs(element(html, /<footer>[\s\S]*?<\/footer>/)).includes(APP), "footer links to the voting app");
    for (const h of hrefs(html).filter((x) => x.startsWith("./app"))) assert.ok(h.startsWith(APP), `app link ${h} names the panel`);
    for (const h of hrefs(html).filter((x) => x.startsWith("#") && x.length > 1)) {
      assert.match(html, new RegExp(`\\sid="${h.slice(1)}"`), `in-page link ${h} has a target`);
    }
  });

  test(`${page}: contract slots show DEMO Sepolia addresses; mainnet stays undeployed`, () => {
    const html = read(page);
    const json = html.match(/<script type="application\/json" id="deployments">([\s\S]*?)<\/script>/g);
    assert.equal(json.length, 1, "one JSON block for the addresses");
    const d = JSON.parse(json[0].replace(/^<script[^>]*>|<\/script>$/g, ""));
    assert.deepEqual(d, deployments, "the page's JSON block is rational-process-web/deployments.json");
    assert.deepEqual(Object.keys(d.networks), ["sepolia", "mainnet"]);
    assert.equal(d.networks.sepolia.chain_id, 11155111);
    assert.equal(d.networks.mainnet.chain_id, 1);
    for (const net of Object.values(d.networks)) {
      assert.deepEqual(Object.keys(net.contracts), ["panel_registry", "groth16_verifier", "dao_vault"]);
    }
        // State on 2026-12-08: DEMO Sepolia broadcast only (DevSetup verifier + DemoSafeTreasury). Mainnet stays null.
    const configured = new Set(configuredAddresses(d).map((c) => c.address.toLowerCase()));
    assert.equal(configured.size, 3, "Sepolia demo has panel_registry, groth16_verifier, dao_vault");
    assert.equal(d.networks.mainnet.contracts.panel_registry, null);
    assert.equal(d.networks.mainnet.contracts.groth16_verifier, null);
    assert.equal(d.networks.mainnet.contracts.dao_vault, null);
    assert.match(d.note, /DEMO|not a trusted setup/i);
    const cells = [...html.matchAll(/<td data-network="(sepolia|mainnet)" data-contract="([a-z0-9_]+)">([\s\S]*?)<\/td>/g)];
    assert.equal(cells.length, 6, "three contracts on two networks");
    for (const [, net, contract, body] of cells) {
      const addr = d.networks[net].contracts[contract];
      if (addr === null) assert.match(body, net === "sepolia" ? /Not yet deployed/ : /Reserved: not deployed/);
      else {
        assert.match(body, new RegExp(addr, "i"), `${net}.${contract} cell links the configured address`);
        assert.match(body, /sepolia\.etherscan\.io\/address\//i);
      }
    }
    for (const [addr] of html.matchAll(/0x[0-9a-fA-F]{40}(?![0-9a-fA-F])/g)) {
      assert.ok(configured.has(addr.toLowerCase()), `address ${addr} on the page is not a configured deployment`);
    }
    assert.match(html, /DEMO|demo \/ not production|not a trusted setup/i);
  });

  test(`${page}: the generated regions match the manifest and deployments.json (run npm run web:sync)`, () => {
    const html = read(page);
    assert.deepEqual(regionNames(html), ["styles", "hero-panel", "panel-statements", "contracts"]);
    assert.equal(syncPage(html, renderRegions(sources, SITE, page)), html);
  });

  test(`${page}: stays a static page without external requests, em dashes or broken punctuation`, () => {
    const html = read(page);
    assert.doesNotMatch(html, /<script[^>]+src=/i, "no external scripts");
    assert.doesNotMatch(html, /<link[^>]+href="https?:/i, "no external stylesheets or fonts");
    assert.doesNotMatch(html, /\ssrc="https?:/i, "no external images");
    assert.doesNotMatch(html, /\u2014/, "no em dash");
    assert.doesNotMatch(html, / , {2}/, "no ' ,  ' left over from an earlier em dash replacement");
  });
}

for (const page of QUESTIONS_HERO_PAGES) {
  test(`${page}: the hero is the compact questions card (the five statements) beside the message`, () => {
    const html = read(page);
    const hero = element(html, /<header class="hero[^"]*"[^>]*>[\s\S]*?<\/header>/);
    const card = element(hero, /<aside class="hero-card"[^>]*>[\s\S]*?<\/aside>/);
    assert.match(card, /<!-- generated:hero-panel /, "the card's statements are generated from the manifest");
    const items = [...card.matchAll(/<li data-question-id="([^"]+)"><span class="qn">[^<]*<\/span><span class="qt">([^<]*)<\/span><\/li>/g)];
    assert.equal(manifest.questions.length, 5);
    assert.deepEqual(items.map((m) => m[1]), manifest.questions.map((q) => q.id), "all five statements, in the manifest's order");
    assert.deepEqual(items.map((m) => decode(m[2])), manifest.questions.map((q) => q.text), "the manifest's exact wording");
    const message = element(hero, /<div class="hero-main">[\s\S]*?<\/div>\s*<\/div>\s*<div class="partnerstrip">/);
    assert.match(message, /<h1>[\s\S]*<\/h1>/, "the message sits beside the questions card");
    assert.ok(hero.indexOf(card) < hero.search(/<h1>/), "the questions card comes before the message (left on desktop, above on mobile)");
    assert.doesNotMatch(hero, /class="big">42</, "no Why 42 card in the index-v3 hero");
    assert.equal([...hero.matchAll(/href="\.\/app\/?[^"]*"/g)].filter((m) => m[0] === `href="${APP}"`).length, 0, "no Voting app button in the hero");
  });

  test(`${page}: the navbar and the sections below the hero match index.html`, () => {
    const v3 = read(page);
    const idx = read("index.html");
    const topbar = (h) => element(h, /<div class="topbar">[\s\S]*?\n<\/div>\n/);
    assert.equal(topbar(v3), topbar(idx), "same top navigation");
    const below = (h) => h.slice(h.indexOf('<main id="main">'));
    assert.equal(below(v3), below(idx), "same main content, contracts and footer");
  });
}

test("deployments.json: chains and explorers are fixed, a slot is null or a well-formed address", () => {
  assert.deepEqual(validateDeployments(deployments), []);
  const bad = copy(deployments);
  bad.networks.sepolia.contracts.panel_registry = "0x1234";
  bad.networks.mainnet.chain_id = 5;
  bad.networks.mainnet.explorer = "https://example.org/address/";
  assert.deepEqual(validateDeployments(bad), [
    "sepolia.contracts.panel_registry must be null or a 0x address",
    "mainnet.chain_id must be 1",
    "mainnet.explorer must be https://etherscan.io/address/",
  ]);
  const extra = copy(deployments);
  extra.networks.sepolia.contracts.token = null;
  assert.match(validateDeployments(extra)[0], /sepolia.contracts must be exactly panel_registry, groth16_verifier, dao_vault/);
  const swapped = { note: deployments.note, networks: { mainnet: deployments.networks.mainnet, sepolia: deployments.networks.sepolia } };
  assert.match(validateDeployments(swapped)[0], /networks must be exactly sepolia, mainnet/);
});

test("a configured address shows with its explorer link; the other slots keep their placeholder", () => {
  // A throw-away value made here, never written to a page: it only exercises the renderer.
  const addr = "0x" + "ab".repeat(20);
  const d = copy(deployments);
  d.networks.sepolia.contracts.panel_registry = addr;
  d.networks.sepolia.contracts.groth16_verifier = null;
  d.networks.sepolia.contracts.dao_vault = null;
  assert.deepEqual(validateDeployments(d), []);
  const html = renderContracts(d);
  assert.match(html, new RegExp(`<td data-network="sepolia" data-contract="panel_registry"><a class="addr" href="https://sepolia\\.etherscan\\.io/address/${addr}"[^>]*>${addr}</a></td>`));
  assert.match(html, /<td data-network="mainnet" data-contract="panel_registry"><span class="addr-empty">Reserved: not deployed<\/span><\/td>/);
  assert.match(html, /<td data-network="sepolia" data-contract="dao_vault"><span class="addr-empty">Not yet deployed<\/span><\/td>/);
  assert.doesNotMatch(html, /Nothing has been deployed/);
});

test("the website and the panel manifest must name the same contracts on the manifest's chain", () => {
  assert.deepEqual(manifestMismatches(deployments, manifest), []);
  const addr = "0x" + "cd".repeat(20);
  const m = copy(manifest);
  m.config.chain_id = 11155111;
  m.config.registry_address = addr;
  const siteReg = deployments.networks.sepolia.contracts.panel_registry;
  assert.deepEqual(manifestMismatches(deployments, m), [
    `${m.panel_id}: config.registry_address (${addr}) differs from the site's sepolia.panel_registry (${siteReg})`,
  ]);
  const d = copy(deployments);
  d.networks.sepolia.contracts.panel_registry = addr.toUpperCase().replace("0X", "0x");
  assert.deepEqual(manifestMismatches(d, m), [], "addresses compare without case");
  m.config.chain_id = 31337; // a local test chain is not on the website
  assert.deepEqual(manifestMismatches(deployments, m), []);
});

test("generated regions: only the marked text changes, and every page carries every region once", () => {
  const page = [
    "<p>before</p>",
    "  <!-- generated:demo (old note) -->",
    "  <p>old</p>",
    "  <!-- /generated:demo -->",
    "/* generated:demo-css (x) */",
    ".a{}",
    "/* /generated:demo-css */",
    "<p>after</p>",
  ].join("\n");
  const next = replaceRegion(page, "demo", "<p>new</p>\n<p>two</p>", "new note");
  assert.equal(next.split("\n")[0], "<p>before</p>");
  assert.equal(readRegion(next, "demo"), "  <p>new</p>\n  <p>two</p>\n", "indented like its begin marker");
  assert.match(next, /  <!-- generated:demo \(new note\) -->\n/);
  assert.equal(readRegion(next, "demo-css"), ".a{}\n", "a region whose name starts like another one is separate");
  assert.ok(next.endsWith("<p>after</p>"));
  assert.throws(() => syncPage(page, { demo: { body: "", note: "" } }), /unknown demo-css/);
  assert.throws(() => syncPage(page, { demo: { body: "", note: "" }, "demo-css": { body: "", note: "" }, other: { body: "", note: "" } }), /missing other/);
  assert.throws(() => readRegion(page + "\n" + page, "demo"), /exactly one generated region "demo", found 2/);
});

test("deployments.json and every site page live in the site folder", () => {
  for (const f of [SITE.deployments, ...SITE.pages]) assert.ok(fs.existsSync(path.join(REPO_ROOT, SITE.dir, f)), f);
});
