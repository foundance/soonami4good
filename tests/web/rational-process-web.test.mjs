// rational-process-web: navigation to the voting app, and the smart-contract address slots (Sepolia testnet and
// mainnet). Nothing is deployed, so every slot must say so and no address may appear that looks like a deployment.
// No browser needed. Run from the repository root: npm run test:web
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "rational-process-web");
const PAGES = ["index.html", "landing-v2.html"];
const APP = "./app/?panel=ai-2026-q4";
const read = (f) => fs.readFileSync(path.join(root, f), "utf8");
const hrefs = (html) => [...html.matchAll(/href="([^"]*)"/g)].map((m) => m[1].replace(/&amp;/g, "&"));

for (const page of PAGES) {
  test(`${page}: the header navigation links to the voting app, its live results and the contracts`, () => {
    const html = read(page);
    const nav = html.match(/<nav class="top-actions"[\s\S]*?<\/nav>/);
    assert.ok(nav, "header navigation");
    const links = hrefs(nav[0]);
    assert.ok(links.includes(APP), "voting app");
    assert.ok(links.includes(`${APP}&view=results`), "live results");
    assert.ok(links.includes("#contracts"), "contracts");
    assert.match(html, /<section class="band sunk" id="contracts">/, "the #contracts target exists");
    const app = hrefs(html).filter((h) => h.startsWith("./app"));
    assert.ok(app.length >= 4, "the app is reachable from the header, the hero, the contracts section and the footer");
    for (const h of app) assert.ok(h.startsWith(`${APP}`), `app link ${h} names the panel`);
    assert.ok(hrefs(html).includes(`${APP}&view=enrol`), "enrolment for anonymous voting");
  });

  test(`${page}: contract slots for Sepolia and mainnet say "not deployed"; no address is invented`, () => {
    const html = read(page);
    const json = html.match(/<script type="application\/json" id="deployments">([\s\S]*?)<\/script>/);
    assert.ok(json, "one place for the addresses");
    const d = JSON.parse(json[1]);
    assert.deepEqual(Object.keys(d.networks), ["sepolia", "mainnet"]);
    assert.equal(d.networks.sepolia.chain_id, 11155111);
    assert.equal(d.networks.mainnet.chain_id, 1);
    const configured = new Set();
    for (const [name, net] of Object.entries(d.networks)) {
      assert.deepEqual(Object.keys(net.contracts), ["panel_registry", "groth16_verifier", "dao_vault"]);
      for (const [k, v] of Object.entries(net.contracts)) {
        assert.ok(v === null || /^0x[0-9a-fA-F]{40}$/.test(v), `${name}.${k} is null or an address`);
        if (v) configured.add(v.toLowerCase());
      }
      assert.match(net.explorer, /^https:\/\/(sepolia\.)?etherscan\.io\/address\/$/);
    }
    // State on 2026-12-07: nothing has been broadcast to Sepolia or mainnet. Change this together with the first
    // real, verified deployment, never before it.
    assert.equal(configured.size, 0, "no contract is deployed yet, so every slot is null");
    const cells = [...html.matchAll(/<td data-network="(sepolia|mainnet)" data-contract="([a-z0-9_]+)">([\s\S]*?)<\/td>/g)];
    assert.equal(cells.length, 6, "three contracts on two networks");
    for (const [, net, contract, body] of cells) {
      if (d.networks[net].contracts[contract] === null) assert.match(body, net === "sepolia" ? /Not yet deployed/ : /Reserved: not deployed/);
    }
    for (const [addr] of html.matchAll(/0x[0-9a-fA-F]{40}(?![0-9a-fA-F])/g)) {
      assert.ok(configured.has(addr.toLowerCase()), `address ${addr} on the page is not a configured deployment`);
    }
    assert.match(html, /Nothing has been deployed to Sepolia or to mainnet yet/);
    assert.match(html, /\^0x\[0-9a-fA-F\]\{40\}\$/, "the renderer only shows well-formed addresses");
  });

  test(`${page}: stays a static page without external requests or em dashes`, () => {
    const html = read(page);
    assert.doesNotMatch(html, /<script[^>]+src=/i, "no external scripts");
    assert.doesNotMatch(html, /<link[^>]+href="https?:/i, "no external stylesheets or fonts");
    assert.doesNotMatch(html, /\ssrc="https?:/i, "no external images");
    assert.doesNotMatch(html, /\u2014/, "no em dash");
  });
}
