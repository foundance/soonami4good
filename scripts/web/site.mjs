// rational-process-web: which pages are generated from which sources. Loads and checks the sources (the panel
// manifest and rational-process-web/deployments.json) and rewrites the generated regions of a page. Used by
// scripts/web-sync.mjs and by tests/web/rational-process-web.test.mjs.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { manifestPath, validatePanelManifest } from "../../panels/panel-manifest.mjs";
import { manifestMismatches, validateDeployments } from "./deployments.mjs";
import { regionNames, replaceRegion } from "./regions.mjs";
import { renderContracts, renderHeroPanel, renderHeroQuestions, renderPanelStatements, renderStyles } from "./render.mjs";

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

/** The site: its folder, its pages, the panel it presents and where the voting app is (relative links). */
export const SITE = Object.freeze({
  dir: "rational-process-web",
  pages: Object.freeze(["index.html", "landing-v2.html", "index-v3.html"]),
  panelId: "ai-2026-q4",
  appBase: "./app/",
  deployments: "deployments.json",
});

const readJson = (file) => JSON.parse(fs.readFileSync(file, "utf8"));

/** The panel manifest and the deployments, both validated and checked against each other. Throws on any problem. */
export function loadSources(root = REPO_ROOT, site = SITE) {
  const manifestFile = path.join(root, manifestPath(site.panelId));
  const deploymentsFile = path.join(root, site.dir, site.deployments);
  const manifest = readJson(manifestFile);
  const deployments = readJson(deploymentsFile);
  const errors = [
    ...validatePanelManifest(manifest).errors.map((e) => `${manifestPath(site.panelId)}: ${e}`),
    ...validateDeployments(deployments).map((e) => `${site.dir}/${site.deployments}: ${e}`),
  ];
  if (manifest.panel_id !== site.panelId) errors.push(`${manifestPath(site.panelId)}: panel_id is ${manifest.panel_id}`);
  if (!errors.length) errors.push(...manifestMismatches(deployments, manifest));
  if (errors.length) throw new Error(`rational-process-web sources are not valid:\n  ${errors.join("\n  ")}`);
  return { manifest, deployments };
}

/**
 * Pages whose hero-panel region is the compact questions card (the five statements) instead of the one-line
 * summary and link. The page keeps its own message next to the card.
 */
export const QUESTIONS_HERO_PAGES = Object.freeze(["index-v3.html"]);

/** Text of every generated region, with the note kept in its begin marker. `page` picks the hero variant. */
export function renderRegions({ manifest, deployments }, site = SITE, page) {
  const questionsHero = QUESTIONS_HERO_PAGES.includes(page);
  const fromManifest = `npm run web:sync; source: ${manifestPath(site.panelId)}`;
  return {
    styles: { note: "npm run web:sync; source: scripts/web/render.mjs", body: renderStyles() },
    "hero-panel": { note: fromManifest, body: questionsHero ? renderHeroQuestions(manifest) : renderHeroPanel(site, manifest) },
    "panel-statements": { note: fromManifest, body: renderPanelStatements(site, manifest) },
    contracts: { note: `npm run web:sync; source: ${site.dir}/${site.deployments}`, body: renderContracts(deployments) },
  };
}

/** A page with its generated regions rewritten. Every page carries every region exactly once. */
export function syncPage(html, regions) {
  const present = regionNames(html);
  const expected = Object.keys(regions);
  const unknown = present.filter((n) => !expected.includes(n));
  const missing = expected.filter((n) => !present.includes(n));
  if (unknown.length || missing.length) {
    throw new Error(`generated regions: unknown ${unknown.join(", ") || "none"}; missing ${missing.join(", ") || "none"}`);
  }
  return Object.entries(regions).reduce((out, [name, r]) => replaceRegion(out, name, r.body, r.note), html);
}

export const pagePath = (page, root = REPO_ROOT, site = SITE) => path.join(root, site.dir, page);

/** A page with LF line endings, and the line ending to write it back with (a Windows checkout may use CRLF). */
export function readPage(page, root = REPO_ROOT, site = SITE) {
  const raw = fs.readFileSync(pagePath(page, root, site), "utf8");
  return { text: raw.replace(/\r\n/g, "\n"), eol: raw.includes("\r\n") ? "\r\n" : "\n" };
}

export function writePage(page, text, eol, root = REPO_ROOT, site = SITE) {
  fs.writeFileSync(pagePath(page, root, site), eol === "\n" ? text : text.replace(/\n/g, eol));
}
