// HTML and CSS of the generated regions of rational-process-web: the panel statements and the hero navigation
// (from the panel manifest), the contract addresses (from rational-process-web/deployments.json) and the styles of
// those blocks. Both pages get the same markup; each page's own CSS decides only the surrounding band.
// Pure functions: data in, text out.
import { CONTRACT_KEYS, NETWORKS, configuredAddresses } from "./deployments.mjs";

const ENTITIES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
/** For attribute values. */
export const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ENTITIES[c]);
/** For text between tags. */
export const escapeText = (s) => String(s).replace(/[&<>]/g, (c) => ENTITIES[c]);

const WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"];
/** "five" for 5 (digits above twelve); `capital` gives "Five". */
export function numberWord(n, { capital = false } = {}) {
  const w = WORDS[n] ?? String(n);
  return capital ? w.charAt(0).toUpperCase() + w.slice(1) : w;
}

/** Relative link into the voting app for the site's panel; `view` is "results" or "enrol" (or none). */
export function appHref(site, view) {
  return `${site.appBase}?panel=${encodeURIComponent(site.panelId)}${view ? `&view=${encodeURIComponent(view)}` : ""}`;
}

/**
 * Label shown right after the text of every link into the voting app while the panel is a demo
 * (manifest status "demo"), so visitors see that the app is a demo app. Empty for any other status.
 */
export function demoTag(manifest) {
  return manifest?.status === "demo" ? " (demo)" : "";
}

const STATUS_NOTE = {
  demo: "Demo panel: you can try the voting app, but no ballot is recorded on a blockchain yet.",
  draft: "Draft panel: the statements can still change before voting opens.",
  frozen: "The statements of this panel are final.",
};

const CONTRACT_INFO = {
  panel_registry: { name: "PanelRegistry", role: "The ballot box: checks each proof and the voter's signature, one ballot per voter and lane." },
  groth16_verifier: { name: "Groth16Verifier", role: "Checks the eligibility proofs. It comes from the trusted-setup ceremony, which has not been held yet." },
  dao_vault: { name: "DAO vault (Safe)", role: "Pays the gas of sponsored ballots (invited academics and think tanks) in batches." },
};
const PLACEHOLDER = { sepolia: "Not yet deployed", mainnet: "Reserved: not deployed" };

/** Short lede and the hero's way into the statements. The voting app CTA lives in the top nav only (one place). */
export function renderHeroPanel(site, manifest) {
  const n = manifest.questions.length;
  const link = (cls, href, text) => `    <li><a class="${cls}" href="${escapeHtml(href)}">${escapeText(text)}</a></li>`;
  return [
    `<p class="hero-panel-lede">${escapeText(`${numberWord(n, { capital: true })} statements on ${manifest.topic}, answered side by side by ${numberWord(manifest.lanes.length)} groups.`)}</p>`,
    `<nav class="hero-nav" aria-label="Panel statements">`,
    `  <ul>`,
    link("btn", "#questions", `Read the ${numberWord(n)} statements`),
    link("hero-link", appHref(site, "enrol"), `Enrol for anonymous voting${demoTag(manifest)}`),
    `  </ul>`,
    `</nav>`,
  ].join("\n");
}

/**
 * index-v3 hero: the compact questions card of the earlier hero, filled with the panel's statements (word for word
 * from the manifest). The message sits next to it in the page's own markup.
 */
export function renderHeroQuestions(manifest) {
  const qs = manifest.questions;
  const pad = Math.max(2, String(qs.length).length);
  return [
    `<p class="qlabel" id="qhead">${escapeText(`${numberWord(qs.length, { capital: true })} statements on ${manifest.topic}`)}</p>`,
    `<ol class="qlist">`,
    ...qs.map((q, i) =>
      `  <li data-question-id="${escapeHtml(q.id)}"><span class="qn">${String(i + 1).padStart(pad, "0")}</span><span class="qt">${escapeText(q.text)}</span></li>`),
    `</ol>`,
  ].join("\n");
}

/** The panel's statements, how they are answered and by whom, its status, and the way into the voting app. */
export function renderPanelStatements(site, manifest) {
  const qs = manifest.questions;
  const [lo, hi] = manifest.answer_format.position_scale;
  const noOpinion = manifest.answer_format.weights.includes("none") ? " You may also answer that you have no opinion." : "";
  const pad = Math.max(2, String(qs.length).length);
  const lede = manifest.intro ?? manifest.description;
  return [
    `<div class="sechead">`,
    `  <p class="secnum">Panel &middot; ${escapeText(manifest.topic)}</p>`,
    `  <h2 class="disp" id="questions-title">${escapeText(`${numberWord(qs.length, { capital: true })} statements on ${manifest.topic}`)}</h2>`,
    ...(lede ? [`  <p class="lede">${escapeText(lede)}</p>`] : []),
    `</div>`,
    `<ol class="statements" role="list" aria-labelledby="questions-title">`,
    ...qs.flatMap((q, i) => [
      `  <li class="statement" id="statement-${escapeHtml(q.id)}" data-question-id="${escapeHtml(q.id)}">`,
      `    <span class="statement-no" aria-hidden="true">${String(i + 1).padStart(pad, "0")}</span>`,
      `    <p class="statement-text">${escapeText(q.text)}</p>`,
      `  </li>`,
    ]),
    `</ol>`,
    `<div class="panel-facts">`,
    `  <div>`,
    `    <h3>How you answer</h3>`,
    `    <p>${escapeText(`For each statement you choose where you stand, from ${lo} (strongly disagree) to ${hi} (strongly agree), and how strongly you hold that view.${noOpinion}`)}</p>`,
    `  </div>`,
    `  <div>`,
    `    <h3>Who answers</h3>`,
    `    <ul class="panel-groups">`,
    ...manifest.lanes.map((l) =>
      `      <li><b>${escapeText(l.title)}${l.status === "demo" ? ' <span class="badge">demo</span>' : ""}</b> ${escapeText(l.summary)}</li>`),
    `    </ul>`,
    `  </div>`,
    `</div>`,
    `<p class="panel-status">${escapeText(STATUS_NOTE[manifest.status])}</p>`,
    `<nav class="statements-cta" aria-label="Answer the statements">`,
    `  <a class="btn" href="${escapeHtml(appHref(site))}">Answer in the voting app${demoTag(manifest)}</a>`,
    `  <a class="btn ghost" href="${escapeHtml(appHref(site, "results"))}">See the live results${demoTag(manifest)}</a>`,
    `</nav>`,
  ].join("\n");
}

/** The contracts section (a table for Sepolia and mainnet) and the page's machine-readable JSON block. */
export function renderContracts(deployments) {
  const anyDeployed = configuredAddresses(deployments).length > 0;
  const cell = (n, c) => {
    const address = deployments.networks[n.key].contracts[c];
    const body = address
      ? `<a class="addr" href="${escapeHtml(n.explorer + address)}" target="_blank" rel="noopener noreferrer">${escapeText(address)}</a>`
      : `<span class="addr-empty">${PLACEHOLDER[n.key]}</span>`;
    return `            <td data-network="${n.key}" data-contract="${c}">${body}</td>`;
  };
  const json = JSON.stringify(deployments, null, 2).replace(/</g, "\\u003c");
  return [
    `<section class="band sunk" id="contracts" aria-labelledby="contracts-title">`,
    `  <div class="wrap">`,
    `    <div class="sechead">`,
    `      <p class="secnum">On-chain &middot; Smart contracts</p>`,
    `      <h2 class="disp" id="contracts-title">Check the contracts yourself.</h2>`,
    `      <p class="lede">Ballots are recorded by public smart contracts on Ethereum, first on the Sepolia testnet, then on mainnet. Each address appears here once its contract is deployed, with a link to the block explorer.</p>`,
    `    </div>`,
    `    <div class="deploy-wrap">`,
    `      <table class="deploy-table" id="deployment-table">`,
    `        <caption class="sr-only">Smart-contract addresses on the Sepolia testnet and on Ethereum mainnet</caption>`,
    `        <thead>`,
    `          <tr><th scope="col">Contract</th>${NETWORKS.map((n) => `<th scope="col">${escapeText(deployments.networks[n.key].label)}<small>chain ${n.chain_id}</small></th>`).join("")}</tr>`,
    `        </thead>`,
    `        <tbody>`,
    ...CONTRACT_KEYS.flatMap((c) => [
      `          <tr>`,
      `            <th scope="row"><b>${escapeText(CONTRACT_INFO[c].name)}</b><small>${escapeText(CONTRACT_INFO[c].role)}</small></th>`,
      ...NETWORKS.map((n) => cell(n, c)),
      `          </tr>`,
    ]),
    `        </tbody>`,
    `      </table>`,
    `    </div>`,
    `    <p class="deploy-note">${anyDeployed
      ? "Each address links to the block explorer, where anyone can read the contract and every ballot it recorded. A slot without an address is not deployed."
      : "Nothing has been deployed to Sepolia or to mainnet yet, so no address is shown. Until then the voting app runs a demo panel and cannot record a ballot on-chain."}</p>`,
    `  </div>`,
    `</section>`,
    `<script type="application/json" id="deployments">`,
    json,
    `</script>`,
  ].join("\n");
}

/** Styles of the generated blocks, the same in both pages. Uses the pages' colour and font variables. */
export function renderStyles() {
  return `/* Skip link and screen-reader-only text */
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.skip-link{position:absolute;left:12px;top:-80px;z-index:50;background:var(--paper);color:var(--ink);font-weight:600;
  padding:10px 16px;border:2px solid var(--warm);border-radius:8px;text-decoration:none}
.skip-link:focus{top:12px}
/* Hero: the panel in one line and the way into the statements (voting app CTA is in the top nav) */
.hero-panel-lede{color:var(--dim);font-size:clamp(1rem,1.8vw,1.18rem);line-height:1.5;max-width:60ch}
.hero-nav ul{display:flex;flex-wrap:wrap;align-items:center;gap:12px 18px;list-style:none;margin:0;padding:0}
.hero-link{color:var(--bright);font-weight:600;text-decoration:underline;text-underline-offset:4px;padding:8px 2px}
.hero-link:hover{color:var(--paper)}
.hero-link:focus-visible{outline:3px solid var(--warm);outline-offset:3px;border-radius:4px}
/* Panel statements */
.statements{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:16px;list-style:none;margin:0;padding:0}
.statement{display:grid;grid-template-columns:auto 1fr;gap:16px;align-items:start;background:var(--surface);
  border:1px solid var(--line);border-radius:16px;padding:22px 24px 24px}
.statement-no{font-family:var(--mono);font-size:.78rem;letter-spacing:.12em;color:var(--accent);padding-top:5px}
.statement-text{font-family:var(--display);font-weight:600;font-size:clamp(1.12rem,2vw,1.32rem);line-height:1.3;
  letter-spacing:-.01em;color:var(--ink);text-wrap:pretty}
.dark .statement{background:var(--ink-2);border-color:var(--line-dark);box-shadow:inset 0 1px 0 rgba(95,184,174,.18)}
.dark .statement-no{color:#E8A06A}
.dark .statement-text{color:var(--paper)}
.panel-facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:22px 40px;margin-top:clamp(28px,4vw,40px)}
.panel-facts h3{font-size:1.05rem;margin-bottom:8px}
.panel-facts p,.panel-groups li{color:var(--soft);font-size:.96rem;max-width:62ch}
.dark .panel-facts p,.dark .panel-groups li{color:var(--dim)}
.panel-groups{display:grid;gap:10px}
.panel-groups b{display:block;color:var(--ink)}
.dark .panel-groups b{color:var(--paper)}
.badge{font-family:var(--mono);font-size:.62rem;font-weight:500;letter-spacing:.1em;text-transform:uppercase;
  border:1px solid currentColor;border-radius:999px;padding:1px 7px;margin-left:6px;vertical-align:2px}
.panel-status{margin-top:24px;font-size:.9rem;color:var(--muted)}
.dark .panel-status{color:var(--dim)}
.statements-cta{display:flex;flex-wrap:wrap;gap:12px;margin-top:20px}
/* Smart-contract addresses */
.deploy-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:14px;background:var(--surface)}
.deploy-table{width:100%;border-collapse:collapse;font-size:.92rem;min-width:560px}
.deploy-table th,.deploy-table td{padding:13px 16px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
.deploy-table tbody tr:last-child th,.deploy-table tbody tr:last-child td{border-bottom:0}
.deploy-table thead th{font-family:var(--mono);font-size:.66rem;letter-spacing:.12em;text-transform:uppercase;color:var(--soft);font-weight:500}
.deploy-table tbody th{font-weight:400}
.deploy-table small{display:block;color:var(--soft);font-size:.8rem;margin-top:2px}
.deploy-table thead small{font-size:.66rem;font-weight:400;letter-spacing:.06em;text-transform:none;color:var(--muted)}
.deploy-table .addr{font-family:var(--mono);font-size:.78rem;overflow-wrap:anywhere}
.deploy-table .addr-empty{font-family:var(--mono);font-size:.76rem;color:var(--soft);border:1px dashed var(--line);border-radius:6px;padding:3px 8px;display:inline-block}
.deploy-note{font-size:.9rem;color:var(--soft);margin-top:14px;max-width:74ch}`;
}
