# rational-process-web

The public site of The Rational Process: `index.html` (the campaign page), `landing-v2.html` (the alternative
design; `index.html?hero=v2` now redirects there), and `index-v3.html` (the same navbar and
page as `index.html`, with the earlier compact hero: the five statements in a card beside the message). All are static, self-contained pages: no external scripts, fonts or images, no cookies, no
tracking. Tested by `npm run test:web` (repository root).

## What a visitor sees first

The hero says what the current panel is about and links to its statements (`#questions`), with a quiet enrolment
link. The primary Voting app CTA lives once in the top navigation (not duplicated as a button row in the hero).
The first section of the main content is the panel itself: its statements word for word, how they are answered and
who answers them. Live results stay reachable from the statements section and the footer. Technical detail (signed
emails, zero-knowledge proofs, contracts) is kept short and links to the source code. A skip link leads keyboard
and screen reader users straight to the statements.

## One source for each fact: generated regions

Parts of both pages are written by `npm run web:sync` (`scripts/web-sync.mjs`) between markers such as
`<!-- generated:panel-statements (...) -->` and `<!-- /generated:panel-statements -->`. Do not edit inside the
markers: change the source and run `npm run web:sync`. Everything outside the markers is hand-written.

| Region | Content | Source |
|---|---|---|
| `hero-panel` | the hero's one-line summary and link to the statements; in `index-v3.html`, the questions card with the five statements | `panels/ai-2026-q4/manifest.json` (topic, number of statements and groups; the statements themselves for `index-v3.html`) |
| `panel-statements` | the content of the `#questions` section | the same manifest: `intro`, `questions`, `answer_format`, `lanes`, `status` |
| `contracts` | the `#contracts` section and the `#deployments` JSON block | `rational-process-web/deployments.json` |
| `styles` | the CSS of the blocks above | `scripts/web/render.mjs` |

`npm run test:web` fails when a page is out of date with its sources (`node scripts/web-sync.mjs --check` reports the
same) or when a statement on a page differs from the manifest's wording. The panel (`ai-2026-q4`) and the address of
the voting app (`./app/`) are set once, in `scripts/web/site.mjs`.

## Links to the voting app

Every link to the voting app is relative: `./app/?panel=ai-2026-q4`, with `&view=results` for the live results
and `&view=enrol` for enrolment (the voter secret for anonymous voting). The bare Voting app URL is the primary
button in the top nav. Results and answer CTAs also appear in the statements section (`#questions`) and the footer;
enrolment appears as a quiet hero link.

Deployment layout this assumes (an owner go-step; nothing is deployed by this repository):

| Path on the site | Content |
|---|---|
| `/` | `index.html`, `landing-v2.html`, `index-v3.html` and the two `Bildschirmfoto-logo*.png` files; `deployments.json` is optional (the pages already carry the same data) |
| `/app/` | `Scientific_Vote_App.html` served as `index.html`, with `zk-prover.worker.js`, `panels/` and `zk-email/client/src/` next to it (the app imports them relative to its own address) |

If the app is hosted elsewhere, change `appBase` in `scripts/web/site.mjs` and the hand-written app links in the
pages (the test checks that every app link uses one prefix and names the panel). Google sign-in in the app returns
to the app's own address, so that address (for example `https://rationalprocess.org/app/`) must be listed in the
relay's `GOOGLE_REDIRECT_URIS` and as an authorized redirect URI of the Google OAuth client.

## Smart-contract addresses

The pages hold the addresses in one JSON block, `<script type="application/json" id="deployments">`, written from
`deployments.json`, for the Sepolia testnet (chain 11155111) and Ethereum mainnet (chain 1): `panel_registry`
(PanelRegistry, the ballot box), `groth16_verifier` (from the trusted-setup ceremony) and `dao_vault` (the Safe
that pays sponsored ballots). The table next to it is rendered from the same data, so the pages need no script for it.

**Nothing is deployed yet.** Every value is `null`, and the table says "Not yet deployed" (Sepolia) and
"Reserved: not deployed" (mainnet). Only after a contract is deployed and verified on the block explorer:

1. put its address in `rational-process-web/deployments.json`;
2. if the panel manifest names that chain (`config.chain_id`, or `gas_policy.vault.chain_id` for the vault), set
   the same address there (`config.registry_address`, `config.verifier_address`, `gas_policy.vault.address`); the
   test refuses a website and a manifest that name different contracts;
3. run `npm run web:sync`: the table then links the address to `sepolia.etherscan.io` or `etherscan.io`;
4. update the pin in `tests/web/rational-process-web.test.mjs` that says nothing is deployed yet.

The test also refuses any address-shaped string on a page that is not a configured value, so an invented address
cannot slip in. The verifier of a development rehearsal (`DevSetupGroth16Verifier`, single contributor) is never
listed here: only a verifier from the multi-party ceremony is.
