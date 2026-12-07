# rational-process-web

The public site of The Rational Process: `index.html` (default hero; `?hero=v2` shows the alternative hero) and
`landing-v2.html`. Both are static, self-contained pages: no external scripts, fonts or images, no cookies, no
tracking. Tested by `npm run test:web` (repository root).

## Links to the voting app

Every link to the voting app is relative: `./app/?panel=ai-2026-q4`, with `&view=results` for the live results
and `&view=enrol` for enrolment (the voter secret for anonymous voting). They appear in the header, the hero, the
"Voting app and contracts" section (`#contracts`) and the footer.

Deployment layout this assumes (an owner go-step; nothing is deployed by this repository):

| Path on the site | Content |
|---|---|
| `/` | `index.html` (and its two `Bildschirmfoto-logo*.png` files) |
| `/app/` | `Scientific_Vote_App.html` served as `index.html`, with `zk-prover.worker.js`, `panels/` and `zk-email/client/src/` next to it (the app imports them relative to its own address) |

If the app is hosted elsewhere, change the `./app/` prefix in both pages (the test checks that every app link
uses one prefix and names the panel). Google sign-in in the app returns to the app's own address, so that address
(for example `https://rationalprocess.org/app/`) must be listed in the relay's `GOOGLE_REDIRECT_URIS` and as an
authorized redirect URI of the Google OAuth client.

## Smart-contract addresses

Both pages hold the addresses in one JSON block, `<script type="application/json" id="deployments">`, for the
Sepolia testnet (chain 11155111) and Ethereum mainnet (chain 1): `panel_registry` (PanelRegistry, the ballot
box), `groth16_verifier` (from the trusted-setup ceremony) and `dao_vault` (the Safe that pays sponsored ballots).

**Nothing is deployed yet.** Every value is `null`, and the table says "Not yet deployed" (Sepolia) and
"Reserved: not deployed" (mainnet). After a deployment has happened and the contract is verified on the block
explorer, replace the `null` with the address in both pages; the page then shows it with a link to
`sepolia.etherscan.io` or `etherscan.io`, and update `tests/web/rational-process-web.test.mjs`, which pins the
current state (nothing deployed). Do not fill in an address before the contract exists. The test also refuses any
address-shaped string on the page that is not one of the configured values, so an invented address cannot slip in.
