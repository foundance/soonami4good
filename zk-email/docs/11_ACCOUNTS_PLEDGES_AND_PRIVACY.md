# 11. Accounts, invited roles, pledges and privacy

**Status: 2026-12-04, branch `dev` (first production slice), updated 2026-12-07 (Google sign-in, gas policy).
Code, tests and decisions; nothing is deployed.** Google sign-in and profile recovery: doc 13. Who pays the gas,
the DAO vault, receipts and live results: doc 14.
Code: `zk-email/relayer/src/accounts` (relay, Rust), `zk-email/client/src/relay-account.js` (browser client),
`Scientific_Vote_App.html` (step 1 sign-in, step 3 seal and cast), `panels/make-invites.mjs` (coordinator).
Tests: `cargo test` in `zk-email/relayer`, `zk-email/tests/relay_account_test.js`,
`tests/app/app-relay.browser.test.mjs` (the app against the real relay binary with a virtual passkey).

## 1. The agreed flow

The group agreed a 3-step flow, then the results:

| Step | What happens | What leaves the browser |
|---|---|---|
| 1. Sign in (required) | Google sign-in (recoverable on any device, doc 13) or a passkey on the relay account module. The member redeems the invitation code from their invitation email once; it sets the invited role, its permitted voting weight and who pays the gas for that panel. | The Google authorization code or a WebAuthn registration or assertion; the invitation code (the relay stores only its SHA-256). |
| 2. Vote | The member answers the panel's statements (from the panel manifest). | Nothing. |
| 3. Seal and cast | The member proves eligibility with the claim email and the zero-knowledge proof (both in the browser), then seals: the ballot is signed locally and one unit of the role's weight is pledged on the relay. Then the sealed ballot is submitted by who pays the gas (doc 14): sponsored ones to the cast queue for the DAO vault's batch, self-paid ones from the member's wallet. | One pledge request: `{"units": 1}` for the panel, with the session token, and no ballot data. Separately and without any account token: the cast to the cast queue (doc 14). |
| Results | Receipt of the sealed ballot (queued, submitted, confirmed) and the live results by academics, think tanks and the public, labelled by source. Public: no sign-in needed. | Nothing from the account. |

Enrolment is a separate screen (`?view=enrol`), used before the panel list is frozen. It is local only:
the voter secret, its backup code and the identity commitment never reach the relay (doc 10, section 3).

**Local fallback.** Only when the panel manifest has no relay (`config.relay_url: null`, as in the demo
manifest), step 1 offers "Continue as local preview (not signed in)". It is labelled as not signed in
everywhere, sends nothing to a server and can never seal or cast: the seal step needs an authenticated
relay session. When a relay is configured, the fallback is not offered.

## 2. Required sign-in, and anonymous ballots that stay unlinkable

There are two separate identities, and the relay only ever sees the first:

* the **account**: a Google link (a keyed hash of the Google account number, doc 13) and/or passkeys on the
  relay, its profile, and its invitation memberships;
* the **voter**: a seat on the panel list, proved with a DKIM-signed claim email and, for an anonymous
  ballot, the enrolled voter secret. This is checked by the circuit and `PanelRegistry`, not by the relay.

Signing in does not say which seat or lane the member holds. An anonymous ballot is cast inside a signed-in
session, but nothing the relay receives or stores connects the account to the ballot:

| Data | Browser | Relay account store | Public |
|---|---|---|---|
| Passkey public key, credential id, sign counter | passkey private key in the authenticator | yes | no |
| Google account | signed in at Google | HMAC-SHA256 of the account number under `GOOGLE_SUBJECT_KEY` only; no email address, name, picture or hosted domain (scope `openid`) | no |
| Display name (optional, no `@` allowed), followed panels | yes | yes (optional) | no |
| Invitation code | typed once | SHA-256 only; which code an account redeemed is not recorded | no |
| Invited role and permitted weight per panel, units pledged, gas switch | yes | yes (membership row: role, counter, `gas`) | no |
| Draft answers | yes | **no** | no |
| Panel email address | yes | **no** (no column; display names refuse `@`) | the audit list has its hash |
| Voter secret, backup code | yes (plus the offline backup) | **never** | no |
| Identity commitment `Poseidon(1, s)` | yes | **never** | yes (audit list) |
| Claim blinding, circuit input, signed claim headers | yes | **never** in the account store (the challenge broker delivers headers once, in memory) | no |
| Seat, lane | yes | **never** | named ballots only |
| Nullifier, proof, ballot, bundle | yes | **never** | the ballot (on-chain, when submitted) |
| Timestamps, IP addresses, user agents | n/a | **none** stored (no column; sessions are in memory) | no |

How this is enforced in code:

* Every request body is parsed with `deny_unknown_fields`: a request that adds `seat`, `nullifier`,
  `commitment`, `email` or any other field is refused with 400 and nothing is stored.
* The MongoDB documents have no field for a seat, lane, commitment, nullifier, secret, challenge, ballot,
  bundle, email, IP, user agent or time. `store::tests::documents_have_no_linkable_fields` writes through
  every code path and pins the exact field list of all six collections, so a new field needs a deliberate
  test change and a privacy review.
* Every document has an explicit random string `_id`. The driver's default `ObjectId` embeds a creation
  time and is never used. Lists are returned sorted by key, never in insertion order. Limit: WiredTiger
  keeps records in insertion order on disk and does not overwrite deleted content, so the volume and its
  backups are as sensitive as the live database (the earlier SQLite file had `WITHOUT ROWID` and
  `secure_delete`; MongoDB has no equivalent).
* The relay logs no identifier: no profile id, token, credential id, user handle, invitation code or
  hash, IP address or time. Only store failures are logged, without identifiers. Do not put an access log
  in front of the relay that records the `Authorization` header or joins profile ids with times or IPs.
* The account endpoints never see a challenge id: the claim email goes through the challenge broker,
  which has no account and is unchanged. Network metadata can still link the two (section 3, limit 8).
* Ballots never travel with the account: the cast queue (doc 14) is a separate module with its own database,
  refuses any request carrying an `Authorization` header, and its CORS policy does not let a browser send one.

## 3. Invited roles and permitted voting weight

**Roles.** `academic`, `think_tank`, `public`. Each has a permitted voting weight: the number of vote units
a member with that role may pledge in one panel. Defaults: **1 for every role**. The relay reads them from
`ROLE_WEIGHTS` (for example `academic=1,think_tank=1,public=1`, each at most 1000). The panel manifest
records the same values in `invited_roles.<role>.permitted_weight` for the app and auditors; the two must
match (owner decision on the final values).

**Invitations.** The coordinator generates one random code per invited address
(`node panels/make-invites.mjs --panel <id> --role <role> --count <n> --out-dir <private dir>`). The code
carries 128 bits of randomness. The private code list is mailed out (one code per invited address) and is
never committed or given to the relay. The relay imports only `{code_sha256, panel_id, role}`, plus the
optional `gas: "self_paid"` switch for think-tank invitations (`--gas self_paid`, doc 14)
(`INVITES_FILE`); an extra field such as an email address makes the import fail. A member redeems a code
once. An account holds at most one membership per panel, so two codes cannot be stacked on one account,
and a redeemed code stays redeemed even if the account is deleted.

**Pledge.** When the member seals, the app first signs the ballot locally, then calls
`POST /api/v1/pledges/{panel_id}` with `{"units": 1}`. The relay adds the units with one conditional
`UPDATE ... WHERE pledged_units + units <= weight(role)`, so concurrent requests can never exceed the
weight. If the weight is used up the relay answers 409 and the app refuses to seal (no bundle is shown).
The request carries no ballot data, and the relay stores only the counter.

**Three layers, three guarantees:**

| Layer | Enforces | Strength |
|---|---|---|
| Relay pledge counter | An account cannot seal more units than its invited role's weight, per panel. | Account-level control, see the limits below. |
| App | Sealing needs an authenticated session, a membership with weight left, every statement answered, and a proof verified locally. | Client-side; a modified client can skip it. |
| `PanelRegistry` (nullifier) | At most one ballot per enrolled voter and lane, across named and anonymous ballots. | Cryptographic, on-chain. Unchanged. |

### Privacy limits of the pledge counter (read before going live)

1. **Participation is visible to the relay.** The relay learns that an account with a given role in a
   given panel sealed one unit. It does not learn which ballot, lane, seat, nullifier or answers.
2. **Timing.** The pledge is made at sealing time. The relay stores no time, but a reverse proxy or network
   observer sees when the request was made. If the ballot is then submitted on-chain right away, someone
   with both the relay's network logs and chain data can correlate a pledge with a ballot by time, and so
   learn which account cast which anonymous ballot. Mitigations, in order: submit with a delay or in
   batches (`policies.submission.delay` in the manifest), keep no access logs that join requests with
   times or IPs, and keep the sealing time out of anonymous ballots (already the case).
3. **Not cryptographically bound to the ballot.** The counter limits sealing through the app. Someone who
   holds an enrolled seat's voter secret can build and submit a ballot without the app and without
   signing in; the chain only enforces one ballot per enrolled voter and lane. The pledge limit therefore
   adds an account-level rule on top of the nullifier; it does not replace it.
4. **One person, two invited addresses.** Two invitations (or two seats) for one person give two accounts
   or two seats. Neither the counter nor the nullifier detects that; the list-building review must catch
   duplicate persons (same ORCID or name) before the list is frozen (doc 10, section 4.2).
5. **Invitation linkability.** Whoever holds both the coordinator's code-to-address mailing list and the
   relay database can tell which invited address owns which account, and so that this person signed in and
   pledged (not how they voted). The relay does not record which code an account redeemed, but the relay
   process sees the code hash and the account together in memory at redemption. Keep the mailing list away
   from the relay operator.
6. **A unit is used at sealing.** If the browser closes after the pledge but before the bundle is
   downloaded, the unit is spent. v1 has no admin reset (owner decision). The nullifier still allows at
   most one ballot per voter and lane.
7. **Two lanes.** An address can hold a seat in each lane, and the circuit allows one ballot per lane.
   With weight 1, the account can seal only once in total. If members should vote in both lanes, the
   owner sets that role's weight to 2.
8. **One relay serves both the account and the claim stream.** The account endpoints and the challenge
   broker run in the same relay. Once the app streams its claim headers from the relay (planned; the app
   does not connect to the stream yet), a browser that receives headers whose `From:` is the panel address
   and uses its account session from the same IP address minutes apart lets whoever runs the relay or its
   reverse proxy link the account to that panel address by IP address and time, although the relay's code
   joins nothing. The session is a bearer token, not a cookie, so the stream request itself carries no
   account credential: the link is network metadata only. For a named ballot the seat is public anyway.
   For an anonymous ballot the operator learns which account belongs to which seat holder and roughly when
   they claimed, not the ballot, its answers or its nullifier; a ballot submitted on-chain right away could
   then be matched by time (limit 2). Mitigations: keep no access logs with IP addresses and times; if the
   relay operator must not learn this, serve the account endpoints and the challenge stream from separately
   operated hosts; submit with a delay or in batches.

Limits 9 to 11 (Google sign-in) are in doc 13, section 3; the limits of the cast queue, self-paid wallets and
live results are in doc 14, section 6.

### Stronger option for later: blind pledge tokens

With RSA blind signatures (RFC 9474) the relay would sign one blinded token per permitted unit; the app
unblinds it and attaches it to the ballot at submission; a submission relayer or the tally rejects ballots
without a valid, unspent token. The relay could not link a token to the account that requested it, which
removes limit 2 for the relay itself and closes limit 3 for ballots submitted through that channel. It needs
the submission path (relayer or tally checks), so it waits for the submission design. Checking tokens
off-chain needs no circuit change; checking them on-chain would be a contract change.

## 4. API (relay account module)

Every response sets `Cache-Control: no-store`. Errors are `{"error": "..."}` and never echo the request.
Malformed JSON, unknown fields, a wrong `Content-Type` or a body over 16 KB give 400. Authenticated calls use
`Authorization: Bearer <session_token>`.

| Endpoint | Body | Answers |
|---|---|---|
| `POST /api/v1/auth/passkey/register/options` | `{}` or `{"display_name"}` | 200 `{ceremony_id, public_key}` (WebAuthn creation options: ES256, attestation `none`, resident key required, user verification as configured); 400; 503 when too many ceremonies are open |
| `POST /api/v1/auth/passkey/register/verify` | `{ceremony_id, credential}` | 200 `{session_token, expires_in, profile}`; 400 (unknown, expired, replayed or wrong-kind ceremony, failed check); 409 (passkey already registered) |
| `POST /api/v1/auth/passkey/login/options` | `{}` | 200 `{ceremony_id, public_key}` with empty `allowCredentials` (discoverable passkeys, so the relay does not learn who signs in first); 503 |
| `POST /api/v1/auth/passkey/login/verify` | `{ceremony_id, credential}` | 200 as register; 400 (bad ceremony or encoding); 401 `passkey sign-in failed` for an unknown credential, wrong user handle, bad signature or origin, or a signature counter that did not increase (one message for all) |
| `POST /api/v1/auth/logout` | none | 204; 401 |
| `GET /api/v1/auth/methods` | none | 200 `{passkey: true, google: bool}` |
| `POST /api/v1/auth/google/start`, `POST /api/v1/auth/google/verify` | doc 13 | Google sign-in, and linking Google to a signed-in profile |
| `POST /api/v1/auth/passkey/add/options`, `.../add/verify` | doc 13 | a further passkey for the signed-in profile |
| `GET /api/v1/profile` | none | 200 `{profile_id, display_name, academic_verification_status, sign_in_methods: {passkeys, google}, memberships, panel_prefs}`; 401 |
| `DELETE /api/v1/profile/google` | none | 200 profile; 404 (not linked); 409 (Google is the only sign-in method) |
| `PUT /api/v1/profile` | `{"display_name"?: string or null, "panel_prefs"?: [{panel_id, followed}]}` | 200; 400; 401 |
| `DELETE /api/v1/profile` | none | 204: deletes the profile with its passkeys, memberships and preferences, and ends all its sessions; redeemed invitations stay redeemed |
| `POST /api/v1/profile/invitations` | `{"code"}` (16 to 128 printable characters) | 200 profile; 400; 401; 404 (unknown or already used); 409 (already a member of that panel) |
| `GET /api/v1/pledges/{panel_id}` | none | 200 `{panel_id, role, permitted_weight, pledged, remaining, gas}` (`gas`: `role_default` or `self_paid`); 400; 401; 404 (no membership) |
| `POST /api/v1/pledges/{panel_id}` | `{"units"}` (1 to 1000) | 200 membership; 400 (also for any extra field); 401; 404; 409 `{error, membership}` once the weight is used up |

The existing endpoints (`POST /api/v1/challenge/push/{id}`, `GET /api/v1/challenge/stream/{id}`,
`GET /api/v1/dnssec/snapshot/{domain}/{selector}`, `GET /health`), the challenge broker and the
`WORKER_SECRET` handling are unchanged.

## 5. Sessions, passkeys, CORS and configuration

**Sessions.** A session token is 32 random bytes (base64url), returned once and kept by the app in memory
only (no cookie, no `localStorage`; a reload signs out). The relay keeps only SHA-256 of the token, in
memory, with an idle timeout (`SESSION_IDLE_SECS`, default 900 s) and an absolute lifetime
(`SESSION_MAX_SECS`, default 8 h). A relay restart signs everyone out; nothing about sessions is written
to disk.

**Passkeys.** ES256 (P-256) only; attestation `none` (the relay does not learn the authenticator model);
discoverable credentials; user verification required by default (`WEBAUTHN_USER_VERIFICATION=preferred`
relaxes it); exact origin match against `WEBAUTHN_ORIGINS`; RP id hash check; single-use ceremonies that
expire after 5 minutes; the signature counter must increase (clone detection), with a compare-and-set
update. The RP id is the app's registrable domain, so the app needs a stable HTTPS origin: a passkey
created on one origin does not work on another (owner decision when choosing the app host).

**CORS.** The account endpoints accept browser requests only from the origins in `CORS_ALLOWED_ORIGINS`.
`*` is ignored for them (with a startup warning), and an empty list refuses every browser (fail closed).
Methods `GET POST PUT DELETE`; headers `Authorization`, `Content-Type`, `Accept`. There is no
`Access-Control-Allow-Credentials`: the session is a bearer token, not a cookie. The challenge GET
endpoints keep their earlier policy (any origin if the variable is unset, with a warning). Known
pre-existing issue: the challenge endpoints' CORS setup stops the relay at startup when `*` is mixed with
real origins in `CORS_ALLOWED_ORIGINS` (it fails closed; list real origins only).

| Variable | Meaning | Default |
|---|---|---|
| `MONGODB_URI` | MongoDB connection string of the account store, for example `mongodb://127.0.0.1:27017` (or with credentials; it is never logged). Unset: the module is off and its paths answer 404. | unset |
| `MONGODB_DB` | Database name (letters, digits, `_`, `-`, at most 63). | `scientific_vote` |
| `RELAY_SQLITE_IMPORT_PATH` | An account SQLite file of an older relay, imported once into MongoDB at startup (section 5.1). | unset |
| `WEBAUTHN_RP_ID` | Relying party id: the app's registrable domain, lower case, no scheme or port. | required when on |
| `WEBAUTHN_ORIGINS` | Comma-separated exact app origins, on the RP id or a subdomain. | required when on |
| `WEBAUTHN_RP_NAME` | Name shown by the authenticator. | `Scientific Vote` |
| `WEBAUTHN_USER_VERIFICATION` | `required` or `preferred`. | `required` |
| `SESSION_IDLE_SECS` | Idle timeout, 60 to 86400. | 900 |
| `SESSION_MAX_SECS` | Absolute session lifetime, from the idle value to 604800. | 28800 |
| `ROLE_WEIGHTS` | Permitted weight per role, `role=n` pairs, each at most 1000. | `academic=1,think_tank=1,public=1` |
| `INVITES_FILE` | Invitation hashes to import at startup (`panels/make-invites.mjs`). | unset |
| `CORS_ALLOWED_ORIGINS` | App origins allowed to call the relay from a browser. | unset (accounts refuse browsers) |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URIS`, `GOOGLE_SUBJECT_KEY` | Google sign-in (doc 13, section 4). All four or none. | unset (Google not offered) |

Any invalid or half-set value, an unreachable database (5 second wait) or an invalid `INVITES_FILE` stops
the relay with exit code 2. A leftover `RELAY_DB_PATH` without `MONGODB_URI` also stops it, with a message,
instead of silently turning accounts off. Treat the database as personal data: it holds passkey public
keys, display names and memberships. Deleting an account removes them.

### 5.1 MongoDB store

Collections: `profiles`, `passkey_credentials`, `google_identities`, `invitations`, `memberships`,
`panel_prefs`. Unique indexes (created at startup, idempotent): `profiles.user_handle`,
`passkey_credentials.credential_id`, `google_identities.subject_hash` and `.profile_id`,
`invitations.code_hash`, and `(profile_id, panel_id)` on `memberships` and `panel_prefs`. Writes use
majority write concern with the journal. The store needs no transactions (a standalone `mongod` has
none): races are decided by the unique indexes and conditional single-document updates, so concurrent
pledges never exceed the weight and an invitation has one redeemer (both tested).

* **Run locally:** `mongod --dbpath <empty dir> --bind_ip 127.0.0.1`, then
  `MONGODB_URI=mongodb://127.0.0.1:27017`. With Docker, `zk-email/docker-compose.yml` has a `mongo`
  service bound to `127.0.0.1:27017` only, with the named volume `mongo-data`.
* **Never expose MongoDB to the internet.** Bind to loopback or a private network, enable authentication
  (`MONGO_INITDB_ROOT_*` in compose) and put the credentials in `MONGODB_URI` from a secret store.
* **Backup:** back up the `mongo-data` volume (or `mongodump`) together with `GOOGLE_SUBJECT_KEY`; the
  data without the key cannot match a returning Google account, and the key without the data is useless.
  Encrypt the backups: they hold the same personal data.
* **Migrating an SQLite file** from the earlier relay: set `RELAY_SQLITE_IMPORT_PATH` to the old file
  (opened read-only) next to `MONGODB_URI`, start the relay once, read the log line
  `imported N profiles, ...`, then unset it and archive or securely delete the file. The import keeps ids,
  never overwrites a document MongoDB already has, and is safe to repeat.
* **Tests** (`cargo test`, `npm run test:app`) use a throw-away database on a local MongoDB
  (`MONGODB_TEST_URI`, default `mongodb://127.0.0.1:27017`) and drop it afterwards. The Rust tests fail
  with a clear message when no server answers; the browser tests skip with that message (fail under
  `REQUIRE_RELAY=1`).
* Sessions are still held in memory only (a relay restart signs everyone out); only the profile data is
  persistent.

Not in v1: rate limiting (ceremonies are capped at 10,000 open and sessions at 100,000), admin endpoints
(pledge reset, invitation revocation), email magic links and OIDC providers other than Google.

## 6. KYC: placement only, not in v1

Owner decision: no KYC in the first version, but a place for it that does not need a redesign later.

* Panel manifest: `kyc_policy: { "required": false, "provider": null }`. The validator refuses anything
  else in v1.
* Coordinator: `kycGate(enrollment, policy)` in `zk-email/circuits/scripts/panel.js` returns
  `{ status: "not_required", provider: null, checkedAt: null }`. If a policy asks for KYC it throws: no
  provider exists, and an enrolment must never look checked when it was not. `applyEnrollments()` runs the
  gate on every enrolment.
* Coordinator-private record: `enrollmentRecord()` adds `kyc_status`, `kyc_provider`, `kyc_reference_hash`,
  `kyc_checked_at` (v1: `not_required` and nulls). These records are never published; the public audit
  list keeps only lane, seat, address hash, commitment and leaf (tested).
* Relay profile: `academic_verification_status`, default `not_offered`, read-only, not linked to seats,
  commitments or nullifiers.
* Relay pledge: `kyc::pledge_gate` (`zk-email/relayer/src/accounts/kyc.rs`) runs before every pledge and answers
  `NotRequired` in v1. A later KYC step decides there, on the account only, whether a profile may pledge, which is
  where fake identities would otherwise buy extra votes. A new variant of `KycDecision` forces every caller to
  handle it.
* App: `kycCheckpoint()` (`zk-email/client/src/kyc-hook.js`) is called where the ZK proof and the email proof are
  handled: after the proof gate accepts a proof (stage `proof`) and right before the pledge (stage `pledge`). It
  sees the manifest's `kyc_policy` and the account's role only, answers `not_required` in v1 (and throws if a
  policy asks for KYC), and nothing it returns goes into the sealed ballot. Step 3 shows it as a visible row,
  "Identity check (KYC): not required in v1", that never gates sealing.
* Later, KYC would attest that the person controlling the panel mailbox (or an ORCID iD tied to it) is the
  listed academic, bound to the enrolment before the root is frozen. The leaf and the nullifier do not
  change, so uniqueness and unlinkability stay as they are; the risk is operational (KYC records identify
  academics, so keep them access-controlled and never join them with ballot data).

## 7. Not done in this slice

* The app cannot produce a real proof yet (the browser prover bundle and the DKIM canonicaliser are a later
  slice), so a sealed ballot cannot be created end to end. The sealing rules are covered by
  `zk-email/tests/proof_gate_test.js`, and the browser tests show that a simulated proof never seals.
* Submission (doc 14) is implemented against placeholders: the demo manifest still says
  `download_bundle`, no vault exists and no registry is deployed, so in this build a sealed ballot is
  downloaded.
* No blind pledge tokens (section 3), no admin endpoints, no rate limiting.
