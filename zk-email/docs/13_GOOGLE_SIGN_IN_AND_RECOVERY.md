# 13. Google sign-in and profile recovery

**Status: 2026-12-07, branch `dev`. Implemented and tested against a local stand-in for Google. Not
configured with a real Google OAuth client, not deployed.** Owner decision of 7 December 2026: Google login is
the recoverable, synchronizable profile; passkeys stay as an additional or alternative method.

Code: `zk-email/relayer/src/accounts/google.rs` (OIDC, ID-token checks), `routes.rs` (endpoints), `store.rs`
(`google_identities`), `config.rs` (`google_from_lookup`); `zk-email/client/src/relay-account.js` (client and the
redirect round trip); `Scientific_Vote_App.html` step 1 (button, recovery card, return handling).
Tests: `cargo test` (`accounts::google::tests`, `accounts::tests::google`, config tests),
`zk-email/tests/relay_account_test.js`, `tests/app/app-google.browser.test.mjs` (the real relay binary, the
app in headless Chrome or Edge, and a local stand-in for Google that issues real RS256 ID tokens and checks
PKCE and the client secret).

## 1. Why, and what it does not change

A passkey or an IndexedDB entry lives on one device (or one password manager). A member may use several
devices, lose one, have one stolen or buy a new one, and must still reach the same profile: the same
invitation (role and permitted voting weight), the same pledge counter, the same followed panels. That profile
already lives on the relay (doc 11). Google sign-in gives it a way in that does not depend on any device.

What does **not** change:

* Sign-in is still step 1 of 3 and still required to vote; anonymous voting still happens inside a signed-in
  session, and the ballot stays unlinkable to the account (doc 11, section 2).
* The relay still never receives or stores the voter secret, backup code, seat, lane, identity commitment,
  nullifier, proof, ballot or bundle, and ballots are never saved under a profile.
* The **voter secret is not part of the profile and is not recovered by Google.** It never leaves the
  member's devices (doc 10). On a new device the member restores it from the `svs1:` backup code on the
  enrolment screen. This is deliberate: an encrypted copy next to the profile would put the one secret that
  makes an anonymous ballot unlinkable next to an account.

| Situation | Profile (sign-in, invitation, weight used, preferences) | Voter secret (anonymous ballots) |
|---|---|---|
| New laptop, phone or tablet | Sign in with Google: same profile | Restore from the backup code |
| Device lost or stolen | Sign in with Google elsewhere; the lost device holds only a memory-only session that ends on close, idle timeout or relay restart | Restore from the backup code; the stolen device's IndexedDB copy is as safe as that device's lock |
| Passkey-only profile, passkey lost | Not recoverable (that is why the app asks passkey-only members to link Google) | Restore from the backup code |
| Google account lost | Sign in with a passkey linked to the profile, if any | unchanged |

## 2. The flow

OpenID Connect authorization code flow with PKCE (RFC 7636). The relay is the confidential client: it holds
the client secret and builds the authorization URL, so **the app contains no Google client id or secret**, and
no Google script is ever loaded into the voting page (Google Identity Services is not used: a third-party
script on the page that holds the voter secret would be able to read it).

```
App (step 1)                       Relay                                   Google
 | POST /api/v1/auth/google/start {redirect_uri[, link]}
 |-------------------------------->| ceremony: state (= base64url challenge), nonce,
 |                                 | PKCE verifier; redirect_uri must be in
 |<--- {ceremony_id, authorization_url}  GOOGLE_REDIRECT_URIS
 | sessionStorage: {ceremony_id, state, panel, invitation code}
 | location = authorization_url (scope=openid, S256 challenge, nonce, state, prompt=select_account)
 |------------------------------------------------------------------------>| account choice
 |<------------------------------------------------------------------------| 302 redirect_uri?code&state
 | read and remove the record (single use; state must match; 10 minutes)
 | remove code and state from the address bar
 | POST /api/v1/auth/google/verify {ceremony_id, state, code}
 |-------------------------------->| take the ceremony (single use), compare state
 |                                 | POST token endpoint: code, verifier, client id and secret
 |                                 |---------------------------------------->| id_token (RS256)
 |                                 | verify the signature with Google's keys (cached; refetched
 |                                 | on an unknown key id at most once a minute); check iss, aud,
 |                                 | azp, exp, iat, nonce; keep HMAC(GOOGLE_SUBJECT_KEY, sub); drop the rest
 |<--- {session_token, expires_in, profile, google: {created}}
```

* **Sign in or create.** An unknown Google account gets a new profile (fresh random passkey user handle, no
  display name: nothing from Google is copied onto the profile). A known one opens its profile.
* **Link for recovery.** A signed-in passkey member chooses "Link Google for recovery": the start call carries
  the session and `"link": true`, the ceremony records the profile, and verification links the Google account
  to it (one Google account per profile and one profile per Google account; linking an account that belongs to
  another profile answers 409).
* **Add a passkey.** A Google-signed-in member can add a passkey on the current device
  (`/api/v1/auth/passkey/add/*`), with the profile's own user handle so authenticators file it under the same
  account, and the profile's passkeys excluded.
* **Unlink.** `DELETE /api/v1/profile/google` is refused while Google is the profile's only sign-in method,
  so a profile is never left without a way back in.
* **An invitation link survives the redirect.** If the member arrived with `?invite=<code>`, the code is kept
  in the same sessionStorage record and prefilled after the return; it is removed with the record.

Binding, so that a leaked authorization URL cannot be completed elsewhere and a forged return cannot sign a
browser into someone else's profile: `state` ties the return to the ceremony; the **ceremony id is never in a
URL** and is kept only in this tab's sessionStorage, and verification needs both; the nonce ties the ID token to
the ceremony; PKCE ties the code to the verifier only the relay knows; ceremonies are single use and expire after
10 minutes; `redirect_uri` must be one of `GOOGLE_REDIRECT_URIS`; the app refuses a return whose state does not
match what this tab started ("not started in this browser tab").

## 3. What Google, the relay and the database learn

| Party | Learns | Does not learn |
|---|---|---|
| Google | That this Google account signs in to the Scientific Vote OAuth client, when, and from which IP address | Seat, lane, institution of the seat, voter secret, nullifier, ballot, answers, invitation, role |
| Relay (in memory, during verification) | The ID token, which with scope `openid` carries the account number (`sub`) and no email address, name, picture or hosted domain. Claims other than iss, aud, azp, sub, exp, iat and nonce are not even deserialized, so an `email` or `hd` Google might add is never read | Everything the relay never learns for passkey accounts (doc 11, section 2) |
| Relay database | `google_identities(subject_hash, profile_id)`: HMAC-SHA256 under `GOOGLE_SUBJECT_KEY` of the issuer and `sub` | The account number, email address, name or hosted domain (no field; tested: the e2e test dumps every MongoDB collection and searches it and the relay log for the email address, the domain, the name and the account number) |

Privacy limits, in addition to doc 11 section 3:

9. **Whoever holds the database and `GOOGLE_SUBJECT_KEY`, and knows a person's Google account number, can find
   that person's profile** (its memberships and pledge counter, not its ballots). Google's `sub` is the same for
   every app the person signs in to, so another app's operator may know it. Protect the key like the database
   and keep it in a secret store, never in the repository.
10. **Institutional Google accounts.** If the member signs in with a Google Workspace account of their
   institution, the institution's administrators can see that the account authorized this app. It does not tell
   them the seat or the ballot. Members who prefer not to show this should use a personal Google account.
11. **One more party in the sign-in path.** Google can refuse or delay sign-ins. Passkeys remain an
   independent way in; members who rely on Google can add a passkey too.

## 4. Configuration (what still has to be filled in)

Nothing below is committed. The repository holds placeholders only (`zk-email/.env.example`).

1. **Google Cloud project and consent screen** (owner): user type External, publishing status "In
   production" (in "Testing" only listed test users can sign in), app name, support email, privacy-policy URL,
   authorized domain of the app. Request the `openid` scope only (non-sensitive, so no verification review is
   needed for it).
2. **OAuth client** of type "Web application". Authorized redirect URIs: the app's exact address(es), for
   example `https://rationalprocess.org/app/` (the app sends `location.origin + location.pathname`). No
   authorized JavaScript origins are needed (no Google script runs in the app).
3. **Relay environment** (only when `MONGODB_URI` is set; a half-set Google configuration stops the relay):

| Variable | Meaning |
|---|---|
| `GOOGLE_CLIENT_ID` | The OAuth client id (`...apps.googleusercontent.com`). Unset: Google sign-in is not offered, and the app shows the button disabled with a note. |
| `GOOGLE_CLIENT_SECRET` | The client secret. **Relay only**, from a secret store; never in the app, a manifest or the repository. |
| `GOOGLE_REDIRECT_URIS` | Comma-separated exact app addresses, each also registered with the OAuth client and on one of `WEBAUTHN_ORIGINS`. |
| `GOOGLE_SUBJECT_KEY` | At least 32 characters (`openssl rand -hex 32`). Keys the stored hash. Back it up with the MongoDB volume (doc 11, section 5.1): losing or changing it breaks every Google link (members would have to sign in with a passkey and link again). |
| `GOOGLE_AUTH_ENDPOINT`, `GOOGLE_TOKEN_ENDPOINT`, `GOOGLE_JWKS_URI` | Default to Google's. Overrides exist for local tests and must be https (http only on a loopback host). |

4. The app origin must be in `CORS_ALLOWED_ORIGINS` (the relay warns at startup if a redirect URI's origin is not).

The relay talks to Google over HTTPS with rustls (Mozilla roots compiled in, no system store), a 10 second
timeout, no redirects followed and a 64 KB response limit. A relay that cannot reach Google answers 502 to the
app ("Google sign-in is unavailable"), which offers the passkey instead.

## 5. API

| Endpoint | Body | Answers |
|---|---|---|
| `GET /api/v1/auth/methods` | none | `{passkey: true, google: bool}` |
| `POST /api/v1/auth/google/start` | `{redirect_uri, link?}` (with `link: true`, `Authorization: Bearer`) | 200 `{ceremony_id, authorization_url}`; 400 (redirect URI not configured, unknown field); 401 (link without a session); 404 (Google not configured); 503 |
| `POST /api/v1/auth/google/verify` | `{ceremony_id, state, code}` | 200 `{session_token, expires_in, profile, google: {created}}`; 400 (unknown, expired, replayed or wrong-kind ceremony; malformed code); 401 `Google sign-in failed` (state, code, signature or claim check failed; one message for all); 409 (link conflicts); 502 (Google unreachable) |
| `POST /api/v1/auth/passkey/add/options` | `{}` (signed in) | 200 `{ceremony_id, public_key}` with the profile's user handle and its passkeys excluded |
| `POST /api/v1/auth/passkey/add/verify` | `{ceremony_id, credential}` (signed in, same profile) | 200 profile; 400; 409 (passkey already registered) |
| `DELETE /api/v1/profile/google` | none | 200 profile; 404 (not linked); 409 (Google is the only sign-in method) |

The profile now carries `sign_in_methods: {passkeys, google}` so the app can warn passkey-only members and offer
the link. Memberships carry `gas` (doc 14). All other endpoints are as in doc 11.

## 6. Not done, and why

* No real Google client is configured (owner step above); the flow is exercised end to end against a local
  stand-in for Google in `tests/app/app-google.browser.test.mjs`.
* Sessions stay memory-only (a reload signs out; signing in again with Google takes one click and no password).
* No rate limiting and no admin endpoints yet (doc 11, section 7).
* Other providers (ORCID, eduGAIN, GitHub, email links) stay out of v1 (owner decision).
