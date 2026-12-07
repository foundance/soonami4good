/**
 * Relay account client: Google and passkey (WebAuthn) sign-in, profile, invitations and pledges.
 * Server side: zk-email/relayer/src/accounts (API in zk-email/docs/11_ACCOUNTS_PLEDGES_AND_PRIVACY.md;
 * Google sign-in and profile recovery in zk-email/docs/13_GOOGLE_SIGN_IN_AND_RECOVERY.md).
 *
 * Step 1 of the agreed app flow (sign in, vote, seal and cast, then results). Signing in creates an account
 * session. It does not say which seat or lane the member holds, and the relay never receives the voter
 * secret, seat, identity commitment, nullifier or ballot: none of the calls below carries them.
 *
 * The session token is a bearer token kept in memory only (no cookie, no localStorage), so a reload signs
 * the member out. Cross-origin calls work only from origins listed in the relay's CORS_ALLOWED_ORIGINS.
 */

const textEncoder = new TextEncoder();

export function b64urlEncode(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlDecode(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str)) throw new Error("invalid base64url");
  const pad = str.length % 4 === 2 ? "==" : str.length % 4 === 3 ? "=" : "";
  const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Relay `public_key` creation options (base64url fields) -> navigator.credentials.create() options. */
export function decodeCreationOptions(pk) {
  return {
    ...pk,
    challenge: b64urlDecode(pk.challenge),
    user: { ...pk.user, id: b64urlDecode(pk.user.id) },
    excludeCredentials: (pk.excludeCredentials || []).map((c) => ({ ...c, id: b64urlDecode(c.id) })),
  };
}

/** Relay `public_key` request options -> navigator.credentials.get() options. */
export function decodeRequestOptions(pk) {
  return {
    ...pk,
    challenge: b64urlDecode(pk.challenge),
    allowCredentials: (pk.allowCredentials || []).map((c) => ({ ...c, id: b64urlDecode(c.id) })),
  };
}

/** PublicKeyCredential from create() -> JSON the relay verifies. */
export function encodeAttestation(cred) {
  return {
    id: cred.id,
    rawId: b64urlEncode(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: b64urlEncode(cred.response.clientDataJSON),
      attestationObject: b64urlEncode(cred.response.attestationObject),
    },
  };
}

/** PublicKeyCredential from get() -> JSON the relay verifies. */
export function encodeAssertion(cred) {
  const r = cred.response;
  return {
    id: cred.id,
    rawId: b64urlEncode(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: b64urlEncode(r.clientDataJSON),
      authenticatorData: b64urlEncode(r.authenticatorData),
      signature: b64urlEncode(r.signature),
      ...(r.userHandle ? { userHandle: b64urlEncode(r.userHandle) } : {}),
    },
  };
}

export class RelayError extends Error {
  constructor(status, message) {
    super(message);
    this.name = "RelayError";
    this.status = status;
  }
}

export class RelayAccount {
  /**
   * @param baseUrl relay origin from the panel manifest (config.relay_url)
   * @param options.fetch, options.credentials injectable for tests (default: window.fetch, navigator.credentials)
   */
  constructor(baseUrl, { fetch: fetchImpl, credentials } = {}) {
    if (!baseUrl) throw new Error("no relay URL configured");
    this.baseUrl = String(baseUrl).replace(/\/+$/, "");
    this.fetch = fetchImpl || ((...a) => globalThis.fetch(...a));
    this.credentials = credentials || (globalThis.navigator && globalThis.navigator.credentials);
    this.token = null;
    this.profile = null;
  }

  get authenticated() {
    return this.token !== null;
  }

  async _call(method, path, body, { auth = true } = {}) {
    const headers = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (auth && this.token) headers.Authorization = `Bearer ${this.token}`;
    const res = await this.fetch(this.baseUrl + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "omit",
      cache: "no-store",
    });
    if (res.status === 204) return null;
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    if (!res.ok) {
      if (res.status === 401) {
        this.token = null;
        this.profile = null;
      }
      throw new RelayError(res.status, (data && data.error) || `relay error ${res.status}`);
    }
    return data;
  }

  _signedIn(data) {
    if (!data || typeof data.session_token !== "string" || !data.profile) throw new RelayError(502, "malformed sign-in response");
    this.token = data.session_token;
    this.profile = data.profile;
    return this.profile;
  }

  /** Create an account with a new passkey. `displayName` is optional and must not be an email address. */
  async register({ displayName } = {}) {
    if (!this.credentials) throw new Error("this browser has no WebAuthn support");
    if (displayName && displayName.includes("@")) throw new Error("do not use an email address as a display name");
    const opts = await this._call("POST", "/api/v1/auth/passkey/register/options", displayName ? { display_name: displayName } : {});
    const cred = await this.credentials.create({ publicKey: decodeCreationOptions(opts.public_key) });
    if (!cred) throw new Error("passkey creation was cancelled");
    return this._signedIn(await this._call("POST", "/api/v1/auth/passkey/register/verify", { ceremony_id: opts.ceremony_id, credential: encodeAttestation(cred) }));
  }

  /** Sign in with an existing (discoverable) passkey. */
  async login() {
    if (!this.credentials) throw new Error("this browser has no WebAuthn support");
    const opts = await this._call("POST", "/api/v1/auth/passkey/login/options", {});
    const cred = await this.credentials.get({ publicKey: decodeRequestOptions(opts.public_key) });
    if (!cred) throw new Error("passkey sign-in was cancelled");
    return this._signedIn(await this._call("POST", "/api/v1/auth/passkey/login/verify", { ceremony_id: opts.ceremony_id, credential: encodeAssertion(cred) }));
  }

  /** Sign-in methods the relay offers: { passkey: true, google: boolean }. */
  async methods() {
    return this._call("GET", "/api/v1/auth/methods", undefined, { auth: false });
  }

  /**
   * Starts a Google sign-in. `redirectUri` is this page's address without query (it must be one of the relay's
   * GOOGLE_REDIRECT_URIS). With `link: true` the Google account is linked to the signed-in profile instead
   * (recovery for a passkey profile). Returns { ceremony_id, authorization_url, state }: keep the ceremony id
   * in sessionStorage (saveGooglePending), never in a URL, then open the authorization URL.
   */
  async startGoogle({ redirectUri, link = false }) {
    if (link && !this.token) throw new Error("sign in first to link a Google account");
    const body = link ? { redirect_uri: redirectUri, link: true } : { redirect_uri: redirectUri };
    const data = await this._call("POST", "/api/v1/auth/google/start", body, { auth: link });
    if (!data || typeof data.ceremony_id !== "string" || typeof data.authorization_url !== "string") throw new RelayError(502, "malformed Google start response");
    return { ...data, state: oauthStateOf(data.authorization_url) };
  }

  /** Finishes a Google sign-in with the `state` and `code` Google returned. Returns { profile, created }. */
  async completeGoogle({ ceremonyId, state, code }) {
    const data = await this._call("POST", "/api/v1/auth/google/verify", { ceremony_id: ceremonyId, state, code }, { auth: false });
    const profile = this._signedIn(data);
    return { profile, created: Boolean(data.google && data.google.created) };
  }

  /** Adds a passkey on this device to the signed-in profile (for example after a Google sign-in). */
  async addPasskey() {
    if (!this.credentials) throw new Error("this browser has no WebAuthn support");
    const opts = await this._call("POST", "/api/v1/auth/passkey/add/options", {});
    const cred = await this.credentials.create({ publicKey: decodeCreationOptions(opts.public_key) });
    if (!cred) throw new Error("passkey creation was cancelled");
    this.profile = await this._call("POST", "/api/v1/auth/passkey/add/verify", { ceremony_id: opts.ceremony_id, credential: encodeAttestation(cred) });
    return this.profile;
  }

  /** Removes the Google link (refused while Google is the profile's only sign-in method). */
  async unlinkGoogle() {
    this.profile = await this._call("DELETE", "/api/v1/profile/google");
    return this.profile;
  }

  async logout() {
    try {
      if (this.token) await this._call("POST", "/api/v1/auth/logout");
    } finally {
      this.token = null;
      this.profile = null;
    }
  }

  async refreshProfile() {
    this.profile = await this._call("GET", "/api/v1/profile");
    return this.profile;
  }

  /** Redeem an invitation code (academic, think tank or public) for one panel. */
  async redeemInvitation(code) {
    const c = String(code || "").trim();
    if (!c) throw new Error("empty invitation code");
    this.profile = await this._call("POST", "/api/v1/profile/invitations", { code: c });
    return this.profile;
  }

  async pledgeStatus(panelId) {
    return this._call("GET", `/api/v1/pledges/${encodeURIComponent(panelId)}`);
  }

  /**
   * Pledge `units` of the member's permitted voting weight for `panelId`. The relay refuses with 409 once
   * the role's weight is used up. The request carries no ballot data.
   */
  async pledge(panelId, units = 1) {
    return this._call("POST", `/api/v1/pledges/${encodeURIComponent(panelId)}`, { units });
  }
}

// ---- Google sign-in across the redirect -------------------------------------------------------------------
// The page leaves for Google and comes back with ?code=&state= (or ?error=). The ceremony id and the expected
// state wait in sessionStorage (this tab only), so a leaked authorization URL cannot be completed elsewhere.

export const GOOGLE_PENDING_KEY = "sv.google.pending";
export const GOOGLE_PENDING_MAX_AGE_MS = 10 * 60 * 1000;
/** Parameters Google adds to the redirect; the app removes them from the address bar at once. */
export const OAUTH_RETURN_PARAMS = Object.freeze(["code", "state", "scope", "authuser", "prompt", "hd", "error", "error_description", "error_uri", "iss"]);

/** The `state` parameter of an authorization URL. */
export function oauthStateOf(authorizationUrl) {
  const s = new URL(authorizationUrl).searchParams.get("state");
  if (!s) throw new RelayError(502, "the authorization URL has no state");
  return s;
}

/**
 * Remembers a started Google sign-in for the return trip. `panelId` and `view` restore the app afterwards; an
 * invitation code typed or linked before the redirect (`invite`) is kept for this tab only and removed on return.
 */
export function saveGooglePending(storage, { ceremonyId, state, panelId, view = "step1", link = false, invite = null, now = Date.now() }) {
  storage.setItem(GOOGLE_PENDING_KEY, JSON.stringify({ ceremonyId, state, panelId, view, link: Boolean(link), invite: invite || null, at: now }));
}

/**
 * Reads the return trip from Google. Returns null when the URL carries no OAuth result. Otherwise the pending
 * record is removed (single use) and the result is one of
 *   { ok: true, ceremonyId, state, code, panelId, view, link }
 *   { ok: false, reason: "cancelled" | "no_pending" | "expired" | "state_mismatch" | "error", panelId?, view? }
 */
export function takeGoogleReturn(storage, searchParams, now = Date.now()) {
  const code = searchParams.get("code");
  const state = searchParams.get("state");
  const error = searchParams.get("error");
  if (!code && !error) return null;
  let pending = null;
  try {
    pending = JSON.parse(storage.getItem(GOOGLE_PENDING_KEY) || "null");
  } catch {
    pending = null;
  }
  storage.removeItem(GOOGLE_PENDING_KEY);
  if (!pending || typeof pending.ceremonyId !== "string" || typeof pending.state !== "string") return { ok: false, reason: "no_pending" };
  const where = { panelId: pending.panelId, view: pending.view, link: pending.link, invite: pending.invite || null };
  if (error) return { ok: false, reason: error === "access_denied" ? "cancelled" : "error", ...where };
  if (!(now - pending.at >= 0 && now - pending.at <= GOOGLE_PENDING_MAX_AGE_MS)) return { ok: false, reason: "expired", ...where };
  if (state !== pending.state) return { ok: false, reason: "state_mismatch", ...where };
  return { ok: true, ceremonyId: pending.ceremonyId, state, code, ...where };
}

/** For tests: bytes of a UTF-8 string. */
export function utf8(s) {
  return textEncoder.encode(s);
}
