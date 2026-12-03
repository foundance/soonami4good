/**
 * Cloudflare Email Worker for Scientific Vote ZK-Email verification.
 *
 * Flow: voter's mail client -> verify-<challengeId>@<MAIL_DOMAIN> -> Cloudflare Email Routing
 *       -> this worker -> POST raw header block to the relay -> relay streams it (once) to the
 *       browser holding <challengeId> -> browser builds the zk-email proof locally.
 *
 * Privacy: only the RFC 5322 header block is forwarded; the body is discarded. The circuit
 * is compiled with the DKIM body-hash check disabled, so the body is never needed.
 *
 * Configuration (never commit secret values):
 *   [vars]  BACKEND_API_URL   https origin of the relay, e.g. https://relay.soonami.io
 *   [vars]  MAIL_DOMAIN       domain the routing rule delivers for (dedicated mail domain)
 *   secret  WORKER_SECRET     `wrangler secret put WORKER_SECRET` (same value as the relay)
 *
 * Fails closed: if any of these are missing or malformed the message is rejected.
 */

export const CHALLENGE_RE = /^verify-([a-f0-9]{32,64})@([a-z0-9.-]+)$/;
export const MAX_HEADER_BYTES = 64 * 1024;
const MIN_SECRET_LEN = 32;

/** Validate env; returns an error string or null. */
export function checkEnv(env) {
  if (!env.WORKER_SECRET || String(env.WORKER_SECRET).length < MIN_SECRET_LEN) {
    return "WORKER_SECRET missing or too short (set with `wrangler secret put WORKER_SECRET`)";
  }
  let url;
  try {
    url = new URL(env.BACKEND_API_URL || "");
  } catch {
    return "BACKEND_API_URL missing or not a URL";
  }
  if (url.protocol !== "https:") return "BACKEND_API_URL must be https";
  if (url.hostname.endsWith(".eth.limo") || url.hostname.endsWith(".eth.link")) {
    return "BACKEND_API_URL points at an ENS/IPFS gateway, which cannot host the relay";
  }
  if (!env.MAIL_DOMAIN) return "MAIL_DOMAIN missing";
  return null;
}

/** Parse the envelope recipient. Returns the challenge ID or null. */
export function parseRecipient(to, mailDomain) {
  const m = String(to || "").trim().toLowerCase().match(CHALLENGE_RE);
  if (!m) return null;
  if (m[2] !== String(mailDomain).toLowerCase()) return null;
  return m[1];
}

/** Read at most `limit` bytes of the raw message and return the header block (CRLF-terminated). */
export async function readHeaderBlock(stream, limit = MAX_HEADER_BYTES) {
  const reader = stream.getReader();
  const decoder = new TextDecoder("utf-8");
  let text = "";
  let bytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      text += decoder.decode(value, { stream: true });
      const end = text.search(/\r?\n\r?\n/);
      if (end !== -1) return text.substring(0, end) + "\r\n";
      if (bytes > limit) return null; // header block too large
    }
    text += decoder.decode();
  } finally {
    reader.releaseLock?.();
    try { await stream.cancel?.(); } catch { /* already consumed */ }
  }
  const end = text.search(/\r?\n\r?\n/);
  return end !== -1 ? text.substring(0, end) + "\r\n" : null;
}

export default {
  async email(message, env, ctx) {
    const envErr = checkEnv(env);
    if (envErr) {
      console.error(`worker misconfigured: ${envErr}`);
      message.setReject("Verification service temporarily unavailable.");
      return;
    }

    const challengeId = parseRecipient(message.to, env.MAIL_DOMAIN);
    if (!challengeId) {
      message.setReject("Unknown verification address.");
      return;
    }

    const headers = await readHeaderBlock(message.raw);
    if (!headers) {
      message.setReject("Message headers missing or too large.");
      return;
    }
    if (!/^dkim-signature:/im.test(headers)) {
      message.setReject("Message is not DKIM-signed; your institution's mail server must sign outgoing mail.");
      return;
    }

    const base = new URL(env.BACKEND_API_URL);
    const url = new URL(`/api/v1/challenge/push/${challengeId}`, base);
    let res;
    try {
      res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "text/plain; charset=utf-8", "X-Worker-Secret": env.WORKER_SECRET },
        body: headers,
      });
    } catch (err) {
      console.error(`relay unreachable: ${err}`);
      message.setReject("Verification relay unreachable; please retry later.");
      return;
    }
    if (res.status === 409) {
      message.setReject("This verification link was already used. Start a new verification.");
      return;
    }
    if (!res.ok) {
      // Log only a prefix of the challenge: it is a bearer capability for the header stream.
      console.error(`relay rejected push for ${challengeId.slice(0, 8)}: HTTP ${res.status}`);
      message.setReject("Verification relay error; please retry later.");
      return;
    }
  },
};
