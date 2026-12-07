// Regenerates the Google ID-token fixtures used by src/accounts/google.rs tests. The private keys live
// only in this process: the output is a public key set and signed tokens, never a private key.
//   node src/accounts/testdata/make-google-fixtures.mjs   (from zk-email/relayer)
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const dir = path.dirname(fileURLToPath(import.meta.url));
const b64url = (buf) => Buffer.from(buf).toString("base64url");
const KID = "fixture-key-1";
const CLIENT = "test-client.apps.googleusercontent.com";

const main = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const other = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const short = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
const jwk = (pub, kid) => ({ ...pub.export({ format: "jwk" }), kid, alg: "RS256", use: "sig" });

function sign(privateKey, claims) {
  const header = b64url(JSON.stringify({ alg: "RS256", kid: KID, typ: "JWT" }));
  const payload = b64url(JSON.stringify(claims));
  const sig = crypto.sign("RSA-SHA256", Buffer.from(`${header}.${payload}`), privateKey);
  return `${header}.${payload}.${b64url(sig)}`;
}

const claims = {
  iss: "https://accounts.google.com",
  azp: CLIENT,
  aud: CLIENT,
  sub: "110248495921238986420",
  email: "ada.lovelace@uni.example",
  email_verified: true,
  hd: "uni.example",
  name: "Ada Lovelace",
  iat: 1765000000,
  exp: 1765003600,
  nonce: "fixture-nonce",
};

const keys = {
  keys: [
    jwk(main.publicKey, KID),
    { kty: "oct", kid: "hmac-key", alg: "HS256", k: b64url(crypto.randomBytes(32)) },
    jwk(short.publicKey, "short-key"),
  ],
};
fs.writeFileSync(path.join(dir, "google-jwks.json"), JSON.stringify(keys, null, 2) + "\n");
fs.writeFileSync(path.join(dir, "google-id-token.txt"), sign(main.privateKey, claims) + "\n");
fs.writeFileSync(path.join(dir, "google-id-token-other-key.txt"), sign(other.privateKey, claims) + "\n");
console.log("wrote google-jwks.json, google-id-token.txt, google-id-token-other-key.txt");
