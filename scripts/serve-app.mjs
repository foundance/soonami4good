// Local static server for the Scientific Vote app (no dependencies). The app loads its panel manifest
// with fetch and its modules with import, which browsers refuse over file://, so serve it over http.
//
//   node scripts/serve-app.mjs [--port 8080] [--host 127.0.0.1]
//   then open http://127.0.0.1:8080/Scientific_Vote_App.html?panel=ai-2026-q4
//
// Binds to the loopback interface by default. Never serves git metadata, .env files, key material,
// databases, build outputs or the owner-local external/ folder. For development only: production hosting
// is an owner go-step and is not configured here.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".wasm": "application/wasm",
  ".md": "text/plain; charset=utf-8",
};

const DENY = [
  /^\.git(\/|$)/,
  /(^|\/)\.env/i,
  /(^|\/)\.dev\.vars$/i,
  /(^|\/)\.claude(\/|$)/,
  /(^|\/)external(\/|$)/,
  /(^|\/)target(\/|$)/,
  /(^|\/)(out|cache|broadcast)(\/|$)/,
  /(^|\/)credentials[^/]*\.json$/i,
  /\.(pem|key|sqlite3?|db|db-wal|db-shm|sqlite3-wal|sqlite3-shm|zip|ptau|zkey|r1cs)$/i,
  /invites[^/]*private/i,
];

/**
 * @param options.root     directory to serve (default: the repository root)
 * @param options.overrides map of request path (without leading slash) -> { body, type, hold }, served from
 *                          memory before the file system (used by tests for extra manifests); `hold`, a
 *                          promise, keeps the response back until it settles (to test what the app shows meanwhile)
 */
export function createAppServer({ root = REPO_ROOT, overrides = {} } = {}) {
  const base = path.resolve(root);
  return http.createServer((req, res) => {
    const send = (status, body, type = "text/plain; charset=utf-8") => {
      res.writeHead(status, { "Content-Type": type, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
      res.end(body);
    };
    if (req.method !== "GET" && req.method !== "HEAD") return send(405, "method not allowed");
    let rel;
    try {
      rel = decodeURIComponent(new URL(req.url, "http://localhost").pathname).replace(/^\/+/, "");
    } catch {
      return send(400, "bad request");
    }
    if (rel === "") rel = "Scientific_Vote_App.html";
    if (Object.prototype.hasOwnProperty.call(overrides, rel)) {
      const o = overrides[rel];
      return Promise.resolve(o.hold).then(() => send(200, o.body, o.type || TYPES[path.extname(rel)] || "application/octet-stream"));
    }
    const abs = path.resolve(base, rel);
    const relPosix = path.relative(base, abs).split(path.sep).join("/");
    if (relPosix.startsWith("..") || path.isAbsolute(relPosix) || DENY.some((re) => re.test(relPosix))) return send(404, "not found");
    fs.stat(abs, (err, st) => {
      if (err || !st.isFile()) return send(404, "not found");
      res.writeHead(200, {
        "Content-Type": TYPES[path.extname(abs).toLowerCase()] || "application/octet-stream",
        "Content-Length": st.size,
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      });
      if (req.method === "HEAD") return res.end();
      fs.createReadStream(abs).pipe(res);
    });
  });
}

const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) {
  const arg = (name, fallback) => {
    const i = process.argv.indexOf(name);
    return i > 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
  };
  const host = arg("--host", "127.0.0.1");
  const port = Number(arg("--port", "8080"));
  createAppServer().listen(port, host, () => {
    console.log(`Scientific Vote app: http://${host}:${port}/Scientific_Vote_App.html?panel=ai-2026-q4`);
    console.log("Development server only. Press Ctrl+C to stop.");
  });
}
