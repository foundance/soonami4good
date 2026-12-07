// Minimal Chrome DevTools Protocol client for the app browser tests. No dependencies: it starts a local
// Chromium-based browser (Chrome, Chromium or Edge) headless and talks to it over Node's built-in
// WebSocket. Set CHROME_PATH to choose the browser.
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function findBrowser() {
  const candidates = [
    process.env.CHROME_PATH,
    "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
    "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
    "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/microsoft-edge",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  ].filter(Boolean);
  return candidates.find((p) => fs.existsSync(p)) || null;
}

class Connection {
  constructor(url) {
    this.url = url;
    this.nextId = 0;
    this.pending = new Map();
    this.listeners = new Set();
  }

  open() {
    return new Promise((resolve, reject) => {
      this.ws = new WebSocket(this.url);
      this.ws.onopen = () => resolve();
      this.ws.onerror = (e) => reject(new Error(`DevTools connection failed: ${e.message || e.type}`));
      this.ws.onmessage = (e) => this.onMessage(JSON.parse(e.data));
      this.ws.onclose = () => {
        for (const { reject: rej, method } of this.pending.values()) rej(new Error(`DevTools connection closed during ${method}`));
        this.pending.clear();
      };
    });
  }

  onMessage(msg) {
    if (msg.id !== undefined && this.pending.has(msg.id)) {
      const { resolve, reject, method } = this.pending.get(msg.id);
      this.pending.delete(msg.id);
      if (msg.error) reject(new Error(`${method}: ${msg.error.message}`));
      else resolve(msg.result);
      return;
    }
    for (const l of this.listeners) l(msg);
  }

  send(method, params = {}, sessionId = undefined) {
    const id = ++this.nextId;
    const payload = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, method });
      this.ws.send(JSON.stringify(payload));
    });
  }

  on(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }
}

/** Starts the browser headless with a throw-away profile. */
export async function launchBrowser(executable) {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "sv-app-test-"));
  const args = [
    "--headless=new",
    "--remote-debugging-port=0",
    `--user-data-dir=${profile}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-gpu",
    "--disable-extensions",
    "--disable-sync",
    "--disable-background-networking",
    "--disable-component-update",
    "--mute-audio",
    "about:blank",
  ];
  if (process.platform === "linux") args.unshift("--no-sandbox"); // CI containers
  const proc = spawn(executable, args, { stdio: ["ignore", "ignore", "pipe"] });
  let stderr = "";
  proc.stderr.on("data", (d) => (stderr = (stderr + d).slice(-4000)));
  const portFile = path.join(profile, "DevToolsActivePort");
  const deadline = Date.now() + 30_000;
  let lines = [];
  while (Date.now() < deadline) {
    if (fs.existsSync(portFile)) {
      try {
        lines = fs.readFileSync(portFile, "utf8").trim().split(/\r?\n/);
      } catch {
        lines = []; // still being written (EBUSY on Windows): read it again on the next round
      }
      if (lines.length >= 2) break;
    }
    if (proc.exitCode !== null) throw new Error(`browser exited early (${proc.exitCode}): ${stderr}`);
    await sleep(100);
  }
  if (lines.length < 2) {
    proc.kill();
    throw new Error(`browser did not open a DevTools port within 30 s: ${stderr}`);
  }
  const conn = new Connection(`ws://127.0.0.1:${lines[0]}${lines[1]}`);
  await conn.open();
  return {
    conn,
    async newPage() {
      return Page.create(conn);
    },
    /** A page in a fresh browser context: no storage, cookies or session shared with other pages (a new device). */
    async newIsolatedPage() {
      const { browserContextId } = await conn.send("Target.createBrowserContext", { disposeOnDetach: true });
      return Page.create(conn, browserContextId);
    },
    async close() {
      try {
        await Promise.race([conn.send("Browser.close"), sleep(3000)]);
      } catch {
        // already gone
      }
      proc.kill();
      for (let i = 0; i < 20; i++) {
        try {
          fs.rmSync(profile, { recursive: true, force: true });
          break;
        } catch {
          await sleep(250); // the browser may still hold files on Windows
        }
      }
    },
  };
}

export class Page {
  static async create(conn, browserContextId = undefined) {
    const { targetId } = await conn.send("Target.createTarget", { url: "about:blank", ...(browserContextId ? { browserContextId } : {}) });
    const { sessionId } = await conn.send("Target.attachToTarget", { targetId, flatten: true });
    const page = new Page(conn, sessionId);
    await page.send("Page.enable");
    await page.send("Runtime.enable");
    return page;
  }

  constructor(conn, sessionId) {
    this.conn = conn;
    this.sessionId = sessionId;
    this.errors = [];
    conn.on((msg) => {
      if (msg.sessionId !== sessionId) return;
      if (msg.method === "Runtime.exceptionThrown") {
        const d = msg.params.exceptionDetails;
        this.errors.push((d.exception && d.exception.description) || d.text);
      } else if (msg.method === "Runtime.consoleAPICalled" && msg.params.type === "error") {
        this.errors.push(msg.params.args.map((a) => a.value ?? a.description ?? "").join(" "));
      }
    });
  }

  send(method, params = {}) {
    return this.conn.send(method, params, this.sessionId);
  }

  /** Evaluates an expression (or an async IIFE string) in the page and returns its JSON value. */
  async eval(expression) {
    const r = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    if (r.exceptionDetails) {
      const d = r.exceptionDetails;
      throw new Error(`page evaluation failed: ${(d.exception && d.exception.description) || d.text}`);
    }
    return r.result.value;
  }

  async goto(url) {
    await this.send("Page.navigate", { url });
  }

  async reload() {
    await this.send("Page.reload", { ignoreCache: true });
  }

  /** Polls `expression` until it is truthy; returns its value. */
  async waitFor(expression, { timeout = 20_000, what = expression } = {}) {
    const deadline = Date.now() + timeout;
    let last;
    while (Date.now() < deadline) {
      try {
        last = await this.eval(expression);
        if (last) return last;
      } catch {
        // the page may be navigating
      }
      await sleep(100);
    }
    throw new Error(`timed out waiting for ${what} (last value ${JSON.stringify(last)})`);
  }

  async click(selector) {
    const ok = await this.eval(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return false; el.click(); return true; })()`);
    if (!ok) throw new Error(`no element ${selector}`);
  }

  async type(selector, text) {
    const ok = await this.eval(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return false;
      el.focus();
      el.value = ${JSON.stringify(text)};
      el.dispatchEvent(new Event("input", { bubbles: true }));
      return true;
    })()`);
    if (!ok) throw new Error(`no element ${selector}`);
  }

  text(selector) {
    return this.eval(`(document.querySelector(${JSON.stringify(selector)}) || {}).textContent ?? null`);
  }
}
