// MongoDB for the relay browser tests: a disposable database on a local server (MONGODB_TEST_URI, default
// mongodb://127.0.0.1:27017), dropped afterwards. mongosh must be on PATH (dump for the privacy check, drop).
// When no server answers, `mongoMissing` says so and the tests skip with that message (REQUIRE_RELAY=1 fails instead).
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import net from "node:net";

export const mongoUri = process.env.MONGODB_TEST_URI || "mongodb://127.0.0.1:27017";

function probe(uri) {
  const u = new URL(uri);
  return new Promise((resolve) => {
    const s = net.connect({ host: u.hostname, port: Number(u.port || 27017) });
    const done = (ok) => { s.destroy(); resolve(ok); };
    s.setTimeout(1500, () => done(false));
    s.once("connect", () => done(true));
    s.once("error", () => done(false));
  });
}

function hasMongosh() {
  try {
    execFileSync("mongosh", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

export const mongoMissing = !(await probe(mongoUri))
  ? `a MongoDB server at ${mongoUri} (start mongod, or set MONGODB_TEST_URI)`
  : !hasMongosh() ? "mongosh on PATH" : null;

export const newDbName = () => `sv_app_test_${crypto.randomBytes(6).toString("hex")}`;

const run = (db, js) => execFileSync("mongosh", [`${mongoUri.replace(/\/+$/, "")}/${db}`, "--quiet", "--eval", js], { encoding: "utf8" });

/** Every document of the database as one JSON string (for "this value is not stored anywhere"). */
export const dumpDb = (db) => run(db, "JSON.stringify(db.getCollectionNames().map(n => db.getCollection(n).find().toArray()))");

export const dropDb = (db) => { try { run(db, "db.dropDatabase()"); } catch { /* best effort */ } };
