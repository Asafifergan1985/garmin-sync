// Experiments database: ./dev-data/garmin-sync.db with INVENTED numbers only. It never talks to Garmin.
//   node --no-warnings scripts/dev-db.mjs
// Run the server on it:  DB_PATH=./dev-data/garmin-sync.db SYNC_AUTOSTART=false ADMIN_PASSWORD=... ENCRYPTION_KEY=... node server.mjs
import { DatabaseSync } from "node:sqlite";
import { createHash } from "node:crypto";
import { mkdirSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";

export function buildDevDb(path, days = 60) {
  const db = new DatabaseSync(path);
  db.exec(`PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT, updated_at TEXT);
    CREATE TABLE IF NOT EXISTS records (endpoint TEXT NOT NULL, scope TEXT NOT NULL, cal_date TEXT, payload TEXT NOT NULL, hash TEXT NOT NULL,
      measured_at TEXT, fetched_at TEXT NOT NULL, changed_at TEXT NOT NULL, PRIMARY KEY (endpoint, scope));
    CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, started_at TEXT, finished_at TEXT, status TEXT,
      requests INTEGER, changed INTEGER, error TEXT);`);
  const rec = db.prepare("INSERT INTO records VALUES (?,?,?,?,?,?,?,?)"), run = db.prepare("INSERT INTO runs (kind, started_at, finished_at, status, requests, changed) VALUES (?,?,?,?,?,?)");
  for (let i = 0; i < days; i++) {
    const day = new Date(Date.UTC(2030, 0, 1 + i)).toISOString().slice(0, 10), at = day + "T06:45:00.000Z"; // 2030: clearly not real days
    const rows = { "demo/daily": { steps: 6000 + (i * 977) % 7000, restingHeartRate: 52 + i % 9 }, "demo/sleep": { sleepSeconds: 22000 + (i * 613) % 8000, note: "נתון מומצא" } };
    for (const [endpoint, v] of Object.entries(rows)) {
      const text = JSON.stringify({ synthetic: true, date: day, ...v });
      rec.run(endpoint, day, day, text, createHash("sha256").update(text).digest("hex"), at, at, at);
    }
    run.run("demo", at, at, "ok", 2, 2);
  }
  db.close();
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const dir = fileURLToPath(new URL("../dev-data/", import.meta.url));
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  buildDevDb(dir + "garmin-sync.db");
  console.log("Experiments database ready: dev-data/garmin-sync.db (invented numbers)");
}
