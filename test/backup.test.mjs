// node --no-warnings --test test/
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { createBackup, openBackup, openReadOnly, restoreBackup, tableCounts } from "../backup.mjs";
import { buildDevDb } from "../scripts/dev-db.mjs";

const KEY = randomBytes(32).toString("base64"), TOKEN = "t".repeat(44);
const dir = mkdtempSync(join(tmpdir(), "gs-test-")), DB = join(dir, "source.db");
buildDevDb(DB);

test("the backup connection cannot write", () => {
  const db = openReadOnly(DB);
  for (const sql of ["DELETE FROM records", "UPDATE kv SET v = 1", "CREATE TABLE t (i)", "DROP TABLE runs"]) assert.throws(() => db.exec(sql), /readonly/);
  db.close();
});

test("restores into a separate copy with the same rows", () => {
  const { blob, manifest } = createBackup(DB, KEY);
  assert.equal(blob.includes("synthetic"), false);
  const target = join(dir, "restored", "copy.db");
  restoreBackup(blob, KEY, target);
  const a = openReadOnly(DB), b = openReadOnly(target), all = "SELECT * FROM records ORDER BY endpoint, scope";
  assert.deepEqual(tableCounts(a), tableCounts(b));
  assert.deepEqual(a.prepare(all).all(), b.prepare(all).all());
  assert.equal(manifest.tables.records, 120);
  a.close(), b.close();
  assert.throws(() => restoreBackup(blob, KEY, target), /already exists/);
  assert.throws(() => openBackup(blob, randomBytes(32).toString("base64")), /wrong key/);
  blob[blob.length - 20] ^= 1;
  assert.throws(() => openBackup(blob, KEY), /damaged/);
});

const start = async (port, extra) => {
  const p = spawn(process.execPath, ["--no-warnings", "server.mjs"], { cwd: new URL("..", import.meta.url), stdio: "ignore",
    env: { PATH: process.env.PATH, PORT: port, DB_PATH: DB, SYNC_AUTOSTART: "false", ADMIN_PASSWORD: "invented-password", ENCRYPTION_KEY: KEY, ...extra } });
  for (let i = 0; i < 50; i++) {
    try { await fetch(`http://127.0.0.1:${port}/healthz`); return p; } catch { await new Promise((r) => setTimeout(r, 100)); }
  }
  p.kill();
  throw new Error("server did not start");
};

test("the endpoint is closed without the token, and serves a good file with it", async () => {
  let p = await start("18091", {});
  const call = (port, h = {}) => fetch(`http://127.0.0.1:${port}/api/internal/backup`, { method: "POST", headers: h });
  try { assert.equal((await call(18091, { "x-backup-token": "" })).status, 401); } finally { p.kill(); }
  p = await start("18092", { BACKUP_TOKEN: TOKEN });
  try {
    assert.equal((await call(18092)).status, 401);
    assert.equal((await call(18092, { "x-backup-token": "x".repeat(44) })).status, 401);
    const r = await call(18092, { "x-backup-token": TOKEN });
    assert.equal(r.status, 200);
    assert.equal(openBackup(Buffer.from(await r.arrayBuffer()), KEY).manifest.tables.records, 120);
  } finally { p.kill(); }
});
