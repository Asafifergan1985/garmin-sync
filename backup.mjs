// Daily backup of the real data. Only READS the database: it is opened with readOnly, so SQLite itself refuses any
// write, and the consistent copy (VACUUM INTO) goes to a temporary folder outside the data disk.
// Backup file = MAGIC + 12-byte iv + AES-256-GCM(gzip(manifest JSON line + database file)) + 16-byte tag.
// The key is derived from ENCRYPTION_KEY, which is needed anyway to read the saved Garmin key: one key to keep safe.
//
// Check a file:           ENCRYPTION_KEY=... node backup.mjs check FILE
// Restore to a new file:  ENCRYPTION_KEY=... node backup.mjs restore FILE ./restored/garmin-sync.db
import { DatabaseSync } from "node:sqlite";
import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { gunzipSync, gzipSync } from "node:zlib";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";

const MAGIC = Buffer.from("GSBK1\n");
const APP = "garmin-sync";
export const MAX_BYTES = 45 * 1024 * 1024; // the daily job can't receive more than 50 MB in one answer
const keyOf = (secret) => {
  const raw = Buffer.from(String(secret || ""), "base64");
  if (raw.length !== 32) throw new Error("ENCRYPTION_KEY must be 32 bytes, base64 encoded");
  return Buffer.from(hkdfSync("sha256", raw, Buffer.alloc(0), "garmin-sync backup v1", 32));
};
const sha256 = (b) => createHash("sha256").update(b).digest("hex");
export const openReadOnly = (path) => new DatabaseSync(path, { readOnly: true });

export function tableCounts(db) {
  const names = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all();
  return Object.fromEntries(names.map(({ name }) => [name, db.prepare(`SELECT count(*) AS n FROM "${name}"`).get().n]));
}

function inspect(path) {
  const db = openReadOnly(path);
  try {
    if (db.prepare("PRAGMA integrity_check").get().integrity_check !== "ok") throw new Error("integrity check failed");
    return tableCounts(db);
  } finally {
    db.close();
  }
}

export function createBackup(dbPath, secret) {
  const key = keyOf(secret);
  const dir = mkdtempSync(join(tmpdir(), "garmin-backup-"));
  try {
    const copy = join(dir, "copy.db");
    const src = openReadOnly(dbPath);
    try {
      src.prepare("VACUUM INTO ?").run(copy);
    } finally {
      src.close();
    }
    const tables = inspect(copy), data = readFileSync(copy);
    const manifest = { app: APP, format: 1, created_at: new Date().toISOString(), tables, rows: Object.values(tables).reduce((a, b) => a + b, 0), size: data.length, sha256: sha256(data) };
    const iv = randomBytes(12), c = createCipheriv("aes-256-gcm", key, iv);
    c.setAAD(MAGIC);
    const body = Buffer.concat([c.update(gzipSync(Buffer.concat([Buffer.from(JSON.stringify(manifest) + "\n"), data]))), c.final()]);
    const blob = Buffer.concat([MAGIC, iv, body, c.getAuthTag()]);
    if (blob.length > MAX_BYTES) throw Object.assign(new Error("backup too large"), { code: 413 });
    openBackup(blob, secret); // must open and match its own checksum before anyone relies on it
    return { blob, manifest, sha256: sha256(blob) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export function openBackup(blob, secret) {
  const n = MAGIC.length;
  if (blob.length < n + 28 || !blob.subarray(0, n).equals(MAGIC)) throw new Error("not a Garmin sync backup file");
  const d = createDecipheriv("aes-256-gcm", keyOf(secret), blob.subarray(n, n + 12));
  d.setAAD(MAGIC);
  d.setAuthTag(blob.subarray(-16));
  let plain;
  try {
    plain = gunzipSync(Buffer.concat([d.update(blob.subarray(n + 12, -16)), d.final()]));
  } catch {
    throw new Error("wrong key, or the file is damaged");
  }
  const at = plain.indexOf(10), manifest = JSON.parse(plain.subarray(0, at).toString("utf8")), data = plain.subarray(at + 1);
  if (manifest.app !== APP || sha256(data) !== manifest.sha256) throw new Error("checksum mismatch");
  return { manifest, data };
}

export function restoreBackup(blob, secret, target) {
  const { manifest, data } = openBackup(blob, secret);
  for (const f of [target, target + "-wal", target + "-shm"]) if (existsSync(f)) throw new Error("the target already exists - restore only to a new file");
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, data, { flag: "wx", mode: 0o600 });
  if (JSON.stringify(inspect(target)) !== JSON.stringify(manifest.tables)) throw new Error("the restored database does not match the backup");
  return manifest;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [cmd, file, target] = process.argv.slice(2);
  try {
    if (!(cmd === "check" && file) && !(cmd === "restore" && file && target)) throw new Error("usage: node backup.mjs check FILE | restore FILE NEW_DB_FILE");
    const blob = readFileSync(file), secret = process.env.ENCRYPTION_KEY;
    const m = cmd === "check" ? openBackup(blob, secret).manifest : restoreBackup(blob, secret, target);
    for (const [t, n] of Object.entries(m.tables)) console.log(String(n).padStart(9), t);
    console.log(`${cmd === "check" ? "The file is good" : "Restored and verified"}: ${m.rows} rows, from ${m.created_at}`);
  } catch (e) {
    console.error("STOPPED: " + e.message);
    process.exit(1);
  }
}
