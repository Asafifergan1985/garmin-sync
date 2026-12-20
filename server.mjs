// src/config.js
function loadConfig(env = process.env) {
  const num = (v, d) => v === void 0 || v === "" ? d : Number(v);
  const cfg2 = {
    port: num(env.PORT, 8080),
    dbPath: env.DB_PATH || "./data/garmin-sync.db",
    tz: env.TZ_NAME || "Asia/Jerusalem",
    // Garmin Personal API (official default base URL; override only for tests)
    garminBaseUrl: (env.GARMIN_PERSONAL_API_BASE_URL || "https://personal.connectapi.garmin.com").replace(/\/$/, ""),
    envApiKey: (env.GARMIN_PERSONAL_API_KEY || "").trim() || null,
    // Encrypts the key entered in the settings page, and the cached bearer token (32 bytes, base64)
    encryptionKey: env.ENCRYPTION_KEY || null,
    adminPassword: env.ADMIN_PASSWORD || null,
    apiToken: env.API_TOKEN || null,
    // Bearer token for /api/* from other services
    mcpToken: env.MCP_TOKEN || null,
    // secret path segment for the Claude connector: /mcp/<MCP_TOKEN>
    cookieSecure: env.COOKIE_SECURE !== "false",
    syncIntervalMin: Math.max(5, num(env.SYNC_INTERVAL_MINUTES, 5)),
    // never faster than 5 minutes; used only when SYNC_TIMES is empty
    // Fixed local times for automatic syncs (default: 4 a day). Empty string = old interval mode.
    syncTimes: (env.SYNC_TIMES ?? "06:45,11:45,16:45,20:45").split(",").map((x) => x.trim()).filter((x) => /^([01]\d|2[0-3]):[0-5]\d$/.test(x)).sort(),
    // Minimum minutes between token requests after a failed one (protects Garmin's token quota)
    tokenRetryMin: Math.max(5, num(env.TOKEN_RETRY_MINUTES, 20)),
    autoStart: env.SYNC_AUTOSTART !== "false",
    // Optional: send finished workouts to NUTRI LIFE AI after each sync. Both empty = off.
    nutriIngestUrl: (env.NUTRI_INGEST_URL || "").trim() || null,
    nutriIngestKey: (env.NUTRI_INGEST_KEY || "").trim() || null,
    requestTimeoutMs: num(env.GARMIN_TIMEOUT_MS, 3e4)
  };
  const problems = [];
  if (!cfg2.adminPassword || cfg2.adminPassword.length < 12) problems.push("ADMIN_PASSWORD (12+ characters) is required");
  if (cfg2.encryptionKey && Buffer.from(cfg2.encryptionKey, "base64").length !== 32) problems.push("ENCRYPTION_KEY must be 32 bytes, base64 encoded");
  if (!cfg2.encryptionKey) problems.push("ENCRYPTION_KEY is required (generate: openssl rand -base64 32)");
  if (cfg2.mcpToken && cfg2.mcpToken.length < 32) problems.push("MCP_TOKEN must be at least 32 characters");
  // A wrong NUTRI setting only turns the NUTRI push off (shown in /api/status); it never stops the Garmin sync.
  const nutriProblems = [];
  if (!!cfg2.nutriIngestUrl !== !!cfg2.nutriIngestKey) nutriProblems.push("NUTRI_INGEST_URL and NUTRI_INGEST_KEY must be set together (or both left empty)");
  if (cfg2.nutriIngestUrl) {
    let u = null;
    try { u = new URL(cfg2.nutriIngestUrl); } catch { /* reported below */ }
    const local = u && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
    if (!u || !(u.protocol === "https:" || (u.protocol === "http:" && local))) nutriProblems.push("NUTRI_INGEST_URL must be a full https:// address");
  }
  if (cfg2.nutriIngestKey && !cfg2.nutriIngestKey.startsWith("nl_ing_")) nutriProblems.push("NUTRI_INGEST_KEY must be the key created in NUTRI LIFE AI (starts with nl_ing_)");
  cfg2.nutriProblems = nutriProblems;
  cfg2.problems = problems;
  return cfg2;
}

// src/app.js
import { report } from "./instrument.mjs";
import http2 from "node:http";
import net from "node:net";
import { randomBytes as randomBytes2 } from "node:crypto";

// src/crypto.js
import { createCipheriv, createDecipheriv, randomBytes, createHash, timingSafeEqual } from "node:crypto";
function makeVault(base64Key) {
  if (!base64Key) return null;
  const key = Buffer.from(base64Key, "base64");
  if (key.length !== 32) throw new Error("ENCRYPTION_KEY must be 32 bytes");
  return {
    encrypt(plain) {
      const iv = randomBytes(12);
      const c = createCipheriv("aes-256-gcm", key, iv);
      const body = Buffer.concat([c.update(String(plain), "utf8"), c.final()]);
      return ["v1", iv.toString("base64"), c.getAuthTag().toString("base64"), body.toString("base64")].join(".");
    },
    decrypt(blob) {
      const [v, iv, tag, body] = String(blob).split(".");
      if (v !== "v1") throw new Error("unknown secret format");
      const d = createDecipheriv("aes-256-gcm", key, Buffer.from(iv, "base64"));
      d.setAuthTag(Buffer.from(tag, "base64"));
      return Buffer.concat([d.update(Buffer.from(body, "base64")), d.final()]).toString("utf8");
    }
  };
}
var fingerprint = (s) => createHash("sha256").update(String(s)).digest("hex").slice(0, 16);
function safeEqual(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
}

// src/db.js
import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { createHash as createHash2 } from "node:crypto";
function openDb(path) {
  if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT, updated_at TEXT);
    -- one row per (endpoint, scope): scope is a calendar date, a date range or an activity id
    CREATE TABLE IF NOT EXISTS records (
      endpoint TEXT NOT NULL, scope TEXT NOT NULL, cal_date TEXT,
      payload TEXT NOT NULL, hash TEXT NOT NULL,
      measured_at TEXT,           -- latest measurement timestamp found inside the payload (null if Garmin gives none)
      fetched_at TEXT NOT NULL,   -- last time we asked Garmin
      changed_at TEXT NOT NULL,   -- last time the payload actually changed
      PRIMARY KEY (endpoint, scope));
    CREATE TABLE IF NOT EXISTS runs (
      id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, started_at TEXT, finished_at TEXT,
      status TEXT, requests INTEGER, changed INTEGER, error TEXT);
  `);
  const now = () => (/* @__PURE__ */ new Date()).toISOString();
  const q = {
    getKv: db.prepare("SELECT v FROM kv WHERE k = ?"),
    setKv: db.prepare("INSERT INTO kv (k, v, updated_at) VALUES (?, ?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = excluded.updated_at"),
    delKv: db.prepare("DELETE FROM kv WHERE k = ?"),
    getRec: db.prepare("SELECT hash FROM records WHERE endpoint = ? AND scope = ?"),
    insRec: db.prepare("INSERT INTO records (endpoint, scope, cal_date, payload, hash, measured_at, fetched_at, changed_at) VALUES (?,?,?,?,?,?,?,?)"),
    updRec: db.prepare("UPDATE records SET payload = ?, hash = ?, measured_at = ?, fetched_at = ?, changed_at = ?, cal_date = ? WHERE endpoint = ? AND scope = ?"),
    touchRec: db.prepare("UPDATE records SET fetched_at = ? WHERE endpoint = ? AND scope = ?"),
    insRun: db.prepare("INSERT INTO runs (kind, started_at, status) VALUES (?, ?, ?)"),
    finRun: db.prepare("UPDATE runs SET finished_at = ?, status = ?, requests = ?, changed = ?, error = ? WHERE id = ?")
  };
  return {
    raw: db,
    getKv: (k) => {
      const r = q.getKv.get(k);
      return r ? JSON.parse(r.v) : null;
    },
    setKv: (k, v) => q.setKv.run(k, JSON.stringify(v), now()),
    delKv: (k) => q.delKv.run(k),
    // Returns true when the payload is new or changed (duplicate prevention by content hash).
    upsert(endpoint, scope, calDate, payload, measuredAt) {
      const text = JSON.stringify(payload ?? null);
      const hash = createHash2("sha256").update(text).digest("hex");
      const t = now(), prev = q.getRec.get(endpoint, scope);
      if (!prev) {
        q.insRec.run(endpoint, scope, calDate, text, hash, measuredAt, t, t);
        return true;
      }
      if (prev.hash === hash) {
        q.touchRec.run(t, endpoint, scope);
        return false;
      }
      q.updRec.run(text, hash, measuredAt, t, t, calDate, endpoint, scope);
      return true;
    },
    records({ endpoint, from, to, limit = 200 } = {}) {
      let sql = "SELECT endpoint, scope, cal_date, payload, measured_at, fetched_at, changed_at FROM records WHERE 1=1";
      const a = [];
      if (endpoint) {
        sql += " AND endpoint = ?";
        a.push(endpoint);
      }
      if (from) {
        sql += " AND (cal_date IS NULL OR cal_date >= ?)";
        a.push(from);
      }
      if (to) {
        sql += " AND (cal_date IS NULL OR cal_date <= ?)";
        a.push(to);
      }
      sql += " ORDER BY cal_date DESC, changed_at DESC LIMIT ?";
      a.push(Math.min(1e3, limit));
      return db.prepare(sql).all(...a).map((r) => ({ ...r, payload: JSON.parse(r.payload) }));
    },
    endpointStats: () => db.prepare("SELECT endpoint, COUNT(*) n, MAX(fetched_at) last_fetched_at, MAX(changed_at) last_changed_at, MAX(measured_at) latest_measured_at FROM records GROUP BY endpoint ORDER BY endpoint").all(),
    startRun: (kind) => Number(q.insRun.run(kind, now(), "running").lastInsertRowid),
    finishRun: (id, status, requests, changed, error) => q.finRun.run(now(), status, requests, changed, error ? String(error).slice(0, 500) : null, id),
    lastRuns: (n = 20) => db.prepare("SELECT * FROM runs ORDER BY id DESC LIMIT ?").all(n),
    close: () => db.close()
  };
}

// src/garmin.js
import https from "node:https";
import http from "node:http";
function plainFetch(url, { method = "GET", headers = {}, signal } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url), mod = u.protocol === "http:" ? http : https;
    const h = { "User-Agent": "garmin-personal-sync/1.0", ...headers };
    if (method === "POST") h["Content-Length"] = "0";
    const req = mod.request(u, { method, headers: h, signal }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const hd = new Headers();
        for (const [k, v] of Object.entries(res.headers)) if (v != null) hd.set(k, Array.isArray(v) ? v.join(", ") : String(v));
        resolve(new Response([204, 304].includes(res.statusCode) ? null : Buffer.concat(chunks), { status: res.statusCode, headers: hd }));
      });
      res.on("error", reject);
    });
    req.on("error", reject);
    req.end();
  });
}
var TOKEN_PATH = "/personalapitoken-service/personal-api/personal-api-key/token";
var RENEW_WINDOW_MS = 60 * 60 * 1e3;
var ENDPOINTS = [
  { id: "daily_summaries", he: "\u05E1\u05D9\u05DB\u05D5\u05DD \u05D9\u05D5\u05DE\u05D9", kind: "range", tier: "fast", path: () => "/usersummary-service/v2/dailysummaries", params: (s, e) => ({ startDate: s, endDate: e }) },
  { id: "heart_rate", he: "\u05D3\u05D5\u05E4\u05E7 \u05DC\u05D0\u05D5\u05E8\u05DA \u05D4\u05D9\u05D5\u05DD", kind: "day", tier: "fast", path: () => "/wellness-service/wellness/dailyHeartRate", params: (d) => ({ date: d }) },
  { id: "body_battery", he: "Body Battery", kind: "range", tier: "fast", path: () => "/wellness-service/wellness/bodyBattery/reports/daily", params: (s, e) => ({ startDate: s, endDate: e }) },
  { id: "stress", he: "\u05E1\u05D8\u05E8\u05E1", kind: "range", tier: "fast", maxDays: 28, path: (s, e) => `/usersummary-service/stats/stress/daily/${s}/${e}` },
  { id: "steps", he: "\u05E6\u05E2\u05D3\u05D9\u05DD", kind: "range", tier: "fast", maxDays: 28, path: (s, e) => `/usersummary-service/stats/steps/daily/${s}/${e}` },
  { id: "activities", he: "\u05D0\u05D9\u05DE\u05D5\u05E0\u05D9\u05DD", kind: "list", tier: "fast", path: () => "/activitylist-service/activities/search/activities", params: (s, e) => ({ start: 0, limit: 20, startDate: s, endDate: e }) },
  { id: "sleep", he: "\u05E9\u05D9\u05E0\u05D4", kind: "day", tier: "medium", path: () => "/sleep-service/sleep/dailySleep", params: (d) => ({ date: d }) },
  { id: "hrv", he: "HRV", kind: "day", tier: "medium", path: (d) => `/hrv-service/hrv/${d}` },
  { id: "spo2", he: "SpO2", kind: "day", tier: "medium", path: (d) => `/wellness-service/wellness/daily/spo2acclimation/${d}` },
  { id: "food_logs", he: "\u05D9\u05D5\u05DE\u05DF \u05D0\u05D5\u05DB\u05DC", kind: "day", tier: "medium", path: (d) => `/nutrition-service/food/logs/${d}` },
  { id: "hydration", he: "\u05E9\u05EA\u05D9\u05D9\u05D4", kind: "range", tier: "medium", path: (s, e) => `/usersummary-service/stats/hydration/daily/${s}/${e}` },
  { id: "wellness_activity", he: "\u05E4\u05E2\u05D9\u05DC\u05D5\u05EA \u05D9\u05D5\u05DE\u05D9\u05EA", kind: "range", tier: "medium", path: (s, e) => `/wellnessactivity-service/activity/summary/range/${s}/${e}` },
  { id: "sleep_summaries", he: "\u05E1\u05D9\u05DB\u05D5\u05DE\u05D9 \u05E9\u05D9\u05E0\u05D4", kind: "range", tier: "slow", path: () => "/sleep-service/sleep/dailySleepSummariesByDate", params: (s, e) => ({ startDate: s, endDate: e }) },
  { id: "hrv_summaries", he: "\u05E1\u05D9\u05DB\u05D5\u05DE\u05D9 HRV", kind: "range", tier: "slow", path: (s, e) => `/hrv-service/hrv/daily/${s}/${e}` },
  { id: "vo2max", he: "VO2 max", kind: "range", tier: "slow", path: (s, e) => `/metrics-service/metrics/maxmet/daily/${s}/${e}` },
  { id: "fitness_age", he: "\u05D2\u05D9\u05DC \u05DB\u05D5\u05E9\u05E8", kind: "day", tier: "slow", path: (d) => `/fitnessage-service/fitnessage/v2/${d}` },
  { id: "weight", he: "\u05DE\u05E9\u05E7\u05DC", kind: "range", tier: "slow", path: (s, e) => `/weight-service/weight/range/${s}/${e}`, params: () => ({ includeAll: "true" }) },
  { id: "hr_zones", he: "\u05D0\u05D6\u05D5\u05E8\u05D9 \u05D3\u05D5\u05E4\u05E7", kind: "none", tier: "slow", path: () => "/biometric-service/heartRateZones/v2" },
  { id: "profile", he: "\u05D4\u05D2\u05D3\u05E8\u05D5\u05EA \u05E4\u05E8\u05D5\u05E4\u05D9\u05DC", kind: "none", tier: "slow", path: () => "/userprofile-service/userprofile/settings" }
];
var ACTIVITY_DETAIL = (id) => `/activity-service/activity/${encodeURIComponent(id)}`;
var GarminError = class extends Error {
  constructor(message, { status = 0, retryAfterSec = null, code = "http" } = {}) {
    super(message);
    this.status = status;
    this.retryAfterSec = retryAfterSec;
    this.code = code;
  }
};
function jwtExp(token) {
  try {
    const p = token.split(".")[1];
    const json = JSON.parse(Buffer.from(p.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"));
    const exp = Number(json.exp);
    if (!Number.isFinite(exp)) throw new Error("no exp");
    return exp;
  } catch {
    throw new GarminError("The token endpoint did not return a JWT with an exp claim", { code: "bad_token" });
  }
}
function makeGarmin({ baseUrl, getKey, vault, db, timeoutMs = 3e4, tokenRetryMin = 20, fetchImpl = plainFetch, now = () => Date.now() }) {
  const redact = (s) => {
    const k = getKey();
    let out = String(s ?? "");
    if (k) out = out.split(k).join("[redacted]");
    return out.replace(/(Bearer|ApiKey)\s+[A-Za-z0-9._\-]+/g, "$1 [redacted]").slice(0, 300);
  };
  const call = async (url, init) => {
    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), timeoutMs);
    try {
      return await fetchImpl(url, { ...init, signal: ac.signal });
    } catch (e) {
      throw new GarminError("Network error reaching Garmin: " + redact(e.message), { code: "network" });
    } finally {
      clearTimeout(t);
    }
  };
  const fail = async (method, path, res) => {
    const ra = Number(res.headers.get("retry-after"));
    let body = "";
    try {
      body = await res.text();
    } catch {
    }
    const hk = ["server", "content-type", "www-authenticate", "via", "cf-ray", "x-request-id", "x-amzn-requestid"].map((k) => res.headers.get(k) ? k + "=" + res.headers.get(k) : null).filter(Boolean).join("; ");
    return new GarminError(
      `${method} ${path} returned HTTP ${res.status}${body ? ": " + redact(body) : " (empty body)"}${hk ? " [" + redact(hk) + "]" : ""}`,
      { status: res.status, retryAfterSec: Number.isFinite(ra) && ra > 0 ? ra : null, code: res.status === 401 || res.status === 403 ? "auth" : res.status === 429 ? "rate_limited" : "http" }
    );
  };
  async function token({ force = false } = {}) {
    const key = getKey();
    if (!key) throw new GarminError("No Garmin Personal API key is configured", { code: "not_configured" });
    const fp = fingerprint(baseUrl + "\0" + key);
    const cached = db.getKv("bearer");
    if (!force && cached && cached.fp === fp && cached.exp * 1e3 - now() > RENEW_WINDOW_MS) return vault.decrypt(cached.enc);
    const lastFail = db.getKv("token_fail");
    if (lastFail && lastFail.fp === fp && now() - Date.parse(lastFail.at) < tokenRetryMin * 6e4) {
      const wait = Math.ceil((tokenRetryMin * 6e4 - (now() - Date.parse(lastFail.at))) / 6e4);
      throw new GarminError(`Token request skipped: the last one failed ${Math.round((now() - Date.parse(lastFail.at)) / 6e4)} min ago (${lastFail.message}). Next try allowed in ${wait} min.`, { code: "token_wait" });
    }
    let res;
    try {
      res = await call(baseUrl + TOKEN_PATH, { method: "POST", headers: { Accept: "*/*", Authorization: `ApiKey ${key}` } });
    } catch (e) {
      db.setKv("token_fail", { fp, at: new Date(now()).toISOString(), message: String(e.message).slice(0, 160) });
      throw e;
    }
    if (!res.ok) {
      const err = await fail("POST", TOKEN_PATH, res);
      if (err.code === "http") err.code = "token";
      db.setKv("token_fail", { fp, at: new Date(now()).toISOString(), message: `HTTP ${res.status}` });
      throw err;
    }
    db.delKv("token_fail");
    const text = (await res.text()).trim();
    const exp = jwtExp(text);
    db.setKv("bearer", { fp, enc: vault.encrypt(text), exp, obtained_at: new Date(now()).toISOString() });
    return text;
  }
  async function get(path, params) {
    const qs = params ? "?" + new URLSearchParams(Object.entries(params).filter(([, v]) => v !== void 0 && v !== null).map(([k, v]) => [k, String(v)])) : "";
    const send = async (tok) => call(baseUrl + path + qs, { headers: { Accept: "application/json", Authorization: `Bearer ${tok}` } });
    let res = await send(await token());
    if (res.status === 401) res = await send(await token({ force: true }));
    if (!res.ok) throw await fail("GET", path, res);
    const text = await res.text();
    if (!text) return null;
    try {
      return JSON.parse(text);
    } catch {
      throw new GarminError(`GET ${path} returned non-JSON content`, { code: "bad_payload" });
    }
  }
  async function probeFakeKey() {
    const res = await call(baseUrl + TOKEN_PATH, { method: "POST", headers: { Accept: "*/*", Authorization: "ApiKey invalid-probe-key-0000000000" } });
    let body = "";
    try {
      body = (await res.text()).slice(0, 120);
    } catch {
    }
    return { status: res.status, body: body || null, server: res.headers.get("server") || null };
  }
  const tokenInfo = () => {
    const c = db.getKv("bearer");
    return c ? { valid_until: new Date(c.exp * 1e3).toISOString(), obtained_at: c.obtained_at } : null;
  };
  const forgetToken = () => { db.delKv("bearer"); db.delKv("token_fail"); };
  const tokenFail = () => db.getKv("token_fail") || null;
  return { token, get, probeFakeKey, tokenInfo, forgetToken, tokenFail };
}

// src/timestamps.js
var KEY = /((timestamp|time|datetime)(_?(gmt|utc|local))?|samplepk|calendardate|summarydate|measurementdate)$/i;
function toIso(key, v) {
  if (v === null || v === void 0 || v === "") return null;
  if (typeof v === "number") {
    if (!/timestamp|samplepk|time/i.test(key)) return null;
    const ms = v > 1e12 ? v : v > 1e9 ? v * 1e3 : null;
    return ms ? new Date(ms).toISOString() : null;
  }
  if (typeof v !== "string") return null;
  if (/^\d{4}-\d{2}-\d{2}$/.test(v)) return v + "T00:00:00.000Z";
  const isGmt = /gmt|utc/i.test(key) || /[zZ]|[+-]\d\d:?\d\d$/.test(v);
  const d = new Date(isGmt && !/[zZ]|[+-]\d\d:?\d\d$/.test(v) ? v.replace(" ", "T") + "Z" : v.replace(" ", "T"));
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}
function latestMeasurement(payload, nowMs = Date.now()) {
  let best = null, seen = 0;
  const walk = (o, depth) => {
    if (!o || depth > 5 || seen > 5e3) return;
    if (Array.isArray(o)) {
      for (const x of o) walk(x, depth + 1);
      return;
    }
    if (typeof o !== "object") return;
    for (const [k, v] of Object.entries(o)) {
      seen++;
      if (KEY.test(k)) {
        const iso = toIso(k, v);
        if (iso && Date.parse(iso) <= nowMs + 864e5 && (!best || iso > best)) best = iso;
      }
      if (v && typeof v === "object") walk(v, depth + 1);
    }
  };
  walk(payload, 0);
  return best;
}

// src/sync.js
var MIN = 6e4;
var TIER_EVERY = { fast: 5 * MIN, medium: 30 * MIN, slow: 6 * 60 * MIN, backfill: 24 * 60 * MIN };
var BACKOFF_STEPS_MIN = [5, 10, 20, 40, 60];
function localDate(ms, tz) {
  return new Intl.DateTimeFormat("en-CA", { timeZone: tz, year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date(ms));
}
var addDays = (d, n) => {
  const x = /* @__PURE__ */ new Date(d + "T12:00:00Z");
  x.setUTCDate(x.getUTCDate() + n);
  return x.toISOString().slice(0, 10);
};
function makeSync({ db, garmin, cfg: cfg2, now = () => Date.now(), log = () => {
}, afterRun = null }) {
  let running = null, timer = null;
  const sched = () => db.getKv("sched") || { last: {}, backoff_until: null, backoff_step: 0, last_error: null, last_ok_at: null };
  function dueTiers(kind, s, t) {
    if (kind === "manual") return ["fast", "medium", ...s.last.slow ? [] : ["slow"], ...s.last.backfill ? [] : ["backfill"]];
    if (kind === "scheduled") return ["fast", "medium", ...!s.last.slow || t - Date.parse(s.last.slow) >= TIER_EVERY.slow - 30 * MIN ? ["slow"] : [], ...!s.last.backfill || t - Date.parse(s.last.backfill) >= TIER_EVERY.backfill - 60 * MIN ? ["backfill"] : []];
    return Object.keys(TIER_EVERY).filter((tier) => !s.last[tier] || t - Date.parse(s.last[tier]) >= TIER_EVERY[tier] - 3e4);
  }
  function plan(tiers, today) {
    const yday = addDays(today, -1), jobs = [];
    for (const ep of ENDPOINTS) {
      if (tiers.includes("backfill")) {
        if (ep.kind === "range" && ep.maxDays) {
          // Garmin rejects these stats ranges (HTTP 400) when they span more than maxDays days, so split the 31 days into chunks.
          for (let end = today, start; end >= addDays(today, -30); end = addDays(start, -1)) {
            start = addDays(end, -(ep.maxDays - 1));
            if (start < addDays(today, -30)) start = addDays(today, -30);
            jobs.push({ ep, s: start, e: end });
          }
        } else if (ep.kind === "range" || ep.kind === "list") jobs.push({ ep, s: addDays(today, -30), e: today });
        if (ep.kind === "day") for (let i = 7; i >= 0; i--) jobs.push({ ep, d: addDays(today, -i) });
        if (ep.kind === "none") jobs.push({ ep });
        continue;
      }
      if (!tiers.includes(ep.tier)) continue;
      if (ep.kind === "day") {
        jobs.push({ ep, d: today });
        if (ep.tier !== "slow") jobs.push({ ep, d: yday });
      } else if (ep.kind === "range") jobs.push({ ep, s: ep.tier === "slow" ? addDays(today, -30) : yday, e: today });
      else if (ep.kind === "list") jobs.push({ ep, s: addDays(today, -7), e: today });
      else jobs.push({ ep });
    }
    return jobs;
  }
  async function exec(job, ctx) {
    const { ep } = job;
    const path = ep.kind === "day" ? ep.path(job.d) : ep.kind === "range" || ep.kind === "list" ? ep.path(job.s, job.e) : ep.path();
    const params = ep.params ? ep.kind === "day" ? ep.params(job.d) : ep.params(job.s, job.e) : void 0;
    ctx.requests++;
    const payload = await garmin.get(path, params);
    if (ep.kind === "list") {
      const list = Array.isArray(payload) ? payload : Array.isArray(payload?.activityList) ? payload.activityList : [];
      for (const a of list) {
        const id = a && (a.activityId ?? a.activityUUID);
        if (id === void 0 || id === null) continue;
        const cal2 = String(a.startTimeLocal || a.startTimeGMT || "").slice(0, 10) || null;
        const isNew = db.upsert("activities", String(id), cal2, a, latestMeasurement(a, now()));
        if (isNew) {
          ctx.changed++;
          ctx.newActivities.push(String(id));
        }
      }
      return;
    }
    const scope = ep.kind === "day" ? job.d : ep.kind === "range" ? `${job.s}..${job.e}` : "current";
    const cal = ep.kind === "day" ? job.d : ep.kind === "range" ? job.e : null;
    if (db.upsert(ep.id, scope, cal, payload, latestMeasurement(payload, now()))) ctx.changed++;
  }
  async function runOnce(kind = "auto") {
    if (running) return { status: "busy", message: "A sync is already running" };
    const t = now(), s = sched();
    if (kind === "auto" && s.backoff_until && Date.parse(s.backoff_until) > t) return { status: "backoff", backoff_until: s.backoff_until };
    const tiers = dueTiers(kind, s, t);
    if (!tiers.length) return { status: "idle" };
    const runId = db.startRun(kind);
    const ctx = { requests: 0, changed: 0, newActivities: [], errors: [] };
    running = (async () => {
      let status = "ok", stopErr = null;
      try {
        for (const job of plan(tiers, localDate(t, cfg2.tz))) {
          try {
            await exec(job, ctx);
          } catch (e) {
            if (!(e instanceof GarminError)) throw e;
            if (e.code === "rate_limited" || e.code === "auth" || e.code === "not_configured" || e.code === "token" || e.code === "token_wait") {
              stopErr = e;
              break;
            }
            ctx.errors.push(`${job.ep.id}: ${e.message}`);
          }
        }
        if (!stopErr) for (const id of ctx.newActivities.slice(0, 5)) {
          try {
            ctx.requests++;
            const det = await garmin.get(ACTIVITY_DETAIL(id));
            if (db.upsert("activity_detail", id, null, det, latestMeasurement(det, now()))) ctx.changed++;
          } catch (e) {
            if (e instanceof GarminError && (e.code === "rate_limited" || e.code === "auth" || e.code === "token" || e.code === "token_wait")) {
              stopErr = e;
              break;
            }
            ctx.errors.push(`activity_detail ${id}: ${e.message}`);
          }
        }
      } catch (e) {
        stopErr = e;
      }
      const s2 = sched();
      if (stopErr) {
        status = stopErr.code === "rate_limited" ? "rate_limited" : stopErr.code === "auth" ? "auth_error" : stopErr.code === "not_configured" ? "not_configured" : stopErr.code === "token_wait" ? "waiting" : "error";
        if (status === "rate_limited" || status === "error") {
          const stepMin = stopErr.retryAfterSec ? Math.ceil(stopErr.retryAfterSec / 60) : BACKOFF_STEPS_MIN[Math.min(s2.backoff_step, BACKOFF_STEPS_MIN.length - 1)];
          s2.backoff_until = new Date(now() + stepMin * MIN).toISOString();
          s2.backoff_step = Math.min(s2.backoff_step + 1, BACKOFF_STEPS_MIN.length);
        }
        s2.last_error = { at: (/* @__PURE__ */ new Date()).toISOString(), status, message: stopErr.message };
        if (status === "error" || status === "auth_error") report(stopErr, { area: "sync", status, kind });
      } else {
        if (ctx.errors.length) {
          status = "partial";
          s2.last_error = { at: (/* @__PURE__ */ new Date()).toISOString(), status, message: ctx.errors.slice(0, 3).join(" | ") };
        }
        if (ctx.errors.length && ctx.errors.length >= ctx.requests) {
          s2.backoff_until = new Date(now() + BACKOFF_STEPS_MIN[Math.min(s2.backoff_step, 4)] * MIN).toISOString();
          s2.backoff_step++;
          status = "error";
        } else {
          s2.backoff_until = null;
          s2.backoff_step = 0;
          s2.last_ok_at = (/* @__PURE__ */ new Date()).toISOString();
          for (const tier of tiers) s2.last[tier] = new Date(t).toISOString();
        }
      }
      db.setKv("sched", s2);
      db.finishRun(runId, status, ctx.requests, ctx.changed, stopErr ? stopErr.message : ctx.errors.join(" | ") || null);
      log(`[sync] ${kind} ${status} requests=${ctx.requests} changed=${ctx.changed}`);
      // e.g. send new workouts to NUTRI; runs in the background and never changes this sync's result
      if (afterRun) Promise.resolve().then(() => afterRun({ kind, status, newActivities: ctx.newActivities.length })).catch(() => {
      });
      return { status, tiers, requests: ctx.requests, changed: ctx.changed, new_activities: ctx.newActivities.length, errors: ctx.errors.slice(0, 5), error: stopErr ? stopErr.message : null };
    })();
    try {
      return await running;
    } finally {
      running = null;
    }
  }
  const slots = cfg2.syncTimes || [];
  const localHM = (ms) => new Intl.DateTimeFormat("en-GB", { timeZone: cfg2.tz, hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).format(new Date(ms));
  // The latest slot that has already started today (local time), or null.
  const dueSlot = (ms) => {
    const hm = localHM(ms), d = localDate(ms, cfg2.tz);
    const past = slots.filter((x) => x <= hm);
    return past.length ? d + " " + past[past.length - 1] : null;
  };
  const slotAt = (date, hm) => {
    // UTC instant of local date+time in cfg2.tz (iterate twice to settle DST offset)
    let t = Date.parse(date + "T" + hm + ":00Z");
    for (let i = 0; i < 2; i++) {
      const [lh, lm] = localHM(t).split(":").map(Number), [h, m] = hm.split(":").map(Number);
      const ld = localDate(t, cfg2.tz);
      const diff = (Date.parse(ld + "T00:00:00Z") - Date.parse(date + "T00:00:00Z")) / 6e4 + (lh * 60 + lm) - (h * 60 + m);
      t -= diff * 6e4;
    }
    return t;
  };
  function nextSlotAt() {
    const t = now(), d = localDate(t, cfg2.tz), hm = localHM(t);
    const today = slots.find((x) => x > hm);
    return new Date(today ? slotAt(d, today) : slotAt(addDays(d, 1), slots[0])).toISOString();
  }
  async function slotTick() {
    const key = dueSlot(now());
    if (!key || db.getKv("slot_done") === key) return;
    // Missed by more than 3 hours (e.g. the server was down): skip it and wait for the next one.
    const [d, hm] = key.split(" ");
    db.setKv("slot_done", key);
    if (now() - slotAt(d, hm) > 3 * 60 * MIN) return;
    const r = await runOnce("scheduled");
    log("[sync] slot " + key + " " + r.status);
  }
  function nextRunAt() {
    if (slots.length) return nextSlotAt();
    const s = sched(), base = Math.max(now(), s.backoff_until ? Date.parse(s.backoff_until) : 0);
    const last = s.last.fast ? Date.parse(s.last.fast) : null;
    return new Date(last && !s.backoff_until ? Math.max(last + cfg2.syncIntervalMin * MIN, now()) : base).toISOString();
  }
  return {
    runOnce,
    isRunning: () => !!running,
    nextRunAt,
    schedState: sched,
    start() {
      if (timer) return;
      if (slots.length) {
        const tick2 = () => slotTick().catch((e) => { report(e, { area: "sync" }); log("[sync] slot tick failed " + e.message); });
        tick2();
        timer = setInterval(tick2, MIN);
        timer.unref?.();
        log("[sync] fixed times: " + slots.join(", ") + " (" + cfg2.tz + ")");
        return;
      }
      const tick = () => runOnce("auto").catch((e) => { report(e, { area: "sync" }); log("[sync] tick failed " + e.message); });
      tick();
      timer = setInterval(tick, cfg2.syncIntervalMin * MIN);
      timer.unref?.();
    },
    stop() {
      clearInterval(timer);
      timer = null;
    }
  };
}

// src/mcp.js
var TOOLS = [
  { name: "garmin_personal_status", description: "Status of the Garmin Personal API sync: key configured (never the key), token validity, last and next sync, errors, per-endpoint last fetch and latest measurement time.", inputSchema: { type: "object", properties: {} } },
  { name: "garmin_personal_sync_now", description: "Run a sync with Garmin immediately (manual refresh). Returns what was fetched and changed.", inputSchema: { type: "object", properties: {} } },
  { name: "garmin_personal_test", description: "Live connection test: asks Garmin for a fresh token with the saved key, compares with a fake-key probe, then reads one data endpoint. Never returns the key.", inputSchema: { type: "object", properties: {} } },
  { name: "garmin_personal_endpoints", description: "List the Garmin data types this server syncs, with Hebrew names.", inputSchema: { type: "object", properties: {} } },
  {
    name: "garmin_personal_get",
    description: "Stored raw Garmin records for one data type, newest first, each with fetched_at (when we asked Garmin) and measured_at (the latest measurement time inside the record, or null).",
    inputSchema: { type: "object", properties: { endpoint: { type: "string", enum: [...ENDPOINTS.map((e) => e.id), "activity_detail"] }, from: { type: "string", description: "YYYY-MM-DD" }, to: { type: "string", description: "YYYY-MM-DD" }, limit: { type: "integer", minimum: 1, maximum: 200 } }, required: ["endpoint"] }
  }
];
function makeMcp({ status, syncNow, testConn, db }) {
  const tools = {
    garmin_personal_status: async () => status(),
    garmin_personal_sync_now: async () => syncNow(),
    garmin_personal_test: async () => testConn ? testConn() : { ok: false, error: "not available" },
    garmin_personal_endpoints: async () => ({ endpoints: ENDPOINTS.map((e) => ({ id: e.id, name_he: e.he, every: e.tier })) }),
    garmin_personal_get: async (a) => {
      if (!a || typeof a.endpoint !== "string") throw Object.assign(new Error("endpoint is required"), { rpc: -32602 });
      const date = /^\d{4}-\d{2}-\d{2}$/;
      if (a.from && !date.test(a.from) || a.to && !date.test(a.to)) throw Object.assign(new Error("dates must be YYYY-MM-DD"), { rpc: -32602 });
      return { endpoint: a.endpoint, records: db.records({ endpoint: a.endpoint, from: a.from, to: a.to, limit: Math.min(200, Number(a.limit) || 30) }) };
    }
  };
  return async function handle(msg) {
    const reply = (result) => ({ jsonrpc: "2.0", id: msg.id, result });
    const error = (code, message) => ({ jsonrpc: "2.0", id: msg.id ?? null, error: { code, message } });
    if (!msg || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") return error(-32600, "Invalid request");
    if (msg.id === void 0) return null;
    switch (msg.method) {
      case "initialize":
        return reply({ protocolVersion: msg.params?.protocolVersion || "2025-06-18", capabilities: { tools: { listChanged: false } }, serverInfo: { name: "garmin-personal-sync", version: "1.0.0" } });
      case "ping":
        return reply({});
      case "tools/list":
        return reply({ tools: TOOLS });
      case "tools/call": {
        const fn = tools[msg.params?.name];
        if (!fn) return error(-32602, "Unknown tool");
        try {
          const out = await fn(msg.params.arguments || {});
          return reply({ content: [{ type: "text", text: JSON.stringify(out) }], structuredContent: out, isError: false });
        } catch (e) {
          if (e.rpc) return error(e.rpc, e.message);
          return reply({ content: [{ type: "text", text: "Error: " + e.message }], isError: true });
        }
      }
      default:
        return error(-32601, "Method not found");
    }
  };
}

// src/web.js
var SETTINGS_HTML = `<!DOCTYPE html>
<html lang="he" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>\u05D7\u05D9\u05D1\u05D5\u05E8 Garmin \u2013 \u05D4\u05DE\u05D0\u05DE\u05DF \u05E9\u05DC \u05D0\u05E1\u05E3</title><link rel="stylesheet" href="/settings.css"></head>
<body><main>
<h1>\u05D7\u05D9\u05D1\u05D5\u05E8 Garmin Personal API</h1>
<p class="sub">\u05D4\u05E9\u05E8\u05EA \u05D4\u05D6\u05D4 \u05E9\u05D5\u05DE\u05E8 \u05D0\u05EA \u05D4\u05DE\u05E4\u05EA\u05D7 \u05DE\u05D5\u05E6\u05E4\u05DF, \u05DE\u05D7\u05D3\u05E9 \u05D0\u05EA \u05D4\u05D8\u05D5\u05E7\u05DF \u05DC\u05D1\u05D3 \u05D5\u05DE\u05E1\u05E0\u05DB\u05E8\u05DF\u0020\u0034\u0020\u05E4\u05E2\u05DE\u05D9\u05DD\u0020\u05D1\u05D9\u05D5\u05DD\u0020\u0028\u0030\u0036\u003A\u0034\u0035\u002C\u0020\u0031\u0031\u003A\u0034\u0035\u002C\u0020\u0031\u0036\u003A\u0034\u0035\u002C\u0020\u0032\u0030\u003A\u0034\u0035\u0029, \u05D2\u05DD \u05DB\u05E9\u05D4\u05D0\u05E4\u05DC\u05D9\u05E7\u05E6\u05D9\u05D4 \u05E1\u05D2\u05D5\u05E8\u05D4.</p>
<section id="login" hidden><h2>\u05DB\u05E0\u05D9\u05E1\u05D4</h2>
  <form id="loginForm"><label for="pw">\u05E1\u05D9\u05E1\u05DE\u05EA \u05DE\u05E0\u05D4\u05DC</label><input id="pw" type="password" autocomplete="current-password" required><button type="submit">\u05DB\u05E0\u05D9\u05E1\u05D4</button></form><p id="loginMsg" class="msg" role="status"></p></section>
<section id="panel" hidden>
  <div class="card"><h2>\u05D4\u05DE\u05E4\u05EA\u05D7</h2><p id="keyState"></p>
    <form id="keyForm"><label for="key">\u05DE\u05E4\u05EA\u05D7 Personal API \u05DE-Garmin Connect</label>
      <input id="key" type="password" autocomplete="off" spellcheck="false" placeholder="\u05DE\u05D3\u05D1\u05D9\u05E7\u05D9\u05DD \u05DB\u05D0\u05DF \u05D0\u05EA \u05D4\u05DE\u05E4\u05EA\u05D7" required>
      <p class="note">\u05D9\u05D5\u05E6\u05E8\u05D9\u05DD \u05D0\u05EA \u05D4\u05DE\u05E4\u05EA\u05D7 \u05D1\u05D0\u05EA\u05E8 Garmin Connect: \u05D4\u05D2\u05D3\u05E8\u05D5\u05EA \u2190 Personal API Key \u2190 Create Key. Garmin \u05DE\u05E6\u05D9\u05D2 \u05D0\u05D5\u05EA\u05D5 \u05E4\u05E2\u05DD \u05D0\u05D7\u05EA \u05D1\u05DC\u05D1\u05D3. \u05D4\u05DE\u05E4\u05EA\u05D7 \u05E0\u05E9\u05DE\u05E8 \u05DE\u05D5\u05E6\u05E4\u05DF \u05D5\u05DC\u05D0 \u05D9\u05D5\u05E6\u05D2 \u05E9\u05D5\u05D1 \u05D1\u05E9\u05D5\u05DD \u05DE\u05E7\u05D5\u05DD.</p>
      <div class="row"><button type="submit">\u05E9\u05DE\u05D5\u05E8 \u05DE\u05E4\u05EA\u05D7</button><button type="button" id="delKey" class="ghost">\u05DE\u05D7\u05E7 \u05DE\u05E4\u05EA\u05D7</button></div></form>
    <p id="keyMsg" class="msg" role="status"></p></div>
  <div class="card"><h2>\u05D1\u05D3\u05D9\u05E7\u05EA \u05D7\u05D9\u05D1\u05D5\u05E8 \u05D0\u05DE\u05D9\u05EA\u05D9\u05EA</h2><p class="note">\u05DE\u05D1\u05E7\u05E9 \u05D8\u05D5\u05E7\u05DF \u05D7\u05D3\u05E9 \u05DE-Garmin \u05D5\u05E7\u05D5\u05E8\u05D0 \u05D0\u05EA \u05D4\u05D2\u05D3\u05E8\u05D5\u05EA \u05D4\u05E4\u05E8\u05D5\u05E4\u05D9\u05DC \u05E9\u05DC\u05DA.</p><button type="button" id="test">\u05D1\u05D3\u05D5\u05E7 \u05D7\u05D9\u05D1\u05D5\u05E8</button><p id="testMsg" class="msg" role="status"></p></div>
  <div class="card"><h2>\u05DB\u05EA\u05D5\u05D1\u05EA \u05D4\u05DE\u05D7\u05D1\u05E8 \u05DC-Claude</h2><p class="note">\u05D1-claude.ai: \u05D4\u05D2\u05D3\u05E8\u05D5\u05EA \u2190 Connectors \u2190 Add custom connector. \u05E9\u05DD: <b>Garmin Personal</b>. \u05DB\u05EA\u05D5\u05D1\u05EA: \u05D6\u05D5 \u05E9\u05DB\u05D0\u05DF. \u05E9\u05DE\u05D5\u05E8 \u05D0\u05D5\u05EA\u05D4 \u05D1\u05E1\u05D5\u05D3, \u05DB\u05DE\u05D5 \u05E1\u05D9\u05E1\u05DE\u05D4.</p>
    <div class="row"><input id="conn" readonly aria-label="\u05DB\u05EA\u05D5\u05D1\u05EA \u05D4\u05DE\u05D7\u05D1\u05E8" dir="ltr"><button type="button" id="copyConn">\u05D4\u05E2\u05EA\u05E7</button></div><p id="connMsg" class="msg" role="status"></p></div>
  <div class="card"><h2>\u05E1\u05E0\u05DB\u05E8\u05D5\u05DF</h2><div id="sync"></div><div class="row"><button type="button" id="syncNow">\u05E1\u05E0\u05DB\u05E8\u05DF \u05E2\u05DB\u05E9\u05D9\u05D5</button></div><p id="syncMsg" class="msg" role="status"></p></div>
  <div class="card"><h2>\u05DE\u05D4 \u05E0\u05E9\u05DE\u05E8</h2><div class="scroll"><table><thead><tr><th>\u05E1\u05D5\u05D2 \u05E0\u05EA\u05D5\u05DF</th><th>\u05E8\u05E9\u05D5\u05DE\u05D5\u05EA</th><th>\u05E0\u05DE\u05E9\u05DA \u05DC\u05D0\u05D7\u05E8\u05D5\u05E0\u05D4</th><th>\u05DE\u05D3\u05D9\u05D3\u05D4 \u05D0\u05D7\u05E8\u05D5\u05E0\u05D4</th></tr></thead><tbody id="eps"></tbody></table></div>
    <p class="note">"\u05DE\u05D3\u05D9\u05D3\u05D4 \u05D0\u05D7\u05E8\u05D5\u05E0\u05D4" \u05D4\u05D9\u05D0 \u05D7\u05D5\u05EA\u05DE\u05EA \u05D4\u05D6\u05DE\u05DF \u05E9\u05D1\u05EA\u05D5\u05DA \u05D4\u05E0\u05EA\u05D5\u05DF \u05E9\u05DC Garmin. \u05D0\u05DD Garmin \u05DC\u05D0 \u05E9\u05DC\u05D7 \u05D7\u05D5\u05EA\u05DE\u05EA \u05DB\u05D6\u05D5, \u05DE\u05D5\u05E4\u05D9\u05E2 "\u2013".</p></div>
  <button type="button" id="logout" class="ghost">\u05D9\u05E6\u05D9\u05D0\u05D4</button>
</section></main><script src="/settings.js"></script></body></html>`;
var SETTINGS_CSS = `:root{color-scheme:dark;--bg:#07080b;--card:#111319;--ink:#f3f5f8;--mut:#8b93a3;--line:rgba(255,255,255,.1);--ok:#2ee6a6;--bad:#ff5d6c;--or:#ff7a1a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 system-ui,"Segoe UI",Arial,sans-serif}
main{max-width:760px;margin:0 auto;padding:24px 16px 60px}h1{font-size:28px;margin:0 0 4px}h2{font-size:18px;margin:0 0 8px}.sub,.note{color:var(--mut)}.note{font-size:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:18px;margin:16px 0}
label{display:block;color:var(--mut);font-size:14px;margin:8px 0 4px}input{width:100%;font:16px system-ui;padding:12px;border-radius:12px;border:1px solid var(--line);background:#0b0d12;color:var(--ink)}
button{font:600 16px system-ui;min-height:44px;padding:8px 18px;border-radius:12px;border:0;background:linear-gradient(135deg,#ffa04a,#ff6a13);color:#1a0800;cursor:pointer;margin-top:10px}
button.ghost{background:transparent;color:var(--ink);border:1px solid var(--line)}button:disabled{opacity:.5}
button:focus-visible,input:focus-visible{outline:3px solid var(--or);outline-offset:2px}
.row{display:flex;gap:10px;flex-wrap:wrap}.msg{min-height:1.2em}.ok{color:var(--ok)}.bad{color:var(--bad)}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}th,td{padding:8px 6px;border-bottom:1px solid var(--line);text-align:start;white-space:nowrap}th{color:var(--mut);font-weight:500}`;
var SETTINGS_JS = `(() => {
const $ = (s) => document.querySelector(s);
const fmt = (iso) => { if (!iso) return '\u2013'; try { return new Date(iso).toLocaleString('he-IL', { dateStyle: 'short', timeStyle: 'short' }); } catch (e) { return iso; } };
const set = (el, text, cls) => { el.textContent = text; el.className = 'msg ' + (cls || ''); };
async function api(path, opts = {}) {
  const r = await fetch(path, { method: opts.method || 'GET', headers: opts.body ? { 'Content-Type': 'application/json' } : {}, body: opts.body ? JSON.stringify(opts.body) : undefined, credentials: 'same-origin' });
  let data = {}; try { data = await r.json(); } catch (e) {}
  return { status: r.status, data };
}
const ST = { ok: '\u05D4\u05E6\u05DC\u05D9\u05D7', partial: '\u05D4\u05E6\u05DC\u05D9\u05D7 \u05D7\u05DC\u05E7\u05D9\u05EA', error: '\u05E0\u05DB\u05E9\u05DC', rate_limited: 'Garmin \u05D1\u05D9\u05E7\u05E9 \u05DC\u05D4\u05D0\u05D8', auth_error: '\u05D4\u05DE\u05E4\u05EA\u05D7 \u05E0\u05D3\u05D7\u05D4', not_configured: '\u05D0\u05D9\u05DF \u05DE\u05E4\u05EA\u05D7', running: '\u05E8\u05E5 \u05E2\u05DB\u05E9\u05D9\u05D5' };
async function load() {
  const { status, data } = await api('/api/status');
  if (status === 401) { $('#login').hidden = false; $('#panel').hidden = true; return; }
  $('#login').hidden = true; $('#panel').hidden = false;
  const env = data.key_source === 'env';
  $('#keyState').textContent = !data.configured ? '\u05E2\u05D5\u05D3 \u05DC\u05D0 \u05D4\u05D5\u05D2\u05D3\u05E8 \u05DE\u05E4\u05EA\u05D7.' : env ? '\u05D4\u05DE\u05E4\u05EA\u05D7 \u05DE\u05D5\u05D2\u05D3\u05E8 \u05D1\u05DE\u05E9\u05EA\u05E0\u05D4 \u05D4\u05E1\u05D1\u05D9\u05D1\u05D4 GARMIN_PERSONAL_API_KEY (\u05DE\u05D6\u05D4\u05D4 ' + data.key_id + ').' : '\u05DE\u05E4\u05EA\u05D7 \u05E9\u05DE\u05D5\u05E8 \u05DE\u05D5\u05E6\u05E4\u05DF (\u05DE\u05D6\u05D4\u05D4 ' + data.key_id + ', \u05E0\u05E9\u05DE\u05E8 ' + fmt(data.key_saved_at) + ').';
  $('#keyForm').hidden = env;
  $('#conn').value = data.connector_path ? location.origin + data.connector_path : 'MCP_TOKEN \u05DC\u05D0 \u05DE\u05D5\u05D2\u05D3\u05E8 \u05D1\u05E9\u05E8\u05EA';
  const t = data.token, last = (data.recent_runs || [])[0];
  $('#sync').innerHTML = '';
  const lines = [
    ['\u05D8\u05D5\u05E7\u05DF \u05D1\u05EA\u05D5\u05E7\u05E3 \u05E2\u05D3', t ? fmt(t.valid_until) : '\u2013'],
    ['\u05E1\u05E0\u05DB\u05E8\u05D5\u05DF \u05DE\u05D5\u05E6\u05DC\u05D7 \u05D0\u05D7\u05E8\u05D5\u05DF', fmt(data.last_ok_at)],
    ['\u05D4\u05E1\u05E0\u05DB\u05E8\u05D5\u05DF \u05D4\u05D1\u05D0', data.backoff_until ? fmt(data.backoff_until) + ' (\u05D4\u05E9\u05D4\u05D9\u05D4 \u05D0\u05D7\u05E8\u05D9 \u05E9\u05D2\u05D9\u05D0\u05D4)' : fmt(data.next_run_at)],
    ['\u05E8\u05D9\u05E6\u05D4 \u05D0\u05D7\u05E8\u05D5\u05E0\u05D4', last ? fmt(last.started_at) + ' \xB7 ' + (ST[last.status] || last.status) + ' \xB7 ' + (last.requests || 0) + ' \u05D1\u05E7\u05E9\u05D5\u05EA, ' + (last.changed || 0) + ' \u05E2\u05D3\u05DB\u05D5\u05E0\u05D9\u05DD' : '\u2013'],
    ['\u05E9\u05D2\u05D9\u05D0\u05D4 \u05D0\u05D7\u05E8\u05D5\u05E0\u05D4', data.last_error ? fmt(data.last_error.at) + ' \xB7 ' + data.last_error.message : '\u05D0\u05D9\u05DF'],
  ];
  for (const [k, v] of lines) { const p = document.createElement('p'); const b = document.createElement('b'); b.textContent = k + ': '; p.append(b, document.createTextNode(v)); $('#sync').append(p); }
  const tb = $('#eps'); tb.innerHTML = '';
  for (const e of data.endpoints || []) { const tr = document.createElement('tr'); for (const v of [e.name_he, String(e.n), fmt(e.last_fetched_at), fmt(e.latest_measured_at)]) { const td = document.createElement('td'); td.textContent = v; tr.append(td); } tb.append(tr); }
  if (!(data.endpoints || []).length) { const tr = document.createElement('tr'); const td = document.createElement('td'); td.colSpan = 4; td.textContent = '\u05E2\u05D5\u05D3 \u05DC\u05D0 \u05E0\u05E9\u05DE\u05E8\u05D5 \u05E0\u05EA\u05D5\u05E0\u05D9\u05DD.'; tr.append(td); tb.append(tr); }
}
$('#loginForm').addEventListener('submit', async (e) => { e.preventDefault(); const r = await api('/api/login', { method: 'POST', body: { password: $('#pw').value } }); $('#pw').value = ''; if (r.status === 200) load(); else set($('#loginMsg'), r.data.error || '\u05D4\u05DB\u05E0\u05D9\u05E1\u05D4 \u05E0\u05DB\u05E9\u05DC\u05D4', 'bad'); });
$('#keyForm').addEventListener('submit', async (e) => { e.preventDefault(); const r = await api('/api/settings/key', { method: 'POST', body: { key: $('#key').value } }); $('#key').value = ''; set($('#keyMsg'), r.status === 200 ? '\u05D4\u05DE\u05E4\u05EA\u05D7 \u05E0\u05E9\u05DE\u05E8 \u05DE\u05D5\u05E6\u05E4\u05DF. \u05E2\u05DB\u05E9\u05D9\u05D5 \u05DC\u05D7\u05E5 "\u05D1\u05D3\u05D5\u05E7 \u05D7\u05D9\u05D1\u05D5\u05E8".' : (r.data.error || '\u05D4\u05E9\u05DE\u05D9\u05E8\u05D4 \u05E0\u05DB\u05E9\u05DC\u05D4'), r.status === 200 ? 'ok' : 'bad'); load(); });
$('#delKey').addEventListener('click', async () => { const b = $('#delKey'); if (b.dataset.sure !== '1') { b.dataset.sure = '1'; b.textContent = '\u05D1\u05D8\u05D5\u05D7? \u05DC\u05D7\u05E5 \u05E9\u05D5\u05D1'; return; } b.dataset.sure = ''; b.textContent = '\u05DE\u05D7\u05E7 \u05DE\u05E4\u05EA\u05D7'; const r = await api('/api/settings/key', { method: 'DELETE', body: {} }); set($('#keyMsg'), r.status === 200 ? '\u05D4\u05DE\u05E4\u05EA\u05D7 \u05E0\u05DE\u05D7\u05E7. \u05D4\u05E1\u05E0\u05DB\u05E8\u05D5\u05DF \u05D9\u05D9\u05E2\u05E6\u05E8.' : (r.data.error || '\u05D4\u05DE\u05D7\u05D9\u05E7\u05D4 \u05E0\u05DB\u05E9\u05DC\u05D4'), r.status === 200 ? 'ok' : 'bad'); load(); });
$('#test').addEventListener('click', async () => { const b = $('#test'); b.disabled = true; set($('#testMsg'), '\u05D1\u05D5\u05D3\u05E7 \u05DE\u05D5\u05DC Garmin\u2026'); const r = await api('/api/settings/test', { method: 'POST', body: {} }); b.disabled = false;
  if (r.data.ok) set($('#testMsg'), '\u05D4\u05D7\u05D9\u05D1\u05D5\u05E8 \u05E2\u05D5\u05D1\u05D3. Garmin \u05D4\u05D7\u05D6\u05D9\u05E8 \u05D8\u05D5\u05E7\u05DF \u05D1\u05EA\u05D5\u05E7\u05E3 \u05E2\u05D3 ' + fmt(r.data.token && r.data.token.valid_until) + ' \u05D5\u05E0\u05EA\u05D5\u05E0\u05D9\u05DD \u05D0\u05DE\u05D9\u05EA\u05D9\u05D9\u05DD (' + (r.data.via === 'profile' ? '\u05D4\u05D2\u05D3\u05E8\u05D5\u05EA \u05E4\u05E8\u05D5\u05E4\u05D9\u05DC' : '\u05E1\u05D9\u05DB\u05D5\u05DD \u05D9\u05D5\u05DE\u05D9') + ', ' + r.data.fields + ' \u05E9\u05D3\u05D5\u05EA).', 'ok');
  else set($('#testMsg'), (r.data.code === 'auth' ? 'Garmin \u05D3\u05D7\u05D4 \u05D0\u05EA \u05D4\u05DE\u05E4\u05EA\u05D7. \u05D9\u05D9\u05EA\u05DB\u05DF \u05E9\u05D4\u05D5\u05D0 \u05E0\u05DE\u05D7\u05E7 \u05D0\u05D5 \u05E4\u05D2 \u05EA\u05D5\u05E7\u05E3.' : r.data.code === 'not_configured' ? '\u05E2\u05D5\u05D3 \u05D0\u05D9\u05DF \u05DE\u05E4\u05EA\u05D7.' : r.data.code === 'network' ? '\u05D4\u05E9\u05E8\u05EA \u05DC\u05D0 \u05DE\u05E6\u05DC\u05D9\u05D7 \u05DC\u05D4\u05D2\u05D9\u05E2 \u05DC-Garmin.' : '\u05D4\u05D1\u05D3\u05D9\u05E7\u05D4 \u05E0\u05DB\u05E9\u05DC\u05D4.') + (r.data.status ? ' (HTTP ' + r.data.status + ')' : '') + (r.data.step === 'token' ? ' \xB7 \u05E9\u05DC\u05D1: \u05E7\u05D1\u05DC\u05EA \u05D8\u05D5\u05E7\u05DF' : r.data.step === 'data' ? ' \xB7 \u05D4\u05D8\u05D5\u05E7\u05DF \u05D4\u05EA\u05E7\u05D1\u05DC, \u05E7\u05E8\u05D9\u05D0\u05EA \u05D4\u05E0\u05EA\u05D5\u05E0\u05D9\u05DD \u05E0\u05DB\u05E9\u05DC\u05D4' : '') + (r.data.error ? ' \xB7 ' + r.data.error : '') + (r.data.fake_key_probe ? ' \xB7 \u05D1\u05D3\u05D9\u05E7\u05EA \u05D4\u05E9\u05D5\u05D5\u05D0\u05D4 \u05E2\u05DD \u05DE\u05E4\u05EA\u05D7 \u05DE\u05D6\u05D5\u05D9\u05E3: ' + (r.data.fake_key_probe.status ? 'HTTP ' + r.data.fake_key_probe.status : r.data.fake_key_probe.error) : ''), 'bad'); load(); });
$('#syncNow').addEventListener('click', async () => { const b = $('#syncNow'); b.disabled = true; set($('#syncMsg'), '\u05DE\u05E1\u05E0\u05DB\u05E8\u05DF\u2026'); const r = await api('/api/sync', { method: 'POST', body: {} }); b.disabled = false;
  const d = r.data || {}; set($('#syncMsg'), d.status === 'busy' ? '\u05DB\u05D1\u05E8 \u05E8\u05E5 \u05E1\u05E0\u05DB\u05E8\u05D5\u05DF.' : (ST[d.status] || d.status || '\u05D4\u05E1\u05EA\u05D9\u05D9\u05DD') + (d.requests !== undefined ? ' \xB7 ' + d.requests + ' \u05D1\u05E7\u05E9\u05D5\u05EA, ' + d.changed + ' \u05E2\u05D3\u05DB\u05D5\u05E0\u05D9\u05DD' : '') + (d.error ? ' \xB7 ' + d.error : ''), d.status === 'ok' ? 'ok' : d.status === 'partial' ? '' : 'bad'); load(); });
$('#copyConn').addEventListener('click', async () => { try { await navigator.clipboard.writeText($('#conn').value); set($('#connMsg'), '\u05D4\u05D5\u05E2\u05EA\u05E7.', 'ok'); } catch (e) { $('#conn').select(); set($('#connMsg'), '\u05E1\u05DE\u05DF \u05D5\u05D4\u05E2\u05EA\u05E7 \u05D9\u05D3\u05E0\u05D9\u05EA.'); } });
$('#logout').addEventListener('click', async () => { await api('/api/logout', { method: 'POST', body: {} }); load(); });
load(); setInterval(() => { if (!$('#panel').hidden) load(); }, 60000);
})();`;

// src/nutri.js
// Sends finished workouts to NUTRI LIFE AI (POST /api/ingest/garmin/activities) after a sync that brought new
// activities, and retries on the next sync if a send failed. Only the fields NUTRI uses are sent (no name, no GPS,
// no profile pictures). NUTRI de-duplicates by activityId, so sending an activity twice is harmless.
var NUTRI_DAYS = 14;
var NUTRI_FIELDS = ["activityId", "startTimeLocal", "duration", "distance", "averageHR", "maxHR", "calories"];
function nutriActivity(a) {
  const out = {};
  for (const k of NUTRI_FIELDS) if (a && a[k] !== void 0 && a[k] !== null) out[k] = a[k];
  if (a?.activityType?.typeKey) out.activityType = { typeKey: String(a.activityType.typeKey) };
  return out;
}
function makeNutriPush({ db, cfg: cfg2, fetchImpl = globalThis.fetch, now = () => Date.now(), log = () => {
}, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), retryDelaysMs = [5e3, 2e4, 6e4], timeoutMs = 3e4 }) {
  const problems = cfg2.nutriProblems || [];
  const enabled = !!(cfg2.nutriIngestUrl && cfg2.nutriIngestKey) && !problems.length;
  if (problems.length) log("[nutri] push is off: " + problems.join("; "));
  const state = () => db.getKv("nutri_push") || { last_ok_at: null, last_error: null, pending: true, last_result: null };
  let busy = false;
  async function postOnce(body) {
    const res = await fetchImpl(cfg2.nutriIngestUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${cfg2.nutriIngestKey}`, "User-Agent": "garmin-personal-sync/1.0" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs)
    });
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    return { status: res.status, data };
  }
  async function push({ force = false } = {}) {
    if (!enabled) return { status: "off" };
    if (busy) return { status: "busy" };
    const st = state();
    if (!force && !st.pending) return { status: "nothing_new" };
    busy = true;
    try {
      const from = localDate(now() - NUTRI_DAYS * 24 * 60 * MIN, cfg2.tz);
      const activities = db.records({ endpoint: "activities", from, limit: 200 }).map((r) => nutriActivity(r.payload)).filter((a) => a.activityId !== void 0);
      let last = null, error = null;
      for (let attempt = 0; attempt <= retryDelaysMs.length; attempt++) {
        try {
          last = await postOnce({ activities });
          // NUTRI's free server sleeps when idle and answers 502/503/504 while it wakes up: wait and try again
          if (![429, 502, 503, 504].includes(last.status)) break;
          error = `HTTP ${last.status}`;
        } catch (e) {
          last = null;
          error = e?.name === "TimeoutError" ? "timeout" : "network error";
        }
        if (attempt < retryDelaysMs.length) await sleep(retryDelaysMs[attempt]);
      }
      const at = new Date(now()).toISOString();
      if (last && last.status === 200) {
        const d = last.data || {};
        const result = { sent: activities.length, added: d.workouts_added ?? null, already: d.already_imported ?? null, other_device: d.duplicates_other_device ?? null, skipped: d.skipped_invalid ?? null };
        db.setKv("nutri_push", { ...st, pending: false, last_ok_at: at, last_error: null, last_result: result });
        log(`[nutri] sent ${result.sent} activities: added=${result.added} already=${result.already} other_device=${result.other_device}`);
        return { status: "ok", ...result };
      }
      const msg = last ? `HTTP ${last.status}` + (last.status === 401 ? " (key not accepted: create a new key in NUTRI and update NUTRI_INGEST_KEY)" : last.status === 403 ? " (health data consent is off in NUTRI)" : "") : error || "failed";
      db.setKv("nutri_push", { ...st, pending: true, last_error: { at, message: msg } });
      log(`[nutri] send failed: ${msg}`);
      report(new Error(`NUTRI push failed: ${msg}`), { area: "nutri_push" });
      return { status: "error", error: msg };
    } finally {
      busy = false;
    }
  }
  async function afterRun({ status, newActivities }) {
    if (!enabled || status === "busy" || status === "idle") return;
    if (newActivities > 0) db.setKv("nutri_push", { ...state(), pending: true });
    return push();
  }
  function info() {
    if (!enabled) return problems.length ? { enabled: false, problems } : { enabled: false };
    const st = state();
    let host = null;
    try { host = new URL(cfg2.nutriIngestUrl).host; } catch { /* checked in loadConfig */ }
    return { enabled: true, host, pending: !!st.pending, last_ok_at: st.last_ok_at, last_error: st.last_error, last_result: st.last_result };
  }
  return { enabled, push, afterRun, info };
}

// src/app.js
function createApp(cfg2, { fetchImpl = plainFetch, now = () => Date.now(), log = console.log, nutriFetch = globalThis.fetch, nutriOpts = {} } = {}) {
  if (cfg2.problems?.length) throw new Error("Configuration problems: " + cfg2.problems.join("; "));
  const db = openDb(cfg2.dbPath);
  const vault = makeVault(cfg2.encryptionKey);
  const getKey = () => {
    if (cfg2.envApiKey) return cfg2.envApiKey;
    const s = db.getKv("api_key");
    if (!s) return null;
    try {
      return vault.decrypt(s.enc);
    } catch {
      return null;
    }
  };
  const keySource = () => cfg2.envApiKey ? "env" : db.getKv("api_key") ? "settings" : null;
  const garmin = makeGarmin({ baseUrl: cfg2.garminBaseUrl, getKey, vault, db, timeoutMs: cfg2.requestTimeoutMs, tokenRetryMin: cfg2.tokenRetryMin, fetchImpl, now });
  const nutri = makeNutriPush({ db, cfg: cfg2, fetchImpl: nutriFetch, now, log, ...nutriOpts });
  const sync = makeSync({ db, garmin, cfg: cfg2, now, log, afterRun: nutri.afterRun });
  function status() {
    const s = sync.schedState(), meta = db.getKv("api_key");
    const names = Object.fromEntries(ENDPOINTS.map((e) => [e.id, e.he]));
    return {
      configured: !!keySource(),
      key_source: keySource(),
      key_id: getKey() ? fingerprint(getKey()).slice(0, 8) : null,
      key_saved_at: cfg2.envApiKey ? null : meta?.saved_at || null,
      token: garmin.tokenInfo(),
      running: sync.isRunning(),
      interval_minutes: cfg2.syncTimes.length ? null : cfg2.syncIntervalMin,
      sync_times: cfg2.syncTimes.length ? cfg2.syncTimes : null,
      token_last_failure: garmin.tokenFail() ? { at: garmin.tokenFail().at, message: garmin.tokenFail().message } : null,
      last_ok_at: s.last_ok_at,
      next_run_at: sync.nextRunAt(),
      backoff_until: s.backoff_until,
      last_error: s.last_error,
      timezone: cfg2.tz,
      nutri: nutri.info(),
      endpoints: db.endpointStats().map((r) => ({ ...r, name_he: names[r.endpoint] || (r.endpoint === "activity_detail" ? "\u05E4\u05E8\u05D8\u05D9 \u05D0\u05D9\u05DE\u05D5\u05DF" : r.endpoint) })),
      recent_runs: db.lastRuns(10)
    };
  }
  const syncNow = () => sync.runOnce("manual");
  async function testConn() {
    try {
      await garmin.token({ force: true });
    } catch (e) {
      log("[test] token failed: " + e.message);
      let probe = null;
      try {
        probe = await garmin.probeFakeKey();
        log("[test] fake-key probe: HTTP " + probe.status);
      } catch (pe) {
        probe = { error: pe.message };
      }
      return { ok: false, step: "token", code: e.code || "error", status: e.status || null, error: e.message, fake_key_probe: probe };
    }
    const today = (/* @__PURE__ */ new Date()).toISOString().slice(0, 10), tries = [];
    for (const [name, path, params] of [["profile", "/userprofile-service/userprofile/settings"], ["daily_summaries", "/usersummary-service/v2/dailysummaries", { startDate: today, endDate: today }]]) {
      try {
        const d = await garmin.get(path, params);
        return { ok: true, token: garmin.tokenInfo(), via: name, fields: d && typeof d === "object" ? Object.keys(d).length : 0, earlier_failures: tries };
      } catch (e) {
        log("[test] " + name + " failed: " + e.message);
        tries.push({ via: name, code: e.code || "error", status: e.status || null, error: e.message });
      }
    }
    const last = tries[tries.length - 1];
    return { ok: false, step: "data", token_ok: true, ...last, tries };
  }
  const mcp = makeMcp({ status, syncNow, testConn, db });
  const mcpSlug = cfg2.mcpToken ? cfg2.mcpToken.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") : null;
  const sessions = /* @__PURE__ */ new Map(), attempts = /* @__PURE__ */ new Map();
  const newSession = () => {
    const id = randomBytes2(32).toString("base64url");
    sessions.set(id, now() + 12 * 36e5);
    return id;
  };
  const cookie = (req, name) => (req.headers.cookie || "").split(";").map((s) => s.trim().split("=")).find(([k]) => k === name)?.[1];
  const isAdmin = (req) => {
    const id = cookie(req, "gs_sid");
    const exp = id && sessions.get(id);
    if (exp && exp > now()) return true;
    if (id) sessions.delete(id);
    return false;
  };
  const isApi = (req) => {
    const h = req.headers.authorization || "";
    return !!cfg2.apiToken && h.startsWith("Bearer ") && safeEqual(h.slice(7), cfg2.apiToken);
  };
  const clientIp = (req) => {
    for (const h of ["cf-connecting-ip", "true-client-ip"]) {
      const v = String(req.headers[h] || "").trim();
      if (v && net.isIP(v)) return v;
    }
    const xff = String(req.headers["x-forwarded-for"] || "").split(",").map((s) => s.trim()).filter(Boolean);
    return xff.length ? xff[xff.length - 1] : req.socket.remoteAddress || "?";
  };
  const throttled = (ip) => {
    if (attempts.size > 5e3) for (const [k, v] of attempts) if (!v.some((t) => now() - t < 15 * 6e4)) attempts.delete(k);
    const a = (attempts.get(ip) || []).filter((t) => now() - t < 15 * 6e4);
    attempts.set(ip, a);
    return a.length >= 5;
  };
  const SEC = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    ...cfg2.cookieSecure ? { "Strict-Transport-Security": "max-age=31536000; includeSubDomains" } : {}
  };
  const send = (res, code, body, type = "application/json; charset=utf-8", extra = {}) => {
    res.writeHead(code, { ...SEC, "Content-Type": type, ...extra });
    res.end(type.startsWith("application/json") && typeof body !== "string" ? JSON.stringify(body) : body);
  };
  const readJson = (req) => new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > 64 * 1024) {
        reject(Object.assign(new Error("too large"), { code: 413 }));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(Object.assign(new Error("bad json"), { code: 400 }));
      }
    });
    req.on("error", reject);
  });
  const jsonOnly = (req) => (req.headers["content-type"] || "").startsWith("application/json");
  const server = http2.createServer(async (req, res) => {
    const url = new URL(req.url, "http://x");
    const p = url.pathname, m = req.method;
    try {
      if (p === "/healthz") return send(res, 200, { ok: true });
      if (p === "/") return send(res, 302, "", "text/plain", { Location: "/settings" });
      if (p === "/settings" && m === "GET") return send(res, 200, SETTINGS_HTML, "text/html; charset=utf-8");
      if (p === "/settings.js") return send(res, 200, SETTINGS_JS, "text/javascript; charset=utf-8");
      if (p === "/settings.css") return send(res, 200, SETTINGS_CSS, "text/css; charset=utf-8");
      if (p.startsWith("/mcp/")) {
        if (!mcpSlug || !safeEqual(p.slice(5), mcpSlug)) return send(res, 404, { error: "not found" });
        if (m !== "POST") return send(res, 405, { error: "POST only" }, "application/json", { Allow: "POST" });
        const body = await readJson(req);
        const out = Array.isArray(body) ? (await Promise.all(body.map(mcp))).filter(Boolean) : await mcp(body);
        if (!out || Array.isArray(out) && !out.length) {
          res.writeHead(202, SEC);
          return res.end();
        }
        return send(res, 200, out);
      }
      if (p === "/api/login" && m === "POST") {
        const ip = clientIp(req);
        if (throttled(ip)) return send(res, 429, { error: "\u05D9\u05D5\u05EA\u05E8 \u05DE\u05D3\u05D9 \u05E0\u05D9\u05E1\u05D9\u05D5\u05E0\u05D5\u05EA. \u05E0\u05E1\u05D4 \u05E9\u05D5\u05D1 \u05D1\u05E2\u05D5\u05D3 15 \u05D3\u05E7\u05D5\u05EA." });
        if (!jsonOnly(req)) return send(res, 415, { error: "json only" });
        const { password } = await readJson(req);
        if (typeof password !== "string" || !safeEqual(password, cfg2.adminPassword)) {
          attempts.get(ip).push(now());
          return send(res, 401, { error: "\u05E1\u05D9\u05E1\u05DE\u05D4 \u05E9\u05D2\u05D5\u05D9\u05D4" });
        }
        return send(res, 200, { ok: true }, "application/json", { "Set-Cookie": `gs_sid=${newSession()}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200${cfg2.cookieSecure ? "; Secure" : ""}` });
      }
      if (p === "/api/logout" && m === "POST") {
        const id = cookie(req, "gs_sid");
        if (id) sessions.delete(id);
        return send(res, 200, { ok: true }, "application/json", { "Set-Cookie": "gs_sid=; Max-Age=0; Path=/" });
      }
      if (!p.startsWith("/api/")) return send(res, 404, { error: "not found" });
      const admin = isAdmin(req), api = isApi(req);
      if (!admin && !api) return send(res, 401, { error: "\u05E6\u05E8\u05D9\u05DA \u05DC\u05D4\u05EA\u05D7\u05D1\u05E8" });
      if (m === "POST" && !jsonOnly(req)) return send(res, 415, { error: "json only" });
      if (p === "/api/status" && m === "GET") return send(res, 200, admin ? { ...status(), connector_path: mcpSlug ? "/mcp/" + mcpSlug : null } : status());
      if (p === "/api/sync" && m === "POST") return send(res, 200, await syncNow());
      if (p === "/api/metrics" && m === "GET") {
        const ep = url.searchParams.get("endpoint");
        return send(res, 200, { records: db.records({ endpoint: ep || void 0, from: url.searchParams.get("from") || void 0, to: url.searchParams.get("to") || void 0, limit: Number(url.searchParams.get("limit")) || 100 }) });
      }
      if (!admin) return send(res, 403, { error: "admin only" });
      if (p === "/api/settings/key" && m === "POST") {
        if (cfg2.envApiKey) return send(res, 409, { error: "\u05D4\u05DE\u05E4\u05EA\u05D7 \u05DE\u05D5\u05D2\u05D3\u05E8 \u05D1\u05DE\u05E9\u05EA\u05E0\u05D4 \u05D4\u05E1\u05D1\u05D9\u05D1\u05D4 GARMIN_PERSONAL_API_KEY \u05D5\u05DC\u05D0 \u05E0\u05D9\u05EA\u05DF \u05DC\u05E9\u05E0\u05D5\u05EA \u05D0\u05D5\u05EA\u05D5 \u05DB\u05D0\u05DF." });
        const { key } = await readJson(req);
        if (typeof key !== "string" || key.trim().length < 10 || key.trim().length > 1024 || /\s/.test(key.trim())) return send(res, 400, { error: "\u05D4\u05DE\u05E4\u05EA\u05D7 \u05DC\u05D0 \u05E0\u05E8\u05D0\u05D4 \u05EA\u05E7\u05D9\u05DF." });
        db.setKv("api_key", { enc: vault.encrypt(key.trim()), saved_at: new Date(now()).toISOString() });
        garmin.forgetToken();
        return send(res, 200, { ok: true, key_id: fingerprint(key.trim()).slice(0, 8) });
      }
      if (p === "/api/settings/key" && m === "DELETE") {
        if (cfg2.envApiKey) return send(res, 409, { error: "\u05D4\u05DE\u05E4\u05EA\u05D7 \u05DE\u05D5\u05D2\u05D3\u05E8 \u05D1\u05DE\u05E9\u05EA\u05E0\u05D4 \u05E1\u05D1\u05D9\u05D1\u05D4." });
        db.delKv("api_key");
        garmin.forgetToken();
        return send(res, 200, { ok: true });
      }
      if (p === "/api/settings/test" && m === "POST") return send(res, 200, await testConn());
      return send(res, 404, { error: "not found" });
    } catch (e) {
      if (typeof e.code !== "number") report(e, { area: "http" });
      log("[http] " + (e.code || "") + " " + e.message);
      return send(res, typeof e.code === "number" ? e.code : 500, { error: typeof e.code === "number" ? e.message : "internal error" });
    }
  });
  return { server, db, sync, garmin, nutri, status, close: () => {
    sync.stop();
    server.close();
    db.close();
  } };
}

// src/index.js
var cfg = loadConfig();
if (cfg.problems.length) {
  console.error("Cannot start:\n- " + cfg.problems.join("\n- "));
  process.exit(1);
}
var app = createApp(cfg);
app.server.listen(cfg.port, () => console.log(`[garmin-sync] listening on :${cfg.port}, sync ${cfg.syncTimes.length ? "at " + cfg.syncTimes.join(",") : "every " + cfg.syncIntervalMin + " min"}, tz ${cfg.tz}, key ${cfg.envApiKey ? "from env" : "from settings page"}`));
if (cfg.autoStart) app.sync.start();
for (const sig of ["SIGTERM", "SIGINT"]) process.on(sig, () => {
  console.log("[garmin-sync] shutting down");
  app.close();
  process.exit(0);
});
