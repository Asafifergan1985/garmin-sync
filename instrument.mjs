// Error monitoring with Sentry: errors, traces and logs. Loaded first with `node --import ./instrument.mjs`.
// Off unless SENTRY_DSN is set. This service holds Garmin health data and secrets, so:
// no request or response bodies, cookies, query strings or user identity are collected, and the values of
// MCP_TOKEN, ADMIN_PASSWORD, ENCRYPTION_KEY, API_TOKEN, GARMIN_PERSONAL_API_KEY and NUTRI_INGEST_KEY are cut from anything sent
// (the connector URL carries MCP_TOKEN in its path).
import * as Sentry from "@sentry/node";

const env = process.env;
const DSN = (env.SENTRY_DSN || "").trim();

const secrets = [env.MCP_TOKEN, env.ADMIN_PASSWORD, env.ENCRYPTION_KEY, env.API_TOKEN, env.GARMIN_PERSONAL_API_KEY, env.NUTRI_INGEST_KEY]
  .map((s) => (s || "").trim())
  .filter((s) => s.length >= 8)
  // the connector path uses a URL-safe form of MCP_TOKEN (see createApp)
  .flatMap((s) => [s, s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""), encodeURIComponent(s)]);

const clean = (v, depth = 0) => {
  if (typeof v === "string") {
    let out = v.replace(/\/mcp\/[^/?#\s"]+/g, "/mcp/[Filtered]");
    for (const s of secrets) if (out.includes(s)) out = out.split(s).join("[Filtered]");
    return out;
  }
  if (!v || typeof v !== "object" || depth > 12) return v;
  if (Array.isArray(v)) return v.map((x) => clean(x, depth + 1));
  for (const k of Object.keys(v)) v[k] = clean(v[k], depth + 1);
  return v;
};

let enabled = false;
if (DSN) {
  const rate = Number(env.SENTRY_TRACES_SAMPLE_RATE ?? 0.2);
  Sentry.init({
    dsn: DSN,
    environment: env.SENTRY_ENVIRONMENT || "production",
    release: env.RENDER_GIT_COMMIT || undefined,
    serverName: "garmin-sync",
    dataCollection: {
      userInfo: false, cookies: false, urlQueryParams: false, httpBodies: [],
      httpHeaders: { request: { allow: ["user-agent", "content-type", "accept"] }, response: false },
      genAI: { inputs: false, outputs: false },
    },
    // health checks (Render calls them every few seconds) and static files would only use up the span quota
    tracesSampler: ({ name, attributes, normalizedRequest, inheritOrSampleWith }) => {
      const path = String(normalizedRequest?.url || attributes?.["url.path"] || attributes?.["http.target"] || name || "");
      return /\/healthz|\/settings\.(js|css)/.test(path) ? 0 : inheritOrSampleWith(Number.isFinite(rate) ? rate : 0.2);
    },
    // the app writes its own log lines with console.* (sync runs, failures); send them as Sentry logs
    integrations: [Sentry.consoleLoggingIntegration({ levels: ["log", "warn", "error"] })],
    beforeSend: (event) => { delete event.user; return clean(event); },
    beforeSendSpan: (span) => clean(span),
    beforeSendLog: (log) => clean(log),
    beforeBreadcrumb: (crumb) => clean(crumb),
  });
  enabled = true;
}

// Report an error the app catches and handles itself (it would otherwise only reach the log).
const lastReport = new Map();
const REPORT_EVERY_MS = 15 * 60 * 1000; // a tick that keeps failing sends the same error at most every 15 minutes

export function report(error, context = {}) {
  if (!enabled) return;
  try {
    const key = JSON.stringify([context, error?.name, String(error?.message ?? error).slice(0, 120)]);
    const now = Date.now();
    if (now - (lastReport.get(key) ?? -Infinity) < REPORT_EVERY_MS) return;
    if (lastReport.size > 500) lastReport.clear();
    lastReport.set(key, now);
    Sentry.withScope((scope) => {
      for (const [k, v] of Object.entries(context)) scope.setTag(k, String(v));
      Sentry.captureException(error);
    });
  } catch { /* monitoring must never break the service */ }
}
