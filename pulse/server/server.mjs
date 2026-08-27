// EntraGate Pulse — dashboard server
// Zero-dependency Node.js server: ingest API + SSE stream + static dashboard.
// Mirrors the Azure Local Monitor pattern: a collector POSTs normalized state,
// the dashboard renders it live.
//
// Env:
//   PORT            listen port (default 8080)
//   PULSE_API_KEY   shared secret required on POST /api/ingest (header: x-api-key)
//   MAX_EVENTS      feed retention (default 200)
//   DEPLOYMENT_TTL_HOURS      prune deployments not updated within N hours (default 24)
//   PULSE_STATE_DIR           durable-state directory (default ./.data next to server)
//   PULSE_STATE_FILE          override the full state-file path
//   PULSE_TREND_WINDOW_HOURS  posture-trend comparison window (default 24)

import http from 'node:http';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import crypto from 'node:crypto';

import { createStore } from './store.mjs';
import { computeExec, execHistoryEntry } from './exec.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT ?? 8080);
const API_KEY = process.env.PULSE_API_KEY ?? '';
const MAX_EVENTS = Number(process.env.MAX_EVENTS ?? 200);
const DEPLOYMENT_TTL_MS = Number(process.env.DEPLOYMENT_TTL_HOURS ?? 24) * 3600 * 1000;
const STATE_DIR = process.env.PULSE_STATE_DIR ?? path.join(__dirname, '.data');
const STATE_FILE = process.env.PULSE_STATE_FILE ?? path.join(STATE_DIR, 'state.json');
const TREND_WINDOW_HOURS = Number(process.env.PULSE_TREND_WINDOW_HOURS ?? 24);

if (!API_KEY) {
  console.warn('[pulse] PULSE_API_KEY is not set — ingest is DISABLED until you set it.');
}

const indexHtml = readFileSync(path.join(__dirname, 'public', 'index.html'));
const worldmapJs = readFileSync(path.join(__dirname, 'public', 'worldmap.js'));

// Durable signal store — survives restart (replaces the prototype's in-memory state,
// the correctness gap flagged in pulse/docs/PRODUCT.md). Sections, events, deployments
// and a rolling exec-snapshot history all persist to one JSON file.
const store = createStore({ file: STATE_FILE });
const state = store.load();
// Recompute the executive projection from whatever was restored so the dashboard
// shows last-known posture immediately on boot, before the first new ingest cycle.
state.exec = computeExec(state, { trendWindowHours: TREND_WINDOW_HOURS, atStartup: true });

/** @type {Set<http.ServerResponse>} */
const sseClients = new Set();

function snapshot() {
  const deps = Object.values(state.deployments)
    .sort((a, b) => String(b.updatedAt).localeCompare(String(a.updatedAt)));
  return {
    deployments: deps,
    events: state.events,
    lastUpdate: state.lastUpdate,
    identity: state.sections.identity,
    endpoint: state.sections.endpoint,
    xdr: state.sections.xdr,
    governance: state.sections.governance,
    serviceHealth: state.sections.serviceHealth,
    exec: state.exec,
  };
}

function broadcast() {
  const payload = `event: state\ndata: ${JSON.stringify(snapshot())}\n\n`;
  for (const res of sseClients) {
    res.write(payload);
  }
}

function pruneDeployments() {
  const cutoff = Date.now() - DEPLOYMENT_TTL_MS;
  for (const [id, d] of Object.entries(state.deployments)) {
    if (new Date(d.updatedAt).getTime() < cutoff) delete state.deployments[id];
  }
}

const DEPLOYMENT_STATUSES = new Set(['inProgress', 'succeeded', 'failed', 'unknown']);
const EVENT_SEVERITIES = new Set(['critical', 'warning', 'info']);
const DEPLOYMENT_PLATFORMS = new Set(['windows', 'apple', 'unknown']);

function sanitizeDeployment(d) {
  if (!d || typeof d !== 'object' || !d.id) return null;
  const now = new Date().toISOString();
  return {
    id: String(d.id).slice(0, 200),
    device: String(d.device ?? 'unknown').slice(0, 200),
    user: d.user ? String(d.user).slice(0, 200) : null,
    profile: d.profile ? String(d.profile).slice(0, 200) : null,
    phase: d.phase ? String(d.phase).slice(0, 100) : null,
    currentTask: d.currentTask ? String(d.currentTask).slice(0, 300) : null,
    percentComplete: Math.max(0, Math.min(100, Math.round(Number(d.percentComplete ?? 0)))),
    totalTimeSeconds: Math.max(0, Math.round(Number(d.totalTimeSeconds ?? 0))),
    status: DEPLOYMENT_STATUSES.has(d.status) ? d.status : 'unknown',
    platform: DEPLOYMENT_PLATFORMS.has(d.platform) ? d.platform : 'unknown',
    startedAt: d.startedAt ?? now,
    updatedAt: now,
  };
}

function sanitizeEvent(e) {
  if (!e || typeof e !== 'object' || !e.title) return null;
  return {
    id: String(e.id ?? crypto.randomUUID()).slice(0, 200),
    type: String(e.type ?? 'info').slice(0, 50),
    severity: EVENT_SEVERITIES.has(e.severity) ? e.severity : 'info',
    title: String(e.title).slice(0, 300),
    detail: e.detail ? String(e.detail).slice(0, 500) : null,
    timestamp: e.timestamp ?? new Date().toISOString(),
  };
}

const METRIC_SEVERITIES = new Set(['good', 'warning', 'critical']);

function sanitizeMetric(m) {
  if (!m || typeof m !== 'object' || !m.label || m.value === undefined) return null;
  return {
    key: String(m.key ?? m.label).slice(0, 60),
    label: String(m.label).slice(0, 60),
    value: typeof m.value === 'number' ? Math.round(m.value * 10) / 10 : String(m.value).slice(0, 40),
    unit: m.unit ? String(m.unit).slice(0, 20) : null,
    severity: METRIC_SEVERITIES.has(m.severity) ? m.severity : null,
  };
}

function sanitizeSection(s) {
  if (!s || typeof s !== 'object') return null;
  const out = {};
  if (Array.isArray(s.metrics)) {
    out.metrics = s.metrics.map(sanitizeMetric).filter(Boolean).slice(0, 24);
  }
  if (Array.isArray(s.locations)) {
    out.locations = s.locations
      .filter((l) => l && Number.isFinite(Number(l.lat)) && Number.isFinite(Number(l.lon)))
      .slice(0, 150)
      .map((l) => ({
        lat: Number(l.lat), lon: Number(l.lon),
        city: l.city ? String(l.city).slice(0, 80) : null,
        country: l.country ? String(l.country).slice(0, 40) : null,
        count: Math.max(0, Math.round(Number(l.count ?? 0))),
        failures: Math.max(0, Math.round(Number(l.failures ?? 0))),
      }));
  }
  if (Array.isArray(s.certificates)) {
    out.certificates = s.certificates
      .filter((c) => c && c.name)
      .slice(0, 20)
      .map((c) => ({
        name: String(c.name).slice(0, 100),
        expires: c.expires ? String(c.expires).slice(0, 40) : null,
        daysLeft: c.daysLeft !== undefined ? Math.round(Number(c.daysLeft)) : null,
        status: ['ok', 'warning', 'critical'].includes(c.status) ? c.status : 'ok',
      }));
  }
  if (s.alerts && typeof s.alerts === 'object') {
    out.alerts = {};
    for (const k of ['high', 'medium', 'low', 'informational']) {
      out.alerts[k] = Math.max(0, Math.round(Number(s.alerts[k] ?? 0)));
    }
  }
  if (Array.isArray(s.apps)) {
    const APP_TYPES = new Set(['microsoft', 'thirdParty', 'unknown']);
    const RISKS = new Set(['high', 'medium', 'low']);
    out.apps = s.apps
      .filter((a) => a && a.name)
      .slice(0, 100)
      .map((a) => ({
        name: String(a.name).slice(0, 120),
        publisher: a.publisher ? String(a.publisher).slice(0, 120) : null,
        type: APP_TYPES.has(a.type) ? a.type : 'unknown',
        multiTenant: !!a.multiTenant,
        category: a.category === 'ai' ? 'ai' : null,
        consentType: ['admin', 'user', 'mixed'].includes(a.consentType) ? a.consentType : null,
        permissions: Array.isArray(a.permissions) ? a.permissions.slice(0, 40).map((p) => String(p).slice(0, 80)) : [],
        permissionCount: Math.max(0, Math.round(Number(a.permissionCount ?? (Array.isArray(a.permissions) ? a.permissions.length : 0)))),
        risk: RISKS.has(a.risk) ? a.risk : null,
        lastSignIn: a.lastSignIn ? String(a.lastSignIn).slice(0, 40) : null,
      }));
  }
  if (s.posture && typeof s.posture === 'object') {
    out.posture = {};
    for (const [k, v] of Object.entries(s.posture).slice(0, 20)) {
      out.posture[String(k).slice(0, 60)] = {
        label: String(v?.label ?? k).slice(0, 80),
        value: String(v?.value ?? v).slice(0, 80),
        severity: ['good', 'warning', 'critical'].includes(v?.severity) ? v.severity : null,
      };
    }
  }
  return Object.keys(out).length ? out : null;
}

function ingest(body) {
  let touched = false;
  for (const name of ['identity', 'endpoint', 'xdr', 'governance', 'serviceHealth']) {
    if (body[name] !== undefined) {
      const clean = sanitizeSection(body[name]);
      if (clean) {
        state.sections[name] = clean;
        touched = true;
      }
    }
  }
  if (Array.isArray(body.deployments)) {
    for (const raw of body.deployments) {
      const d = sanitizeDeployment(raw);
      if (!d) continue;
      const existing = state.deployments[d.id];
      if (existing) d.startedAt = existing.startedAt;
      state.deployments[d.id] = d;
      touched = true;
    }
  }
  if (Array.isArray(body.events)) {
    const known = new Set(state.events.map((e) => e.id));
    for (const raw of body.events) {
      const e = sanitizeEvent(raw);
      if (!e || known.has(e.id)) continue;
      state.events.push(e);
      known.add(e.id);
      touched = true;
    }
    state.events.sort((a, b) => String(b.timestamp).localeCompare(String(a.timestamp)));
    state.events = state.events.slice(0, MAX_EVENTS);
  }
  if (touched) {
    state.lastUpdate = new Date().toISOString();
    pruneDeployments();
    // Compute the exec projection against the PRIOR history (so "what changed"
    // compares this cycle to the last), then append this cycle's compact snapshot.
    state.exec = computeExec(state, { trendWindowHours: TREND_WINDOW_HOURS });
    store.pushHistory(execHistoryEntry(state.exec, state));
    store.persist();
    broadcast();
  }
  return touched;
}

function readBody(req, limit = 1_000_000) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        reject(new Error('payload too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');

  if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(indexHtml);
    return;
  }

  if (req.method === 'GET' && url.pathname === '/worldmap.js') {
    res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'public, max-age=86400' });
    res.end(worldmapJs);
    return;
  }

  if (req.method === 'GET' && url.pathname === '/healthz') {
    json(res, 200, { ok: true });
    return;
  }

  if (req.method === 'GET' && url.pathname === '/api/state') {
    json(res, 200, snapshot());
    return;
  }

  if (req.method === 'GET' && url.pathname === '/api/stream') {
    res.writeHead(200, {
      'content-type': 'text/event-stream',
      'cache-control': 'no-cache',
      connection: 'keep-alive',
      'x-accel-buffering': 'no',
    });
    res.write(`event: state\ndata: ${JSON.stringify(snapshot())}\n\n`);
    sseClients.add(res);
    req.on('close', () => sseClients.delete(res));
    return;
  }

  if (req.method === 'POST' && url.pathname === '/api/ingest') {
    if (!API_KEY) {
      json(res, 503, { error: 'ingest disabled: PULSE_API_KEY not configured' });
      return;
    }
    const provided = req.headers['x-api-key'] ?? '';
    const a = Buffer.from(String(provided));
    const b = Buffer.from(API_KEY);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      json(res, 401, { error: 'invalid api key' });
      return;
    }
    try {
      const body = JSON.parse(await readBody(req));
      const touched = ingest(body);
      json(res, 200, { ok: true, touched, deployments: deployments.size, events: events.length });
    } catch (err) {
      json(res, 400, { error: String(err.message ?? err) });
    }
    return;
  }

  json(res, 404, { error: 'not found' });
});

// SSE keep-alive so Container Apps ingress doesn't drop idle streams
setInterval(() => {
  for (const res of sseClients) res.write(': ping\n\n');
}, 25_000).unref();

server.listen(PORT, () => {
  console.log(`[pulse] listening on :${PORT} — ingest ${API_KEY ? 'enabled' : 'DISABLED (set PULSE_API_KEY)'}`);
  console.log(`[pulse] durable state: ${STATE_FILE} (history: ${state.history.length} snapshots restored)`);
});

// Persist the latest state on shutdown so an orderly stop/restart loses nothing.
for (const sig of ['SIGTERM', 'SIGINT']) {
  process.on(sig, () => {
    try { store.flush(); } finally { process.exit(0); }
  });
}
