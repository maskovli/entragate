// Project Ridge — executive projection
//
// The default landing surface (RIDGE-DESIGN.md §2): a CxO-altitude view computed
// entirely as a PROJECTION over the signal store. No new Graph data is read here —
// every executive signal is a roll-up of operator evidence the collector already
// produced, so each card drills down to the tab that justifies it (design rule:
// "no exec card without a drilldown").
//
// Two interim rules live here. Both are mechanical (no new product judgment) and
// the Design & Roadmap thread owns the final spec (RIDGE-DESIGN.md §7 "still open"):
//
//   1. Domain RAG = the WORST severity among the metrics the collector already
//      classified (good/warning/critical). A domain with no section at all is
//      `unknown` — never `healthy` (principle 6, graceful degradation). A domain
//      reporting metrics with nothing flagged is green.
//
//   2. Disruption tiers are Sev0–Sev3 (NOT T0–T3 — avoids collision with the
//      Spirhed EAM access-tier model). Computed here from existing severities and
//      signal types. The design says the COLLECTOR should ultimately own the tier
//      (so the future cross-customer beacon can sort across tenants); this
//      provisional mapping moves to the collector with the canonical-envelope work.

const SEVERITY_RANK = { good: 0, warning: 1, critical: 2 };
const RANK_RAG = ['green', 'amber', 'red'];

// Sev0 = leadership must know now; Sev1 = imminent/active; Sev2 = warning; Sev3 = nominal.
export const SEV = { CRITICAL: 0, HIGH: 1, WARNING: 2, NOMINAL: 3 };

const DOMAINS = [
  { key: 'identity',      label: 'Identity',       tab: 'identity'   },
  { key: 'endpoint',      label: 'Endpoint',       tab: 'endpoint'   },
  { key: 'xdr',           label: 'XDR',            tab: 'xdr'        },
  { key: 'governance',    label: 'Governance',     tab: 'governance' },
  { key: 'serviceHealth', label: 'Service Health', tab: null        }, // dedicated tab is future
  { key: 'certificates',  label: 'Certificates',   tab: 'endpoint'  }, // cloud certs live on Endpoint today
];

// ---- helpers --------------------------------------------------------------

function classifiedMetrics(section) {
  return (section?.metrics ?? []).filter((m) => m && SEVERITY_RANK[m.severity] !== undefined);
}

/** Worst severity rank across a section's classified metrics, or null if none. */
function worstMetricRank(section) {
  const cls = classifiedMetrics(section);
  if (!cls.length) return null;
  return cls.reduce((w, m) => Math.max(w, SEVERITY_RANK[m.severity]), 0);
}

/** Collect every certificate across all sections that carry a `certificates` array. */
function allCerts(sections) {
  const out = [];
  for (const s of Object.values(sections ?? {})) {
    if (s && Array.isArray(s.certificates)) out.push(...s.certificates);
  }
  return out;
}

function certRank(certs) {
  if (!certs.length) return null;
  const rank = { ok: 0, warning: 1, critical: 2 };
  return certs.reduce((w, c) => Math.max(w, rank[c.status] ?? 0), 0);
}

function metricValue(section, key) {
  const m = (section?.metrics ?? []).find((x) => x.key === key);
  return m ? m.value : undefined;
}

const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);

// ---- domain posture cards -------------------------------------------------

function domainRag(domain, sections) {
  if (domain.key === 'certificates') {
    const r = certRank(allCerts(sections));
    return r === null ? 'unknown' : RANK_RAG[r];
  }
  const section = sections?.[domain.key];
  if (!section) return 'unknown';                 // no data → unknown, never healthy
  const r = worstMetricRank(section);
  if (r === null) return Array.isArray(section.metrics) && section.metrics.length ? 'green' : 'unknown';
  return RANK_RAG[r];
}

/** One-line, plain-language headline for a posture card, traceable to the flagged metrics. */
function domainHeadline(domain, rag, sections) {
  if (rag === 'unknown') return 'Awaiting collector data';
  if (domain.key === 'certificates') {
    const certs = allCerts(sections);
    const crit = certs.filter((c) => c.status === 'critical');
    const warn = certs.filter((c) => c.status === 'warning');
    if (crit.length) return `${crit.length} certificate${crit.length > 1 ? 's' : ''} expiring imminently`;
    if (warn.length) return `${warn.length} certificate${warn.length > 1 ? 's' : ''} approaching expiry`;
    return certs.length ? `${certs.length} certificate${certs.length > 1 ? 's' : ''} tracked, all healthy` : 'All clear';
  }
  const section = sections?.[domain.key];
  const flag = (sev) => classifiedMetrics(section)
    .filter((m) => m.severity === sev)
    .map((m) => `${m.value}${m.unit ? m.unit : ''} ${m.label.toLowerCase()}`);
  const crit = flag('critical');
  const warn = flag('warning');
  if (crit.length) return crit.slice(0, 3).join(' · ');
  if (warn.length) return warn.slice(0, 3).join(' · ');
  return 'All clear';
}

// ---- Disruption Watch (Sev0/Sev1 projection) ------------------------------

// Map a signal to a Sev tier. Provisional (see header note 2).
function eventSev(e) {
  if (e.type === 'breakglass' && e.severity === 'critical') return SEV.CRITICAL;
  if (e.severity === 'critical') return SEV.HIGH;     // critical alert, AI-connector consent, app-cred <7d
  if (e.severity === 'warning') return SEV.WARNING;
  return SEV.NOMINAL;
}

function disruptionFromEvents(events) {
  const items = [];
  for (const e of events ?? []) {
    const sev = eventSev(e);
    if (sev > SEV.HIGH) continue;                      // strip shows Sev0/Sev1 only
    items.push({
      sev,
      domain: DOMAIN_OF[e.type] ?? 'identity',
      kind: e.type,
      title: e.title,
      detail: e.detail ?? null,
      asOf: e.timestamp ?? null,
    });
  }
  return items;
}

function disruptionFromCerts(sections) {
  const items = [];
  for (const c of allCerts(sections)) {
    const expired = num(c.daysLeft) !== null && c.daysLeft <= 0;
    if (expired) {
      items.push({ sev: SEV.CRITICAL, domain: 'certificates', kind: 'cert', title: `Certificate expired: ${c.name}`, detail: c.expires ? `Expired ${c.expires}` : null, asOf: null });
    } else if (c.status === 'critical') {
      items.push({ sev: SEV.HIGH, domain: 'certificates', kind: 'cert', title: `Certificate expiring: ${c.name}`, detail: num(c.daysLeft) !== null ? `${c.daysLeft} days left` : null, asOf: null });
    }
  }
  return items;
}

// Domain-level critical metrics that warrant leadership awareness even with no discrete event.
function disruptionFromMetrics(sections) {
  const items = [];
  const add = (cond, sev, domain, title) => { if (cond) items.push({ sev, domain, kind: 'metric', title, detail: null, asOf: null }); };
  const xdr = sections?.xdr, ep = sections?.endpoint, gov = sections?.governance, id = sections?.identity;
  const inc = num(metricValue(xdr, 'incidents'));
  add(inc > 0, SEV.HIGH, 'xdr', `${inc} active security incident${inc > 1 ? 's' : ''}`);
  const risky = num(metricValue(xdr, 'riskyUsers'));
  add(risky > 0, SEV.HIGH, 'xdr', `${risky} risky user${risky > 1 ? 's' : ''} (high/medium)`);
  const nc = num(metricValue(ep, 'noncompliant'));
  add(nc > 0, SEV.HIGH, 'endpoint', `${nc} noncompliant device${nc > 1 ? 's' : ''}`);
  const hr = num(metricValue(gov, 'highRiskConsents'));
  add(hr > 0, SEV.HIGH, 'governance', `${hr} high-risk app consent${hr > 1 ? 's' : ''}`);
  const mfa = num(metricValue(id, 'mfaGaps'));
  add(mfa > 0, SEV.HIGH, 'identity', `${mfa} user${mfa > 1 ? 's' : ''} without MFA capability`);
  return items;
}

function disruptionWatch(sections, events) {
  const all = [
    ...disruptionFromEvents(events),
    ...disruptionFromCerts(sections),
    ...disruptionFromMetrics(sections),
  ];
  // Sort: lowest Sev number (most severe) first, then most recent.
  all.sort((a, b) => a.sev - b.sev || String(b.asOf ?? '').localeCompare(String(a.asOf ?? '')));
  return all.slice(0, 24);
}

// ---- coverage & compliance summary ----------------------------------------

function pct(n, d) { return d > 0 ? Math.round((n / d) * 100) : null; }

function coverage(sections) {
  const id = sections?.identity, ep = sections?.endpoint, xdr = sections?.xdr;

  const compliant = num(metricValue(ep, 'compliant'));
  const noncompliant = num(metricValue(ep, 'noncompliant'));
  const grace = num(metricValue(ep, 'grace'));
  const totalDevices = [compliant, noncompliant, grace].some((v) => v !== null)
    ? (compliant ?? 0) + (noncompliant ?? 0) + (grace ?? 0) : null;
  const compliancePct = totalDevices ? pct(compliant ?? 0, totalDevices) : null;

  const activeUsers = num(metricValue(id, 'activeUsers'));
  const mfaGaps = num(metricValue(id, 'mfaGaps'));
  const mfaPct = (activeUsers && mfaGaps !== null) ? pct(Math.max(0, activeUsers - mfaGaps), activeUsers) : null;

  const secureScore = num(metricValue(xdr, 'secureScore'));

  const sev = (p, warnBelow, critBelow) =>
    p === null ? 'unknown' : p < critBelow ? 'red' : p < warnBelow ? 'amber' : 'green';

  return {
    compliance:  { label: 'Device compliance', value: compliancePct, unit: '%', rag: sev(compliancePct, 95, 80) },
    mfa:         { label: 'MFA coverage',       value: mfaPct,        unit: '%', rag: sev(mfaPct, 98, 90) },
    secureScore: { label: 'Secure Score',       value: secureScore,   unit: '%', rag: sev(secureScore, 70, 50) },
  };
}

// ---- trend & "what changed" -----------------------------------------------

const RAG_TREND_RANK = { unknown: -1, green: 0, amber: 1, red: 2 };

/** Direction for a domain card vs the snapshot ~trendWindowHours ago. */
function direction(domainKey, currentRag, history, trendWindowHours) {
  if (!history.length) return 'new';
  const cutoff = Date.now() - trendWindowHours * 3600 * 1000;
  // Oldest snapshot still inside the window (closest to "trendWindowHours ago").
  const past = history.find((h) => Date.parse(h.asOf || '') >= cutoff) ?? history[0];
  const before = past?.domains?.[domainKey];
  if (before === undefined || currentRag === 'unknown' || before === 'unknown') return 'flat';
  const dNow = RAG_TREND_RANK[currentRag], dThen = RAG_TREND_RANK[before];
  if (dNow < dThen) return 'improving';
  if (dNow > dThen) return 'drifting';
  return 'flat';
}

const WATCHED = [
  { sect: 'xdr', key: 'incidents', label: 'Active incidents', dir: 'down' },
  { sect: 'xdr', key: 'riskyUsers', label: 'Risky users', dir: 'down' },
  { sect: 'xdr', key: 'secureScore', label: 'Secure Score', dir: 'up', unit: '%' },
  { sect: 'endpoint', key: 'noncompliant', label: 'Noncompliant devices', dir: 'down' },
  { sect: 'identity', key: 'mfaGaps', label: 'MFA gaps', dir: 'down' },
  { sect: 'identity', key: 'guests', label: 'Guest users', dir: 'down' },
  { sect: 'governance', key: 'highRiskConsents', label: 'High-risk consents', dir: 'down' },
  { sect: 'governance', key: 'expiringSecrets', label: 'App secrets <30d', dir: 'down' },
];

function whatChanged(sections, history, atStartup) {
  if (atStartup) {
    const note = history.length ? 'Restored from durable state' : 'Awaiting first collector cycle';
    return { baseline: true, note, items: [] };
  }
  const prev = history.length ? history[history.length - 1] : null;
  if (!prev) return { baseline: true, note: 'Baseline established this cycle', items: [] };
  const items = [];
  for (const w of WATCHED) {
    const now = num(metricValue(sections?.[w.sect], w.key));
    const then = num(prev.keyMetrics?.[w.key]);
    if (now === null || then === null || now === then) continue;
    const delta = now - then;
    const better = w.dir === 'down' ? delta < 0 : delta > 0;
    items.push({
      label: w.label,
      from: then, to: now, unit: w.unit ?? null,
      delta: (delta > 0 ? '+' : '') + delta,
      direction: better ? 'improving' : 'drifting',
    });
  }
  // Most material movement first.
  items.sort((a, b) => Math.abs(b.to - b.from) - Math.abs(a.to - a.from));
  return { baseline: false, note: null, items: items.slice(0, 6) };
}

// Domain mapping shared with the dashboard feed.
export const DOMAIN_OF = {
  breakglass: 'identity', pim: 'identity', ca: 'identity', risk: 'identity',
  compliance: 'endpoint', autopilot: 'endpoint',
  alert: 'xdr',
  consent: 'governance', appcred: 'governance', aiconnector: 'governance',
};

// ---- public API -----------------------------------------------------------

/**
 * Compute the executive projection over the durable state.
 * @param {object} state   { sections, events, history }
 * @param {object} [opts]  { trendWindowHours=24, atStartup=false }
 */
export function computeExec(state, opts = {}) {
  const { trendWindowHours = 24, atStartup = false } = opts;
  const sections = state?.sections ?? {};
  const events = state?.events ?? [];
  const history = state?.history ?? [];

  const domains = DOMAINS.map((d) => {
    const rag = domainRag(d, sections);
    return {
      key: d.key,
      label: d.label,
      rag,
      direction: direction(d.key, rag, history, trendWindowHours),
      drilldownTab: d.tab,
      headline: domainHeadline(d, rag, sections),
    };
  });

  const watch = disruptionWatch(sections, events);

  return {
    generatedAt: new Date().toISOString(),
    trendWindowHours,
    domains,
    disruptionWatch: watch,
    disruptionCounts: {
      sev0: watch.filter((w) => w.sev === SEV.CRITICAL).length,
      sev1: watch.filter((w) => w.sev === SEV.HIGH).length,
    },
    coverage: coverage(sections),
    whatChanged: whatChanged(sections, history, atStartup),
  };
}

/** Compact snapshot appended to history each cycle — feeds trend + "what changed". */
export function execHistoryEntry(exec, state) {
  const sections = state?.sections ?? {};
  const keyMetrics = {};
  for (const w of WATCHED) {
    const v = metricValue(sections?.[w.sect], w.key);
    if (typeof v === 'number') keyMetrics[w.key] = v;
  }
  const domains = {};
  for (const d of exec.domains) domains[d.key] = d.rag;
  return {
    asOf: state?.lastUpdate ?? exec.generatedAt,
    domains,
    keyMetrics,
    coverage: {
      compliance: exec.coverage.compliance.value,
      mfa: exec.coverage.mfa.value,
      secureScore: exec.coverage.secureScore.value,
    },
    disruption: exec.disruptionCounts.sev0 + exec.disruptionCounts.sev1,
  };
}
