// Project Ridge — durable signal store
//
// Zero-dependency, file-backed persistence for the Ridge signal store. Replaces
// the prototype's in-memory state, which a restart blanked (Disruption Watch lost,
// dedup/trend baselines reset) — flagged as a top correctness risk in
// pulse/docs/PRODUCT.md.
//
// The store *technology* is a deliberate MVP default (a single JSON file on a
// local/mounted path) and an OPEN design decision (RIDGE-DESIGN.md §7: file /
// SQLite / Azure Files). The surface here is kept tiny on purpose so SQLite or
// Azure Files can replace it later without touching callers.
//
// Writes are atomic (write-temp + rename) and debounced so a busy ingest cycle
// does not thrash the disk. History is a compact rolling buffer of past exec
// snapshots used for trend and "what changed"; it is pruned by both age and count.

import { readFileSync, writeFileSync, renameSync, mkdirSync, existsSync } from 'node:fs';
import path from 'node:path';

export const STATE_SCHEMA_VERSION = 1;

function emptyState() {
  return {
    schemaVersion: STATE_SCHEMA_VERSION,
    deployments: {},            // id -> sanitized deployment
    events: [],                 // newest first
    sections: { identity: null, endpoint: null, xdr: null, governance: null, serviceHealth: null },
    lastUpdate: null,
    history: [],                // compact exec snapshots, oldest first
    exec: null,                 // last computed executive projection (served as-is)
  };
}

export function createStore({
  file,
  historyMax = 2000,
  historyMaxAgeMs = 30 * 24 * 3600 * 1000,   // 30 days
  saveDebounceMs = 1500,
} = {}) {
  let state = emptyState();
  let timer = null;

  function load() {
    try {
      if (existsSync(file)) {
        const raw = JSON.parse(readFileSync(file, 'utf8'));
        if (raw && typeof raw === 'object') {
          state = { ...emptyState(), ...raw };
          // Normalize shape after a load from a possibly older/partial file.
          const base = emptyState();
          state.sections = { ...base.sections, ...(state.sections ?? {}) };
          if (!state.deployments || typeof state.deployments !== 'object') state.deployments = {};
          if (!Array.isArray(state.events)) state.events = [];
          if (!Array.isArray(state.history)) state.history = [];
        }
      }
    } catch (err) {
      console.warn(`[pulse] state load failed (${file}): ${err.message} — starting empty`);
      state = emptyState();
    }
    return state;
  }

  function persistNow() {
    try {
      mkdirSync(path.dirname(file), { recursive: true });
      const tmp = `${file}.tmp`;
      writeFileSync(tmp, JSON.stringify(state));
      renameSync(tmp, file);
    } catch (err) {
      console.warn(`[pulse] state persist failed (${file}): ${err.message}`);
    }
  }

  // Debounced background save; coalesces a burst of ingests into one write.
  function persist() {
    if (timer) return;
    timer = setTimeout(() => { timer = null; persistNow(); }, saveDebounceMs);
    timer.unref?.();
  }

  // Flush synchronously — call on shutdown so the latest state survives.
  function flush() {
    if (timer) { clearTimeout(timer); timer = null; }
    persistNow();
  }

  function pushHistory(entry) {
    if (!entry) return;
    state.history.push(entry);
    const cutoff = Date.parse(entry.asOf || '') - historyMaxAgeMs;
    if (Number.isFinite(cutoff)) {
      state.history = state.history.filter((h) => {
        const t = Date.parse(h.asOf || '');
        return !Number.isFinite(t) || t >= cutoff;
      });
    }
    if (state.history.length > historyMax) {
      state.history = state.history.slice(state.history.length - historyMax);
    }
  }

  return {
    get state() { return state; },
    load,
    persist,
    persistNow,
    flush,
    pushHistory,
  };
}
