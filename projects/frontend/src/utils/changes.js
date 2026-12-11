// Markers of the latest changes in the active project (GET /api/data/changes), polled while anything listens: pages
// reload what they show when a marker they watch moves. One poll serves every listener.
import { dataJson } from './data.js';
import { onActiveProjectChange } from './activeProject.js';
import { getToken, onSessionChange } from './session.js';

/** How often the markers are asked for while a page listens and the tab is visible */
export const CHANGES_POLL_MS = 3000;

/**
 * The markers: the newest file (created_at), finding (id), triage entry (id) and file view (id), and how many
 * container uploads are being processed.
 * @typedef {{ files: string | null, findings: number | null, triage: number | null, views: number | null,
 *   active_containers: number }} Changes
 * @typedef {keyof Changes} ChangeKey
 */

/** @type {Set<(changes: Changes) => void>} */
const listeners = new Set();
/** @type {Changes | null} */
let latest = null;
/** @type {ReturnType<typeof setTimeout> | null} */
let timer = null;
let polling = false;
let generation = 0;

const schedule = () => {
  if (timer || listeners.size === 0) return;
  timer = setTimeout(() => {
    timer = null;
    void poll();
  }, CHANGES_POLL_MS);
};

const poll = async () => {
  if (polling || listeners.size === 0) return;
  if (getToken() === null || (typeof document !== 'undefined' && document.visibilityState === 'hidden')) {
    schedule();
    return;
  }
  polling = true;
  const asked = generation;
  try {
    const changes = /** @type {Changes} */ (await dataJson('/changes'));
    // A project or session switched meanwhile: this answer is the old one's
    if (asked === generation) {
      latest = changes;
      listeners.forEach((listener) => listener(changes));
    }
  } catch {
    // Retried at the next poll (a refused session or project is handled by apiFetch)
  } finally {
    polling = false;
    schedule();
  }
};

const reset = () => {
  generation += 1;
  latest = null;
  if (timer) clearTimeout(timer);
  timer = null;
  if (listeners.size) void poll();
};

let wired = false;
const wire = () => {
  if (wired) return;
  wired = true;
  onSessionChange(reset);
  onActiveProjectChange(reset);
  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible' && listeners.size) void poll();
    });
  }
};

/**
 * Call `onChange(changes)` with the markers on every poll (the first as soon as they are known).
 * @param {(changes: Changes) => void} onChange
 * @returns {() => void} stop listening
 */
export function subscribeToChanges(onChange) {
  wire();
  listeners.add(onChange);
  if (latest) onChange(latest);
  if (listeners.size === 1) void poll();
  return () => {
    listeners.delete(onChange);
    if (listeners.size === 0 && timer) {
      clearTimeout(timer);
      timer = null;
    }
  };
}

/**
 * Call `onChange()` when any of the markers named in `keys` moves (not for the first values, which set the baseline;
 * a project or session switch sets a new one).
 * @param {ChangeKey[]} keys
 * @param {() => void} onChange
 * @returns {() => void} stop listening
 */
export function onChangesOf(keys, onChange) {
  /** @type {string | null} */
  let last = null;
  let lastGeneration = generation;
  return subscribeToChanges((changes) => {
    const value = JSON.stringify(keys.map((k) => changes[k]));
    if (last !== null && lastGeneration === generation && value !== last) onChange();
    last = value;
    lastGeneration = generation;
  });
}

/** For tests: forget every listener and marker. */
export function resetChangesForTests() {
  listeners.clear();
  latest = null;
  if (timer) clearTimeout(timer);
  timer = null;
  polling = false;
  generation += 1;
}
