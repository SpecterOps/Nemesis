// Markers of the latest changes in the active project, streamed (GET /api/data/changes/stream, server-sent events)
// while anything listens: pages reload what they show when a marker they watch moves. One stream serves every
// listener. The server sends the current markers first on every connection, then again whenever they move.
//
// Not EventSource: it can't send the session token and project header, which apiFetch adds.
import { apiFetch } from './api.js';
import { onActiveProjectChange, whenActiveProjectKnown } from './activeProject.js';
import { getToken, onSessionChange } from './session.js';

const STREAM_PATH = '/api/data/changes/stream';
// The server sends a keep-alive at least every 15 s: silence for this long means the connection is dead
const LIVENESS_MS = 45_000;
const RETRY_FIRST_MS = 1_000;
const RETRY_MAX_MS = 15_000;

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
let generation = 0;
/** The open (or opening) stream; null when there is none. Only one at a time. */
/** @type {AbortController | null} */
let stream = null;
/** @type {ReturnType<typeof setTimeout> | null} */
let retryTimer = null;
let retryMs = RETRY_FIRST_MS;

const hidden = () => typeof document !== 'undefined' && document.visibilityState === 'hidden';

/** Open the stream if something listens and it may be open now (signed in, tab visible) and none is open or due. */
const connect = () => {
  if (stream || retryTimer || listeners.size === 0 || getToken() === null || hidden()) return;
  const controller = new AbortController();
  stream = controller;
  void read(controller, generation);
};

/** Close the stream and cancel a pending reconnect; a stream closed here never schedules one. */
const disconnect = () => {
  if (retryTimer) clearTimeout(retryTimer);
  retryTimer = null;
  const controller = stream;
  stream = null;
  controller?.abort();
};

const scheduleRetry = () => {
  if (retryTimer || listeners.size === 0) return;
  retryTimer = setTimeout(() => {
    retryTimer = null;
    connect();
  }, retryMs);
  retryMs = Math.min(retryMs * 2, RETRY_MAX_MS);
};

/**
 * Read one connection's events until it ends, then reconnect unless it was closed on purpose (`stream` moved on).
 * @param {AbortController} controller
 * @param {number} opened the generation it serves: its events are dropped once a project or session switched
 */
const read = async (controller, opened) => {
  const { signal } = controller;
  /** @type {ReturnType<typeof setTimeout> | undefined} */
  let liveness;
  const alive = () => {
    clearTimeout(liveness);
    liveness = setTimeout(() => controller.abort(), LIVENESS_MS);
  };
  try {
    // A request naming the project must wait until it is known; a switch meanwhile closes this one
    await whenActiveProjectKnown();
    if (signal.aborted) return;
    alive();
    const response = await apiFetch(STREAM_PATH, { signal, headers: { Accept: 'text/event-stream' } });
    // A refused session or project is handled by apiFetch; anything else is retried. A response that arrives after
    // this connection was closed is dropped unread.
    if (!response.ok || !response.body || signal.aborted) {
      void response.body?.cancel().catch(() => {});
      return;
    }
    const reader = response.body.getReader();
    // Ends a read that is waiting (a fetch's body errors on abort by itself, a test's stream doesn't)
    signal.addEventListener('abort', () => void reader.cancel().catch(() => {}), { once: true });
    const decoder = new TextDecoder();
    let buffer = '';
    let event = '';
    /** @type {string[]} */
    let data = [];
    /** @param {string} line */
    const take = (line) => {
      if (line === '') {
        if (event === 'changes' && data.length) deliver(data.join('\n'), controller, opened);
        event = '';
        data = [];
        return;
      }
      if (line.startsWith(':')) return; // keep-alive
      const colon = line.indexOf(':');
      const field = colon < 0 ? line : line.slice(0, colon);
      let value = colon < 0 ? '' : line.slice(colon + 1);
      if (value.startsWith(' ')) value = value.slice(1);
      if (field === 'event') event = value;
      else if (field === 'data') data.push(value);
    };
    for (;;) {
      const { done, value } = await reader.read();
      if (done || signal.aborted) break;
      alive();
      buffer += decoder.decode(value, { stream: true });
      // A line ends at \r\n, \n or \r; a \r last in the chunk may be the start of a \r\n split across chunks
      let end;
      while ((end = /\r\n|\n|\r(?!$)/.exec(buffer))) {
        take(buffer.slice(0, end.index));
        buffer = buffer.slice(end.index + end[0].length);
      }
    }
  } catch {
    // A network error or abort: reconnected below unless closed on purpose
  } finally {
    clearTimeout(liveness);
    if (stream === controller) {
      stream = null;
      scheduleRetry();
    }
  }
};

/**
 * @param {string} json one `changes` event's data
 * @param {AbortController} controller the connection it came on
 * @param {number} opened that connection's generation
 */
const deliver = (json, controller, opened) => {
  // A project or session switched since this connection opened: these are the old one's markers
  if (stream !== controller || opened !== generation) return;
  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(json);
  } catch {
    return;
  }
  if (typeof parsed !== 'object' || parsed === null) return;
  const changes = /** @type {Changes} */ (parsed);
  retryMs = RETRY_FIRST_MS;
  latest = changes;
  listeners.forEach((listener) => listener(changes));
};

const reset = () => {
  generation += 1;
  latest = null;
  retryMs = RETRY_FIRST_MS;
  disconnect();
  connect();
};

let wired = false;
const wire = () => {
  if (wired) return;
  wired = true;
  onSessionChange(reset);
  onActiveProjectChange(reset);
  if (typeof document !== 'undefined') {
    // No stream for a hidden tab; on return the server's first event brings whatever moved meanwhile
    document.addEventListener('visibilitychange', () => {
      if (hidden()) disconnect();
      else connect();
    });
  }
};

/**
 * Call `onChange(changes)` with the markers whenever the server sends them (the first as soon as they are known).
 * @param {(changes: Changes) => void} onChange
 * @returns {() => void} stop listening
 */
export function subscribeToChanges(onChange) {
  wire();
  listeners.add(onChange);
  if (latest) onChange(latest);
  connect();
  return () => {
    listeners.delete(onChange);
    if (listeners.size === 0) disconnect();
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
  disconnect();
  retryMs = RETRY_FIRST_MS;
  generation += 1;
}
