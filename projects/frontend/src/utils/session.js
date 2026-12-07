// The signed-in session: the token web-api issued, kept in localStorage so a reload or a second tab stays signed in.
// Everything that talks to the API reads it from here (utils/api.js, utils/hasura.js); AuthContext listens for
// changes, so signing out in one place (or a 401 from any request) returns every tab to the sign-in page.

const STORAGE_KEY = 'nemesis.session';

/** @typedef {{ token: string, expires_at: string }} Session */

/** @type {Session | null} */
let current = null;
let loaded = false;
/** @type {Set<(session: Session | null) => void>} */
const listeners = new Set();

function storage() {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null; // blocked site data: the session then lasts until the page is closed
  }
}

/**
 * A stored value is used only if it has the right shape and has not expired.
 * @param {string | null | undefined} raw
 * @param {number} [now]
 * @returns {Session | null}
 */
export function parseSession(raw, now = Date.now()) {
  if (!raw) return null;
  try {
    const value = JSON.parse(raw);
    if (typeof value?.token !== 'string' || !value.token) return null;
    const expires = Date.parse(value.expires_at);
    if (Number.isNaN(expires) || expires <= now) return null;
    return { token: value.token, expires_at: value.expires_at };
  } catch {
    return null;
  }
}

function load() {
  if (loaded) return;
  loaded = true;
  try {
    current = parseSession(storage()?.getItem(STORAGE_KEY));
  } catch {
    current = null;
  }
}

function notify() {
  listeners.forEach((listener) => listener(current));
}

/** @returns {Session | null} */
export function getSession() {
  load();
  if (current && Date.parse(current.expires_at) <= Date.now()) clearSession();
  return current;
}

/** The bearer token for API requests, or null when signed out. */
export function getToken() {
  return getSession()?.token ?? null;
}

/** @param {Session} session */
export function setSession(session) {
  loaded = true;
  current = { token: session.token, expires_at: session.expires_at };
  try {
    storage()?.setItem(STORAGE_KEY, JSON.stringify(current));
  } catch {
    // Not persisted; this tab stays signed in
  }
  notify();
}

export function clearSession() {
  loaded = true;
  if (current === null) return;
  current = null;
  try {
    storage()?.removeItem(STORAGE_KEY);
  } catch {
    // Nothing stored
  }
  notify();
}

/**
 * Call `listener(session)` when the session changes, here or in another tab.
 * @param {(session: Session | null) => void} listener
 * @returns {() => void} unsubscribe
 */
export function onSessionChange(listener) {
  listeners.add(listener);
  /** @param {StorageEvent} event */
  const onStorage = (event) => {
    if (event.key !== STORAGE_KEY) return;
    current = parseSession(event.newValue);
    loaded = true;
    listener(current);
  };
  globalThis.addEventListener?.('storage', onStorage);
  return () => {
    listeners.delete(listener);
    globalThis.removeEventListener?.('storage', onStorage);
  };
}
