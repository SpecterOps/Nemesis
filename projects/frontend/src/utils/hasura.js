// Small helpers for talking to Hasura from pages that don't need a full client.
//
// Hasura asks web-api who the caller is on every request, from the same session token the REST API takes: it is
// sent as a header over HTTP and in the connection parameters of the websocket.
import { createClient } from 'graphql-ws';

import { apiFetch } from './api.js';
import { ACTIVE_PROJECT_HEADER, onActiveProjectChange, projectHeaderValue, whenActiveProjectKnown } from './activeProject.js';
import { getToken, onSessionChange } from './session.js';

/**
 * POST a GraphQL query to Hasura and return `data`, throwing on HTTP or GraphQL errors.
 * @param {string} query
 * @param {Record<string, any>} [variables]
 * @param {{ signal?: AbortSignal }} [options]
 */
export async function hasuraQuery(query, variables = {}, { signal } = {}) {
  const response = await apiFetch('/hasura/v1/graphql', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ query, variables }),
    signal,
  });
  if (!response.ok) throw new Error(`Network response error: ${response.status}`);
  const result = await response.json();
  if (result.errors) throw new Error(result.errors[0].message);
  return result.data;
}

/** @type {import('graphql-ws').Client | null} */
let sharedWsClient = null;
// The active project the open (or last) socket was opened with; undefined before the first one
/** @type {string | undefined} */
let connectedWith;

/**
 * The one graphql-ws client of the app: every subscription shares its socket. graphql-ws is lazy by default: the
 * socket closes when no subscriptions remain.
 *
 * The token is read when the socket connects. Hasura keeps a socket's identity for as long as it is open, so the
 * socket is closed whenever the session changes (sign-out, or another user signing in): subscriptions still wanted
 * reconnect as the new user, and nothing is delivered to a signed-out page.
 */
export function getHasuraWsClient() {
  if (!sharedWsClient) {
    const client = createClient({
      url: `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}/hasura/v1/graphql`,
      // Waits for the active project: a socket opened without it would show every project until it reopened
      connectionParams: async () => {
        const project = await whenActiveProjectKnown();
        connectedWith = project;
        const token = getToken();
        if (!token) return {};
        return {
          headers: {
            Authorization: `Bearer ${token}`,
            ...(project ? { [ACTIVE_PROJECT_HEADER]: projectHeaderValue(project) } : {}),
          },
        };
      },
      // Signed out: don't keep knocking. A dropped connection while signed in is retried as before.
      shouldRetry: () => getToken() !== null,
    });
    sharedWsClient = client;
    onSessionChange(() => client.terminate());
    // The project is fixed for as long as the socket is open, like the identity: reopen it for another one
    onActiveProjectChange((project) => {
      if (connectedWith !== undefined && project !== connectedWith) client.terminate();
    });
  }
  return sharedWsClient;
}

/**
 * Subscribe to a tiny "change signal" (e.g. max(id) aggregates) and invoke `onChange`
 * (debounced) whenever the signal's payload changes. The first payload also triggers
 * `onChange` so callers can rely on it for the initial load.
 *
 * `queries` may be a single subscription document or an array of them (GraphQL subscriptions
 * allow only one root field, so watching several tables needs several subscriptions). With an
 * array, `onChange` fires once every subscription has delivered its first payload, then on any
 * subsequent change.
 *
 * Use this instead of subscribing to large result sets: Hasura re-runs the signal query
 * cheaply (index-only max/min lookups) and only a few bytes cross the websocket.
 *
 * Returns an unsubscribe function.
 * @param {string | string[]} queries
 * @param {(data: any) => void} onChange
 * @param {{ debounceMs?: number, variables?: Record<string, any>, onError?: (error: any) => void }} [options]
 * @returns {() => void}
 */
export function subscribeToChangeSignal(queries, onChange, { debounceMs = 1000, variables = {}, onError } = {}) {
  const list = Array.isArray(queries) ? queries : [queries];
  /** @type {(string | null)[]} */
  const latest = new Array(list.length).fill(null);
  let initialised = false;
  /** @type {ReturnType<typeof setTimeout> | undefined} */
  let timer;

  const unsubscribers = list.map((query, idx) =>
    getHasuraWsClient().subscribe(
      { query, variables },
      {
        next(result) {
          if (!result?.data) return;
          const key = JSON.stringify(result.data);
          if (key === latest[idx]) return;
          latest[idx] = key;
          if (latest.some(v => v === null)) return;
          const merged = Object.assign({}, ...latest.map(v => JSON.parse(/** @type {string} */ (v))));
          if (!initialised) {
            initialised = true;
            onChange(merged);
            return;
          }
          clearTimeout(timer);
          timer = setTimeout(() => onChange(merged), debounceMs);
        },
        error(err) {
          if (onError) onError(err);
          else console.error('Change-signal subscription error:', err);
        },
        complete() {},
      }
    )
  );
  return () => {
    clearTimeout(timer);
    unsubscribers.forEach(u => u());
  };
}
