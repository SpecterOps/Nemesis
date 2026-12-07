// Every request the app makes to Nemesis goes through apiFetch: it adds the session token, and a request the
// server refuses as unauthenticated ends the session (the app then shows the sign-in page). ESLint bans a bare
// fetch() elsewhere (eslint.config.js), so a new call can't forget the token.
//
// A browser can't add the token to a navigation, an <img> or a download link, so those go through the helpers at
// the end: the bytes are fetched with the token and handed to the browser as an object URL.
import { ACTIVE_PROJECT_HEADER, getActiveProject, projectHeaderValue } from './activeProject.js';
import { clearSession, getToken } from './session.js';

/** Paths that answer 401 for a wrong password or code, not for an expired session. */
const SIGN_IN_PATHS = ['/api/auth/login', '/api/auth/sso/token', '/api/auth/config'];

/**
 * The path of a request to this origin, or null for another origin (which never gets the token).
 * @param {RequestInfo | URL} input
 * @param {string | undefined} [origin]
 * @returns {string | null}
 */
export function sameOriginPath(input, origin = globalThis.location?.origin) {
  const url = typeof input === 'string' ? input : 'url' in input ? input.url : String(input);
  if (url.startsWith('/') && !url.startsWith('//')) return url.split(/[?#]/)[0];
  if (!origin) return null;
  try {
    const parsed = new URL(url, origin);
    return parsed.origin === origin ? parsed.pathname : null;
  } catch {
    return null;
  }
}

/**
 * The headers of a request with the session token and the active project added (same-origin requests only).
 * @param {RequestInfo | URL} input
 * @param {HeadersInit | undefined} headers
 * @param {string | null} token
 * @param {string | undefined} origin
 * @param {string} [project]
 */
export function withAuthorization(input, headers, token, origin, project = '') {
  const inherited = typeof input === 'object' && input !== null && 'headers' in input ? input.headers : undefined;
  const result = new Headers(headers ?? inherited ?? undefined);
  if (sameOriginPath(input, origin) === null) return result;
  if (token && !result.has('Authorization')) {
    result.set('Authorization', `Bearer ${token}`);
  }
  if (project && !result.has(ACTIVE_PROJECT_HEADER)) {
    result.set(ACTIVE_PROJECT_HEADER, projectHeaderValue(project));
  }
  return result;
}

/**
 * fetch() as the signed-in user.
 * @param {RequestInfo | URL} input
 * @param {RequestInit} [init]
 * @returns {Promise<Response>}
 */
export async function apiFetch(input, init = {}) {
  const token = getToken();
  const headers = withAuthorization(input, init.headers, token, undefined, getActiveProject());
  // eslint-disable-next-line no-restricted-globals -- the one place the app calls fetch
  const response = await fetch(input, { ...init, headers });
  const path = sameOriginPath(input);
  // Only if the session that was refused is still the current one: a slow request from before a new sign-in
  // must not end it
  if (response.status === 401 && path !== null && !SIGN_IN_PATHS.includes(path) && getToken() === token) {
    clearSession();
  }
  return response;
}

/**
 * A web-api error response: its `detail` (FastAPI's; what went wrong, for people) or a fallback naming the status,
 * and its `details` when it has them (the underlying error, which the page shows on request).
 * @param {Response} response
 * @returns {Promise<{ message: string, details?: string }>}
 */
export async function readError(response) {
  const fallback = `Request failed (${response.status})`;
  try {
    const body = await response.clone().json();
    const details = typeof body?.details === 'string' && body.details ? body.details : undefined;
    if (typeof body?.detail === 'string') return { message: body.detail, details };
    if (Array.isArray(body?.detail) && body.detail.length) {
      const message = body.detail
        .map((/** @type {{ loc?: unknown[], msg?: string }} */ d) => `${(d.loc ?? []).slice(1).join('.')}: ${d.msg}`)
        .join('; ');
      return { message, details };
    }
  } catch {
    // Not JSON
  }
  return { message: fallback };
}

/**
 * The message of a web-api error response (see readError).
 * @param {Response} response
 */
export async function errorDetail(response) {
  return (await readError(response)).message;
}

/**
 * The Error for a non-OK web-api response: its explanation as the message, the HTTP status as `status` and the
 * underlying error as `details`, so reportFailure (utils/failure.js) shows each where it belongs.
 * @param {Response} response
 */
export async function httpError(response) {
  const { message, details } = await readError(response);
  return Object.assign(new Error(message), { status: response.status, details });
}

/**
 * Call the REST API with a JSON body and get the JSON answer; throws an Error with the server's explanation, the
 * HTTP status as its `status`, and the underlying error as its `details` when the server gave one.
 * @param {string} path e.g. '/api/users'
 * @param {{ method?: string, body?: unknown, signal?: AbortSignal }} [options]
 */
export async function apiJson(path, { method = 'GET', body, signal } = {}) {
  const response = await apiFetch(path, {
    method,
    signal,
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) throw await httpError(response);
  return response.status === 204 ? null : response.json();
}

/**
 * Fetch a URL as the signed-in user and return an object URL for its bytes. The caller revokes it
 * (URL.revokeObjectURL) when the image or link is gone.
 * @param {string} url
 * @param {{ signal?: AbortSignal }} [options]
 */
export async function fetchObjectUrl(url, { signal } = {}) {
  const response = await apiFetch(url, { signal });
  if (!response.ok) throw await httpError(response);
  return URL.createObjectURL(await response.blob());
}

/**
 * The file name a response suggests (Content-Disposition), or null.
 * @param {Response} response
 */
export function suggestedFilename(response) {
  const header = response.headers.get('Content-Disposition') || '';
  const encoded = /filename\*=(?:UTF-8'')?([^;]+)/i.exec(header);
  if (encoded) {
    try {
      return decodeURIComponent(encoded[1].trim().replace(/^"|"$/g, ''));
    } catch {
      // Fall through to the plain form
    }
  }
  const plain = /filename="?([^";]+)"?/i.exec(header);
  return plain ? plain[1].trim() : null;
}

/**
 * Download a URL as the signed-in user (what an <a download> link did before requests needed a token).
 * @param {string} url
 * @param {string} [filename] used when the server suggests none
 */
export async function downloadFile(url, filename) {
  const response = await apiFetch(url);
  if (!response.ok) throw await httpError(response);
  const objectUrl = URL.createObjectURL(await response.blob());
  const link = document.createElement('a');
  link.href = objectUrl;
  link.download = suggestedFilename(response) || filename || 'download';
  document.body.appendChild(link);
  link.click();
  link.remove();
  // After the click has started the download
  setTimeout(() => URL.revokeObjectURL(objectUrl), 60_000);
}

/**
 * Show a URL's content as plain text in a new tab, as the signed-in user. Call it directly from a click handler:
 * the tab is opened first (so the browser doesn't block it as a pop-up) and pointed at the content once it has
 * arrived.
 *
 * Always plain text, whatever type the server names: an object URL belongs to this origin, so content shown as HTML
 * or SVG would run its scripts with the user's session.
 * @param {string} url
 */
export async function openTextInNewTab(url) {
  const tab = window.open('', '_blank');
  try {
    const response = await apiFetch(url);
    if (!response.ok) throw await httpError(response);
    const objectUrl = URL.createObjectURL(new Blob([await response.blob()], { type: 'text/plain;charset=utf-8' }));
    if (tab) tab.location.href = objectUrl;
    else window.location.assign(objectUrl);
    setTimeout(() => URL.revokeObjectURL(objectUrl), 60_000);
  } catch (error) {
    tab?.close();
    throw error;
  }
}
