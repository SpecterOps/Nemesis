// The page a single sign-on started from: the identity provider sends the browser back to /login, so the address
// (with its query, e.g. the CLI's sign-in request) is kept in this tab's sessionStorage until the sign-in returns.

const KEY = 'nemesis.returnPath';

/**
 * A path on this site: one leading slash (not //host or /\host, which browsers read as another site).
 * @param {unknown} path
 * @returns {path is string}
 */
export const isLocalPath = (path) => typeof path === 'string' && /^\/(?![/\\])/.test(path);

export function rememberReturnPath() {
  const path = window.location.pathname + window.location.search;
  try {
    if (window.location.pathname === '/' || window.location.pathname === '/login') sessionStorage.removeItem(KEY);
    else sessionStorage.setItem(KEY, path);
  } catch {
    // Not kept: the sign-in still works and lands on the dashboard
  }
}

/** The remembered path, once (null when there is none or it isn't a path on this site). */
export function takeReturnPath() {
  try {
    const path = sessionStorage.getItem(KEY);
    sessionStorage.removeItem(KEY);
    return isLocalPath(path) ? path : null;
  } catch {
    return null;
  }
}
