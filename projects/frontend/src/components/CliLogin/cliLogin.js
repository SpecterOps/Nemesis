// The /cli-login page's request, as `nemesis login` puts it in the address (web_api/auth/cli.py checks it again)

/**
 * Where a CLI on this machine listens: http on the loopback interface, a port, path /callback.
 * @param {string} uri
 */
export function isLoopbackRedirect(uri) {
  let url;
  try {
    url = new URL(uri);
  } catch {
    return false;
  }
  return (
    url.protocol === 'http:' &&
    ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname) &&
    url.port !== '' &&
    url.pathname === '/callback' &&
    !url.search &&
    !url.hash &&
    !url.username &&
    !url.password
  );
}

/**
 * The CLI's request from the page's query string, or { error } when it is incomplete or not one a CLI makes.
 * @param {string} search
 * @returns {{ challenge: string, redirect: string | null, state: string, name: string } | { error: string }}
 */
export function parseCliRequest(search) {
  const params = new URLSearchParams(search);
  const challenge = params.get('code_challenge') ?? '';
  const redirect = params.get('redirect_uri');
  const state = params.get('state') ?? '';
  const name = (params.get('name') ?? '').trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(challenge) || (params.get('code_challenge_method') ?? 'S256') !== 'S256') {
    return { error: 'This link is incomplete. Run nemesis login again and open the address it shows.' };
  }
  if (redirect !== null && !isLoopbackRedirect(redirect)) {
    return { error: 'This link does not come from nemesis login: it would send your sign-in elsewhere.' };
  }
  return { challenge, redirect, state, name: name.slice(0, 255) || 'nemesis CLI' };
}

/**
 * The address the browser goes to with the outcome, for a CLI listening at `redirect`.
 * @param {string} redirect
 * @param {Record<string, string>} outcome
 * @param {string} [state]
 */
export function callbackUrl(redirect, outcome, state) {
  const url = new URL(redirect);
  for (const [key, value] of Object.entries(outcome)) url.searchParams.set(key, value);
  if (state) url.searchParams.set('state', state);
  return url.toString();
}
