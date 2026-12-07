// How single sign-on reports back: web-api sends the browser to /login with the outcome in the URL fragment,
// either `#sso=done` (the one-time code to exchange for a session token is in a cookie) or `#sso_error=<reason>`.

/** @type {Record<string, string>} */
const MESSAGES = {
  not_allowed: 'Your account is not allowed to sign in to Nemesis. Ask an administrator for access.',
  expired: 'The sign-in took too long or was started in another browser. Try again.',
  denied: 'The identity provider did not complete the sign-in.',
  unavailable: 'The identity provider could not be reached. Try again later.',
  config: 'Single sign-on is misconfigured. Ask an administrator to check the server log.',
  failed: 'The sign-in could not be completed. Try again.',
};

/**
 * @param {string | undefined} hash location.hash
 * @returns {{ signedIn: true, error?: undefined } | { error: string, signedIn?: undefined } | null} null when the
 *   fragment is not a sign-on outcome
 */
export function ssoOutcome(hash) {
  const params = new URLSearchParams((hash || '').replace(/^#/, ''));
  // The one-time code itself is in a cookie only this browser has (never in the URL)
  if (params.get('sso')) return { signedIn: true };
  const reason = params.get('sso_error');
  if (reason !== null) return { error: MESSAGES[reason] ?? MESSAGES.failed };
  return null;
}
