// How connecting to a connector reports back: web-api sends the browser to /settings/connections with the outcome in the URL
// fragment, either `#connector=<name>` or `#connector_error=<reason>`.

/** @type {Record<string, string>} */
const MESSAGES = {
  expired: 'Connecting took too long or was started in another browser. Try again.',
  denied: 'The server did not approve the connection.',
  unavailable: 'The connector was removed or switched off.',
  failed: 'The connection could not be completed. Try again, or ask an administrator to check the server log.',
};

/**
 * @param {string | undefined} hash location.hash
 * @returns {{ connected: string, error?: undefined } | { error: string, connected?: undefined } | null} null when the
 *   fragment is not an outcome
 */
export function connectorOutcome(hash) {
  const params = new URLSearchParams((hash || '').replace(/^#/, ''));
  const name = params.get('connector');
  // Shown as text, but only what a connector's name can be is taken from the URL
  if (name && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(name)) return { connected: name };
  const reason = params.get('connector_error');
  if (reason !== null) return { error: MESSAGES[reason] ?? MESSAGES.failed };
  return null;
}

/**
 * Whether a connector's authorization page is somewhere a browser may be sent: an http(s) URL, never script.
 * @param {unknown} url
 */
export function isWebUrl(url) {
  if (typeof url !== 'string') return false;
  try {
    return ['https:', 'http:'].includes(new URL(url).protocol);
  } catch {
    return false;
  }
}
