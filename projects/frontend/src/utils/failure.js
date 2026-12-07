// A failure as the page shows it: what couldn't be done in plain words, and the technical cause as details (shown on
// request, by ErrorNotice). Every place that catches an error to show it builds one with reportFailure, which also
// logs it. No imports, so it runs in any test.

/** @typedef {{ message: string, details?: string }} Failure */

// apiJson's message when the server gave no explanation
const NO_EXPLANATION = /^Request failed \(\d+\)$/;

/** @param {string} text */
const sentence = (text) => (/[.!?]$/.test(text) ? text : `${text}.`);

/**
 * ERROR as a Failure. CONTEXT says what couldn't be done ("Couldn't load the files"); web-api's explanation (an
 * apiJson error's message) follows it, since it is written for people; anything else (an exception, a GraphQL error,
 * an HTTP status, web-api's `details`) goes in the details.
 * @param {unknown} error
 * @param {string} context
 * @returns {Failure}
 */
export function toFailure(error, context) {
  // An Error, or anything shaped like one (a DOMException, a GraphQL error)
  const e = /** @type {{ message?: unknown, status?: unknown, details?: unknown, name?: unknown }} */ (
    typeof error === 'object' && error !== null ? error : {}
  );
  const raw = typeof e.message === 'string' ? e.message : typeof error === 'string' ? error : '';
  const status = typeof e.status === 'number' ? e.status : undefined;
  const details = typeof e.details === 'string' && e.details ? e.details : undefined;
  const lead = sentence(context);

  if (status !== undefined) {
    if (raw && !NO_EXPLANATION.test(raw)) return withDetails(`${lead} ${sentence(raw)}`, details);
    return withDetails(lead, details ?? `HTTP ${status}`);
  }
  // fetch rejects with a TypeError when no answer came (offline, Nemesis down, blocked)
  if (e.name === 'TypeError' && /fetch|network|load failed/i.test(raw)) {
    return withDetails(`${lead} Nemesis couldn't be reached; check your connection and try again.`, raw);
  }
  return withDetails(lead, raw || undefined);
}

/**
 * toFailure, logged to the console (with the error itself, for its stack).
 * @param {unknown} error
 * @param {string} context
 * @returns {Failure}
 */
export function reportFailure(error, context) {
  const failure = toFailure(error, context);
  console.error(failure.message, failure.details ?? '', error);
  return failure;
}

/** @param {string} message @param {string | undefined} details @returns {Failure} */
const withDetails = (message, details) => (details ? { message, details } : { message });
