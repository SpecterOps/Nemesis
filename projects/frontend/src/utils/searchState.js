// Document search state lives in the URL (?q=&path=&source=&agent=&date=) so refresh,
// back/forward and shared links keep the query and the advanced filters.

/** @typedef {{pathPattern: string, sourcePattern: string, agentPattern: string, dateRange: string}} SearchFilters */

const FIELDS = /** @type {const} */ ({
  pathPattern: 'path', sourcePattern: 'source', agentPattern: 'agent', dateRange: 'date',
});
/** FIELDS' entries, typed: Object.entries widens the keys to string */
const FIELD_ENTRIES = /** @type {[keyof SearchFilters, string][]} */ (Object.entries(FIELDS));
const DATE_RANGES = new Set(['any', 'day', 'week', 'month']);

/** @returns {SearchFilters} */
export const emptySearchFilters = () => ({ pathPattern: '', sourcePattern: '', agentPattern: '', dateRange: 'any' });

/**
 * @param {URLSearchParams} params
 * @returns {SearchFilters}
 */
export function readSearchFilters(params) {
  const filters = emptySearchFilters();
  for (const [field, key] of FIELD_ENTRIES) filters[field] = params.get(key) || filters[field];
  if (!DATE_RANGES.has(filters.dateRange)) filters.dateRange = 'any';
  return filters;
}

/** True when any advanced filter differs from its default. @param {SearchFilters} filters */
export const hasSearchFilters = (filters) =>
  /** @type {[keyof SearchFilters, string][]} */ (Object.entries(emptySearchFilters())).some(([field, value]) => filters[field] !== value);

/**
 * The URL params for a query plus filters; empty/default values are left out.
 * @param {string} query
 * @param {SearchFilters} filters
 * @returns {URLSearchParams}
 */
export function writeSearchParams(query, filters) {
  const next = new URLSearchParams();
  if (query) next.set('q', query);
  for (const [field, key] of FIELD_ENTRIES) {
    if (filters[field] && filters[field] !== 'any') next.set(key, filters[field]);
  }
  return next;
}

/**
 * Where the file viewer's back button returns to. Only a /search URL is accepted, so router
 * state can't be used to send the user anywhere else.
 * @param {unknown} returnTo
 */
export function searchReturnPath(returnTo) {
  return typeof returnTo === 'string' && (returnTo === '/search' || returnTo.startsWith('/search?')) ? returnTo : '/search';
}
