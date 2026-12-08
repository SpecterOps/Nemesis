import { apiFetch } from '../../utils/api.js';
// Symbol stores (symbol_stores rows) on the Settings page: validation and the Hasura operations.
// The same rules as common.models.SymbolStore and the table's CHECK constraints; auth_secret is write-only (the
// operator role can set it but not read it; has_secret tells whether one is set).

export const STORE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$/;
export const AUTH_TYPES = ['none', 'basic', 'bearer'];

export const STORE_FIELDS = 'name url enabled priority auth_type has_secret last_status last_error last_checked_at';

export const LIST_STORES = `
  query SymbolStores {
    symbol_stores(order_by: [{priority: asc}, {name: asc}]) { ${STORE_FIELDS} }
  }
`;

export const INSERT_STORE = `
  mutation AddSymbolStore($object: symbol_stores_insert_input!) {
    insert_symbol_stores_one(object: $object) { ${STORE_FIELDS} }
  }
`;

export const UPDATE_STORE = `
  mutation UpdateSymbolStore($name: String!, $changes: symbol_stores_set_input!) {
    update_symbol_stores_by_pk(pk_columns: {name: $name}, _set: $changes) { ${STORE_FIELDS} }
  }
`;

export const DELETE_STORE = `
  mutation DeleteSymbolStore($name: String!) {
    delete_symbol_stores_by_pk(name: $name) { name }
  }
`;

/**
 * The store's URL without a trailing slash, or an error message
 * @param {string} url
 * @returns {{ url: string, error?: undefined } | { error: string, url?: undefined }}
 */
export function checkUrl(url) {
  let parsed;
  try {
    parsed = new URL((url || '').trim());
  } catch {
    return { error: 'Enter a full URL, e.g. https://msdl.microsoft.com/download/symbols' };
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || !parsed.hostname) {
    return { error: 'The URL must start with https:// (or http://)' };
  }
  if (parsed.username || parsed.password) return { error: 'Put credentials in the secret, not the URL' };
  if (parsed.search || parsed.hash) return { error: 'The URL must not have a query or fragment' };
  return { url: url.trim().replace(/\/+$/, '') };
}

/**
 * Errors by field for a new or edited store ({} when valid); only the given fields are checked.
 * @param {{name?: string, url?: string, priority?: string | number, auth_type?: string}} store
 * @param {string[]} [existingNames]
 * @returns {Record<string, string>}
 */
export function validateStore(store, existingNames = []) {
  /** @type {Record<string, string>} */
  const errors = {};
  if (store.name !== undefined) {
    if (!STORE_NAME_RE.test(store.name || '')) {
      errors.name = 'Letters, digits, spaces, ".", "_" or "-" (up to 64), starting with a letter or digit';
    } else if (existingNames.includes(store.name)) {
      errors.name = 'A store with this name exists';
    }
  }
  if (store.url !== undefined) {
    const { error } = checkUrl(store.url);
    if (error) errors.url = error;
  }
  if (store.priority !== undefined) {
    const p = Number(store.priority);
    if (!Number.isInteger(p) || p < 0 || p > 100000) errors.priority = 'A whole number from 0 to 100000';
  }
  if (store.auth_type !== undefined && !AUTH_TYPES.includes(store.auth_type)) errors.auth_type = 'Unknown type';
  return errors;
}

/**
 * The insert object for a new store (the secret only when one is given)
 * @param {{ name: string, url: string, enabled?: boolean, priority: string | number, auth_type?: string, secret?: string }} store
 */
export function insertObject(store) {
  /** @type {{ name: string, url: string | undefined, enabled: boolean, priority: number, auth_type: string, auth_secret?: string }} */
  const object = {
    name: store.name.trim(),
    url: checkUrl(store.url).url,
    enabled: Boolean(store.enabled),
    priority: Number(store.priority),
    auth_type: store.auth_type || 'none',
  };
  if (store.auth_type !== 'none' && store.secret) object.auth_secret = store.secret;
  return object;
}

/**
 * The host a store is reached at (to add to EGRESS_PROXY_SYMBOLS_ALLOW)
 * @param {string} url
 */
export function storeHost(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

/**
 * @param {string} query
 * @param {Record<string, unknown>} [variables]
 */
export async function hasura(query, variables = {}) {
  const response = await apiFetch('/hasura/v1/graphql', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query, variables }),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const result = await response.json();
  if (result.errors?.length) throw new Error(result.errors[0].message);
  return result.data;
}
