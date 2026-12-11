// The data the pages show and the changes they make: web-api's /api/data routes (projects/web_api/web_api/data).
//
// Lists take a filter, a sort and a page. A filter is the small JSON expression the list pages build (fileQuery.js,
// findingsQuery.js, serverTableQuery.js): {_and: [...]}, {_or: [...]}, {_not: {...}}, {column: {_eq|_neq|_gt|_gte|
// _lt|_lte|_in|_nin|_is_null|_like|_ilike|_contains: value}}, and {relation: {...}} for the relations a table has.
// web-api answers 400 for a field or operator the table doesn't allow.
import { apiJson } from './api.js';

/**
 * @typedef {Record<string, any>} Where
 * @typedef {Record<string, string> | Record<string, string>[]} OrderBy e.g. [{severity: 'desc'}, {finding_id: 'desc'}]
 */

/** @param {string} table */
const tablePath = (table) => `/api/data/tables/${encodeURIComponent(table)}`;

/**
 * A page of TABLE's rows matching `where`, sorted by `orderBy` (then the key); with `count`, also the number of rows
 * matching.
 * @param {string} table e.g. 'findings', 'files_enriched', 'chromium_logins'
 * @param {{ where?: Where, orderBy?: OrderBy, limit?: number, offset?: number, columns?: string[], count?: boolean,
 *   signal?: AbortSignal }} [options]
 * @returns {Promise<{ rows: Record<string, any>[], total?: number }>}
 */
export function tableRows(table, { where, orderBy, limit = 100, offset = 0, columns, count = false, signal } = {}) {
  return apiJson(`${tablePath(table)}/rows`, {
    method: 'POST',
    body: { where: where ?? null, order_by: orderBy ?? null, limit, offset, columns: columns ?? null, count },
    signal,
  });
}

/**
 * How many of TABLE's rows match `where`.
 * @param {string} table
 * @param {Where} [where]
 * @param {{ signal?: AbortSignal }} [options]
 * @returns {Promise<number>}
 */
export async function tableCount(table, where, { signal } = {}) {
  const { count } = await apiJson(`${tablePath(table)}/count`, { method: 'POST', body: { where: where ?? null }, signal });
  return count;
}

/**
 * Summary of one column over TABLE's rows matching `where`: rows, empty cells, distinct values, min/max/avg of a
 * number column (`numeric`, null otherwise) and the `top` most common values with their counts.
 * @param {string} table
 * @param {{ where?: Where, column: string, top?: number, signal?: AbortSignal }} options
 * @returns {Promise<{ rows: number, empty: number, distinct: number,
 *   numeric: { min: number, max: number, avg: number } | null, top: { value: any, count: number }[] }>}
 */
export function tableSummary(table, { where, column, top = 10, signal }) {
  return apiJson(`${tablePath(table)}/summary`, { method: 'POST', body: { where: where ?? null, column, top }, signal });
}

/**
 * Visit every id of TABLE matching `where` in `idField` order, `chunkSize` ids at a time (keyset paging, so rows that
 * stop matching once a chunk is processed don't shift later chunks). Awaits `onChunk(ids)` before the next chunk;
 * resolves to the number of ids.
 * @param {{ table: string, idField: string, where: Where, chunkSize?: number,
 *   onChunk: (ids: any[]) => Promise<void> | void, signal?: AbortSignal }} options
 * @returns {Promise<number>}
 */
export async function forEachIdChunk({ table, idField, where, chunkSize = 2000, onChunk, signal }) {
  /** @type {any} */
  let last = null;
  let done = 0;
  for (;;) {
    const chunkWhere = last === null ? where : { _and: [where, { [idField]: { _gt: last } }] };
    const { rows } = await tableRows(table, {
      where: chunkWhere, orderBy: [{ [idField]: 'asc' }], limit: chunkSize, columns: [idField], signal,
    });
    const ids = rows.map((r) => r[idField]);
    if (ids.length === 0) return done;
    await onChunk(ids);
    done += ids.length;
    last = ids[ids.length - 1];
    if (ids.length < chunkSize) return done;
  }
}

/**
 * GET (or another method) a /api/data route and return its JSON.
 * @param {string} path below /api/data, e.g. '/files/<id>'
 * @param {{ method?: string, body?: unknown, signal?: AbortSignal }} [options]
 */
export const dataJson = (path, options) => apiJson(`/api/data${path}`, options);
