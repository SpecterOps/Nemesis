import { tableRows, tableSummary } from '../../utils/data.js';
import { reportFailure } from '../../utils/failure.js';
import { useEffect, useRef, useState } from 'react';
import { buildServerWhere, cellValue } from './serverTableQuery.js';

// Data helpers for the large Chromium / DPAPI tables. These tables can hold millions of rows, so everything
// here is server-side: filtered/sorted/paged in Postgres by web-api, with stale responses discarded, exports
// streamed in chunks and column summaries counted by the database.

/** Rows per export request (the most web-api returns at once) */
const EXPORT_CHUNK_SIZE = 2000;
/** Most common values shown in a column summary */
const SUMMARY_TOP_N = 10;

/** @typedef {import('./serverTableQuery').QueryColumn} QueryColumn */
/** @typedef {import('./serverTableQuery').Row} Row */
/** @typedef {import('./serverTableQuery').TableQuery} TableQuery */

/**
 * Fetch one page of `table` plus its total count in a single round-trip. The count is only re-queried when the
 * filter changes (not on page/sort changes). Rows of the previous page stay until the new ones arrive.
 * @param {{table: string, label: string, fields: string[], where: object, orderBy: object[], currentPage: number,
 *   pageSize: number}} args label: what the rows are, in words (e.g. "chromium cookies"), for the failure message
 */
export function useServerTable({ table, label, fields, where, orderBy, currentPage, pageSize }) {
  const [state, setState] = useState(
    /** @type {{records: Row[], totalCount: number, isLoading: boolean, error: import('../../utils/failure.js').Failure | null}} */
    ({ records: [], totalCount: 0, isLoading: true, error: null }),
  );
  const countCache = useRef(/** @type {{key: string | null, count: number}} */ ({ key: null, count: 0 }));

  const whereKey = JSON.stringify(where);
  const orderKey = JSON.stringify(orderBy);
  const fieldsKey = fields.join(' ');

  useEffect(() => {
    const controller = new AbortController();
    let cancelled = false;
    // eslint-disable-next-line react-hooks/set-state-in-effect -- show loading as this effect starts its request
    setState((s) => ({ ...s, isLoading: true, error: null }));

    const run = async () => {
      const needCount = countCache.current.key !== whereKey;
      const { rows, total } = await tableRows(table, {
        where,
        orderBy: /** @type {import('../../utils/data.js').OrderBy} */ (orderBy),
        limit: pageSize,
        offset: (currentPage - 1) * pageSize,
        columns: fields,
        count: needCount,
        signal: controller.signal,
      });
      const count = needCount ? (total ?? 0) : countCache.current.count;
      if (needCount) {
        countCache.current = { key: whereKey, count };
      }
      if (!cancelled) {
        setState({ records: rows, totalCount: count, isLoading: false, error: null });
      }
    };

    run().catch((/** @type {unknown} */ err) => {
      if (cancelled || (err instanceof Error && err.name === 'AbortError')) return;
      // Force a recount next time in case the failure was in the count.
      countCache.current = { key: null, count: 0 };
      setState((s) => ({ ...s, isLoading: false, error: reportFailure(err, `Couldn't load the ${label}`) }));
    });

    return () => {
      cancelled = true;
      controller.abort();
    };
    // where/orderBy/fields are new objects every render; their keys stand in for them
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [table, label, fieldsKey, whereKey, orderKey, currentPage, pageSize]);

  return state;
}

/**
 * Summary of one column over every row matching the table query, counted by the database: rows, empty cells,
 * distinct values, min/max/average for number columns and the most common values, shown as the table shows them
 * (booleans as Yes/No with NULL counted as No, timestamps in UTC seconds, bytea as hex).
 * @param {{table: string, columns: QueryColumn[], colIndex: number, query: TableQuery, keyField?: string}} args
 * @returns {Promise<import('../FileViewer/tableModel').ColumnSummary>}
 */
export async function summarizeServerColumn({ table, columns, colIndex, query, keyField = 'id' }) {
  const column = columns[colIndex];
  const where = buildServerWhere(columns, query, keyField);
  const s = await tableSummary(table, { where, column: column.field, top: SUMMARY_TOP_N });
  const isBool = column.type === 'bool';

  // Values that show the same (NULL and false as No; timestamps differing below a second) count together
  /** @type {Map<string, number>} */
  const counts = new Map();
  /** @param {string} value @param {number} count */
  const add = (value, count) => counts.set(value, (counts.get(value) ?? 0) + count);
  for (const { value, count } of s.top) {
    const shown = cellValue(column, value);
    if (shown === null || shown === undefined || shown === '') continue;
    add(String(shown), count);
  }
  // Booleans show NULL as No, so they have no empty cells
  if (isBool && s.empty > 0) add('No', s.empty);
  const top = [...counts].map(([value, count]) => ({ value, count }))
    .sort((a, b) => b.count - a.count || a.value.localeCompare(b.value, undefined, { numeric: true }))
    .slice(0, SUMMARY_TOP_N);

  const empty = isBool ? 0 : s.empty;
  const nonEmpty = s.rows - s.empty;
  const numeric = s.numeric && nonEmpty > 0 && s.numeric.min !== null && s.numeric.min !== undefined
    ? { min: Number(s.numeric.min), max: Number(s.numeric.max), avg: Number(s.numeric.avg), count: nonEmpty }
    : null;
  return {
    rows: s.rows,
    empty,
    distinct: isBool ? counts.size : s.distinct,
    distinctCapped: false,
    numeric,
    top,
  };
}

/** @param {import('./serverTableQuery').Scalar} value */
const csvEscape = (value) => `"${String(value ?? '').replace(/"/g, '""')}"`;
export { csvEscape };

/**
 * Export every row matching `where` to a CSV download, fetching EXPORT_CHUNK_SIZE rows at a
 * time so the browser never holds one giant response or one giant string.
 * `toCsvRow(record)` returns an array of already-formatted cell strings.
 * Returns the number of exported rows.
 * @param {{table: string, fields: string[], where: object, orderBy: object[], headers: string[],
 *   toCsvRow: (record: Row) => (string | number | boolean)[], filename: string, onProgress?: (rows: number) => void}} args
 * @returns {Promise<number>}
 */
export async function exportServerTableToCsv({ table, fields, where, orderBy, headers, toCsvRow, filename, onProgress }) {
  const parts = [headers.join(',') + '\n'];
  let offset = 0;
  let total = 0;
  for (;;) {
    const { rows } = await tableRows(table, {
      where,
      orderBy: /** @type {import('../../utils/data.js').OrderBy} */ (orderBy),
      limit: EXPORT_CHUNK_SIZE,
      offset,
      columns: fields,
    });
    if (rows.length > 0) {
      parts.push(rows.map((r) => toCsvRow(r).join(',')).join('\n') + '\n');
    }
    total += rows.length;
    offset += rows.length;
    if (onProgress) onProgress(total);
    if (rows.length < EXPORT_CHUNK_SIZE) break;
  }

  if (total === 0) {
    return 0;
  }

  const blob = new Blob(parts, { type: 'text/csv;charset=utf-8;' });
  const link = document.createElement('a');
  const url = URL.createObjectURL(blob);
  link.setAttribute('href', url);
  link.setAttribute('download', filename);
  link.style.visibility = 'hidden';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
  return total;
}
