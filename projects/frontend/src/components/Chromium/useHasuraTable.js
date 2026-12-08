import { apiFetch, httpError } from '../../utils/api.js';
import { reportFailure } from '../../utils/failure.js';
import { useEffect, useRef, useState } from 'react';
import { summarizeColumn } from '../FileViewer/tableModel.js';
import {
  andWhere, buildHasuraWhere, columnCondition, displayedValues, emptyCondition,
} from './hasuraTableQuery.js';

// Data helpers for the large Chromium / DPAPI tables. These tables can hold millions of rows, so everything
// here is server-side: filtered/sorted/paged in Postgres via Hasura, with stale responses discarded, exports
// streamed in chunks and column summaries counted by the database.

const EXPORT_CHUNK_SIZE = 10000;
/** Most common values shown in a column summary */
const SUMMARY_TOP_N = 10;
/** Columns with at most this many distinct values get exact table-wide top values (one count per value) */
const SUMMARY_EXACT_DISTINCT = 100;

/**
 * POST a GraphQL query to Hasura and return its `data`, throwing on HTTP or GraphQL errors.
 * @param {string} query
 * @param {object} variables
 * @param {AbortSignal} [signal]
 * @returns {Promise<any>} the `data` JSON, shaped by the query (no schema types on the client)
 */
export async function hasuraQuery(query, variables, signal) {
  const response = await apiFetch('/hasura/v1/graphql', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ query, variables }),
    signal,
  });
  if (!response.ok) {
    throw await httpError(response);
  }
  const result = await response.json();
  if (result.errors) {
    throw new Error(result.errors[0].message);
  }
  return result.data;
}

/**
 * Fetch one page of `table` plus its total count in a single round-trip. The count is only re-queried when the
 * filter changes (not on page/sort changes). Rows of the previous page stay until the new ones arrive.
 * @param {{table: string, label: string, fields: string, where: object, orderBy: object[], currentPage: number,
 *   pageSize: number}} args label: what the rows are, in words (e.g. "chromium cookies"), for the failure message
 */
export function useHasuraTable({ table, label, fields, where, orderBy, currentPage, pageSize }) {
  const [state, setState] = useState(
    /** @type {{records: HasuraRow[], totalCount: number, isLoading: boolean, error: import('../../utils/failure.js').Failure | null}} */
    ({ records: [], totalCount: 0, isLoading: true, error: null }),
  );
  const countCache = useRef(/** @type {{key: string | null, count: number}} */ ({ key: null, count: 0 }));

  const whereKey = JSON.stringify(where);
  const orderKey = JSON.stringify(orderBy);

  useEffect(() => {
    const controller = new AbortController();
    let cancelled = false;
    // eslint-disable-next-line react-hooks/set-state-in-effect -- show loading as this effect starts its request
    setState((s) => ({ ...s, isLoading: true, error: null }));

    const run = async () => {
      const needCount = countCache.current.key !== whereKey;
      const query = `
        query PagedTable($where: ${table}_bool_exp, $order_by: [${table}_order_by!], $limit: Int!, $offset: Int!) {
          rows: ${table}(where: $where, order_by: $order_by, limit: $limit, offset: $offset) {
            ${fields}
          }
          ${needCount ? `agg: ${table}_aggregate(where: $where) { aggregate { count } }` : ''}
        }
      `;
      const variables = { where, order_by: orderBy, limit: pageSize, offset: (currentPage - 1) * pageSize };
      const data = await hasuraQuery(query, variables, controller.signal);
      const count = needCount ? data.agg.aggregate.count : countCache.current.count;
      if (needCount) {
        countCache.current = { key: whereKey, count };
      }
      if (!cancelled) {
        setState({ records: data.rows, totalCount: count, isLoading: false, error: null });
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
    // where/orderBy are new objects every render; their JSON keys stand in for them
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [table, label, fields, whereKey, orderKey, currentPage, pageSize]);

  return state;
}

/** @typedef {import('./hasuraTableQuery').QueryColumn} QueryColumn */
/** @typedef {import('./hasuraTableQuery').HasuraRow} HasuraRow */
/** @typedef {import('./hasuraTableQuery').TableQuery} TableQuery */

/**
 * Summary of one column over every row matching the table query, counted by the database: rows, empty cells,
 * distinct values, min/max/average for integer columns and the most common values. Hasura can't GROUP BY, so
 * the most common values are counted exactly (one aggregate per value) when the column has at most
 * SUMMARY_EXACT_DISTINCT distinct matching values; otherwise they are counted over `pageRows` (the loaded page)
 * and the summary says so.
 * @param {{table: string, columns: QueryColumn[], colIndex: number, query: TableQuery, keyField?: string,
 *   pageRows: unknown[][]}} args
 * @returns {Promise<import('../FileViewer/tableModel').ColumnSummary>}
 */
export async function summarizeHasuraColumn({ table, columns, colIndex, query, keyField = 'id', pageRows }) {
  const column = columns[colIndex];
  const f = column.field;
  const where = buildHasuraWhere(columns, query, keyField);
  const empty = emptyCondition(column);
  const isInt = column.type === 'int';
  const data = await hasuraQuery(
    `query ColumnSummary($where: ${table}_bool_exp!, ${empty ? `$empty: ${table}_bool_exp!, ` : ''}$limit: Int!) {
      all: ${table}_aggregate(where: $where) {
        aggregate { count ${isInt ? `min { ${f} } max { ${f} } avg { ${f} }` : ''} }
      }
      ${empty ? `empty: ${table}_aggregate(where: $empty) { aggregate { count } }` : ''}
      distinct: ${table}_aggregate(where: $where) { aggregate { count(columns: [${f}], distinct: true) } }
      values: ${table}(where: $where, distinct_on: [${f}], order_by: [{ ${f}: asc }], limit: $limit) { ${f} }
    }`,
    {
      where,
      ...(empty ? { empty: andWhere(where, empty) } : {}),
      limit: SUMMARY_EXACT_DISTINCT + 1,
    },
  );
  const agg = data.all.aggregate;
  const rows = agg.count;
  const emptyCount = empty ? data.empty.aggregate.count : 0;
  const numericCount = rows - emptyCount;
  const numeric = isInt && numericCount > 0 && agg.min?.[f] !== null && agg.min?.[f] !== undefined
    ? { min: Number(agg.min[f]), max: Number(agg.max[f]), avg: Number(agg.avg[f]), count: numericCount }
    : null;

  const base = { rows, empty: emptyCount, distinctCapped: false, numeric };
  if (data.values.length <= SUMMARY_EXACT_DISTINCT) {
    // Few enough values: count each one as the table shows it (the same condition its filter uses)
    const values = displayedValues(column, data.values.map((/** @type {HasuraRow} */ r) => r[f]));
    /** @type {{value: string, count: number}[]} */
    let counts = [];
    if (values.length) {
      const counted = await hasuraQuery(
        `query ValueCounts(${values.map((_, i) => `$w${i}: ${table}_bool_exp!`).join(', ')}) {
          ${values.map((_, i) => `c${i}: ${table}_aggregate(where: $w${i}) { aggregate { count } }`).join('\n')}
        }`,
        Object.fromEntries(values.map((v, i) => [`w${i}`, andWhere(where, columnCondition(column, `=${v}`))])),
      );
      counts = values.map((value, i) => ({ value, count: counted[`c${i}`].aggregate.count }));
    }
    const top = counts
      .filter(c => c.count > 0)
      .sort((a, b) => b.count - a.count || a.value.localeCompare(b.value, undefined, { numeric: true }))
      .slice(0, SUMMARY_TOP_N);
    return { ...base, distinct: values.length, top };
  }
  // Too many values to count one by one: the most common values on the loaded page only
  const page = summarizeColumn(pageRows, colIndex, SUMMARY_TOP_N);
  return {
    ...base,
    distinct: data.distinct.aggregate.count,
    top: page.top,
    topScope: `on this page only (${pageRows.length.toLocaleString()} rows; too many distinct values to count them all)`,
    topBase: pageRows.length,
  };
}

/** @param {import('./hasuraTableQuery').HasuraScalar} value */
const csvEscape = (value) => `"${String(value ?? '').replace(/"/g, '""')}"`;
export { csvEscape };

/**
 * Export every row matching `where` to a CSV download, fetching EXPORT_CHUNK_SIZE rows at a
 * time so the browser never holds one giant GraphQL response or one giant string.
 * `toCsvRow(record)` returns an array of already-formatted cell strings.
 * Returns the number of exported rows.
 * @param {{table: string, fields: string, where: object, orderBy: object[], headers: string[],
 *   toCsvRow: (record: HasuraRow) => (string | number | boolean)[], filename: string, onProgress?: (rows: number) => void}} args
 * @returns {Promise<number>}
 */
export async function exportHasuraTableToCsv({ table, fields, where, orderBy, headers, toCsvRow, filename, onProgress }) {
  const parts = [headers.join(',') + '\n'];
  let offset = 0;
  let total = 0;
  for (;;) {
    const data = await hasuraQuery(
      `query ExportChunk($where: ${table}_bool_exp, $order_by: [${table}_order_by!], $limit: Int!, $offset: Int!) {
        rows: ${table}(where: $where, order_by: $order_by, limit: $limit, offset: $offset) { ${fields} }
      }`,
      { where, order_by: orderBy, limit: EXPORT_CHUNK_SIZE, offset }
    );
    const rows = data.rows;
    if (rows.length > 0) {
      parts.push(rows.map((/** @type {HasuraRow} */ r) => toCsvRow(r).join(',')).join('\n') + '\n');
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
