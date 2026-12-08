// Sorting, filtering and column summaries for the file viewer's data tables.
// The same rules run in JavaScript (CSV, custom SQL results) and as SQL (SQLite tables, which are sorted and
// filtered by the database so the result covers the whole table, not just the rows that were loaded).
import { escapeLike } from '../../utils/likePattern.js';
import { cellCopyText } from './tableCells.js';

/** @typedef {{id: string, desc: boolean}} SortRule      TanStack sorting entry (id = column index as a string) */
/** @typedef {{id: string, value: string}} ColumnFilter   TanStack column filter entry */

/**
 * A column filter: plain text matches cells containing it (case-insensitive); "=value" matches the exact
 * value. BLOBs are matched by their hex, as displayed.
 * @param {string} filter
 * @returns {{exact: boolean, text: string} | null} null for an empty filter
 */
export const parseFilter = (filter) => {
  if (typeof filter !== 'string' || filter === '') return null;
  if (filter.startsWith('=')) return { exact: true, text: filter.slice(1) };
  return { exact: false, text: filter.toLowerCase() };
};

/** @param {unknown} value @param {{exact: boolean, text: string} | null} f */
export const matchesFilter = (value, f) => {
  if (!f) return true;
  if (value === null || value === undefined) return false;
  const text = cellCopyText(value);
  return f.exact ? text === f.text : text.toLowerCase().includes(f.text);
};

/** Numbers and numeric strings as numbers; anything else null. @param {unknown} v */
const asNumber = (v) => {
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))) return Number(v);
  return null;
};

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

/**
 * Ascending order for two cells: NULL/empty last, numbers numerically, then text (natural order, so
 * "file2" < "file10"). Numbers sort before text.
 * @param {unknown} a @param {unknown} b
 */
export const compareCells = (a, b) => {
  const aEmpty = a === null || a === undefined || a === '';
  const bEmpty = b === null || b === undefined || b === '';
  if (aEmpty || bEmpty) return aEmpty === bEmpty ? 0 : aEmpty ? 1 : -1;
  const na = asNumber(a);
  const nb = asNumber(b);
  if (na !== null && nb !== null) return na - nb;
  if (na !== null) return -1;
  if (nb !== null) return 1;
  return collator.compare(cellCopyText(a), cellCopyText(b));
};

/**
 * `topScope`/`topBase` are set when the most common values were counted over fewer rows than the rest of the
 * summary (e.g. only the loaded page of a server-paged table): `topScope` says which (shown after "Most common")
 * and `topBase` is how many rows that was, for the percentages.
 * @typedef {{rows: number, empty: number, distinct: number, distinctCapped: boolean,
 *   top: Array<{value: string, count: number}>,
 *   numeric: {min: number, max: number, avg: number, count: number} | null,
 *   topScope?: string, topBase?: number}} ColumnSummary
 */

const MAX_DISTINCT_TRACKED = 100000;

/**
 * Counts for one column: rows, NULL/empty, distinct values, the most common values and, when every
 * non-empty value is numeric, min/max/average.
 * @param {unknown[][]} rows
 * @param {number} index
 * @param {number} [topN]
 * @returns {ColumnSummary}
 */
export const summarizeColumn = (rows, index, topN = 10) => {
  const counts = new Map();
  let empty = 0;
  let capped = false;
  let numCount = 0;
  let allNumeric = true;
  let min = Infinity;
  let max = -Infinity;
  let sum = 0;
  for (const row of rows) {
    const v = row?.[index];
    if (v === null || v === undefined || v === '') {
      empty++;
      continue;
    }
    const key = cellCopyText(v);
    if (counts.has(key)) counts.set(key, counts.get(key) + 1);
    else if (counts.size < MAX_DISTINCT_TRACKED) counts.set(key, 1);
    else capped = true;
    const n = asNumber(v);
    if (n === null) allNumeric = false;
    else {
      numCount++;
      if (n < min) min = n;
      if (n > max) max = n;
      sum += n;
    }
  }
  const top = [...counts.entries()]
    .sort((x, y) => y[1] - x[1] || collator.compare(x[0], y[0]))
    .slice(0, topN)
    .map(([value, count]) => ({ value, count }));
  return {
    rows: rows.length,
    empty,
    distinct: counts.size,
    distinctCapped: capped,
    top,
    numeric: allNumeric && numCount > 0 ? { min, max, avg: sum / numCount, count: numCount } : null,
  };
};

// ---- SQL (SQLite) ----

/** Double-quoted SQLite identifier. @param {string} name */
export const quoteIdent = (name) => `"${String(name).replace(/"/g, '""')}"`;

/** A column's text as displayed and copied: BLOBs as upper-case hex. @param {string} column */
export const sqlCellText = (column) => {
  const c = quoteIdent(column);
  return `(CASE WHEN typeof(${c}) = 'blob' THEN hex(${c}) ELSE CAST(${c} AS TEXT) END)`;
};


/**
 * WHERE clause (with bound parameters) for a search across all columns plus per-column filters.
 * LIKE is case-insensitive for ASCII in SQLite, matching the JavaScript filter.
 * @param {string[]} columns
 * @param {string} globalFilter
 * @param {ColumnFilter[]} columnFilters
 * @returns {{sql: string, params: string[]}} sql is '' when nothing filters
 */
export const sqlWhere = (columns, globalFilter, columnFilters) => {
  const clauses = [];
  const params = [];
  const g = parseFilter(globalFilter);
  if (g && columns.length) {
    if (g.exact) {
      clauses.push(`(${columns.map(c => `${sqlCellText(c)} = ?`).join(' OR ')})`);
      columns.forEach(() => params.push(g.text));
    } else {
      clauses.push(`(${columns.map(c => `${sqlCellText(c)} LIKE ? ESCAPE '\\'`).join(' OR ')})`);
      columns.forEach(() => params.push(`%${escapeLike(g.text)}%`));
    }
  }
  for (const { id, value } of columnFilters) {
    const column = columns[Number(id)];
    const f = parseFilter(value);
    if (column === undefined || !f) continue;
    if (f.exact) {
      clauses.push(`${sqlCellText(column)} = ?`);
      params.push(f.text);
    } else {
      clauses.push(`${sqlCellText(column)} LIKE ? ESCAPE '\\'`);
      params.push(`%${escapeLike(f.text)}%`);
    }
  }
  return { sql: clauses.length ? `WHERE ${clauses.join(' AND ')}` : '', params };
};

/**
 * ORDER BY for the sort rules; NULLs last in both directions, like the JavaScript sort.
 * @param {string[]} columns
 * @param {SortRule[]} sorting
 */
export const sqlOrderBy = (columns, sorting) => {
  const parts = sorting
    .filter(s => columns[Number(s.id)] !== undefined)
    .map(s => {
      const c = quoteIdent(columns[Number(s.id)]);
      return `${c} IS NULL, ${c} ${s.desc ? 'DESC' : 'ASC'}`;
    });
  return parts.length ? `ORDER BY ${parts.join(', ')}` : '';
};

/**
 * Queries that summarize one column of a table over the rows matching `where` (from sqlWhere):
 * `stats` returns [rows, empty, distinct, numericCount, min, max, avg] and `top` returns (value, count) pairs.
 * The numeric figures apply only when every non-empty value is an INTEGER or REAL.
 * @param {string} table
 * @param {string} column
 * @param {{sql: string, params: string[]}} where
 * @param {number} [topN]
 */
export const sqlSummaryQueries = (table, column, where, topN = 10) => {
  const c = quoteIdent(column);
  const t = quoteIdent(table);
  const text = sqlCellText(column);
  const notEmpty = `${c} IS NOT NULL AND ${text} <> ''`;
  const isNum = `typeof(${c}) IN ('integer', 'real')`;
  const andNotEmpty = where.sql ? `${where.sql} AND ${notEmpty}` : `WHERE ${notEmpty}`;
  return {
    stats: {
      sql: `SELECT COUNT(*), SUM(CASE WHEN ${notEmpty} THEN 0 ELSE 1 END), COUNT(DISTINCT CASE WHEN ${notEmpty} THEN ${text} END), `
        + `SUM(CASE WHEN ${isNum} THEN 1 ELSE 0 END), MIN(CASE WHEN ${isNum} THEN ${c} END), `
        + `MAX(CASE WHEN ${isNum} THEN ${c} END), AVG(CASE WHEN ${isNum} THEN ${c} END) FROM ${t} ${where.sql}`,
      params: where.params,
    },
    top: {
      sql: `SELECT ${text} AS v, COUNT(*) AS n FROM ${t} ${andNotEmpty} GROUP BY v ORDER BY n DESC, v LIMIT ${Math.max(1, Math.floor(topN))}`,
      params: where.params,
    },
  };
};

/**
 * Builds a ColumnSummary from the two summary query results.
 * @param {unknown[]} stats one row: [rows, empty, distinct, numericCount, min, max, avg]
 * @param {(string | number | Uint8Array | null)[][]} top rows of [value, count], as sql.js returns them
 * @returns {ColumnSummary}
 */
export const summaryFromSql = (stats, top) => {
  const [rows, empty, distinct, numCount, min, max, avg] = stats.map(v => Number(v ?? 0));
  const nonEmpty = rows - empty;
  return {
    rows,
    empty,
    distinct,
    distinctCapped: false,
    top: top.map(([value, count]) => ({ value: String(value), count: Number(count) })),
    numeric: numCount > 0 && numCount === nonEmpty ? { min, max, avg, count: numCount } : null,
  };
};
