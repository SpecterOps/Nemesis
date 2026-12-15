// Turns a data table query (search, per-column filters, sorting) into a Hasura where/order_by, for the
// server-paged Chromium and DPAPI tables. Filter text follows the file viewer's tables (FileViewer/tableModel.js):
// plain text matches cells containing it (case-insensitive), "=value" matches the exact value. Cells are matched
// as the table displays them, so each column type has its own translation:
//   text       contains -> _ilike '%text%' (wildcards escaped); exact -> _eq
//   int        an integer -> _eq (contains and exact alike); anything else matches nothing
//   bool       shown as Yes/No (NULL shows as No): a prefix of yes/true or no/false; exact needs Yes or No
//   timestamp  shown as "YYYY-MM-DD HH:MM:SS" UTC: a leading part of that ("2024", "2024-05-03 12") -> time range
//   uuid       contains -> prefix of the hex digits (UUIDs can't be LIKE-matched); exact -> _eq
//   bytea      shown as lower-case hex: contains -> hex prefix (byte range); exact -> _eq
// A column filter that can't match its column's type matches no rows; the search skips columns it can't match.
import { escapeLike } from '../../utils/likePattern.js';
import { parseFilter } from '../FileViewer/tableModel.js';

/** @typedef {'text' | 'int' | 'bool' | 'timestamp' | 'uuid' | 'bytea'} ColumnType */
/** A value of one of those columns as Hasura's JSON holds it. @typedef {string | number | boolean | null | undefined} HasuraScalar */
/**
 * @typedef {{field: string, label: string, type?: ColumnType, urlParam?: string}} QueryColumn
 * Column of a server-paged table; `urlParam` names its filter in the page URL (default: the field).
 */
/** A row of a Hasura table, keyed by field. @typedef {Record<string, HasuraScalar>} HasuraRow */
/** @typedef {import('../FileViewer/tableModel').SortRule} SortRule */
/** @typedef {import('../FileViewer/tableModel').ColumnFilter} ColumnFilter */
/** @typedef {{sorting: SortRule[], globalFilter: string, columnFilters: ColumnFilter[]}} TableQuery */

/** Marker for "this filter can match no row" (callers turn it into a where that is always false) */
export const NO_MATCH = Object.freeze({ noMatch: true });

const HEX_RE = /^[0-9a-f]*$/i;
const INT_RE = /^-?\d+$/;
const TIMESTAMP_PREFIX_RE = /^(\d{4})(?:-(\d{2})(?:-(\d{2})(?:[ T](\d{2})(?::(\d{2})(?::(\d{2}))?)?)?)?)?$/;

/** @param {number} n */
const pad2 = (n) => String(n).padStart(2, '0');

/**
 * A timestamp as the tables show it: "YYYY-MM-DD HH:MM:SS" in UTC (sub-seconds dropped).
 * @param {HasuraScalar} value ISO string from Hasura
 * @returns {string | null}
 */
export const formatTimestamp = (value) => {
  if (value === null || value === undefined || value === '') return null;
  const d = new Date(String(value));
  if (Number.isNaN(d.getTime())) return String(value);
  const y = d.getUTCFullYear();
  const year = y < 0 ? `-${String(-y).padStart(6, '0')}` : String(y).padStart(4, '0');
  return `${year}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())} `
    + `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())}`;
};

/** Hasura's bytea text ("\\x0a1b...") as lower-case hex. @param {HasuraScalar} value */
export const formatBytea = (value) => {
  if (value === null || value === undefined) return null;
  const s = String(value);
  return (s.startsWith('\\x') ? s.slice(2) : s).toLowerCase();
};

/**
 * The value a cell holds (what it shows, copies and is filtered on) for a raw Hasura value.
 * @param {QueryColumn} column
 * @param {HasuraScalar} raw
 * @returns {HasuraScalar}
 */
export const cellValue = (column, raw) => {
  switch (column.type) {
    case 'bool': return raw ? 'Yes' : 'No';
    case 'timestamp': return formatTimestamp(raw);
    case 'bytea': return formatBytea(raw);
    default: return raw === undefined ? null : raw;
  }
};

/**
 * The [start, end) UTC range a leading part of a displayed timestamp covers, or null when the text isn't one.
 * @param {string} text e.g. "2024", "2024-05", "2024-05-03 12:30"
 * @returns {{start: string, end: string} | null} ISO strings
 */
export const timestampPrefixRange = (text) => {
  const m = TIMESTAMP_PREFIX_RE.exec(text.trim());
  if (!m) return null;
  const parts = m.slice(1).filter(p => p !== undefined).map(Number);
  const [year, month = 1, day = 1, hour = 0, minute = 0, second = 0] = parts;
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) return null;
  const start = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
  // Date.UTC maps years 0-99 to 1900-1999
  start.setUTCFullYear(year);
  // An impossible date (Feb 30) rolls over; treat it as no match
  if (start.getUTCMonth() !== month - 1 || start.getUTCDate() !== day) return null;
  const end = new Date(start.getTime());
  const unit = parts.length;
  if (unit === 1) end.setUTCFullYear(year + 1);
  else if (unit === 2) end.setUTCMonth(month);
  else if (unit === 3) end.setUTCDate(day + 1);
  else if (unit === 4) end.setUTCHours(hour + 1);
  else if (unit === 5) end.setUTCMinutes(minute + 1);
  else end.setUTCSeconds(second + 1);
  return { start: start.toISOString(), end: end.toISOString() };
};

/**
 * Byte range covering every value whose hex starts with `prefix`, as Hasura bytea literals.
 * @param {string} prefix hex digits (odd length allowed)
 * @returns {{gte: string, lt: string | null} | null} lt is null when no upper bound is needed (prefix of ff..)
 */
export const hexPrefixRange = (prefix) => {
  const hex = prefix.toLowerCase();
  if (!HEX_RE.test(hex) || hex === '') return null;
  const low = hex.length % 2 ? `${hex}0` : hex;
  const high = hex.length % 2 ? `${hex}f` : hex;
  // Smallest byte string greater than every extension of `high`: increment its last byte that isn't ff
  const bytes = (high.match(/../g) ?? []).map(b => parseInt(b, 16));
  while (bytes.length && bytes[bytes.length - 1] === 0xff) bytes.pop();
  if (bytes.length) bytes[bytes.length - 1] += 1;
  const lt = bytes.length ? `\\x${bytes.map(b => b.toString(16).padStart(2, '0')).join('')}` : null;
  return { gte: `\\x${low}`, lt };
};

/** 32 hex digits as a UUID string. @param {string} hex */
const toUuid = (hex) => `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;

/**
 * Inclusive range of UUIDs whose hex digits (dashes ignored) start with `prefix`.
 * @param {string} prefix
 * @returns {{gte: string, lte: string} | null}
 */
export const uuidPrefixRange = (prefix) => {
  const hex = prefix.replace(/-/g, '').toLowerCase();
  if (!HEX_RE.test(hex) || hex === '' || hex.length > 32 || !/^[0-9a-f-]*$/i.test(prefix)) return null;
  return { gte: toUuid(hex.padEnd(32, '0')), lte: toUuid(hex.padEnd(32, 'f')) };
};

const BOOL_WORDS = { true: ['yes', 'true'], false: ['no', 'false'] };

/**
 * Condition on one column for one filter text, NO_MATCH when the text can't match the column's type,
 * or null when the filter is empty.
 * @param {QueryColumn} column
 * @param {string} filter filter text as typed ("=x" for exact)
 * @returns {object | null}
 */
export const columnCondition = (column, filter) => {
  const f = parseFilter(filter);
  if (!f) return null;
  const { field } = column;
  // parseFilter lower-cases contains filters; exact ones keep their case
  const text = f.text;
  switch (column.type ?? 'text') {
    case 'text':
      return f.exact ? { [field]: { _eq: text } } : { [field]: { _ilike: `%${escapeLike(text)}%` } };
    case 'int': {
      const t = text.trim();
      return INT_RE.test(t) ? { [field]: { _eq: t } } : NO_MATCH;
    }
    case 'bool': {
      const t = text.trim().toLowerCase();
      /** @param {string[]} words */
      const matches = (words) => (f.exact ? words[0] === t : t !== '' && words.some(w => w.startsWith(t)));
      const isTrue = matches(BOOL_WORDS.true);
      const isFalse = matches(BOOL_WORDS.false);
      if (isTrue === isFalse) return isTrue ? null : NO_MATCH;
      // NULL is shown (and exported) as No
      return isTrue ? { [field]: { _eq: true } } : { _or: [{ [field]: { _eq: false } }, { [field]: { _is_null: true } }] };
    }
    case 'timestamp': {
      const range = timestampPrefixRange(text);
      if (!range || (f.exact && text.trim().length < 19)) return NO_MATCH;
      return { [field]: { _gte: range.start, _lt: range.end } };
    }
    case 'uuid': {
      if (f.exact) {
        const hex = text.replace(/-/g, '').toLowerCase();
        return HEX_RE.test(hex) && hex.length === 32 ? { [field]: { _eq: toUuid(hex) } } : NO_MATCH;
      }
      const range = uuidPrefixRange(text.trim());
      return range ? { [field]: { _gte: range.gte, _lte: range.lte } } : NO_MATCH;
    }
    case 'bytea': {
      const hex = text.trim().toLowerCase();
      if (f.exact) return HEX_RE.test(hex) && hex.length % 2 === 0 ? { [field]: { _eq: `\\x${hex}` } } : NO_MATCH;
      const range = hexPrefixRange(hex);
      if (!range) return NO_MATCH;
      return { [field]: range.lt ? { _gte: range.gte, _lt: range.lt } : { _gte: range.gte } };
    }
    default:
      return NO_MATCH;
  }
};

/** @type {Partial<Record<ColumnType, string>>} */
const TYPE_HINTS = {
  int: 'a whole number',
  bool: 'Yes or No',
  timestamp: 'a UTC date/time or its start, e.g. 2024-05 or =2024-05-03 12:30:00',
  uuid: 'the start of a UUID, or =the full UUID',
  bytea: 'hex digits (the start of the value, or =all of it)',
};

/**
 * Why no row can match: the column filters whose text can't match their column's type, e.g.
 * "Times Used needs a whole number". Empty when every filter can match something.
 * @param {QueryColumn[]} columns
 * @param {ColumnFilter[] | undefined} columnFilters
 * @returns {string[]}
 */
export const unmatchableFilters = (columns, columnFilters) => (columnFilters ?? [])
  .map(({ id, value }) => ({ column: columns[Number(id)], value }))
  .filter(({ column, value }) => column && columnCondition(column, value) === NO_MATCH)
  .map(({ column }) => `${column.label} needs ${(column.type && TYPE_HINTS[column.type]) ?? 'a different value'}`);

/**
 * Hasura `where` for a table query: the search (any column matches) AND every column filter.
 * @param {QueryColumn[]} columns
 * @param {Pick<TableQuery, 'globalFilter' | 'columnFilters'>} query
 * @param {string} [keyField] a never-NULL column, used to express "no rows"
 * @returns {object}
 */
export const buildHasuraWhere = (columns, { globalFilter, columnFilters }, keyField = 'id') => {
  const none = { [keyField]: { _is_null: true } };
  /** @type {object[]} */
  const conditions = [];
  if (parseFilter(globalFilter)) {
    const any = columns.map(c => columnCondition(c, globalFilter))
      .filter(/** @returns {c is object} */ (c) => c !== null && c !== NO_MATCH);
    if (!any.length) return none;
    conditions.push(any.length === 1 ? any[0] : { _or: any });
  }
  for (const { id, value } of columnFilters ?? []) {
    const column = columns[Number(id)];
    if (!column) continue;
    const c = columnCondition(column, value);
    if (c === NO_MATCH) return none;
    if (c) conditions.push(c);
  }
  if (!conditions.length) return {};
  return conditions.length === 1 ? conditions[0] : { _and: conditions };
};

/**
 * Hasura `order_by` for the sort rules (NULLs last either way, like the file viewer's tables), falling back to
 * `defaultSort` when there are none, plus the key as a tiebreaker so offset paging is stable.
 * @param {QueryColumn[]} columns
 * @param {SortRule[]} sorting
 * @param {{field: string, desc: boolean}} defaultSort
 * @param {string} [keyField]
 */
export const buildHasuraOrderBy = (columns, sorting, defaultSort, keyField = 'id') => {
  const rules = (sorting ?? [])
    .filter(s => columns[Number(s.id)])
    .map(s => ({ field: columns[Number(s.id)].field, desc: Boolean(s.desc) }));
  if (!rules.length) rules.push(defaultSort);
  const orderBy = rules.map(r => ({ [r.field]: r.desc ? 'desc_nulls_last' : 'asc_nulls_last' }));
  if (!rules.some(r => r.field === keyField)) orderBy.push({ [keyField]: rules[0].desc ? 'desc' : 'asc' });
  return orderBy;
};

// ---- URL parameters ----

/** Old links used * as a wildcard; a leading/trailing one means "contains", which is now the default. */
/** @param {string} value */
const fromLegacyPattern = (value) => value.replace(/^\*+|\*+$/g, '');

/**
 * The page's default sort as the table's sort rules (none if its field isn't a column).
 * @param {QueryColumn[]} columns
 * @param {{field: string, desc: boolean}} defaultSort
 * @returns {SortRule[]}
 */
export const defaultSorting = (columns, defaultSort) => {
  const i = columns.findIndex(c => c.field === defaultSort.field);
  return i >= 0 ? [{ id: String(i), desc: defaultSort.desc }] : [];
};

/**
 * The table query a page URL describes: `q` (search), one parameter per column filter (named by urlParam or
 * field) and `sort_column`/`sort_direction` (comma-separated for several sort columns). Unknown sort columns
 * fall back to `defaultSort`.
 * @param {URLSearchParams} params
 * @param {QueryColumn[]} columns
 * @param {{field: string, desc: boolean}} defaultSort
 * @returns {TableQuery}
 */
export const queryFromParams = (params, columns, defaultSort) => {
  /** @type {ColumnFilter[]} */
  const columnFilters = [];
  columns.forEach((c, i) => {
    const v = params.get(c.urlParam ?? c.field);
    if (v) columnFilters.push({ id: String(i), value: fromLegacyPattern(v) });
  });
  const fields = (params.get('sort_column') ?? '').split(',').filter(Boolean);
  const dirs = (params.get('sort_direction') ?? '').split(',');
  /** @type {SortRule[]} */
  const sorting = [];
  fields.forEach((field, n) => {
    const i = columns.findIndex(c => c.field === field);
    if (i >= 0 && !sorting.some(s => s.id === String(i))) sorting.push({ id: String(i), desc: (dirs[n] ?? dirs[0]) === 'desc' });
  });
  if (!sorting.length) sorting.push(...defaultSorting(columns, defaultSort));
  return { sorting, globalFilter: params.get('q') ?? '', columnFilters };
};

/**
 * URL parameters for a table query (the inverse of queryFromParams). `keep` names parameters of the current
 * URL that belong to someone else (e.g. the page's tab) and are carried over.
 * @param {TableQuery} query
 * @param {QueryColumn[]} columns
 * @param {URLSearchParams} [current]
 * @param {string[]} [keep]
 */
export const paramsFromQuery = (query, columns, current, keep = ['tab']) => {
  const params = new URLSearchParams();
  for (const k of keep) {
    const v = current?.get(k);
    if (v !== null && v !== undefined) params.set(k, v);
  }
  if (query.globalFilter) params.set('q', query.globalFilter);
  for (const { id, value } of query.columnFilters) {
    const c = columns[Number(id)];
    if (c && value) params.set(c.urlParam ?? c.field, value);
  }
  const sorting = query.sorting.filter(s => columns[Number(s.id)]);
  if (sorting.length) {
    params.set('sort_column', sorting.map(s => columns[Number(s.id)].field).join(','));
    params.set('sort_direction', sorting.map(s => (s.desc ? 'desc' : 'asc')).join(','));
  }
  return params;
};

// ---- Column summaries ----

/**
 * Condition for a column's empty cells (NULL, or '' for text); null when its cells are never empty
 * (booleans show NULL as No).
 * @param {QueryColumn} column
 */
export const emptyCondition = (column) => {
  const { field } = column;
  switch (column.type ?? 'text') {
    case 'bool': return null;
    case 'text': return { _or: [{ [field]: { _is_null: true } }, { [field]: { _eq: '' } }] };
    default: return { [field]: { _is_null: true } };
  }
};

/** where AND extra (either may be empty). @param {object} where @param {object | null} extra */
export const andWhere = (where, extra) => {
  if (!extra) return where;
  if (!where || !Object.keys(where).length) return extra;
  return { _and: [where, extra] };
};

/**
 * Distinct raw values grouped by the cell they show as (e.g. NULL and false both show as No; timestamps that
 * differ below a second show the same), dropping empty cells.
 * @param {QueryColumn} column
 * @param {HasuraScalar[]} rawValues
 * @returns {string[]} distinct displayed values
 */
export const displayedValues = (column, rawValues) => {
  /** @type {Set<string>} */
  const out = new Set();
  for (const raw of rawValues) {
    const v = cellValue(column, raw);
    if (v === null || v === undefined || v === '') continue;
    out.add(String(v));
  }
  return [...out];
};
