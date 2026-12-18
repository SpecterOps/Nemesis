// Columns and CSV cell formats shared by the Chromium and DPAPI tables.
import { cellValue } from './hasuraTableQuery';
import { csvEscape } from './useHasuraTable';

/** @typedef {import('./HasuraTablePage').PageColumn} PageColumn */

/** The file a row was extracted from, linking to it for who may open its page (it reads the file with files:List) */
/** @type {PageColumn} */
export const OBJECT_ID_COLUMN = {
  field: 'originating_object_id', label: 'Object ID', type: 'uuid', width: 120, mono: true,
  link: (id) => `/files/${id}`, linkNeeds: ['files:List'],
};

/** Where the browser profile came from */
/** @type {PageColumn[]} */
export const SOURCE_COLUMNS = [
  { field: 'source', label: 'Source', width: 160, placeholder: 'Unknown' },
  { field: 'username', label: 'Username', width: 130, placeholder: 'Unknown' },
  { field: 'browser', label: 'Browser', width: 110, placeholder: 'Unknown' },
];

/** A boolean as the CSV exports have always written it. @param {unknown} value */
export const csvBool = (value) => (value ? 'true' : 'false');

/** A timestamp as a quoted ISO string (empty when NULL). @param {import('./hasuraTableQuery').HasuraScalar} value */
export const csvTimestamp = (value) => (value ? `"${new Date(String(value)).toISOString()}"` : '""');

/** `<prefix>_<YYYY-MM-DD>.csv`, dated when the export runs. @param {string} prefix */
export const todayFilename = (prefix) => () => `${prefix}_${new Date().toISOString().split('T')[0]}.csv`;

/**
 * CSV export of a table's columns, each cell as the table shows it (bytea as hex, timestamps in UTC).
 * @param {PageColumn[]} columns
 * @param {string} prefix file name prefix
 */
export const columnsCsv = (columns, prefix) => ({
  headers: columns.map(c => csvEscape(c.label)),
  /** @param {import('./hasuraTableQuery').HasuraRow} record */
  toCsvRow: (record) => columns.map(c => csvEscape(cellValue(c, record[c.field]))),
  filename: todayFilename(prefix),
});
