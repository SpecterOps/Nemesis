// Cell formatting and column sizing for the file viewer's data tables (SQLite results, CSV).
// sql.js returns BLOB columns as Uint8Array; everything else is string, number or null.

/** Characters of a string cell rendered in the table (the copy action always takes the full value) */
export const MAX_DISPLAY_CHARS = 500;
/** Bytes of a BLOB shown as hex in the table */
export const MAX_DISPLAY_BYTES = 64;

export const MIN_COLUMN_WIDTH = 48;
export const MAX_AUTO_COLUMN_WIDTH = 360;
export const MAX_FIT_COLUMN_WIDTH = 900;
export const MAX_COLUMN_WIDTH = 4000;

const CHAR_PX = 7.5; // text-sm monospace-ish average
const HEADER_CHAR_PX = 8; // text-xs uppercase with letter spacing
const CELL_PADDING_PX = 26; // px-3 on both sides plus the resize handle
const SAMPLE_ROWS = 50;

/**
 * A non-BLOB cell value as text: objects as JSON, everything else via String().
 * @param {unknown} value
 */
const valueText = (value) => {
  if (typeof value === 'object') return JSON.stringify(value);
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  // Not produced by sql.js or the CSV parser: a symbol, function or undefined
  const other = /** @type {symbol | Function | undefined} */ (value);
  return String(other);
};

/** @param {unknown} value */
export const isBlob = (value) => value instanceof Uint8Array;

/** Upper-case hex of the first `limit` bytes (all of them when limit is omitted). @param {Uint8Array} bytes @param {number} [limit] */
export const toHex = (bytes, limit = bytes.length) => {
  const n = Math.min(limit, bytes.length);
  let out = '';
  for (let i = 0; i < n; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out.toUpperCase();
};

/**
 * What a cell shows: bounded text plus a muted note (byte count, "NULL").
 * @param {unknown} value
 * @returns {{text: string, note?: string, isNull?: boolean, clipped: boolean}}
 */
export const cellDisplay = (value) => {
  if (value === null || value === undefined) return { text: 'NULL', isNull: true, clipped: false };
  if (isBlob(value)) {
    const clipped = value.length > MAX_DISPLAY_BYTES;
    return { text: toHex(value, MAX_DISPLAY_BYTES) + (clipped ? '…' : ''), note: `${value.length} B`, clipped };
  }
  const text = valueText(value);
  return text.length > MAX_DISPLAY_CHARS
    ? { text: `${text.slice(0, MAX_DISPLAY_CHARS)}…`, clipped: true }
    : { text, clipped: false };
};

/**
 * The full value placed on the clipboard: BLOBs as hex, NULL as an empty string.
 * @param {unknown} value
 */
export const cellCopyText = (value) => {
  if (value === null || value === undefined) return '';
  if (isBlob(value)) return toHex(value);
  return valueText(value);
};

/** @param {number} width */
export const clampColumnWidth = (width) =>
  Math.round(Math.min(MAX_COLUMN_WIDTH, Math.max(MIN_COLUMN_WIDTH, Number.isFinite(width) ? width : MIN_COLUMN_WIDTH)));

/**
 * Width that fits a column's header and its widest sampled cell, capped at `max`.
 * @param {string} column
 * @param {unknown[][]} rows
 * @param {number} index
 * @param {number} [max]
 * @param {number} [headerExtraPx] room for something next to the header text (a sort icon)
 */
export const fitColumnWidth = (column, rows, index, max = MAX_AUTO_COLUMN_WIDTH, headerExtraPx = 0) => {
  let chars = 0;
  const n = Math.min(rows.length, SAMPLE_ROWS);
  for (let r = 0; r < n; r++) {
    const d = cellDisplay(rows[r]?.[index]);
    chars = Math.max(chars, d.text.length + (d.note ? d.note.length + 2 : 0));
  }
  const width = Math.max(String(column).length * HEADER_CHAR_PX + headerExtraPx, chars * CHAR_PX) + CELL_PADDING_PX;
  return Math.min(max, clampColumnWidth(width));
};

/**
 * Starting widths for every column.
 * @param {string[]} columns
 * @param {unknown[][]} rows
 * @param {number} [headerExtraPx]
 */
export const initialColumnWidths = (columns, rows, headerExtraPx = 0) =>
  columns.map((c, i) => fitColumnWidth(c, rows, i, MAX_AUTO_COLUMN_WIDTH, headerExtraPx));
