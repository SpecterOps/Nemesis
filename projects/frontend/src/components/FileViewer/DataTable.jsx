import ErrorNotice from '@/components/shared/ErrorNotice';
import { copyText } from '@/utils/clipboard';
import { reportFailure } from '@/utils/failure';
import {
  columnFilteringFeature, columnSizingFeature, columnVisibilityFeature, createFilteredRowModel, createSortedRowModel,
  globalFilteringFeature, rowSortingFeature, tableFeatures, useTable,
} from '@tanstack/react-table';
import {
  ArrowUpDown, BarChart3, Check, ChevronDown, ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight, ChevronUp, Columns,
  Copy, Filter, Search, X,
} from 'lucide-react';
import { memo, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  cellCopyText, cellDisplay, clampColumnWidth, fitColumnWidth, fitWidthsToView, initialColumnWidths, MAX_COLUMN_WIDTH,
  MAX_FIT_COLUMN_WIDTH, MIN_COLUMN_WIDTH,
} from './tableCells';
import { compareCells, matchesFilter, parseFilter, summarizeColumn } from './tableModel';

/** @typedef {import('./tableModel').ColumnSummary} ColumnSummary */
/** @typedef {import('./tableModel').SortRule} SortRule */
/** @typedef {import('./tableModel').ColumnFilter} ColumnFilter */
/** @typedef {{sorting: SortRule[], globalFilter: string, columnFilters: ColumnFilter[]}} TableQuery */

const KEY_STEP_PX = 16;
const ROWS_PER_PAGE = 500;
const QUERY_DEBOUNCE_MS = 250;
const FILTER_HELP = 'Contains (case-insensitive); start with = for an exact match';
const TOOLTIP_DELAY_MS = 400;
const TOOLTIP_MAX_CHARS = 2000;

// Table features (v9 registers each explicitly). Client mode also sorts and filters rows itself; manual mode
// leaves that to the owner (SQLite runs it as SQL), so it has no row-model slots.
const baseFeatures = {
  columnFilteringFeature, globalFilteringFeature, rowSortingFeature, columnVisibilityFeature, columnSizingFeature,
};
const CLIENT_FEATURES = tableFeatures({
  ...baseFeatures,
  filteredRowModel: createFilteredRowModel(),
  sortedRowModel: createSortedRowModel(),
});
const MANUAL_FEATURES = tableFeatures(baseFeatures);

/**
 * Drag handle on a header's right edge, drawn as the divider between headers. Drag to resize, double-click to fit the content,
 * ←/→ (Shift for bigger steps) when focused.
 * @param {{column: string, width: number, onResize: (w: number) => void, onFit: () => void}} props
 */
const ResizeHandle = ({ column, width, onResize, onFit }) => {
  const drag = useRef(/** @type {{x: number, w: number} | null} */ (null));
  return (
    <button
      type="button"
      aria-label={`Resize column ${column}`}
      title="Drag to resize, double-click to fit"
      // A thin divider between headers (after:), shown on every column but the last, blue while hovered or focused
      className="absolute right-0 top-0 h-full w-2 cursor-col-resize touch-none select-none focus:outline-none
        after:absolute after:right-0 after:top-1.5 after:bottom-1.5 after:w-px after:bg-gray-300 dark:after:bg-gray-500
        [th:last-child>&]:after:hidden hover:after:inset-y-0 hover:after:w-0.5 hover:after:bg-blue-400 hover:after:!block
        focus-visible:after:inset-y-0 focus-visible:after:w-0.5 focus-visible:after:bg-blue-500 focus-visible:after:!block"
      onPointerDown={(e) => {
        if (e.button !== 0) return;
        e.preventDefault();
        e.stopPropagation();
        e.currentTarget.setPointerCapture(e.pointerId);
        drag.current = { x: e.clientX, w: width };
      }}
      onPointerMove={(e) => {
        if (!drag.current) return;
        onResize(clampColumnWidth(drag.current.w + e.clientX - drag.current.x));
      }}
      onPointerUp={(e) => {
        drag.current = null;
        if (e.currentTarget.hasPointerCapture(e.pointerId)) e.currentTarget.releasePointerCapture(e.pointerId);
      }}
      onPointerCancel={() => { drag.current = null; }}
      onDoubleClick={(e) => { e.stopPropagation(); onFit(); }}
      onClick={(e) => e.stopPropagation()}
      onKeyDown={(e) => {
        if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
        // Taken here so the file viewer's ← (back) shortcut doesn't fire
        e.preventDefault();
        e.stopPropagation();
        const step = (e.shiftKey ? 4 : 1) * KEY_STEP_PX * (e.key === 'ArrowLeft' ? -1 : 1);
        onResize(clampColumnWidth(width + step));
      }}
    />
  );
};

/** No sort chosen: the rows' own order */
const NO_SORTING = /** @type {SortRule[]} */ ([]);

/** @param {SortRule[]} a @param {SortRule[]} b */
const sameSorting = (a, b) => a.length === b.length && a.every((r, i) => r.id === b[i].id && r.desc === b[i].desc);

/** @typedef {(value: unknown, colIndex: number, row: unknown[]) => import('react').ReactNode} CellRenderer */

/**
 * One body row; re-renders only when its own data or selection changes (not while columns are resized).
 * @param {{row: unknown[], rowId: string, cols: number[], activeCol: number, copied: boolean,
 *   onSelect: (rowId: string, c: number) => void, onCopy: (value: unknown) => void,
 *   className?: string, onRowClick?: (rowId: string) => void, renderCell?: CellRenderer}} props
 */
function RowCells({ row, rowId, cols, activeCol, copied, onSelect, onCopy, className = '', onRowClick, renderCell }) {
  return (
    // Row click (when the owner wants one) has a keyboard equivalent: Enter on the focused table
    <tr
      className={`hover:bg-gray-50 dark:hover:bg-gray-700/60 ${onRowClick ? 'cursor-pointer' : ''} ${className}`}
      onClick={onRowClick ? () => onRowClick(rowId) : undefined}
    >
      {cols.map((colIndex) => {
        const cell = row[colIndex];
        // An owner's renderer (a link, a badge) replaces the text; undefined keeps the default
        const custom = renderCell ? renderCell(cell, colIndex, row) : undefined;
        const d = custom === undefined ? cellDisplay(cell) : null;
        const active = colIndex === activeCol;
        return (
          // Click selects the cell; Ctrl/Cmd+C on the focused table copies it
          <td
            key={colIndex}
            data-row-id={rowId}
            data-col={colIndex}
            onClick={() => onSelect(rowId, colIndex)}
            className={`relative px-3 py-1.5 overflow-hidden text-ellipsis whitespace-nowrap select-text text-gray-700 dark:text-gray-300 ${
              active ? 'outline outline-2 -outline-offset-2 outline-blue-500 bg-blue-50 dark:bg-blue-900/30' : ''}`}
          >
            {!d && custom}
            {d && (d.isNull
              ? <span className="text-gray-400 italic">NULL</span>
              : <span className={cell instanceof Uint8Array ? 'font-mono text-xs' : undefined}>{d.text}</span>)}
            {d?.note && <span className="ml-2 text-xs text-gray-400">{d.note}</span>}
            {active && (
              <button
                type="button"
                onClick={(e) => { e.stopPropagation(); onCopy(cell); }}
                aria-label={copied ? 'Copied' : 'Copy cell value'}
                title={copied ? 'Copied' : 'Copy full value (Ctrl+C)'}
                className="absolute right-1 top-1/2 -translate-y-1/2 p-1 rounded bg-white/90 dark:bg-gray-800/90 shadow text-gray-600 dark:text-gray-300 hover:text-blue-600"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-green-600" /> : <Copy className="w-3.5 h-3.5" />}
              </button>
            )}
          </td>
        );
      })}
    </tr>
  );
}
const Row = memo(RowCells);

/**
 * Closes a popover on outside mousedown or Escape.
 * @param {boolean} open @param {() => void} close
 */
const usePopoverClose = (open, close) => {
  const ref = useRef(/** @type {HTMLDivElement | null} */ (null));
  useEffect(() => {
    if (!open) return undefined;
    const onDown = (/** @type {MouseEvent} */ e) => {
      if (ref.current && !ref.current.contains(/** @type {Node} */ (e.target))) close();
    };
    const onKey = (/** @type {KeyboardEvent} */ e) => { if (e.key === 'Escape') close(); };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [open, close]);
  return ref;
};

/**
 * Per-column summary: counts, numeric range and the most common values (click one to filter on it).
 * @param {{column: string, summary: ColumnSummary | null, error?: import('@/utils/failure').Failure, scope: string,
 *   onFilter: (value: string) => void, onClose: () => void}} props
 */
const SummaryPanel = ({ column, summary, error, scope, onFilter, onClose }) => {
  /** @param {number} n */
  const fmt = (n) => (Number.isInteger(n) ? n.toLocaleString() : n.toLocaleString(undefined, { maximumFractionDigits: 4 }));
  const topBase = summary?.topBase ?? summary?.rows;
  return (
    <div className="border-b dark:border-gray-700 bg-gray-50 dark:bg-gray-900 px-3 py-2 text-sm" role="region" aria-label={`Summary of ${column}`}>
      <div className="flex items-center justify-between mb-1">
        <p className="font-medium text-gray-800 dark:text-gray-200">
          Summary of <span className="font-mono">{column}</span>
          <span className="ml-2 text-xs font-normal text-gray-500 dark:text-gray-400">{scope}</span>
        </p>
        <button type="button" onClick={onClose} aria-label="Close summary" className="p-1 rounded text-gray-500 hover:text-gray-800 dark:hover:text-gray-100">
          <X className="w-4 h-4" />
        </button>
      </div>
      {error && <ErrorNotice message={error.message} details={error.details} />}
      {!error && !summary && <p className="text-gray-500 dark:text-gray-400">Calculating…</p>}
      {summary && (
        <div className="flex flex-wrap gap-x-8 gap-y-2">
          <dl className="grid grid-cols-[auto_auto] gap-x-3 gap-y-0.5 text-gray-700 dark:text-gray-300 h-fit">
            <dt className="text-gray-500 dark:text-gray-400">Rows</dt><dd>{fmt(summary.rows)}</dd>
            <dt className="text-gray-500 dark:text-gray-400">Empty / NULL</dt><dd>{fmt(summary.empty)}</dd>
            <dt className="text-gray-500 dark:text-gray-400">Distinct</dt>
            <dd>{fmt(summary.distinct)}{summary.distinctCapped ? '+' : ''}</dd>
            {summary.numeric && (
              <>
                <dt className="text-gray-500 dark:text-gray-400">Min</dt><dd>{fmt(summary.numeric.min)}</dd>
                <dt className="text-gray-500 dark:text-gray-400">Max</dt><dd>{fmt(summary.numeric.max)}</dd>
                <dt className="text-gray-500 dark:text-gray-400">Average</dt><dd>{fmt(summary.numeric.avg)}</dd>
              </>
            )}
          </dl>
          {summary.top.length > 0 && (
            <div className="min-w-0 flex-1">
              <p className="text-xs text-gray-500 dark:text-gray-400 mb-0.5">
                Most common{summary.topScope ? ` ${summary.topScope}` : ''} (click to filter)
              </p>
              <ul className="space-y-0.5">
                {summary.top.map(({ value, count }) => (
                  <li key={value} className="flex items-center gap-2 min-w-0">
                    <button
                      type="button"
                      onClick={() => onFilter(value)}
                      title={`Show only rows where ${column} = this value`}
                      className="min-w-0 truncate text-left font-mono text-xs text-blue-700 dark:text-blue-300 hover:underline"
                    >
                      {value.length > 200 ? `${value.slice(0, 200)}…` : value}
                    </button>
                    <span className="shrink-0 text-xs text-gray-500 dark:text-gray-400">
                      {fmt(count)} ({topBase ? Math.round((count / topBase) * 100) : 0}%)
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

const PAGER_BUTTON = 'p-1 rounded text-gray-600 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700 disabled:opacity-40 disabled:hover:bg-transparent';

/**
 * Page controls for manual mode: first/previous/next/last, a page number to jump to, and the page size.
 * @param {{page: number, pageSize: number, totalRows: number, onPageChange: (page: number) => void,
 *   pageSizes?: number[], onPageSizeChange?: (size: number) => void}} props
 */
const Pager = ({ page, pageSize, totalRows, onPageChange, pageSizes, onPageSizeChange }) => {
  const pages = Math.max(1, Math.ceil(totalRows / pageSize));
  const current = Math.min(Math.max(1, page), pages);
  const [draft, setDraft] = useState(/** @type {string | null} */ (null));
  /** @param {number} p */
  const go = (p) => onPageChange(Math.min(Math.max(1, p), pages));
  const first = (current - 1) * pageSize + 1;
  const last = Math.min(current * pageSize, totalRows);
  return (
    <nav aria-label="Pagination" className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 border-t dark:border-gray-700 text-sm text-gray-600 dark:text-gray-300">
      <span>
        Rows {first.toLocaleString()}–{last.toLocaleString()} of {totalRows.toLocaleString()}
      </span>
      <div className="flex items-center gap-1">
        {pageSizes && onPageSizeChange && (
          <label className="mr-2 flex items-center gap-1 text-xs">
            Rows per page
            <select
              value={pageSize}
              onChange={(e) => onPageSizeChange(Number(e.target.value))}
              className="rounded border dark:border-gray-600 bg-white dark:bg-gray-900 px-1 py-0.5"
            >
              {pageSizes.map(n => <option key={n} value={n}>{n}</option>)}
            </select>
          </label>
        )}
        <button type="button" className={PAGER_BUTTON} onClick={() => go(1)} disabled={current <= 1} aria-label="First page" title="First page">
          <ChevronsLeft className="w-4 h-4" />
        </button>
        <button type="button" className={PAGER_BUTTON} onClick={() => go(current - 1)} disabled={current <= 1} aria-label="Previous page" title="Previous page">
          <ChevronLeft className="w-4 h-4" />
        </button>
        <span className="flex items-center gap-1 text-xs">
          Page
          <input
            type="text"
            inputMode="numeric"
            aria-label="Page number"
            value={draft ?? String(current)}
            onChange={(e) => setDraft(e.target.value.replace(/\D/g, ''))}
            onBlur={() => { if (draft) go(Number(draft)); setDraft(null); }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && draft) { go(Number(draft)); setDraft(null); }
              if (e.key === 'Escape') setDraft(null);
            }}
            className="w-14 rounded border dark:border-gray-600 bg-white dark:bg-gray-900 px-1 py-0.5 text-center"
          />
          of {pages.toLocaleString()}
        </span>
        <button type="button" className={PAGER_BUTTON} onClick={() => go(current + 1)} disabled={current >= pages} aria-label="Next page" title="Next page">
          <ChevronRight className="w-4 h-4" />
        </button>
        <button type="button" className={PAGER_BUTTON} onClick={() => go(pages)} disabled={current >= pages} aria-label="Last page" title="Last page">
          <ChevronsRight className="w-4 h-4" />
        </button>
      </div>
    </nav>
  );
};

/**
 * Full content of a cut-off cell, below it (above when there's no room), rendered into <body> so the table's
 * scroll area doesn't clip it. Very long values are capped; the copy action always takes all of them.
 * @param {{tip: {text: string, mono: boolean, rect: {left: number, top: number, bottom: number}}}} props
 */
const CellTooltip = ({ tip }) => {
  const extra = tip.text.length - TOOLTIP_MAX_CHARS;
  const below = tip.rect.bottom + 4;
  const placeAbove = below > window.innerHeight - 160;
  const style = {
    left: Math.max(8, Math.min(tip.rect.left, window.innerWidth - 616)),
    ...(placeAbove ? { bottom: window.innerHeight - tip.rect.top + 4 } : { top: below }),
  };
  return createPortal(
    <div
      role="tooltip"
      style={style}
      className="fixed z-[100] max-w-[600px] max-h-72 overflow-hidden rounded-md border dark:border-gray-600 bg-white dark:bg-gray-900 px-2 py-1.5 text-xs text-gray-800 dark:text-gray-100 shadow-lg pointer-events-none"
    >
      <div className={`whitespace-pre-wrap [overflow-wrap:anywhere] ${tip.mono ? 'font-mono' : ''}`}>
        {extra > 0 ? `${tip.text.slice(0, TOOLTIP_MAX_CHARS)}…` : tip.text}
      </div>
      {extra > 0 && (
        <p className="mt-1 text-gray-500 dark:text-gray-400">
          {extra.toLocaleString()} more characters. Click the cell and press Ctrl+C to copy everything.
        </p>
      )}
    </div>,
    document.body,
  );
};

/**
 * Data table for the file viewer (SQLite, CSV) and the server-paged Chromium/DPAPI lists: search and per-column filters, sorting, column
 * show/hide, resizable columns, per-column summaries and cell copy.
 *
 * `note` is appended to the row count (e.g. "only the first 1,000 rows are loaded").
 *
 * Client mode (default): `rows` is all the data; the table sorts, filters and summarizes it itself and renders
 * it 500 rows at a time. Manual mode (`manual` given): `rows` is the page the owner loaded for the current
 * query; the table reports query changes through `manual.onQueryChange` and asks `manual.summarize` for summaries
 * (SQLite does both in SQL, over the whole table).
 *
 * Copying: click a cell, then Ctrl/Cmd+C (or its copy button) copies the full value (BLOBs as hex);
 * dragging across text still selects and copies it as usual.
 *
 * Optional extras (for server-paged owners such as the Chromium/DPAPI tables):
 * - `initialQuery`: sorting/search/filters to start with (e.g. from the page URL); read on mount only.
 * - `defaultSorting`: the order the rows come in when the user has chosen none (manual mode: the server's default).
 *   "Reset sort & filters" shows only once the sort differs from it or a search or filter is set, and returns to it.
 * - `initialWidths`: starting width per column index (undefined entries are sized from the content).
 * - `renderCell(value, colIndex, row)`: what a cell shows (a link, a badge); return undefined for the default.
 *   Copying, the hover tooltip, filters and summaries still use the cell's value.
 * - `pagination` (manual mode): page controls below the table over `manual.totalRows`; the owner loads the page.
 * @param {{columns: string[], rows: unknown[][], emptyMessage?: string, stickyHeader?: boolean,
 *   uppercaseHeaders?: boolean, label?: string, toolbar?: boolean, note?: string, className?: string,
 *   toolbarExtra?: import('react').ReactNode, defaultHidden?: number[], rowClassName?: (rowId: string) => string,
 *   onRowClick?: (rowId: string) => void,
 *   manual?: {totalRows: number, loading?: boolean,
 *     onQueryChange: (q: TableQuery) => void,
 *     summarize: (colIndex: number, q: TableQuery) => Promise<ColumnSummary>},
 *   initialQuery?: Partial<TableQuery>, defaultSorting?: SortRule[], initialWidths?: Array<number | undefined>,
 *   renderCell?: CellRenderer,
 *   pagination?: {page: number, pageSize: number, onPageChange: (page: number) => void,
 *     pageSizes?: number[], onPageSizeChange?: (size: number) => void}}} props
 */
const DataTable = ({
  columns, rows, emptyMessage = 'No data available', stickyHeader = false, uppercaseHeaders = true,
  label = 'Query results', toolbar = true, note, className = '', toolbarExtra = null, manual,
  defaultHidden, rowClassName, onRowClick, initialQuery, defaultSorting = NO_SORTING, initialWidths, renderCell, pagination,
}) => {
  // Row ids are indexes into `rows` (TanStack's default); owners map them back to their own records
  const initialVisibility = () => Object.fromEntries((defaultHidden ?? []).map(i => [String(i), false]));
  const isManual = Boolean(manual);
  const [sorting, setSorting] = useState(/** @type {SortRule[]} */ (initialQuery?.sorting ?? []));
  const [globalFilter, setGlobalFilter] = useState(initialQuery?.globalFilter ?? '');
  const [columnFilters, setColumnFilters] = useState(/** @type {ColumnFilter[]} */ (initialQuery?.columnFilters ?? []));
  const [columnVisibility, setColumnVisibility] = useState(/** @type {() => Record<string, boolean>} */ (initialVisibility));
  const [columnSizing, setColumnSizing] = useState(/** @type {Record<string, number>} */ ({}));
  const [showFilters, setShowFilters] = useState(() => (initialQuery?.columnFilters ?? []).some(f => f.value));
  const [columnsMenuOpen, setColumnsMenuOpen] = useState(false);
  const [summaryCol, setSummaryCol] = useState(/** @type {number | null} */ (null));
  const [summary, setSummary] = useState(/** @type {{key?: string, summary: ColumnSummary | null, error?: import('@/utils/failure').Failure}} */ ({ summary: null }));
  const [visibleCount, setVisibleCount] = useState(ROWS_PER_PAGE);
  const [active, setActive] = useState(/** @type {{rowId: string, c: number} | null} */ (null));
  const [copied, setCopied] = useState(false);
  const [tip, setTip] = useState(/** @type {{text: string, mono: boolean, rect: {left: number, top: number, bottom: number}} | null} */ (null));
  const tipTimer = useRef(/** @type {ReturnType<typeof setTimeout> | undefined} */ (undefined));
  const tipCell = useRef(/** @type {Element | null} */ (null));
  const scrollRef = useRef(/** @type {HTMLDivElement | null} */ (null));
  // The scrolling area's inner width, which the columns fill (0 until measured, or without ResizeObserver)
  const [viewWidth, setViewWidth] = useState(0);
  useEffect(() => {
    const el = scrollRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return undefined;
    const measure = () => setViewWidth(el.clientWidth);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const headerExtra = 48; // the sort icon, the summarize button (there while hidden) and the gaps and padding around them
  const autoWidths = useMemo(() => initialColumnWidths(columns, rows, headerExtra), [columns]); // eslint-disable-line react-hooks/exhaustive-deps -- sized once per column set, from the first rows

  // New columns (another table or query): start over
  const columnsKey = columns.join('\u0000');
  const [seenKey, setSeenKey] = useState(columnsKey);
  if (seenKey !== columnsKey) {
    setSeenKey(columnsKey);
    setSorting([]);
    setGlobalFilter('');
    setColumnFilters([]);
    setColumnVisibility(initialVisibility());
    setColumnSizing({});
    setSummaryCol(null);
    setVisibleCount(ROWS_PER_PAGE);
  }
  // New rows: the selected cell no longer refers to them
  const [seenRows, setSeenRows] = useState(rows);
  if (seenRows !== rows) {
    setSeenRows(rows);
    setActive(null);
  }

  // Client mode filters on deferred values so typing stays responsive on large CSVs
  const deferredGlobal = useDeferredValue(globalFilter);
  const deferredColumnFilters = useDeferredValue(columnFilters);

  const columnDefs = useMemo(() => columns.map((name, i) => ({
    id: String(i),
    header: name,
    // Empty cells read as undefined so they sort last in both directions (sortUndefined)
    accessorFn: (/** @type {unknown[]} */ row) => (row[i] === null || row[i] === '' ? undefined : row[i]),
    // A width the page sets is never narrower than the header needs, so headers aren't cut off before rows widen them
    size: initialWidths?.[i] !== undefined
      ? Math.max(initialWidths[i] ?? 0, fitColumnWidth(name, [], i, MAX_COLUMN_WIDTH, headerExtra))
      : autoWidths[i],
    minSize: MIN_COLUMN_WIDTH,
    maxSize: MAX_COLUMN_WIDTH,
    sortUndefined: /** @type {'last'} */ ('last'),
    sortFn: (/** @type {{getValue(id: string): unknown}} */ a, /** @type {{getValue(id: string): unknown}} */ b, /** @type {string} */ id) =>
      compareCells(a.getValue(id), b.getValue(id)),
    filterFn: (/** @type {{original: unknown[]}} */ row, /** @type {string} */ id, /** @type {string} */ value) => matchesFilter(row.original[Number(id)], parseFilter(value)),
  })), [columns, autoWidths, initialWidths]);

  const table = useTable({
    features: isManual ? MANUAL_FEATURES : CLIENT_FEATURES,
    data: rows,
    columns: columnDefs,
    state: {
      sorting,
      globalFilter: isManual ? '' : deferredGlobal,
      columnFilters: isManual ? [] : deferredColumnFilters,
      columnVisibility,
      columnSizing,
    },
    onSortingChange: setSorting,
    onColumnVisibilityChange: setColumnVisibility,
    onColumnSizingChange: setColumnSizing,
    manualSorting: isManual,
    manualFiltering: isManual,
    globalFilterFn: (row, id, value) => matchesFilter(row.original[Number(id)], parseFilter(value)),
    getColumnCanGlobalFilter: () => true,
    // A header click cycles ascending, descending, unsorted; with a default sort it only flips the direction ("no sort"
    // would show the rows unordered, or in the server's order with no arrow), and Reset returns to the default
    enableSortingRemoval: defaultSorting.length === 0,
    sortDescFirst: false,
  });

  // Manual mode: tell the owner about query changes (debounced: filters are typed)
  const onQueryChange = manual?.onQueryChange;
  const firstQuery = useRef(true);
  useEffect(() => {
    if (!onQueryChange) return undefined;
    if (firstQuery.current) {
      firstQuery.current = false;
      return undefined;
    }
    const t = setTimeout(() => onQueryChange({ sorting, globalFilter, columnFilters }), QUERY_DEBOUNCE_MS);
    return () => clearTimeout(t);
  }, [onQueryChange, sorting, globalFilter, columnFilters]);

  const filteredRows = isManual ? null : table.getFilteredRowModel().rows;
  const modelRows = table.getRowModel().rows;
  const shownRows = isManual ? modelRows : modelRows.slice(0, visibleCount);
  const visibleColumns = table.getVisibleLeafColumns();
  // Visible column indexes, from state (stable between renders so rows don't re-render while resizing)
  const cols = useMemo(
    () => columns.map((_, i) => i).filter(i => columnVisibility[String(i)] !== false),
    [columns, columnVisibility],
  );

  // Summary of the open column: computed here (client) or asked of the owner (manual)
  const summarize = manual?.summarize;
  const clientSummary = useMemo(() => {
    if (isManual || summaryCol === null || !filteredRows) return null;
    return summarizeColumn(filteredRows.map(r => r.original), summaryCol);
  }, [isManual, summaryCol, filteredRows]);
  // Each result is tagged with the request it answers; a stale or pending one shows as "Calculating…"
  const summaryKey = JSON.stringify([summaryCol, globalFilter, columnFilters]);
  useEffect(() => {
    if (!summarize || summaryCol === null) return undefined;
    let cancelled = false;
    const t = setTimeout(() => {
      summarize(summaryCol, { sorting: [], globalFilter, columnFilters })
        .then(s => { if (!cancelled) setSummary({ key: summaryKey, summary: s }); })
        .catch(err => { if (!cancelled) setSummary({ key: summaryKey, summary: null, error: reportFailure(err, "Couldn't summarize the column") }); });
    }, QUERY_DEBOUNCE_MS);
    return () => { cancelled = true; clearTimeout(t); };
  }, [summarize, summaryCol, globalFilter, columnFilters, summaryKey]);
  const manualSummary = summary.key === summaryKey ? summary : { summary: null };

  // Another page: start at its top
  const page = pagination?.page;
  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = 0;
  }, [page]);

  useEffect(() => {
    if (!copied) return undefined;
    const t = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(t);
  }, [copied]);

  const select = useCallback((/** @type {string} */ rowId, /** @type {number} */ c) => { setActive({ rowId, c }); setCopied(false); }, []);
  // copyText reports failure as false, never rejects
  const copy = useCallback((/** @type {unknown} */ value) => {
    void copyText(cellCopyText(value)).then((ok) => { if (ok) setCopied(true); });
  }, []);

  /** @param {number} colIndex @param {string} value */
  const setColumnFilter = (colIndex, value) => {
    const id = String(colIndex);
    setColumnFilters(prev => {
      const rest = prev.filter(f => f.id !== id);
      return value ? [...rest, { id, value }] : rest;
    });
    setVisibleCount(ROWS_PER_PAGE);
  };
  /** @param {number} colIndex */
  const filterValue = (colIndex) => columnFilters.find(f => f.id === String(colIndex))?.value ?? '';
  const activeFilterCount = columnFilters.filter(f => f.value).length;

  // Tooltip for cut-off cells: one shared tooltip, shown after a short hover on a cell whose text overflows
  const hideTip = useCallback(() => {
    clearTimeout(tipTimer.current);
    tipCell.current = null;
    setTip(null);
  }, []);
  useEffect(() => () => clearTimeout(tipTimer.current), []);
  /** @param {import('react').MouseEvent<HTMLTableSectionElement>} e */
  const onBodyMouseOver = (e) => {
    // Events on text nodes don't reach here: the target is an element
    const td = /** @type {HTMLElement | null} */ (/** @type {Element} */ (e.target).closest?.('td[data-col]'));
    if (td === tipCell.current) return;
    hideTip();
    if (!td) return;
    tipCell.current = td;
    tipTimer.current = setTimeout(() => {
      if (tipCell.current !== td || td.scrollWidth <= td.clientWidth + 1) return;
      const row = table.getRowModel().rowsById[td.dataset.rowId ?? ''];
      const value = row?.original[Number(td.dataset.col)];
      if (value === undefined) return;
      const r = td.getBoundingClientRect();
      setTip({ text: cellCopyText(value), mono: value instanceof Uint8Array, rect: { left: r.left, top: r.top, bottom: r.bottom } });
    }, TOOLTIP_DELAY_MS);
  };

  /** @param {import('react').KeyboardEvent} e */
  const onKeyDown = (e) => {
    if (e.key === 'Escape' && active) {
      setActive(null);
      return;
    }
    if (e.key === 'Enter' && active && onRowClick) {
      e.preventDefault();
      onRowClick(active.rowId);
      return;
    }
    if (!(e.ctrlKey || e.metaKey) || e.key.toLowerCase() !== 'c' || !active) return;
    // A text selection the user dragged out wins; otherwise copy the selected cell's full value
    const selection = globalThis.getSelection?.();
    if (selection && !selection.isCollapsed && selection.toString()) return;
    e.preventDefault();
    const row = table.getRowModel().rowsById[active.rowId];
    if (row) copy(row.original[active.c]);
  };

  const closeColumnsMenu = useCallback(() => setColumnsMenuOpen(false), []);
  const columnsMenuRef = usePopoverClose(columnsMenuOpen, closeColumnsMenu);

  // Drawn to fill the scrolling area, and with no rows to fit it (fitWidthsToView): set widths are sized for data
  const widths = fitWidthsToView(visibleColumns.map(c => c.getSize()), {
    mins: visibleColumns.map(c => fitColumnWidth(columns[Number(c.id)], [], Number(c.id), MAX_COLUMN_WIDTH, headerExtra)),
    fixed: visibleColumns.map(c => columnSizing[c.id] !== undefined),
    view: viewWidth,
    empty: shownRows.length === 0,
  });
  const totalWidth = widths.reduce((a, b) => a + b, 0);
  // No columns (e.g. an UPDATE): let the message row span the available width
  const tableStyle = columns.length ? { width: totalWidth, minWidth: totalWidth } : { width: '100%' };

  const total = manual ? manual.totalRows : rows.length;
  // filteredRows is set exactly when not in manual mode
  const matching = manual || !filteredRows ? total : filteredRows.length;
  const filtered = Boolean(globalFilter || activeFilterCount);
  const hiddenCount = columns.length - cols.length;

  let countText = `${total.toLocaleString()} row${total === 1 ? '' : 's'}`;
  if (!isManual && filtered) countText = `${matching.toLocaleString()} of ${total.toLocaleString()} rows`;
  if (isManual && filtered) countText = `${matching.toLocaleString()} matching row${matching === 1 ? '' : 's'}`;

  const summaryScope = filtered ? 'matching rows' : 'all rows';

  return (
    // The table scrolls inside its own area (both directions, header sticky), so the toolbar and the summary
    // stay in view; give this component a bounded height (flex-1 in a flex column, or a max-height)
    <div className={`flex flex-col min-w-0 min-h-0 ${className}`}>
      {toolbar && columns.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 px-2 py-1.5 border-b dark:border-gray-700 bg-white dark:bg-gray-800 text-sm">
          <div className="relative">
            <Search className="w-4 h-4 absolute left-2 top-1/2 -translate-y-1/2 text-gray-400" />
            <input
              type="search"
              value={globalFilter}
              onChange={(e) => { setGlobalFilter(e.target.value); setVisibleCount(ROWS_PER_PAGE); }}
              placeholder="Search all columns"
              title={FILTER_HELP}
              aria-label="Search all columns"
              className="w-56 pl-7 pr-2 py-1 rounded border dark:border-gray-600 bg-white dark:bg-gray-900 text-gray-800 dark:text-gray-200"
            />
          </div>
          <button
            type="button"
            onClick={() => setShowFilters(v => !v)}
            aria-pressed={showFilters}
            className={`inline-flex items-center gap-1 px-2 py-1 rounded border dark:border-gray-600 ${
              showFilters || activeFilterCount ? 'bg-blue-50 dark:bg-blue-900/30 text-blue-700 dark:text-blue-300' : 'text-gray-700 dark:text-gray-300'}`}
          >
            <Filter className="w-4 h-4" />
            Filters{activeFilterCount ? ` (${activeFilterCount})` : ''}
          </button>
          <div className="relative" ref={columnsMenuRef}>
            <button
              type="button"
              onClick={() => setColumnsMenuOpen(v => !v)}
              aria-expanded={columnsMenuOpen}
              aria-haspopup="true"
              className={`inline-flex items-center gap-1 px-2 py-1 rounded border dark:border-gray-600 ${
                hiddenCount ? 'bg-blue-50 dark:bg-blue-900/30 text-blue-700 dark:text-blue-300' : 'text-gray-700 dark:text-gray-300'}`}
            >
              <Columns className="w-4 h-4" />
              Columns{hiddenCount ? ` (${hiddenCount} hidden)` : ''}
            </button>
            {columnsMenuOpen && (
              <div className="absolute left-0 z-30 mt-1 max-h-80 w-64 overflow-auto rounded-md border dark:border-gray-600 bg-white dark:bg-gray-800 py-1 shadow-lg">
                <div className="flex justify-between px-3 py-1 text-xs">
                  <button type="button" className="text-blue-600 dark:text-blue-400 hover:underline" onClick={() => table.toggleAllColumnsVisible(true)}>Show all</button>
                  <button
                    type="button"
                    className="text-blue-600 dark:text-blue-400 hover:underline"
                    // Keep one column: a table with none can't be read or restored from its header
                    onClick={() => setColumnVisibility(Object.fromEntries(columns.map((_, i) => [String(i), i === 0])))}
                  >
                    Hide all
                  </button>
                </div>
                {table.getAllLeafColumns().map((col) => (
                  <label key={col.id} className="flex items-center gap-2 px-3 py-1 hover:bg-gray-100 dark:hover:bg-gray-700 cursor-pointer text-gray-800 dark:text-gray-200">
                    <input
                      type="checkbox"
                      checked={col.getIsVisible()}
                      disabled={col.getIsVisible() && cols.length === 1}
                      onChange={col.getToggleVisibilityHandler()}
                    />
                    <span className="truncate">{columns[Number(col.id)]}</span>
                  </label>
                ))}
              </div>
            )}
          </div>
          {(filtered || !sameSorting(sorting, defaultSorting)) && (
            <button
              type="button"
              onClick={() => { setGlobalFilter(''); setColumnFilters([]); setSorting(defaultSorting); }}
              className="text-xs text-blue-600 dark:text-blue-400 hover:underline"
            >
              Reset sort &amp; filters
            </button>
          )}
          {toolbarExtra && <div className="flex items-stretch h-7 rounded border dark:border-gray-600 overflow-hidden">{toolbarExtra}</div>}
          <span className="ml-auto text-xs text-gray-500 dark:text-gray-400" aria-live="polite">
            {manual?.loading ? 'Loading… ' : ''}{countText}{note ? ` · ${note}` : ''}
          </span>
        </div>
      )}

      {summaryCol !== null && (
        <SummaryPanel
          column={columns[summaryCol]}
          summary={isManual ? manualSummary.summary : clientSummary}
          error={isManual ? manualSummary.error : undefined}
          scope={summaryScope}
          onFilter={(value) => { setColumnFilter(summaryCol, `=${value}`); setShowFilters(true); }}
          onClose={() => setSummaryCol(null)}
        />
      )}

      {/* Focusable so Ctrl/Cmd+C reaches it after a cell is clicked */}
      {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex, jsx-a11y/no-noninteractive-element-interactions */}
      <div ref={scrollRef} tabIndex={0} onKeyDown={onKeyDown} onScroll={tip ? hideTip : undefined} className="min-h-0 flex-1 overflow-auto focus:outline-none" role="region" aria-label={label}>
        <table className="text-sm table-fixed border-collapse" style={tableStyle}>
          <colgroup>
            {widths.map((w, i) => <col key={visibleColumns[i].id} style={{ width: w }} />)}
          </colgroup>
          <thead className={`bg-gray-100 dark:bg-gray-700 ${stickyHeader ? 'sticky top-0 z-10' : ''}`}>
            <tr>
              {visibleColumns.map((col) => {
                const i = Number(col.id);
                const column = columns[i];
                const sorted = col.getIsSorted();
                return (
                  <th
                    key={col.id}
                    scope="col"
                    title={column}
                    aria-sort={sorted === 'asc' ? 'ascending' : sorted === 'desc' ? 'descending' : 'none'}
                    className={`group relative px-3 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-300 overflow-hidden whitespace-nowrap border-b border-gray-200 dark:border-gray-600 ${
                      uppercaseHeaders ? 'uppercase tracking-wider' : ''}`}
                  >
                    <div className="flex items-center gap-1 pr-2 min-w-0">
                      <button
                        type="button"
                        onClick={col.getToggleSortingHandler()}
                        title={`Sort by ${column}`}
                        className="flex min-w-0 flex-1 items-center gap-1 text-left hover:text-gray-800 dark:hover:text-gray-100"
                      >
                        <span className="truncate">{column}</span>
                        {sorted === 'asc' ? <ChevronUp className="w-3.5 h-3.5 shrink-0" />
                          : sorted === 'desc' ? <ChevronDown className="w-3.5 h-3.5 shrink-0" />
                            : <ArrowUpDown className="w-3.5 h-3.5 shrink-0 opacity-40" />}
                      </button>
                      {toolbar && (
                        <button
                          type="button"
                          onClick={() => setSummaryCol(c => (c === i ? null : i))}
                          aria-label={`Summarize ${column}`}
                          aria-pressed={summaryCol === i}
                          title="Summarize this column"
                          className={`shrink-0 rounded p-0.5 hover:text-gray-800 dark:hover:text-gray-100 ${
                            summaryCol === i ? 'text-blue-600 dark:text-blue-400' : 'opacity-0 group-hover:opacity-100 focus-visible:opacity-100'}`}
                        >
                          <BarChart3 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                    <ResizeHandle
                      column={column}
                      width={col.getSize()}
                      onResize={(w) => setColumnSizing(prev => ({ ...prev, [col.id]: w }))}
                      onFit={() => setColumnSizing(prev => ({
                        ...prev, [col.id]: fitColumnWidth(column, rows, i, MAX_FIT_COLUMN_WIDTH, headerExtra),
                      }))}
                    />
                  </th>
                );
              })}
            </tr>
            {toolbar && showFilters && (
              <tr>
                {visibleColumns.map((col) => {
                  const i = Number(col.id);
                  return (
                    <th key={col.id} className="px-1 py-1 border-b border-gray-200 dark:border-gray-600 font-normal">
                      <input
                        type="search"
                        value={filterValue(i)}
                        onChange={(e) => setColumnFilter(i, e.target.value)}
                        placeholder="Filter"
                        title={FILTER_HELP}
                        aria-label={`Filter ${columns[i]}`}
                        className="w-full px-1.5 py-0.5 rounded border dark:border-gray-600 bg-white dark:bg-gray-900 text-xs text-gray-800 dark:text-gray-200 normal-case"
                      />
                    </th>
                  );
                })}
              </tr>
            )}
          </thead>
          {/* Hover only drives the tooltip; the full value is also reachable by selecting the cell and copying */}
          {/* eslint-disable-next-line jsx-a11y/mouse-events-have-key-events */}
          <tbody className="divide-y divide-gray-200 dark:divide-gray-700" onMouseOver={onBodyMouseOver} onMouseLeave={hideTip}>
            {shownRows.length > 0 ? shownRows.map((r) => (
              <Row
                key={r.id}
                row={r.original}
                rowId={r.id}
                cols={cols}
                activeCol={active?.rowId === r.id ? active.c : -1}
                copied={active?.rowId === r.id && copied}
                onSelect={select}
                onCopy={copy}
                className={rowClassName ? rowClassName(r.id) : ''}
                onRowClick={onRowClick}
                renderCell={renderCell}
              />
            )) : (
              <tr>
                <td colSpan={cols.length || 1} className="px-3 py-2 text-center text-gray-500 dark:text-gray-400">
                  {filtered ? 'No rows match the search and filters' : emptyMessage}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {tip && <CellTooltip tip={tip} />}

      {manual && pagination && manual.totalRows > 0 && (
        <Pager {...pagination} totalRows={manual.totalRows} />
      )}

      {!isManual && modelRows.length > shownRows.length && (
        <div className="flex items-center justify-between px-3 py-2 text-sm text-gray-500 dark:text-gray-400">
          <span>Showing {shownRows.length.toLocaleString()} of {modelRows.length.toLocaleString()} rows</span>
          <button
            type="button"
            onClick={() => setVisibleCount(v => v + ROWS_PER_PAGE * 2)}
            className="px-3 py-1.5 rounded bg-gray-100 dark:bg-gray-800 hover:bg-gray-200 dark:hover:bg-gray-700 text-gray-700 dark:text-gray-300"
          >
            Show {Math.min(ROWS_PER_PAGE * 2, modelRows.length - shownRows.length).toLocaleString()} more rows
          </button>
        </div>
      )}
    </div>
  );
};

export default DataTable;
