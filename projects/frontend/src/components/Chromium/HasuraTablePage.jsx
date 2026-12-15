import DataTable from '@/components/FileViewer/DataTable';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { useUser } from '@/contexts/UserContext';
import { reportFailure } from '@/utils/failure';
import { Download } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  buildHasuraOrderBy, buildHasuraWhere, cellValue, defaultSorting, paramsFromQuery, queryFromParams, unmatchableFilters,
} from './hasuraTableQuery';
import { exportHasuraTableToCsv, summarizeHasuraColumn, useHasuraTable } from './useHasuraTable';

const PAGE_SIZES = [100, 250, 500, 1000];
const DEFAULT_PAGE_SIZE = 250;

/**
 * @typedef {import('./hasuraTableQuery').QueryColumn & {
 *   width?: number, hidden?: boolean, mono?: boolean, placeholder?: string,
 *   link?: (value: string) => string, linkNeeds?: string[],
 * }} PageColumn
 * One column: `width` in px, `hidden` (off until shown from the Columns menu), `mono` (monospace text),
 * `placeholder` (muted text for an empty cell, e.g. "Not decrypted"; copies as empty), `link` (the cell links
 * to that route, e.g. the originating file; with `linkNeeds`, only for a user holding those permissions, plain text
 * otherwise). Booleans show as Yes/No badges.
 */
/** @typedef {import('./hasuraTableQuery').TableQuery} TableQuery */

/** @param {{value: import('./hasuraTableQuery').HasuraScalar}} props */
const YesNoBadge = ({ value }) => (
  <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium ${
    value === 'Yes'
      ? 'bg-green-100 dark:bg-green-900/30 text-green-800 dark:text-green-300'
      : 'bg-red-100 dark:bg-red-900/30 text-red-800 dark:text-red-300'}`}
  >
    {String(value)}
  </span>
);

/**
 * A server-paged Hasura table (the Chromium and DPAPI lists) on the shared data table: search, per-column
 * filters, sorting, column show/hide and resizing, cell copy and per-column summaries, all run by the database.
 * The query lives in the URL (`q`, one parameter per filtered column, `sort_column`/`sort_direction`) so a
 * filtered view can be linked to. With `csv`, a Download CSV button exports every matching row; it goes to the
 * parent's tab bar through `renderActions` when given, else into the table toolbar.
 * @param {{table: string, columns: PageColumn[], defaultSort: {field: string, desc: boolean}, keyField?: string,
 *   label: string, emptyMessage: string,
 *   csv?: {headers: string[], toCsvRow: (record: import('./hasuraTableQuery').HasuraRow) => (string | number | boolean)[],
 *     filename: () => string,
 *     extraFields?: string[]},
 *   renderActions?: (node: any) => void}} props
 */
const HasuraTablePage = ({ table, columns, defaultSort, keyField = 'id', label, emptyMessage, csv, renderActions }) => {
  const [searchParams, setSearchParams] = useSearchParams();
  const { can } = useUser();
  const [initialQuery] = useState(() => queryFromParams(searchParams, columns, defaultSort));
  const baseSorting = useMemo(() => defaultSorting(columns, defaultSort), [columns, defaultSort]);
  const [query, setQuery] = useState(/** @type {TableQuery} */ (initialQuery));
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);
  const [isExporting, setIsExporting] = useState(false);
  const [exportProgress, setExportProgress] = useState(0);
  const [exportError, setExportError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));

  // Keep the URL in step with the query (replace: typing a filter shouldn't add history entries)
  useEffect(() => {
    setSearchParams((prev) => paramsFromQuery(query, columns, prev), { replace: true });
  }, [query, columns, setSearchParams]);

  const fields = useMemo(
    () => [...new Set([keyField, ...columns.map(c => c.field), ...(csv?.extraFields ?? [])])].join(' '),
    [keyField, columns, csv],
  );
  const where = useMemo(() => buildHasuraWhere(columns, query, keyField), [columns, query, keyField]);
  const orderBy = useMemo(() => buildHasuraOrderBy(columns, query.sorting, defaultSort, keyField), [columns, query, defaultSort, keyField]);
  const { records, totalCount, isLoading, error } = useHasuraTable({
    table, label, fields, where, orderBy, currentPage: page, pageSize,
  });

  const columnNames = useMemo(() => columns.map(c => c.label), [columns]);
  const rows = useMemo(() => records.map(r => columns.map(c => cellValue(c, r[c.field]))), [records, columns]);
  const rowsRef = useRef(rows);
  useEffect(() => { rowsRef.current = rows; }, [rows]);
  const initialWidths = useMemo(() => columns.map(c => c.width), [columns]);
  const defaultHidden = useMemo(() => columns.flatMap((c, i) => (c.hidden ? [i] : [])), [columns]);

  const renderCell = useCallback((/** @type {unknown} */ cell, /** @type {number} */ colIndex) => {
    // Cells are the cellValue()s built into `rows` above
    const value = /** @type {import('./hasuraTableQuery').HasuraScalar} */ (cell);
    const c = columns[colIndex];
    if (c.type === 'bool') return <YesNoBadge value={value} />;
    const empty = value === null || value === undefined || value === '';
    if (empty) return c.placeholder ? <span className="italic text-gray-400 dark:text-gray-500">{c.placeholder}</span> : undefined;
    if (c.link && (!c.linkNeeds || can(...c.linkNeeds))) {
      return (
        <Link to={c.link(String(value))} className={`text-blue-600 dark:text-blue-400 hover:underline ${c.mono ? 'font-mono text-xs' : ''}`}>
          {String(value)}
        </Link>
      );
    }
    return c.mono ? <span className="font-mono text-xs">{String(value)}</span> : undefined;
  }, [columns, can]);

  const onQueryChange = useCallback((/** @type {TableQuery} */ q) => { setQuery(q); setPage(1); }, []);
  const summarize = useCallback(
    (/** @type {number} */ colIndex, /** @type {TableQuery} */ q) => summarizeHasuraColumn({ table, columns, colIndex, query: q, keyField, pageRows: rowsRef.current }),
    [table, columns, keyField],
  );
  const manual = useMemo(() => ({ totalRows: totalCount, loading: isLoading, onQueryChange, summarize }), [totalCount, isLoading, onQueryChange, summarize]);
  const pagination = useMemo(() => ({
    page,
    pageSize,
    onPageChange: setPage,
    pageSizes: PAGE_SIZES,
    onPageSizeChange: (/** @type {number} */ n) => { setPageSize(n); setPage(1); },
  }), [page, pageSize]);

  const handleExportCSV = async () => {
    if (!csv) return; // the export button only renders with csv
    setIsExporting(true);
    setExportProgress(0);
    setExportError(null);
    try {
      // Stream ALL rows matching the current filters in chunks (tables can hold millions of rows)
      const exported = await exportHasuraTableToCsv({
        table, fields, where, orderBy,
        headers: csv.headers,
        toCsvRow: csv.toCsvRow,
        filename: csv.filename(),
        onProgress: setExportProgress,
      });
      if (exported === 0) {
        alert('No data to export');
      }
    } catch (err) {
      setExportError(reportFailure(err, 'CSV export failed'));
    } finally {
      setIsExporting(false);
    }
  };
  // The parent renders the button once per effect run below; always export with the latest filters
  const exportRef = useRef(handleExportCSV);
  useEffect(() => {
    exportRef.current = handleExportCSV;
  });

  const exportButton = csv ? (
    <button
      type="button"
      onClick={() => void exportRef.current()}
      disabled={isExporting || isLoading || totalCount === 0}
      className={renderActions
        ? 'flex items-center space-x-2 px-4 py-2 bg-blue-600 hover:bg-blue-700 disabled:bg-gray-400 text-white text-sm font-medium rounded-lg transition-colors disabled:cursor-not-allowed'
        : 'inline-flex items-center gap-1 px-2 text-sm text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700 disabled:opacity-50 disabled:cursor-not-allowed'}
      title={totalCount === 0 ? 'No data to export' : `Export ${totalCount.toLocaleString()} records to CSV`}
    >
      {isExporting ? (
        <>
          <span className="animate-spin rounded-full h-4 w-4 border-b-2 border-current" />
          <span>Exporting{exportProgress > 0 ? ` ${exportProgress.toLocaleString()} / ${totalCount.toLocaleString()}` : '...'}</span>
        </>
      ) : (
        <>
          <Download className="w-4 h-4" />
          <span>Download CSV</span>
        </>
      )}
    </button>
  ) : null;

  // Provide the CSV download button to the parent component (its tab bar)
  const hasCsv = Boolean(csv);
  useEffect(() => {
    if (renderActions && hasCsv) renderActions(exportButton);
    // exportButton is rebuilt every render; these are what it shows
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [renderActions, hasCsv, isExporting, exportProgress, isLoading, totalCount]);

  const blocked = unmatchableFilters(columns, query.columnFilters);
  const note = blocked.length ? `no row can match: ${blocked.join('; ')}` : undefined;

  return (
    <div className="flex flex-col h-[calc(100dvh-158px)] md:h-[calc(100vh-110px)] min-h-[320px]">
      {error && <ErrorNotice className="m-2" message={error.message} details={error.details} />}
      {exportError && (
        <ErrorNotice className="m-2" message={exportError.message} details={exportError.details} onDismiss={() => setExportError(null)} />
      )}
      <DataTable
        className={`flex-1 ${isLoading ? '[&_tbody]:opacity-60' : ''}`}
        columns={columnNames}
        rows={rows}
        label={label}
        manual={manual}
        pagination={pagination}
        initialQuery={initialQuery}
        defaultSorting={baseSorting}
        initialWidths={initialWidths}
        defaultHidden={defaultHidden}
        renderCell={renderCell}
        note={note}
        emptyMessage={isLoading ? 'Loading…' : emptyMessage}
        toolbarExtra={renderActions ? null : exportButton}
        stickyHeader
        uppercaseHeaders={false}
      />
    </div>
  );
};

export default HasuraTablePage;
