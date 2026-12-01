import { copyText } from '@/utils/clipboard';
import { Check, Copy } from 'lucide-react';
import { memo, useCallback, useEffect, useRef, useState } from 'react';
import {
  cellCopyText, cellDisplay, clampColumnWidth, fitColumnWidth, initialColumnWidths, MAX_FIT_COLUMN_WIDTH,
} from './sqliteCells';

const KEY_STEP_PX = 16;

/**
 * Drag handle on a header's right edge. Drag to resize, double-click to fit the content,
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
      className="absolute right-0 top-0 h-full w-2 cursor-col-resize touch-none select-none border-r-2 border-transparent hover:border-blue-400 focus-visible:border-blue-500 focus:outline-none"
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

/**
 * One body row; re-renders only when its own selection changes (not while columns are resized).
 * @param {{row: unknown[], rowIndex: number, activeCol: number, copied: boolean,
 *   onSelect: (r: number, c: number) => void, onCopy: (value: unknown) => void}} props
 */
function RowCells({ row, rowIndex, activeCol, copied, onSelect, onCopy }) {
  return (
    <tr className="hover:bg-gray-50 dark:hover:bg-gray-700/60">
      {row.map((cell, colIndex) => {
        const d = cellDisplay(cell);
        const active = colIndex === activeCol;
        return (
          // Click selects the cell; Ctrl/Cmd+C on the focused table copies it
          <td
            key={colIndex}
            onClick={() => onSelect(rowIndex, colIndex)}
            className={`relative px-3 py-1.5 overflow-hidden text-ellipsis whitespace-nowrap select-text text-gray-700 dark:text-gray-300 ${
              active ? 'outline outline-2 -outline-offset-2 outline-blue-500 bg-blue-50 dark:bg-blue-900/30' : ''}`}
          >
            {d.isNull
              ? <span className="text-gray-400 italic">NULL</span>
              : <span className={cell instanceof Uint8Array ? 'font-mono text-xs' : undefined}>{d.text}</span>}
            {d.note && <span className="ml-2 text-xs text-gray-400">{d.note}</span>}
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
 * Result table for the SQLite viewer: content-sized, resizable columns and cell copy.
 * Click a cell to select it, then Ctrl/Cmd+C (or its copy button) copies the full value: BLOBs as hex,
 * strings untruncated. Dragging across text still selects and copies it as usual.
 * @param {{columns: string[], rows: unknown[][], emptyMessage?: string, stickyHeader?: boolean}} props
 */
const SqliteResultTable = ({ columns, rows, emptyMessage = 'No data available', stickyHeader = false }) => {
  const [widths, setWidths] = useState(() => initialColumnWidths(columns, rows));
  const [active, setActive] = useState(/** @type {{r: number, c: number} | null} */ (null));
  const [copied, setCopied] = useState(false);

  // New columns (another table or query): start over with fresh widths and no selection
  const columnsKey = columns.join('\u0000');
  const [seenKey, setSeenKey] = useState(columnsKey);
  if (seenKey !== columnsKey) {
    setSeenKey(columnsKey);
    setWidths(initialColumnWidths(columns, rows));
  }
  // New rows (e.g. the same query run again): the selected cell no longer refers to them
  const [seenRows, setSeenRows] = useState(rows);
  if (seenRows !== rows) {
    setSeenRows(rows);
    setActive(null);
  }

  useEffect(() => {
    if (!copied) return undefined;
    const t = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(t);
  }, [copied]);

  const resize = useCallback((i, w) => setWidths(prev => prev.map((x, j) => (j === i ? w : x))), []);
  const select = useCallback((r, c) => { setActive({ r, c }); setCopied(false); }, []);
  const copy = useCallback(async (value) => { if (await copyText(cellCopyText(value))) setCopied(true); }, []);

  const onKeyDown = (e) => {
    if (e.key === 'Escape' && active) {
      setActive(null);
      return;
    }
    if (!(e.ctrlKey || e.metaKey) || e.key.toLowerCase() !== 'c' || !active) return;
    // A text selection the user dragged out wins; otherwise copy the selected cell's full value
    const selection = globalThis.getSelection?.();
    if (selection && !selection.isCollapsed && selection.toString()) return;
    e.preventDefault();
    copy(rows[active.r]?.[active.c]);
  };

  const totalWidth = widths.reduce((a, b) => a + b, 0);
  // No columns (e.g. an UPDATE): let the message row span the available width
  const tableStyle = columns.length ? { width: totalWidth, minWidth: totalWidth } : { width: '100%' };

  return (
    // Focusable so Ctrl/Cmd+C reaches it after a cell is clicked
    // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex, jsx-a11y/no-noninteractive-element-interactions
    <div tabIndex={0} onKeyDown={onKeyDown} className="focus:outline-none" role="region" aria-label="Query results">
      <table className="text-sm table-fixed border-collapse" style={tableStyle}>
        <colgroup>
          {widths.map((w, i) => <col key={i} style={{ width: w }} />)}
        </colgroup>
        <thead className={`bg-gray-100 dark:bg-gray-700 ${stickyHeader ? 'sticky top-0 z-10' : ''}`}>
          <tr>
            {columns.map((column, i) => (
              <th
                key={`${i}-${column}`}
                scope="col"
                title={column}
                className="relative px-3 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-300 uppercase tracking-wider overflow-hidden text-ellipsis whitespace-nowrap border-b border-gray-200 dark:border-gray-600"
              >
                {column}
                <ResizeHandle
                  column={column}
                  width={widths[i]}
                  onResize={(w) => resize(i, w)}
                  onFit={() => resize(i, fitColumnWidth(column, rows, i, MAX_FIT_COLUMN_WIDTH))}
                />
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
          {rows.length > 0 ? rows.map((row, r) => (
            <Row
              key={r}
              row={row}
              rowIndex={r}
              activeCol={active?.r === r ? active.c : -1}
              copied={active?.r === r && copied}
              onSelect={select}
              onCopy={copy}
            />
          )) : (
            <tr>
              <td colSpan={columns.length || 1} className="px-3 py-2 text-center text-gray-500 dark:text-gray-400">
                {emptyMessage}
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
};

export default SqliteResultTable;
