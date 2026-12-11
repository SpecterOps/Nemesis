import { tableRows } from '../utils/data.js';

// Shared helpers for the server-paginated Files / Findings lists: paging through web-api's table rows and keyboard
// paging (PageUp / PageDown) math.

/**
 * A filter condition for a table's rows (utils/data.js)
 * @typedef {Record<string, unknown>} BoolExp
 */
/**
 * A sort: a direction, a column (or relation) to its order, or a list of those. The list is its own typedef: written
 * inline, tsc rejects the recursion.
 * @typedef {string | OrderByList | { [column: string]: OrderBy }} OrderBy
 * @typedef {OrderBy[]} OrderByList
 */
/**
 * The parts of an element the key-target checks read (an EventTarget is cast to it; tests pass plain objects)
 * @typedef {{ tagName?: string, isContentEditable?: boolean, closest?: (selector: string) => unknown }} TargetLike
 */

export { forEachIdChunk } from '../utils/data.js';

/** @type {Record<string, string>} */
const REVERSED = {
  asc: 'desc',
  desc: 'asc',
  asc_nulls_first: 'desc_nulls_last',
  desc_nulls_last: 'asc_nulls_first',
  asc_nulls_last: 'desc_nulls_first',
  desc_nulls_first: 'asc_nulls_last',
};

/**
 * Exact reverse of a sort (including nulls placement)
 * @param {OrderBy} orderBy
 * @returns {OrderBy}
 */
export const reverseOrderBy = (orderBy) => {
  if (Array.isArray(orderBy)) return orderBy.map(reverseOrderBy);
  if (typeof orderBy === 'string') return REVERSED[orderBy] || orderBy;
  return Object.fromEntries(Object.entries(orderBy).map(([k, v]) => [k, reverseOrderBy(v)]));
};

/**
 * Fetch one page of `table` (and optionally its filtered total). Pages in the back half of a
 * known total are read with the order reversed from the end, so the last page of a million rows
 * costs the same as the first instead of skipping ~1M rows.
 *
 * @param {object} args
 * @param {string} args.table
 * @param {string[]} args.columns
 * @param {BoolExp} args.where
 * @param {OrderBy} args.orderBy
 * @param {number} args.offset
 * @param {number} args.limit
 * @param {number} [args.knownTotal]
 * @param {boolean} [args.withCount]
 * @param {AbortSignal} [args.signal]
 * @returns {Promise<{rows: any[], total: number | undefined}>}
 */
export const fetchPage = async ({
  table, columns, where, orderBy, offset, limit, knownTotal, withCount, signal,
}) => {
  let reverse = false;
  let qOffset = offset;
  let qLimit = limit;
  if (typeof knownTotal === 'number' && offset > knownTotal / 2 && offset < knownTotal) {
    reverse = true;
    const end = Math.min(offset + limit, knownTotal);
    qOffset = knownTotal - end;
    qLimit = end - offset;
  }
  const sort = /** @type {import('../utils/data.js').OrderBy} */ (reverse ? reverseOrderBy(orderBy) : orderBy);
  const data = await tableRows(table, {
    where, orderBy: sort, limit: qLimit, offset: qOffset, columns, count: !!withCount, signal,
  });
  const rows = reverse ? [...data.rows].reverse() : data.rows;
  return { rows, total: withCount ? data.total : undefined };
};

/**
 * Keyboard shortcuts shouldn't fire while typing
 * @param {TargetLike | EventTarget | null | undefined} eventTarget
 */
export const isEditableTarget = (eventTarget) => {
  const target = /** @type {TargetLike | null | undefined} */ (eventTarget);
  return !!target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT'
    || !!target.isContentEditable
    // Monaco types through a focused <div> (EditContext), not a textarea, in current browsers
    || !!(typeof target.closest === 'function' && target.closest('.monaco-editor')));
};

// Focused controls (buttons, links, tabs, menu items) own Space/Enter/arrows/Tab; page shortcuts must not also fire
const CONTROL_SELECTOR = 'button,a[href],summary,[role="button"],[role="tab"],[role="menuitem"],[role="option"],'
  + '[role="checkbox"],[role="switch"],[role="radio"],[role="combobox"],[role="slider"]';
/** @param {TargetLike | EventTarget | null | undefined} eventTarget */
export const isControlTarget = (eventTarget) => {
  const target = /** @type {TargetLike | null | undefined} */ (eventTarget);
  return !!(target && typeof target.closest === 'function' && target.closest(CONTROL_SELECTOR));
};

/**
 * A control (button, link, tab…) that got focus from the keyboard: it owns Space/Enter/arrow keys. A control
 * that was clicked keeps focus too, but page shortcuts should still work then. `keyboardFocused` is the element
 * that last received keyboard focus (utils/inputModality.js), passed in so this stays a pure function.
 * @param {TargetLike | EventTarget | null | undefined} el
 * @param {EventTarget | null | undefined} keyboardFocused
 */
export const isKeyboardFocusedControl = (el, keyboardFocused) =>
  !!el && el === keyboardFocused && isControlTarget(el);

// Triage-mode row highlight: checked rows get the filled background, the active (keyboard
// cursor) row an inset ring (no layout change) plus a light background only when not checked
/**
 * @param {boolean} isTriageMode
 * @param {boolean} isChecked
 * @param {boolean} isActive
 */
export const triageRowClasses = (isTriageMode, isChecked, isActive) => {
  if (!isTriageMode) return '';
  const bg = isChecked ? '!bg-blue-100 dark:!bg-blue-900/30' : isActive ? '!bg-blue-50 dark:!bg-blue-900/20' : '';
  const ring = isActive ? 'ring-2 ring-inset ring-blue-600 dark:ring-blue-400' : '';
  return `${bg} ${ring}`;
};

/**
 * Rows a PageUp/PageDown moves the selection: floor(0.75 x fully visible rows), at least 1
 * @param {Pick<HTMLElement, 'clientHeight'> | null} container
 * @param {number} rowHeight
 */
export const pageJumpRows = (container, rowHeight) => {
  const visible = container ? Math.floor(container.clientHeight / rowHeight) : 10;
  return Math.max(1, Math.floor(0.75 * visible));
};

/**
 * Scroll a fixed-row-height list container just enough to show row `index` completely
 * @param {Pick<HTMLElement, 'scrollTop' | 'clientHeight'> | null} container
 * @param {number} index
 * @param {number} rowHeight
 */
export const scrollRowIntoView = (container, index, rowHeight) => {
  if (!container || index < 0) return;
  const rowTop = index * rowHeight;
  if (rowTop < container.scrollTop) {
    container.scrollTop = rowTop;
  } else if (rowTop + rowHeight > container.scrollTop + container.clientHeight) {
    container.scrollTop = rowTop + rowHeight - container.clientHeight;
  }
};

/**
 * Non-triage PageUp/PageDown: scroll the list by 3/4 of its visible height. Returns 'next' /
 * 'prev' when the list is already at its bottom / top, so the caller can move to the adjacent page.
 * @param {Pick<HTMLElement, 'scrollTop' | 'clientHeight' | 'scrollHeight'> | null} container
 * @param {number} direction 1 down, -1 up
 * @returns {'next' | 'prev' | 'scrolled'}
 */
export const scrollListByPage = (container, direction) => {
  if (!container) return direction > 0 ? 'next' : 'prev';
  const maxScroll = container.scrollHeight - container.clientHeight;
  if (direction > 0 && container.scrollTop >= maxScroll - 2) return 'next';
  if (direction < 0 && container.scrollTop <= 2) return 'prev';
  const delta = Math.max(1, Math.floor(container.clientHeight * 0.75));
  container.scrollTop = Math.min(maxScroll, Math.max(0, container.scrollTop + direction * delta));
  return 'scrolled';
};

/**
 * Triage-mode PageUp/PageDown: move an absolute selection by `step` rows, clamped to
 * [0, total - 1], and split it into page (1-based) and row-in-page.
 * @param {{ page: number, index: number, step: number, total: number, pageSize: number }} args
 */
export const jumpSelection = ({ page, index, step, total, pageSize }) => {
  const current = (page - 1) * pageSize + Math.max(0, index);
  const target = Math.min(Math.max(0, current + step), Math.max(0, total - 1));
  return { page: Math.floor(target / pageSize) + 1, index: target % pageSize };
};
