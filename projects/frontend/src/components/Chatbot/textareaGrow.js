// The message box grows with its text: one line to start, up to MAX_ROWS lines, then it scrolls. No imports, so it runs
// in any test.

/** The most lines the box shows before it scrolls */
export const MAX_ROWS = 8;

/**
 * The height for a box whose text needs CONTENT_HEIGHT pixels (scrollHeight, padding included).
 * @param {number} contentHeight
 * @param {number} lineHeight one line, in pixels
 * @param {number} padding the box's top and bottom padding together
 * @param {number} [maxRows]
 * @returns {{ height: number, scrolls: boolean }}
 */
export function boxHeight(contentHeight, lineHeight, padding, maxRows = MAX_ROWS) {
  const max = lineHeight * maxRows + padding;
  const min = lineHeight + padding;
  const scrolls = contentHeight > max;
  return { height: Math.max(min, Math.min(contentHeight, max)), scrolls };
}

/**
 * Fit a textarea to its text.
 * @param {HTMLTextAreaElement} el
 * @param {number} [maxRows]
 */
export function fitTextarea(el, maxRows = MAX_ROWS) {
  const style = window.getComputedStyle(el);
  const lineHeight = Number.parseFloat(style.lineHeight) || 24;
  const padding = (Number.parseFloat(style.paddingTop) || 0) + (Number.parseFloat(style.paddingBottom) || 0);
  // Measure from the smallest height, so the box also shrinks when text is deleted
  el.style.height = 'auto';
  const { height, scrolls } = boxHeight(el.scrollHeight, lineHeight, padding, maxRows);
  el.style.height = `${height}px`;
  el.style.overflowY = scrolls ? 'auto' : 'hidden';
}
