import { isEditableTarget } from '../../hooks/pagedList.js';

/**
 * Decides what a window keydown does on the file viewer:
 *   ←          back to the list (except on a tab trigger focused from the keyboard: Radix moves between tabs with ←/→;
 *              for a clicked tab trigger see clickedTabBack, which has to run before Radix)
 *   ] / [      next / previous viewer tab (and scroll the file content into view)
 *   f / F      jump to the file's findings, when it has any
 * Tab is never taken: it moves focus between the page's controls as usual.
 * Nothing fires while typing, inside an open dialog, with Ctrl/Alt/Meta held, during IME composition, or when
 * another handler already took the key. A control the user clicked keeps focus but doesn't block the shortcuts.
 * @param {KeyboardEvent} event
 * @param {{activeElement?: Element | null, keyboardFocused?: EventTarget | null, dialogOpen?: boolean,
 *   contentInView?: boolean, tabIds?: string[], activeTab?: string, hasFindings?: boolean}} [state]
 * @returns {{type: 'back'} | {type: 'findings'} | {type: 'tab', id: string, scroll: boolean} | null}
 */
export function fileViewerKeyAction(event, {
  activeElement = /** @type {Element | null} */ (event.target), keyboardFocused = null, dialogOpen = false,
  contentInView = false, tabIds = [], activeTab, hasFindings = false,
} = {}) {
  if (event.defaultPrevented || event.isComposing || event.ctrlKey || event.metaKey || event.altKey || dialogOpen) {
    return null;
  }
  const target = /** @type {import('../../hooks/pagedList.js').TargetLike | null} */ (event.target);
  if (isEditableTarget(target) || isEditableTarget(activeElement)) return null;

  if (event.key === 'ArrowLeft') {
    if (event.shiftKey) return null;
    const keyboardOnTab = [target, activeElement].some(el =>
      el && el === keyboardFocused && typeof el.closest === 'function' && el.closest('[role="tab"]'));
    return keyboardOnTab ? null : { type: 'back' };
  }
  if (event.key === 'f' || event.key === 'F') return hasFindings ? { type: 'findings' } : null;
  if (event.key !== ']' && event.key !== '[') return null;
  if (!tabIds.length) return null;
  const back = event.key === '[';
  const current = tabIds.indexOf(activeTab ?? '');
  const index = current < 0 ? (back ? tabIds.length - 1 : 0)
    : (current + (back ? -1 : 1) + tabIds.length) % tabIds.length;
  return { type: 'tab', id: tabIds[index], scroll: !contentInView };
}

/**
 * ← on a tab trigger the user clicked: go back to the list. Radix's tab list handles ← itself (moving to the
 * previous tab) and cancels the key, so this check runs in the capture phase, before it; a tab trigger reached with
 * the keyboard is left to Radix.
 * @param {KeyboardEvent} event
 * @param {{activeElement?: Element | null, keyboardFocused?: EventTarget | null, dialogOpen?: boolean}} [state]
 */
export function clickedTabBack(event, { activeElement = null, keyboardFocused = null, dialogOpen = false } = {}) {
  if (event.key !== 'ArrowLeft' || event.defaultPrevented || event.isComposing || dialogOpen) return false;
  if (event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return false;
  const el = activeElement;
  return !!(el && typeof el.closest === 'function' && el.closest('[role="tab"]') && el !== keyboardFocused);
}

/** True when a modal dialog is open on the page (keys then belong to the dialog). */
export const isDialogOpen = (doc = globalThis.document) =>
  !!doc?.querySelector?.('[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"], [role="dialog"][aria-modal="true"]');
