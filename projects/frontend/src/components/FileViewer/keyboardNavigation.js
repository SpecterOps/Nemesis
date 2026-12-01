import { isControlTarget, isEditableTarget } from '../../hooks/pagedList.js';

/**
 * Decides what a window keydown does on the file viewer:
 *   ←          back to the list (not while a tab trigger has focus: Radix uses ←/→ to move between tabs)
 *   f / F      jump to the file's findings, when it has any
 *   Tab        scroll to the file content; once there, cycle tabs (Shift+Tab backwards)
 * Nothing fires while typing, inside an open dialog, with Ctrl/Alt/Meta held, during IME composition, or
 * when another handler already took the key. Tab with a control focused is left to the browser, so keyboard
 * users can still move between buttons and links.
 * @param {KeyboardEvent} event
 * @param {{activeElement?: Element | null, dialogOpen?: boolean, contentInView?: boolean,
 *   tabIds?: string[], activeTab?: string, hasFindings?: boolean}} [state]
 * @returns {{type: 'back'} | {type: 'findings'} | {type: 'content'} | {type: 'tab', id: string} | null}
 */
export function fileViewerKeyAction(event, {
  activeElement = /** @type {Element | null} */ (event.target), dialogOpen = false, contentInView = false,
  tabIds = [], activeTab, hasFindings = false,
} = {}) {
  if (event.defaultPrevented || event.isComposing || event.ctrlKey || event.metaKey || event.altKey || dialogOpen) {
    return null;
  }
  const target = /** @type {any} */ (event.target);
  if (isEditableTarget(target) || isEditableTarget(activeElement)) return null;
  const onControl = isControlTarget(target) || isControlTarget(activeElement);

  if (event.key === 'ArrowLeft') {
    if (event.shiftKey) return null;
    const onTab = [target, activeElement].some(el => el && typeof el.closest === 'function' && el.closest('[role="tab"]'));
    return onTab ? null : { type: 'back' };
  }
  if (event.key === 'f' || event.key === 'F') return hasFindings ? { type: 'findings' } : null;
  if (event.key !== 'Tab' || onControl) return null;
  if (!contentInView) return { type: 'content' };
  if (!tabIds.length) return null;
  const current = tabIds.indexOf(activeTab ?? '');
  const index = current < 0 ? (event.shiftKey ? tabIds.length - 1 : 0)
    : (current + (event.shiftKey ? -1 : 1) + tabIds.length) % tabIds.length;
  return { type: 'tab', id: tabIds[index] };
}

/** True when a modal dialog is open on the page (keys then belong to the dialog). */
export const isDialogOpen = (doc = globalThis.document) =>
  !!doc?.querySelector?.('[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"], [role="dialog"][aria-modal="true"]');
