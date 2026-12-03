import { isEditableTarget, isKeyboardFocusedControl } from '../../hooks/pagedList.js';

const NAV_KEYS = new Set(['Escape', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', '1', '2', '3', ' ', 't', 'PageUp', 'PageDown']);

/**
 * Whether the Findings page should ignore this keydown and leave it to the browser or the focused control.
 * - typing in a field (target or focused element), IME composition, or a key another handler took
 * - Ctrl/Alt/Meta held (browser shortcuts such as Alt+← back; Ctrl+A is handled before this check)
 * - Space on a button, link or similar control focused from the keyboard: that control owns the key (a control
 *   that was just clicked keeps focus too, but Space should still select the row)
 * Shift is allowed (Shift+↑/↓ extends the selection).
 * @param {KeyboardEvent} e
 * @param {Element | null} [activeElement]
 * @param {EventTarget | null} [keyboardFocused] the element that last got focus from the keyboard
 */
export function ignoreFindingsKey(e, activeElement = null, keyboardFocused = null) {
  if (e.defaultPrevented || e.isComposing) return true;
  const target = /** @type {any} */ (e.target);
  if (isEditableTarget(target) || isEditableTarget(activeElement)) return true;
  if (!NAV_KEYS.has(e.key)) return false;
  if (e.ctrlKey || e.altKey || e.metaKey) return true;
  if (e.key === ' ' && (isKeyboardFocusedControl(target, keyboardFocused) || isKeyboardFocusedControl(activeElement, keyboardFocused))) return true;
  return false;
}

const FOCUSABLE = 'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),'
  + '[tabindex]:not([tabindex="-1"])';

/**
 * Keeps Tab focus inside a dialog: wraps from the last focusable element to the first (and back with Shift).
 * Returns true when it moved focus.
 * @param {KeyboardEvent} e
 * @param {HTMLElement | null} dialog
 */
export function trapDialogTab(e, dialog) {
  if (e.key !== 'Tab' || !dialog) return false;
  const items = [...dialog.querySelectorAll(FOCUSABLE)].filter(el => !el.closest('[hidden],[inert]'));
  if (items.length === 0) {
    e.preventDefault();
    dialog.focus();
    return true;
  }
  const first = /** @type {HTMLElement} */ (items[0]);
  const last = /** @type {HTMLElement} */ (items[items.length - 1]);
  const active = dialog.ownerDocument.activeElement;
  const outside = !dialog.contains(active);
  if (e.shiftKey && (active === first || active === dialog || outside)) {
    e.preventDefault();
    last.focus();
    return true;
  }
  if (!e.shiftKey && (active === last || outside)) {
    e.preventDefault();
    first.focus();
    return true;
  }
  return false;
}
