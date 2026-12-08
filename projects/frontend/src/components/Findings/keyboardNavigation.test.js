import assert from 'node:assert/strict';
import { test } from 'vitest';
import { ignoreFindingsKey, trapDialogTab } from './keyboardNavigation.js';

/**
 * Element whose closest() matches the listed selectors.
 * @param {string} tagName
 * @param {string[]} [matches]
 * @returns {any}
 */
const el = (tagName, matches = []) => ({
  tagName, isContentEditable: false,
  closest: (/** @type {string} */ sel) => (sel.split(',').some((s) => matches.includes(s.trim())) ? {} : null),
});
const body = el('BODY');
/** Typed any: a stand-in carrying only what the helpers read. @param {object} e @returns {any} */
const ev = (e) => e;
const button = el('BUTTON', ['button']);
const clickedButton = el('BUTTON', ['button']);

test('plain triage keys are handled', () => {
  for (const key of ['ArrowDown', 'ArrowRight', '1', ' ', 't', 'Escape']) {
    assert.equal(ignoreFindingsKey(ev({ key, target: body }), body), false, key);
  }
  assert.equal(ignoreFindingsKey(ev({ key: 'ArrowDown', shiftKey: true, target: body }), body), false);
});

test('Ctrl/Alt/Meta combinations are left to the browser', () => {
  assert.equal(ignoreFindingsKey(ev({ key: '1', ctrlKey: true, target: body }), body), true);
  assert.equal(ignoreFindingsKey(ev({ key: 'ArrowDown', altKey: true, target: body }), body), true);
  assert.equal(ignoreFindingsKey(ev({ key: 'ArrowLeft', altKey: true, target: body }), body), true);
  assert.equal(ignoreFindingsKey(ev({ key: 'ArrowRight', metaKey: true, target: body }), body), true);
});

test('Space on a control focused from the keyboard belongs to the control', () => {
  // `button` got focus from the keyboard
  assert.equal(ignoreFindingsKey(ev({ key: ' ', target: button }), button, button), true);
  assert.equal(ignoreFindingsKey(ev({ key: ' ', target: body }), button, button), true);
  const link = el('A', ['a[href]']);
  assert.equal(ignoreFindingsKey(ev({ key: ' ', target: link }), null, link), true);
  // A button that was just clicked keeps focus, but Space still selects the triage row
  assert.equal(ignoreFindingsKey(ev({ key: ' ', target: clickedButton }), clickedButton, button), false);
  assert.equal(ignoreFindingsKey(ev({ key: ' ', target: clickedButton }), clickedButton, null), false);
  // Arrows and digits still drive triage with a button focused (e.g. after clicking a filter)
  assert.equal(ignoreFindingsKey(ev({ key: 'ArrowDown', target: button }), button), false);
  assert.equal(ignoreFindingsKey(ev({ key: '2', target: button }), button), false);
});

test('typing, composition and handled keys are ignored', () => {
  assert.equal(ignoreFindingsKey(ev({ key: '1', target: el('INPUT') }), null), true);
  assert.equal(ignoreFindingsKey(ev({ key: '1', target: body }), el('TEXTAREA')), true);
  assert.equal(ignoreFindingsKey(ev({ key: '1', isComposing: true, target: body }), body), true);
  assert.equal(ignoreFindingsKey(ev({ key: '1', defaultPrevented: true, target: body }), body), true);
});

// Dialog stand-in with focusable children
/**
 * @param {number} n
 * @returns {any}
 */
const makeDialog = (n) => {
  const doc = { activeElement: /** @type {unknown} */ (null) };
  const items = Array.from({ length: n }, (_, i) => ({
    id: i, closest: () => null, focus() { doc.activeElement = this; },
  }));
  const dialog = {
    ownerDocument: doc,
    querySelectorAll: () => items,
    contains: (/** @type {unknown} */ x) => items.includes(/** @type {typeof items[number]} */ (x)) || x === dialog,
    focus() { doc.activeElement = dialog; },
  };
  return { doc, items, dialog };
};
/** @returns {any} */
const tab = (shiftKey = false) => {
  const e = { key: 'Tab', shiftKey, prevented: false, preventDefault() { e.prevented = true; } };
  return e;
};

test('Tab wraps inside the dialog in both directions', () => {
  const { doc, items, dialog } = makeDialog(3);
  items[2].focus();
  let e = tab();
  assert.equal(trapDialogTab(e, dialog), true);
  assert.equal(doc.activeElement, items[0]);
  assert.equal(e.prevented, true);
  e = tab(true);
  assert.equal(trapDialogTab(e, dialog), true);
  assert.equal(doc.activeElement, items[2]);
  items[1].focus();
  assert.equal(trapDialogTab(tab(), dialog), false); // the browser moves between middle items
});

test('focus outside the dialog is pulled back in; other keys are untouched', () => {
  const { doc, items, dialog } = makeDialog(2);
  doc.activeElement = /** @type {any} */ ({ outside: true });
  assert.equal(trapDialogTab(tab(), dialog), true);
  assert.equal(doc.activeElement, items[0]);
  assert.equal(trapDialogTab(ev({ key: 'Enter' }), dialog), false);
  assert.equal(trapDialogTab(tab(), null), false);
});

test('a dialog with nothing focusable keeps focus on itself', () => {
  const { doc, dialog } = makeDialog(0);
  const e = tab();
  assert.equal(trapDialogTab(e, dialog), true);
  assert.equal(doc.activeElement, dialog);
});
