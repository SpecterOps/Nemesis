import assert from 'node:assert/strict';
import { test } from 'vitest';
import { clickedTabBack, fileViewerKeyAction, isDialogOpen } from './keyboardNavigation.js';

// Minimal stand-ins (typed any: they only carry what the helpers read)
/**
 * Element whose closest() matches the listed selectors.
 * @param {string} tagName
 * @param {string[]} [matches]
 * @returns {any}
 */
const el = (tagName, matches = []) => ({
  tagName, isContentEditable: false,
  closest: (/** @type {string} */ sel) => (sel.split(',').some(s => matches.includes(s.trim())) ? {} : null),
});
const body = el('BODY');
/** @param {string} k @param {object} [extra] @returns {any} */
const key = (k, extra = {}) => ({ key: k, target: body, ...extra });
/** @param {object} e @returns {any} */
const ev = (e) => e;

test('] and [ switch to the next / previous viewer tab, scrolling to it when needed', () => {
  const tabIds = ['strings', 'hex', 'text'];
  assert.deepEqual(fileViewerKeyAction(key(']'), { activeElement: body, tabIds, activeTab: 'strings' }),
    { type: 'tab', id: 'hex', scroll: true });
  assert.deepEqual(fileViewerKeyAction(key('['), { activeElement: body, contentInView: true, tabIds, activeTab: 'strings' }),
    { type: 'tab', id: 'text', scroll: false });
  assert.deepEqual(fileViewerKeyAction(key(']'), { activeElement: body, contentInView: true, tabIds, activeTab: 'gone' }),
    { type: 'tab', id: 'strings', scroll: false });
  assert.equal(fileViewerKeyAction(key(']'), { activeElement: body }), null);
});

test('Tab is never taken, so keyboard users can reach every control', () => {
  assert.equal(fileViewerKeyAction(key('Tab'), { activeElement: body, tabIds: ['a', 'b'], activeTab: 'a' }), null);
  const button = el('BUTTON', ['button']);
  assert.equal(fileViewerKeyAction(ev({ key: 'Tab', target: button }), { activeElement: button }), null);
});

test('] still works right after clicking a button', () => {
  const clicked = el('BUTTON', ['button']);
  assert.deepEqual(fileViewerKeyAction(ev({ key: ']', target: clicked }), { activeElement: clicked, keyboardFocused: null, contentInView: true, tabIds: ['a', 'b'], activeTab: 'a' }),
    { type: 'tab', id: 'b', scroll: false });
});

test('← goes back, except on a tab trigger focused from the keyboard, in a dialog, or with modifiers', () => {
  assert.deepEqual(fileViewerKeyAction(key('ArrowLeft'), { activeElement: body }), { type: 'back' });
  const button = el('BUTTON', ['button']);
  assert.deepEqual(fileViewerKeyAction(ev({ key: 'ArrowLeft', target: button }), { activeElement: button, keyboardFocused: button }), { type: 'back' });
  const keyboardTab = el('BUTTON', ['button', '[role="tab"]']);
  assert.equal(fileViewerKeyAction(ev({ key: 'ArrowLeft', target: keyboardTab }), { activeElement: keyboardTab, keyboardFocused: keyboardTab }), null);
  // A tab the user clicked keeps focus, but ← should still go back to the list
  const clickedTab = el('BUTTON', ['button', '[role="tab"]']);
  assert.deepEqual(fileViewerKeyAction(ev({ key: 'ArrowLeft', target: clickedTab }), { activeElement: clickedTab, keyboardFocused: null }), { type: 'back' });
  assert.equal(fileViewerKeyAction(key('ArrowLeft'), { activeElement: body, dialogOpen: true }), null);
  assert.equal(fileViewerKeyAction(key('ArrowLeft', { altKey: true }), { activeElement: body }), null);
  assert.equal(fileViewerKeyAction(key('ArrowLeft', { shiftKey: true }), { activeElement: body }), null);
});

test('clickedTabBack: ← on a clicked tab goes back before Radix sees it; keyboard-focused tabs are left alone', () => {
  const tab = el('BUTTON', ['button', '[role="tab"]']);
  assert.equal(clickedTabBack(ev({ key: 'ArrowLeft' }), { activeElement: tab, keyboardFocused: null }), true);
  assert.equal(clickedTabBack(ev({ key: 'ArrowLeft' }), { activeElement: tab, keyboardFocused: tab }), false);
  assert.equal(clickedTabBack(ev({ key: 'ArrowLeft', altKey: true }), { activeElement: tab }), false);
  assert.equal(clickedTabBack(ev({ key: 'ArrowLeft' }), { activeElement: tab, dialogOpen: true }), false);
  assert.equal(clickedTabBack(ev({ key: 'ArrowRight' }), { activeElement: tab }), false);
  assert.equal(clickedTabBack(ev({ key: 'ArrowLeft' }), { activeElement: el('BUTTON', ['button']) }), false);
  assert.equal(clickedTabBack(ev({ key: 'ArrowLeft' }), {}), false);
});

test('f and F open findings only when there are some', () => {
  assert.deepEqual(fileViewerKeyAction(key('f'), { activeElement: body, hasFindings: true }), { type: 'findings' });
  assert.deepEqual(fileViewerKeyAction(key('F', { shiftKey: true }), { activeElement: body, hasFindings: true }), { type: 'findings' });
  assert.equal(fileViewerKeyAction(key('f'), { activeElement: body }), null);
});

test('typing, IME composition and already-handled keys are ignored', () => {
  const input = el('INPUT');
  assert.equal(fileViewerKeyAction(ev({ key: 'ArrowLeft', target: input }), { activeElement: input }), null);
  assert.equal(fileViewerKeyAction(key('ArrowLeft'), { activeElement: el('DIV', ['.monaco-editor']) }), null);
  assert.equal(fileViewerKeyAction(key('ArrowLeft', { isComposing: true }), { activeElement: body }), null);
  assert.equal(fileViewerKeyAction(key('ArrowLeft', { defaultPrevented: true }), { activeElement: body }), null);
  assert.equal(fileViewerKeyAction(key('x'), { activeElement: body }), null);
});

test('isDialogOpen looks for an open modal dialog', () => {
  assert.equal(isDialogOpen(ev({ querySelector: () => ({}) })), true);
  assert.equal(isDialogOpen(ev({ querySelector: () => null })), false);
  assert.equal(isDialogOpen(undefined), false);
});
