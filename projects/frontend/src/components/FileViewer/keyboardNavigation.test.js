import assert from 'node:assert/strict';
import test from 'node:test';
import { fileViewerKeyAction, isDialogOpen } from './keyboardNavigation.js';

// Minimal stand-ins (typed any: they only carry what the helpers read)
/** Element whose closest() matches the listed selectors. @returns {any} */
const el = (tagName, matches = []) => ({
  tagName, isContentEditable: false,
  closest: (sel) => (sel.split(',').some(s => matches.includes(s.trim())) ? {} : null),
});
const body = el('BODY');
/** @returns {any} */
const key = (k, extra = {}) => ({ key: k, target: body, ...extra });
/** @param {object} e @returns {any} */
const ev = (e) => e;

test('Tab scrolls to the content, then cycles tabs (Shift+Tab backwards)', () => {
  const tabIds = ['strings', 'hex'];
  assert.deepEqual(fileViewerKeyAction(key('Tab'), { activeElement: body }), { type: 'content' });
  assert.deepEqual(fileViewerKeyAction(key('Tab'), { activeElement: body, contentInView: true, tabIds, activeTab: 'strings' }),
    { type: 'tab', id: 'hex' });
  assert.deepEqual(fileViewerKeyAction(key('Tab', { shiftKey: true }), { activeElement: body, contentInView: true, tabIds, activeTab: 'strings' }),
    { type: 'tab', id: 'hex' });
  assert.deepEqual(fileViewerKeyAction(key('Tab'), { activeElement: body, contentInView: true, tabIds, activeTab: 'gone' }),
    { type: 'tab', id: 'strings' });
});

test('Tab on a focused button or link is left to the browser', () => {
  const button = el('BUTTON', ['button']);
  assert.equal(fileViewerKeyAction(ev({ key: 'Tab', target: button }), { activeElement: button }), null);
  const link = el('A', ['a[href]']);
  assert.equal(fileViewerKeyAction(ev({ key: 'Tab', target: link }), { activeElement: link }), null);
});

test('← goes back, except on a focused tab trigger, in a dialog, or with modifiers', () => {
  assert.deepEqual(fileViewerKeyAction(key('ArrowLeft'), { activeElement: body }), { type: 'back' });
  const button = el('BUTTON', ['button']);
  assert.deepEqual(fileViewerKeyAction(ev({ key: 'ArrowLeft', target: button }), { activeElement: button }), { type: 'back' });
  const tab = el('BUTTON', ['button', '[role="tab"]']);
  assert.equal(fileViewerKeyAction(ev({ key: 'ArrowLeft', target: tab }), { activeElement: tab }), null);
  assert.equal(fileViewerKeyAction(key('ArrowLeft'), { activeElement: body, dialogOpen: true }), null);
  assert.equal(fileViewerKeyAction(key('ArrowLeft', { altKey: true }), { activeElement: body }), null);
  assert.equal(fileViewerKeyAction(key('ArrowLeft', { shiftKey: true }), { activeElement: body }), null);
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
