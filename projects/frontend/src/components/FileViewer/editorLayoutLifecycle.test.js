import assert from 'node:assert/strict';
import { test } from 'vitest';
import { createEditorLayoutLifecycle } from './editorLayoutLifecycle.js';

function fixture() {
  const listeners = new Set(), timers = new Map(), observers = new Set();
  let next = 0, layouts = 0;
  /** @type {(() => void) | null | undefined} */
  let disposed;
  const node = { isConnected: true, parentElement: { parentElement: {} } };
  class Observer {
    /** @param {() => void} callback */
    constructor(callback) { this.callback = callback; observers.add(this); }
    observe() {}
    disconnect() { observers.delete(this); }
  }
  // Only the members the lifecycle uses; the DOM node is a stand-in too
  const editor = /** @type {import('./editorLayoutLifecycle.js').LayoutEditor} */ (/** @type {unknown} */ ({
    getDomNode: () => node, layout: () => { layouts++; },
    onDidDispose: (/** @type {() => void} */ callback) => { disposed = callback; return { dispose: () => { disposed = null; } }; } }));
  const options = {
    target: { addEventListener: (/** @type {string} */ _, /** @type {() => void} */ callback) => listeners.add(callback),
      removeEventListener: (/** @type {string} */ _, /** @type {() => void} */ callback) => listeners.delete(callback) },
    ResizeObserverClass: Observer, MutationObserverClass: Observer,
    setTimer: (/** @type {() => void} */ callback) => { const id = next++; timers.set(id, callback); return id; },
    clearTimer: (/** @type {number} */ id) => timers.delete(id),
  };
  return { editor, options, listeners, timers, observers, node,
    get layouts() { return layouts; }, disposeEditor: () => disposed?.(),
    flush: () => { const pending = [...timers.values()]; timers.clear(); pending.forEach(callback => callback()); } };
}

test('repeated mounts/unmounts release every timer, resize listener and observer', () => {
  const f = fixture();
  for (let index = 0; index < 20; index++) {
    const lifecycle = createEditorLayoutLifecycle(f.editor, f.options);
    assert.equal(f.listeners.size, 1); assert.equal(f.observers.size, 2); assert.equal(f.timers.size, 1);
    lifecycle.dispose(); lifecycle.dispose();
    assert.equal(f.listeners.size, 0); assert.equal(f.observers.size, 0); assert.equal(f.timers.size, 0);
  }
  f.flush(); assert.equal(f.layouts, 0);
});

test('rapid content updates coalesce and canceled callbacks cannot lay out disposed editors', () => {
  const f = fixture(); const lifecycle = createEditorLayoutLifecycle(f.editor, f.options);
  const initial = [...f.timers.values()][0];
  lifecycle.schedule(); lifecycle.schedule();
  assert.equal(f.timers.size, 1); f.flush(); assert.equal(f.layouts, 1);
  lifecycle.schedule(); const lateResize = [...f.listeners][0]; const lateObserver = [...f.observers][0].callback;
  f.disposeEditor(); initial(); lateResize(); lateObserver(); f.flush();
  assert.equal(f.layouts, 1); assert.equal(f.listeners.size, 0); assert.equal(f.observers.size, 0);
});

test('stale or detached editors never receive layout; genuine errors remain visible', () => {
  const f = fixture(); let current = true;
  const lifecycle = createEditorLayoutLifecycle(f.editor, { ...f.options, isCurrent: () => current });
  current = false; f.flush(); assert.equal(f.layouts, 0);
  current = true; f.node.isConnected = false; lifecycle.schedule(); f.flush(); assert.equal(f.layouts, 0);
  f.node.isConnected = true; f.editor.layout = () => { throw Error('real layout failure'); };
  assert.throws(() => [...f.listeners][0](), /real layout failure/); lifecycle.dispose();
});

test('observer setup failures release already-owned resources and propagate', () => {
  const f = fixture();
  class Broken { observe() { throw Error('observe failed'); } disconnect() {} }
  assert.throws(() => createEditorLayoutLifecycle(f.editor, { ...f.options, ResizeObserverClass: Broken }), /observe failed/);
  assert.equal(f.listeners.size, 0); assert.equal(f.timers.size, 0);
});
