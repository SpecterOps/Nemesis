// Vitest setup for component tests (jsdom): what jsdom lacks, and unmounting rendered trees between tests.
import { cleanup } from '@testing-library/react';
import { afterEach } from 'vitest';

if (typeof window !== 'undefined') {
  // jsdom implements neither; the chatbot scrolls to its last message and Radix observes element sizes
  window.HTMLElement.prototype.scrollIntoView ??= () => {};
  globalThis.ResizeObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
  // Node 25's own localStorage global (a stub without --localstorage-file) hides jsdom's: use jsdom's
  const dom = /** @type {{ jsdom?: { window: Window } }} */ (globalThis).jsdom;
  if (dom) {
    for (const name of /** @type {const} */ (['localStorage', 'sessionStorage'])) {
      Object.defineProperty(globalThis, name, { value: dom.window[name], configurable: true, writable: true });
    }
  }
  afterEach(cleanup);
}
