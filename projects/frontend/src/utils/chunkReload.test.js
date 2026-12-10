import assert from 'node:assert/strict';
import { describe, it, vi } from 'vitest';

import { importWithReload, isChunkLoadError, reloadOnce } from './chunkReload.js';

/** A Storage stand-in. */
const memory = () => {
  /** @type {Map<string, string>} */
  const items = new Map();
  return /** @type {Storage} */ (/** @type {unknown} */ ({
    getItem: (/** @type {string} */ k) => items.get(k) ?? null,
    setItem: (/** @type {string} */ k, /** @type {string} */ v) => void items.set(k, v),
  }));
};

describe('reloading after a rebuild', () => {
  it('recognizes a page that failed to load its code', () => {
    assert.equal(isChunkLoadError(new TypeError('Failed to fetch dynamically imported module: /assets/FileList-abc.js')), true);
    assert.equal(isChunkLoadError(new Error('Network down')), false);
  });

  it('reloads once, and not again within a minute', () => {
    const storage = memory();
    const reload = vi.fn();
    assert.equal(reloadOnce({ storage, reload, now: 1_000_000 }), true);
    assert.equal(reloadOnce({ storage, reload, now: 1_030_000 }), false);
    assert.equal(reload.mock.calls.length, 1);
    // Much later, a new build again
    assert.equal(reloadOnce({ storage, reload, now: 1_000_000 + 120_000 }), true);
  });

  it('reloads for missing page code, and passes other failures on', async () => {
    const reload = vi.fn(() => true);
    const gone = importWithReload(() => Promise.reject(new TypeError('Failed to fetch dynamically imported module: x')), reload);
    const settled = await Promise.race([gone().then(() => 'settled', () => 'settled'), new Promise((r) => setTimeout(() => r('waiting'), 20))]);
    assert.equal(settled, 'waiting');
    assert.equal(reload.mock.calls.length, 1);
    const broken = importWithReload(() => Promise.reject(new Error('syntax')), reload);
    await assert.rejects(broken(), /syntax/);
  });

  it('passes the failure on when it already reloaded', async () => {
    const gone = importWithReload(() => Promise.reject(new TypeError('Failed to fetch dynamically imported module: x')), () => false);
    await assert.rejects(gone(), /Failed to fetch/);
  });
});
