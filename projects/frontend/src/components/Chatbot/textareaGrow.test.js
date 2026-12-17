// @vitest-environment jsdom
import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { boxHeight, fitTextarea, MAX_ROWS } from './textareaGrow.js';

describe('boxHeight', () => {
  it('is one line for empty or short text', () => {
    assert.deepEqual(boxHeight(0, 24, 20), { height: 44, scrolls: false });
    assert.deepEqual(boxHeight(44, 24, 20), { height: 44, scrolls: false });
  });

  it('grows with the content', () => {
    assert.deepEqual(boxHeight(92, 24, 20), { height: 92, scrolls: false });
  });

  it('stops at eight rows and then scrolls', () => {
    assert.equal(MAX_ROWS, 8);
    const max = 24 * 8 + 20;
    assert.deepEqual(boxHeight(max, 24, 20), { height: max, scrolls: false });
    assert.deepEqual(boxHeight(max + 1, 24, 20), { height: max, scrolls: true });
    assert.deepEqual(boxHeight(5000, 24, 20), { height: max, scrolls: true });
  });
});

describe('fitTextarea', () => {
  /** @param {number} scrollHeight */
  const box = (scrollHeight) => {
    const el = document.createElement('textarea');
    el.style.lineHeight = '24px';
    el.style.paddingTop = '10px';
    el.style.paddingBottom = '10px';
    Object.defineProperty(el, 'scrollHeight', { value: scrollHeight });
    return el;
  };

  it('sets the height from scrollHeight', () => {
    const el = box(92);
    fitTextarea(el);
    assert.equal(el.style.height, '92px');
    assert.equal(el.style.overflowY, 'hidden');
  });

  it('caps the height and scrolls past it', () => {
    const el = box(900);
    fitTextarea(el);
    assert.equal(el.style.height, `${24 * 8 + 20}px`);
    assert.equal(el.style.overflowY, 'auto');
  });
});
