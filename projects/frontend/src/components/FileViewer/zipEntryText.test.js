import assert from 'node:assert/strict';
import { test } from 'vitest';
import { ZIP_MAX_TEXT_BYTES, ZIP_PREVIEW_BYTES, entryText, utf8Boundary } from './zipEntryText.js';

/** @param {string} s */
const encode = (s) => new TextEncoder().encode(s);

test('a small entry is shown whole', () => {
  assert.deepEqual(entryText(encode('int main(void) { return 0; }\n')), {
    text: 'int main(void) { return 0; }\n',
    truncated: false,
    canLoadFull: true,
  });
  assert.equal(entryText(new Uint8Array(0)).text, '');
});

test('a large entry opens on its first 10 MB and loads in full on request', () => {
  const bytes = new Uint8Array(ZIP_PREVIEW_BYTES + 5).fill(0x61); // "aaa…"
  const preview = entryText(bytes);
  assert.equal(preview.text.length, ZIP_PREVIEW_BYTES);
  assert.equal(preview.truncated, true);
  assert.equal(preview.canLoadFull, true);
  const full = entryText(bytes, true);
  assert.equal(full.text.length, ZIP_PREVIEW_BYTES + 5);
  assert.equal(full.truncated, false);
});

test('an entry beyond the full-text limit stays a preview', () => {
  const huge = { length: ZIP_MAX_TEXT_BYTES + 1, subarray: (/** @type {number} */ a, /** @type {number} */ b) => new Uint8Array(b - a).fill(0x62) };
  const shown = entryText(/** @type {any} */ (huge), true);
  assert.equal(shown.canLoadFull, false);
  assert.equal(shown.truncated, true);
  assert.equal(shown.text.length, ZIP_PREVIEW_BYTES);
});

test('the cut never splits a UTF-8 character', () => {
  const bytes = encode('ab€'); // € is 3 bytes: e2 82 ac
  assert.equal(utf8Boundary(bytes, 3), 2);
  assert.equal(utf8Boundary(bytes, 4), 2);
  assert.equal(utf8Boundary(bytes, 2), 2);
  assert.equal(utf8Boundary(bytes, 5), 5);
  assert.equal(utf8Boundary(bytes, 99), 5);
  // Invalid continuation runs don't back off forever
  assert.equal(utf8Boundary(new Uint8Array(8).fill(0x80), 6), 3);
});
