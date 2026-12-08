import assert from 'node:assert/strict';
import { test } from 'vitest';
import { csvColumns, padRow } from './csvTable.js';

test('columns come from the header row, widened to the longest row', () => {
  assert.deepEqual(csvColumns([['a', 'b'], ['1', '2', '3']]), ['a', 'b', 'Column 3']);
  assert.deepEqual(csvColumns([['multi\nline', ' ', 'c'], ['1']]), ['multi line', 'Column 2', 'c']);
  assert.deepEqual(csvColumns([]), []);
});

test('short rows are padded, full rows are returned as-is', () => {
  const full = ['1', '2'];
  assert.equal(padRow(full, 2), full);
  assert.deepEqual(padRow(['1'], 3), ['1', '', '']);
});
