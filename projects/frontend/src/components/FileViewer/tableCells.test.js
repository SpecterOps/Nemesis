import assert from 'node:assert/strict';
import test from 'node:test';
import {
  cellCopyText, cellDisplay, clampColumnWidth, fitColumnWidth, initialColumnWidths, MAX_AUTO_COLUMN_WIDTH,
  MAX_COLUMN_WIDTH, MAX_DISPLAY_BYTES, MAX_DISPLAY_CHARS, MIN_COLUMN_WIDTH, toHex,
} from './sqliteCells.js';

test('BLOBs show as bounded hex with their size and copy as full hex', () => {
  const small = new Uint8Array([0x76, 0x31, 0x30, 0x0a]);
  assert.deepEqual(cellDisplay(small), { text: '7631300A', note: '4 B', clipped: false });
  assert.equal(cellCopyText(small), '7631300A');

  const big = new Uint8Array(300).map((_, i) => i % 256);
  const d = cellDisplay(big);
  assert.equal(d.text, `${toHex(big, MAX_DISPLAY_BYTES)}…`);
  assert.equal(d.text.length, MAX_DISPLAY_BYTES * 2 + 1);
  assert.equal(d.note, '300 B');
  assert.equal(d.clipped, true);
  assert.equal(cellCopyText(big).length, 600);
  // Never the old JSON.stringify(Uint8Array) form ({"0":118,...})
  assert.ok(!d.text.includes('"0"'));
});

test('long strings are shown clipped but copied in full', () => {
  const s = 'x'.repeat(MAX_DISPLAY_CHARS + 10);
  assert.equal(cellDisplay(s).text.length, MAX_DISPLAY_CHARS + 1);
  assert.equal(cellDisplay(s).clipped, true);
  assert.equal(cellCopyText(s), s);
  assert.deepEqual(cellDisplay('short'), { text: 'short', clipped: false });
});

test('NULL, numbers and empty values', () => {
  assert.deepEqual(cellDisplay(null), { text: 'NULL', isNull: true, clipped: false });
  assert.equal(cellCopyText(null), '');
  assert.equal(cellDisplay(0).text, '0');
  assert.equal(cellCopyText(13371337), '13371337');
  assert.equal(cellDisplay('').text, '');
  assert.deepEqual(cellDisplay(new Uint8Array()), { text: '', note: '0 B', clipped: false });
});

test('column widths fit the content within bounds', () => {
  const rows = [['a', 'x'.repeat(2000)], ['bb', 'y']];
  const [narrow, wide] = initialColumnWidths(['id', 'encrypted_value'], rows);
  assert.ok(narrow >= MIN_COLUMN_WIDTH && narrow < 100, `narrow=${narrow}`);
  assert.equal(wide, MAX_AUTO_COLUMN_WIDTH);
  // The header alone sets a lower bound
  assert.ok(fitColumnWidth('a_very_long_column_name', [[1]], 0) > 150);
  // Fitting with a larger cap grows past the auto width
  assert.ok(fitColumnWidth('v', rows, 1, 900) > MAX_AUTO_COLUMN_WIDTH);
  assert.deepEqual(initialColumnWidths([], []), []);
});

test('clampColumnWidth keeps widths usable', () => {
  assert.equal(clampColumnWidth(5), MIN_COLUMN_WIDTH);
  assert.equal(clampColumnWidth(1e9), MAX_COLUMN_WIDTH);
  assert.equal(clampColumnWidth(NaN), MIN_COLUMN_WIDTH);
  assert.equal(clampColumnWidth(120.4), 120);
});
