import assert from 'node:assert/strict';
import { test } from 'vitest';
import { LosslessNumber, parseLossless, prettyJson, stringifyLossless } from './losslessJson.js';

test('integers beyond 2^53 keep every digit', () => {
  const text = '{"filetime": 133497600000000001, "luid": -9223372036854775807, "small": 42}';
  const value = parseLossless(text);
  assert.ok(value.filetime instanceof LosslessNumber);
  assert.equal(value.filetime.text, '133497600000000001');
  assert.equal(value.small, 42);
  assert.equal(
    stringifyLossless(value),
    '{\n  "filetime": 133497600000000001,\n  "luid": -9223372036854775807,\n  "small": 42\n}'
  );
  // What JSON.parse would have shown
  assert.match(JSON.stringify(JSON.parse(text)), /133497600000000000/);
});

test('numbers are written exactly as in the source', () => {
  for (const token of ['1.0', '1e2', '1E+2', '0.10', '-0', '12345678901234567890.5', '5e-324']) {
    assert.equal(stringifyLossless(parseLossless(`[${token}]`)), `[\n  ${token}\n]`);
  }
  // Plain numbers stay JS numbers
  assert.deepEqual(parseLossless('[1, -2.5, 0, 3e-7]'), [1, -2.5, 0, 3e-7]);
});

test('formatting matches JSON.stringify for ordinary data', () => {
  const samples = [
    '{"a": [1, {"b": null, "c": [true, false]}], "d": "x\\u00e9\\n\\"q\\"", "e": {}, "f": []}',
    '[]',
    '"just a string"',
    'null',
    '{"nested": {"deep": {"deeper": [1, [2, [3]]]}}}',
    '{"__proto__": {"polluted": true}, "k": 1}',
  ];
  for (const text of samples) {
    assert.equal(stringifyLossless(parseLossless(text), 2), JSON.stringify(JSON.parse(text), null, 2), text);
  }
});

test('a __proto__ key is ordinary data, not the prototype', () => {
  const value = parseLossless('{"__proto__": {"polluted": true}}');
  assert.equal(Object.getPrototypeOf(value), Object.prototype);
  assert.equal(/** @type {Record<string, unknown>} */ ({}).polluted, undefined);
  assert.deepEqual(Object.keys(value), ['__proto__']);
});

test('invalid JSON is rejected like JSON.parse', () => {
  for (const bad of ['', '{', '[1,]', '{"a" 1}', '{"a": 1} x', '01', '"unterminated', 'tru', '{a: 1}', '[1 2]', '["a\nb", 1.0]']) {
    assert.throws(() => parseLossless(bad), SyntaxError, bad);
    assert.throws(() => JSON.parse(bad), SyntaxError, bad);
  }
});

test('very deep nesting is refused instead of overflowing the stack', () => {
  // A number that needs the exact path, under deep nesting
  const deep = (/** @type {number} */ n) => '['.repeat(n) + '1.0' + ']'.repeat(n);
  assert.throws(() => parseLossless(deep(20000)), SyntaxError);
  assert.equal(prettyJson(deep(5000)), deep(5000));
  assert.doesNotThrow(() => parseLossless(deep(900)));
  // Without such a number, the native parser handles any depth
  assert.doesNotThrow(() => parseLossless('['.repeat(20000) + ']'.repeat(20000)));
});

test('risky-looking text inside strings does not leave the fast path', () => {
  const text = '{"name": "file-1e5.txt", "id": "12345678901234567890", "v": 1}';
  assert.deepEqual(parseLossless(text), JSON.parse(text));
  assert.equal(prettyJson(text), JSON.stringify(JSON.parse(text), null, 2));
});

test('prettyJson keeps non-JSON text unchanged', () => {
  assert.equal(prettyJson('not json {'), 'not json {');
  assert.equal(prettyJson('{"id":18446744073709551615}'), '{\n  "id": 18446744073709551615\n}');
});

test('plain JSON takes the native fast path with the same result', () => {
  const text = '{"a": [1, 2.5, -3], "b": "text", "c": {"d": true}}';
  assert.equal(prettyJson(text), JSON.stringify(JSON.parse(text), null, 2));
  assert.deepEqual(parseLossless(text), JSON.parse(text));
});

test('risky spellings anywhere switch to the exact path', () => {
  // 17 significant digits split by a dot, and a number next to a string that merely looks risky
  assert.equal(prettyJson('[1234567890.1234567]'), '[\n  1234567890.1234567\n]');
  assert.equal(prettyJson('["12345678901234567", 1.50]'), '[\n  "12345678901234567",\n  1.50\n]');
  assert.equal(prettyJson('[-0]'), '[\n  -0\n]');
});
