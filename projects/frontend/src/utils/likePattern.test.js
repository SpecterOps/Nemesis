import assert from 'node:assert/strict';
import { test } from 'vitest';
import { containsLike, escapeLike, filterToLike, wildcardToLike } from './likePattern.js';

test('escapeLike escapes backslash, percent and underscore', () => {
  assert.equal(escapeLike('file_1'), 'file\\_1');
  assert.equal(escapeLike('100%'), '100\\%');
  assert.equal(escapeLike('C:\\Users\\a'), 'C:\\\\Users\\\\a');
  assert.equal(escapeLike('a\\_%b'), 'a\\\\\\_\\%b');
});

test('escapeLike leaves plain text and the * wildcard alone', () => {
  assert.equal(escapeLike(''), '');
  assert.equal(escapeLike('abc*.txt'), 'abc*.txt');
});

test('wildcardToLike turns * into % but keeps % and _ literal', () => {
  assert.equal(wildcardToLike('*.txt'), '%.txt');
  assert.equal(wildcardToLike('file_1*'), 'file\\_1%');
  assert.equal(wildcardToLike('50%*'), '50\\%%');
  assert.equal(wildcardToLike('C:\\Users\\*.txt'), 'C:\\\\Users\\\\%.txt');
  assert.equal(wildcardToLike('no wildcards'), 'no wildcards');
});

test('containsLike wraps escaped text in %', () => {
  assert.equal(containsLike('file_1'), '%file\\_1%');
  assert.equal(containsLike(''), '%%');
  assert.equal(containsLike('a*b'), '%a*b%');
});

test('filterToLike uses wildcards when given, substring otherwise', () => {
  assert.equal(filterToLike('host_1'), '%host\\_1%');
  assert.equal(filterToLike('host_*'), 'host\\_%');
  assert.equal(filterToLike('%'), '%\\%%');
});

// What Postgres LIKE does with the escaped pattern (backslash escape), so the tests check the meaning of
// the patterns and not only their spelling.
const likeToRegExp = (/** @type {string} */ pattern) => {
  let re = '';
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (c === '\\' && i + 1 < pattern.length) re += pattern[++i].replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    else if (c === '%') re += '.*';
    else if (c === '_') re += '.';
    else re += c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`, 's');
};

test('escaped patterns match literally: file_1 no longer matches fileX1', () => {
  const re = likeToRegExp(containsLike('file_1'));
  assert.ok(re.test('a/file_1.txt'));
  assert.ok(!re.test('a/fileX1.txt'));
  assert.ok(!likeToRegExp(containsLike('100%')).test('1000'));
  assert.ok(likeToRegExp(wildcardToLike('C:\\Users\\*')).test('C:\\Users\\bob'));
  assert.ok(!likeToRegExp(wildcardToLike('C:\\Users\\*')).test('C:/Users/bob'));
});
