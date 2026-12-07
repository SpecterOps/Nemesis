import assert from 'node:assert/strict';
import { test } from 'vitest';
import { LIST_STORES, checkUrl, insertObject, storeHost, validateStore } from './symbolStores.js';

test('checkUrl accepts http(s) store URLs and drops a trailing slash', () => {
  assert.deepEqual(checkUrl(' https://msdl.microsoft.com/download/symbols/ '), {
    url: 'https://msdl.microsoft.com/download/symbols',
  });
  assert.deepEqual(checkUrl('http://sym.example:8080/s'), { url: 'http://sym.example:8080/s' });
});

test('checkUrl rejects other URLs', () => {
  for (const url of ['', 'msdl.microsoft.com', 'ftp://s.example', 'https://u:p@s.example', 'https://s.example/?t=1', 'https://s.example/#x']) {
    assert.ok(checkUrl(url).error, url);
  }
});

test('validateStore checks each given field', () => {
  assert.deepEqual(validateStore({ name: 'Microsoft', url: 'https://msdl.microsoft.com/download/symbols', priority: 10, auth_type: 'none' }), {});
  const errors = validateStore({ name: '../x', url: 'nope', priority: -1, auth_type: 'digest' });
  assert.deepEqual(Object.keys(errors).sort(), ['auth_type', 'name', 'priority', 'url']);
  assert.ok(validateStore({ name: 'Corp' }, ['Corp']).name.includes('exists'));
  assert.deepEqual(validateStore({ priority: '20' }), {}); // edits validate only what changed
});

test('insertObject sends the secret only with an auth type', () => {
  const base = { name: ' Corp ', url: 'https://sym.corp.example/', priority: '5', enabled: true };
  assert.deepEqual(insertObject({ ...base, auth_type: 'bearer', secret: 'tok' }), {
    name: 'Corp',
    url: 'https://sym.corp.example',
    enabled: true,
    priority: 5,
    auth_type: 'bearer',
    auth_secret: 'tok',
  });
  assert.equal('auth_secret' in insertObject({ ...base, auth_type: 'none', secret: 'tok' }), false);
});

test('the secret is never queried back', () => {
  assert.equal(LIST_STORES.includes('auth_secret'), false);
  assert.ok(LIST_STORES.includes('has_secret'));
});

test('storeHost', () => {
  assert.equal(storeHost('https://msdl.microsoft.com/download/symbols'), 'msdl.microsoft.com');
  assert.equal(storeHost('nope'), null);
});
