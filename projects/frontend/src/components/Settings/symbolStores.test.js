import assert from 'node:assert/strict';
import { afterEach, test, vi } from 'vitest';
import {
  addStore, changeStore, checkUrl, deleteStore, insertObject, listStores, storeHost, validateStore,
} from './symbolStores.js';

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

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

test('the stores are listed, added, changed and deleted through web-api', async () => {
  const fetch = vi.fn(async () => Response.json([]));
  globalThis.fetch = /** @type {any} */ (fetch);
  await listStores();
  await addStore({ name: 'MS', url: 'https://sym.example' });
  await changeStore('My store', { auth_secret: '' });
  fetch.mockImplementationOnce(async () => new Response(null, { status: 204 }));
  assert.equal(await deleteStore('My store'), null);
  const calls = fetch.mock.calls.map((/** @type {any[]} */ [url, init]) => [url, init.method, init.body]);
  assert.deepEqual(calls, [
    ['/api/data/symbol-stores', 'GET', undefined],
    ['/api/data/symbol-stores', 'POST', JSON.stringify({ name: 'MS', url: 'https://sym.example' })],
    ['/api/data/symbol-stores/My%20store', 'PATCH', JSON.stringify({ auth_secret: '' })],
    ['/api/data/symbol-stores/My%20store', 'DELETE', undefined],
  ]);
});

test('storeHost', () => {
  assert.equal(storeHost('https://msdl.microsoft.com/download/symbols'), 'msdl.microsoft.com');
  assert.equal(storeHost('nope'), null);
});
