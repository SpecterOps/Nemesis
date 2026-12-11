// @vitest-environment jsdom
// Unit tests for the Chromium/DPAPI column summaries and CSV export, with web-api stubbed. Run with: npm test
import assert from 'node:assert/strict';
import { afterEach, test } from 'vitest';
import { exportServerTableToCsv, summarizeServerColumn } from './useServerTable.js';

const g = /** @type {any} */ (globalThis);
const realFetch = g.fetch;
afterEach(() => { g.fetch = realFetch; });

/** @type {import('./serverTableQuery.js').QueryColumn[]} */
const COLS = [
  { field: 'browser', label: 'Browser' },
  { field: 'is_decrypted', label: 'Decrypted', type: 'bool' },
  { field: 'times_used', label: 'Times Used', type: 'int' },
  { field: 'last_access_utc', label: 'Last Access', type: 'timestamp' },
  { field: 'plaintext_key_sha1', label: 'SHA1', type: 'bytea' },
];
const NO_QUERY = { sorting: [], globalFilter: '', columnFilters: [] };

/**
 * Answers each request with handler(url, body) and records them.
 * @param {(url: string, body: any, n: number) => unknown} handler n counts requests from 1
 */
const stubApi = (handler) => {
  /** @type {{url: string, body: any}[]} */
  const calls = [];
  g.fetch = async (/** @type {string} */ url, /** @type {{body: string}} */ opts) => {
    const body = JSON.parse(opts.body);
    calls.push({ url, body });
    const data = handler(url, body, calls.length);
    return { ok: true, status: 200, json: async () => data };
  };
  return calls;
};

test('the summary is counted by the server over every matching row', async () => {
  const calls = stubApi(() => ({
    rows: 10, empty: 1, distinct: 2, numeric: null,
    top: [{ value: 'chrome', count: 7 }, { value: 'edge', count: 2 }],
  }));
  const s = await summarizeServerColumn({
    table: 'chromium_cookies', columns: COLS, colIndex: 0, keyField: 'id',
    query: { ...NO_QUERY, columnFilters: [{ id: '2', value: '3' }] },
  });
  assert.deepEqual(s, {
    rows: 10, empty: 1, distinctCapped: false, numeric: null, distinct: 2,
    top: [{ value: 'chrome', count: 7 }, { value: 'edge', count: 2 }],
  });
  assert.equal(calls.length, 1);
  assert.match(calls[0].url, /\/api\/data\/tables\/chromium_cookies\/summary$/);
  assert.deepEqual(calls[0].body, { where: { times_used: { _eq: '3' } }, column: 'browser', top: 10 });
});

test('booleans: NULL and false count together as No, and nothing is ever empty', async () => {
  stubApi(() => ({
    rows: 5, empty: 1, distinct: 2, numeric: null,
    top: [{ value: false, count: 2 }, { value: true, count: 2 }],
  }));
  const s = await summarizeServerColumn({ table: 't', columns: COLS, colIndex: 1, query: NO_QUERY });
  assert.equal(s.empty, 0);
  assert.equal(s.distinct, 2);
  assert.deepEqual(s.top, [{ value: 'No', count: 3 }, { value: 'Yes', count: 2 }]);
});

test('integers get min/max/average over the non-empty cells', async () => {
  stubApi(() => ({
    rows: 500, empty: 20, distinct: 300, numeric: { min: 0, max: '900', avg: 12.5 },
    top: [{ value: 5, count: 40 }, { value: 7, count: 30 }],
  }));
  const s = await summarizeServerColumn({ table: 't', columns: COLS, colIndex: 2, query: NO_QUERY });
  assert.deepEqual(s.numeric, { min: 0, max: 900, avg: 12.5, count: 480 });
  assert.equal(s.distinct, 300);
  assert.deepEqual(s.top, [{ value: '5', count: 40 }, { value: '7', count: 30 }]);
  assert.equal(s.topScope, undefined);
});

test('top values show as the table shows them: timestamps in UTC seconds, bytea as hex', async () => {
  stubApi((url, body) => (body.column === 'last_access_utc'
    ? {
      rows: 4, empty: 0, distinct: 3, numeric: null,
      top: [
        { value: '2024-01-01T00:00:00.1+00:00', count: 1 },
        { value: '2024-01-01T00:00:00.9+00:00', count: 1 },
        { value: '2024-02-01T00:00:00+00:00', count: 1 },
      ],
    }
    : { rows: 1, empty: 0, distinct: 1, numeric: null, top: [{ value: '\\xAB01', count: 1 }] }));
  const t = await summarizeServerColumn({ table: 't', columns: COLS, colIndex: 3, query: NO_QUERY });
  assert.deepEqual(t.top, [{ value: '2024-01-01 00:00:00', count: 2 }, { value: '2024-02-01 00:00:00', count: 1 }]);
  const b = await summarizeServerColumn({ table: 't', columns: COLS, colIndex: 4, query: NO_QUERY });
  assert.deepEqual(b.top, [{ value: 'ab01', count: 1 }]);
});

test('server errors reject the summary', async () => {
  g.fetch = async () => ({ ok: false, status: 502, headers: new Headers(), text: async () => '', json: async () => ({}) });
  await assert.rejects(summarizeServerColumn({ table: 't', columns: COLS, colIndex: 0, query: NO_QUERY }), /502/);
});

test('CSV export pages through every row in chunks', async () => {
  const created = /** @type {string[]} */ ([]);
  const realCreate = URL.createObjectURL;
  const realRevoke = URL.revokeObjectURL;
  URL.createObjectURL = () => { created.push('blob:x'); return 'blob:x'; };
  URL.revokeObjectURL = () => {};
  try {
    const calls = stubApi((url, body) => ({
      rows: body.offset === 0 ? Array.from({ length: 2000 }, (_, i) => ({ id: i })) : [{ id: 2000 }],
    }));
    const progress = /** @type {number[]} */ ([]);
    const n = await exportServerTableToCsv({
      table: 'chromium_logins', fields: ['id'], where: {}, orderBy: [{ id: 'asc' }],
      headers: ['ID'], toCsvRow: (r) => [String(r.id)], filename: 'x.csv', onProgress: (p) => progress.push(p),
    });
    assert.equal(n, 2001);
    assert.deepEqual(progress, [2000, 2001]);
    assert.deepEqual(calls.map(c => c.body.offset), [0, 2000]);
    assert.match(calls[0].url, /\/api\/data\/tables\/chromium_logins\/rows$/);
    assert.deepEqual(calls[0].body.columns, ['id']);
    assert.equal(created.length, 1);
  } finally {
    URL.createObjectURL = realCreate;
    URL.revokeObjectURL = realRevoke;
  }
});
