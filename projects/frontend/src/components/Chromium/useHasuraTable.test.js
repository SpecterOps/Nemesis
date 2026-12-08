// Unit tests for the Chromium/DPAPI column summaries, with Hasura stubbed. Run with: npm test
import assert from 'node:assert/strict';
import { afterEach, test } from 'vitest';
import { summarizeHasuraColumn } from './useHasuraTable.js';

const g = /** @type {any} */ (globalThis);
const realFetch = g.fetch;
afterEach(() => { g.fetch = realFetch; });

/** @type {import('./hasuraTableQuery.js').QueryColumn[]} */
const COLS = [
  { field: 'browser', label: 'Browser' },
  { field: 'is_decrypted', label: 'Decrypted', type: 'bool' },
  { field: 'times_used', label: 'Times Used', type: 'int' },
];
const NO_QUERY = { sorting: [], globalFilter: '', columnFilters: [] };

/** @typedef {{query: string, variables: Record<string, unknown>}} GraphqlBody */

/**
 * Answers each request with handler(body) and records the bodies.
 * @param {(body: GraphqlBody, n: number) => unknown} handler n counts requests from 1
 */
const stubHasura = (handler) => {
  /** @type {GraphqlBody[]} */
  const calls = [];
  g.fetch = async (/** @type {string} */ _url, /** @type {{body: string}} */ opts) => {
    const body = JSON.parse(opts.body);
    calls.push(body);
    return { ok: true, json: async () => ({ data: handler(body, calls.length) }) };
  };
  return calls;
};

test('few distinct values: every value is counted table-wide with the filter it would apply', async () => {
  const calls = stubHasura((body, n) => (n === 1
    ? {
      all: { aggregate: { count: 10 } },
      empty: { aggregate: { count: 1 } },
      distinct: { aggregate: { count: 2 } },
      values: [{ browser: 'chrome' }, { browser: 'edge' }, { browser: null }],
    }
    : { c0: { aggregate: { count: 7 } }, c1: { aggregate: { count: 2 } } }));
  const s = await summarizeHasuraColumn({
    table: 'chromium_cookies', columns: COLS, colIndex: 0, keyField: 'id', pageRows: [],
    query: { ...NO_QUERY, columnFilters: [{ id: '2', value: '3' }] },
  });
  assert.deepEqual(s, {
    rows: 10, empty: 1, distinctCapped: false, numeric: null, distinct: 2,
    top: [{ value: 'chrome', count: 7 }, { value: 'edge', count: 2 }],
  });
  assert.equal(calls.length, 2);
  assert.deepEqual(calls[0].variables.where, { times_used: { _eq: '3' } });
  assert.match(calls[0].query, /distinct_on: \[browser\]/);
  assert.deepEqual(calls[1].variables.w0, { _and: [{ times_used: { _eq: '3' } }, { browser: { _eq: 'chrome' } }] });
});

test('booleans: NULL and false count together as No, and nothing is ever empty', async () => {
  const calls = stubHasura((body, n) => (n === 1
    ? { all: { aggregate: { count: 5 } }, distinct: { aggregate: { count: 2 } }, values: [{ is_decrypted: false }, { is_decrypted: true }, { is_decrypted: null }] }
    : { c0: { aggregate: { count: 3 } }, c1: { aggregate: { count: 2 } } }));
  const s = await summarizeHasuraColumn({ table: 't', columns: COLS, colIndex: 1, query: NO_QUERY, pageRows: [] });
  assert.equal(s.empty, 0);
  assert.deepEqual(s.top, [{ value: 'No', count: 3 }, { value: 'Yes', count: 2 }]);
  assert.doesNotMatch(calls[0].query, /\$empty/);
  assert.deepEqual(calls[1].variables.w0, { _or: [{ is_decrypted: { _eq: false } }, { is_decrypted: { _is_null: true } }] });
});

test('integers get min/max/average; many distinct values fall back to the loaded page and say so', async () => {
  const values = Array.from({ length: 101 }, (_, i) => ({ times_used: i }));
  const calls = stubHasura(() => ({
    all: { aggregate: { count: 500, min: { times_used: 0 }, max: { times_used: '900' }, avg: { times_used: 12.5 } } },
    empty: { aggregate: { count: 0 } },
    distinct: { aggregate: { count: 300 } },
    values,
  }));
  const pageRows = [['a', 'Yes', 5], ['b', 'No', 5], ['c', 'No', 7]];
  const s = await summarizeHasuraColumn({ table: 't', columns: COLS, colIndex: 2, query: NO_QUERY, pageRows });
  assert.equal(calls.length, 1);
  assert.deepEqual(s.numeric, { min: 0, max: 900, avg: 12.5, count: 500 });
  assert.equal(s.distinct, 300);
  assert.deepEqual(s.top, [{ value: '5', count: 2 }, { value: '7', count: 1 }]);
  assert.equal(s.topBase, 3);
  assert.ok(s.topScope);
  assert.match(s.topScope, /on this page only \(3 rows/);
});

test('an empty result needs no value counts', async () => {
  const calls = stubHasura(() => ({
    all: { aggregate: { count: 0 } }, empty: { aggregate: { count: 0 } }, distinct: { aggregate: { count: 0 } }, values: [],
  }));
  const s = await summarizeHasuraColumn({ table: 't', columns: COLS, colIndex: 0, query: NO_QUERY, pageRows: [] });
  assert.equal(calls.length, 1);
  assert.deepEqual(s.top, []);
  assert.equal(s.rows, 0);
});

test('Hasura errors reject the summary', async () => {
  g.fetch = async () => ({ ok: true, json: async () => ({ errors: [{ message: 'field not found' }] }) });
  await assert.rejects(
    summarizeHasuraColumn({ table: 't', columns: COLS, colIndex: 0, query: NO_QUERY, pageRows: [] }),
    /field not found/,
  );
  g.fetch = async () => ({ ok: false, status: 502 });
  await assert.rejects(
    summarizeHasuraColumn({ table: 't', columns: COLS, colIndex: 0, query: NO_QUERY, pageRows: [] }),
    /502/,
  );
});
