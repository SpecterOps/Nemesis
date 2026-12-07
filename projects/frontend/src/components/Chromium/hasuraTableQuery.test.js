// Unit tests for the Chromium/DPAPI table query builders. Run with: npm test (no browser, no network)
import assert from 'node:assert/strict';
import { test } from 'vitest';
import {
  andWhere, buildHasuraOrderBy, buildHasuraWhere, cellValue, columnCondition, displayedValues, emptyCondition,
  formatBytea, formatTimestamp, hexPrefixRange, NO_MATCH, paramsFromQuery, queryFromParams, timestampPrefixRange,
  unmatchableFilters, uuidPrefixRange,
} from './hasuraTableQuery.js';

/** @type {import('./hasuraTableQuery.js').QueryColumn[]} */
const COLS = [
  { field: 'originating_object_id', label: 'Object ID', type: 'uuid' },
  { field: 'is_decrypted', label: 'Decrypted', type: 'bool' },
  { field: 'source', label: 'Source' },
  { field: 'times_used', label: 'Times Used', type: 'int' },
  { field: 'last_access_utc', label: 'Last Access', type: 'timestamp' },
  { field: 'plaintext_key_sha1', label: 'SHA1', type: 'bytea' },
  { field: 'domain_controller', label: 'DC', urlParam: 'dc' },
];
const NONE = { id: { _is_null: true } };
const DEFAULT_SORT = { field: 'last_access_utc', desc: true };

test('text filters: contains is _ilike with LIKE wildcards escaped, = is exact', () => {
  assert.deepEqual(columnCondition(COLS[2], 'Host'), { source: { _ilike: '%host%' } });
  assert.deepEqual(columnCondition(COLS[2], '50%_a\\b'), { source: { _ilike: '%50\\%\\_a\\\\b%' } });
  assert.deepEqual(columnCondition(COLS[2], '=Host1'), { source: { _eq: 'Host1' } });
  assert.deepEqual(columnCondition(COLS[2], '='), { source: { _eq: '' } });
  assert.equal(columnCondition(COLS[2], ''), null);
});

test('int filters need an integer', () => {
  assert.deepEqual(columnCondition(COLS[3], ' 42 '), { times_used: { _eq: '42' } });
  assert.deepEqual(columnCondition(COLS[3], '=-1'), { times_used: { _eq: '-1' } });
  assert.equal(columnCondition(COLS[3], '4.5'), NO_MATCH);
  assert.equal(columnCondition(COLS[3], 'abc'), NO_MATCH);
});

test('bool filters match Yes/No prefixes and true/false; No includes NULL', () => {
  const yes = { is_decrypted: { _eq: true } };
  const no = { _or: [{ is_decrypted: { _eq: false } }, { is_decrypted: { _is_null: true } }] };
  assert.deepEqual(columnCondition(COLS[1], 'y'), yes);
  assert.deepEqual(columnCondition(COLS[1], 'true'), yes);
  assert.deepEqual(columnCondition(COLS[1], '=Yes'), yes);
  assert.deepEqual(columnCondition(COLS[1], 'no'), no);
  assert.deepEqual(columnCondition(COLS[1], 'FALSE'), no);
  assert.deepEqual(columnCondition(COLS[1], '=No'), no);
  assert.equal(columnCondition(COLS[1], 'maybe'), NO_MATCH);
  assert.equal(columnCondition(COLS[1], '=Y'), NO_MATCH);
});

test('timestamp filters are UTC ranges for a leading part of the displayed value', () => {
  assert.deepEqual(columnCondition(COLS[4], '2024'), {
    last_access_utc: { _gte: '2024-01-01T00:00:00.000Z', _lt: '2025-01-01T00:00:00.000Z' },
  });
  assert.deepEqual(timestampPrefixRange('2024-12'), { start: '2024-12-01T00:00:00.000Z', end: '2025-01-01T00:00:00.000Z' });
  assert.deepEqual(timestampPrefixRange('2024-02-28'), { start: '2024-02-28T00:00:00.000Z', end: '2024-02-29T00:00:00.000Z' });
  assert.deepEqual(timestampPrefixRange('2024-05-03T23'), { start: '2024-05-03T23:00:00.000Z', end: '2024-05-04T00:00:00.000Z' });
  assert.deepEqual(timestampPrefixRange('2024-05-03 12:30'), { start: '2024-05-03T12:30:00.000Z', end: '2024-05-03T12:31:00.000Z' });
  assert.deepEqual(columnCondition(COLS[4], '=2024-05-03 12:30:59'), {
    last_access_utc: { _gte: '2024-05-03T12:30:59.000Z', _lt: '2024-05-03T12:31:00.000Z' },
  });
  assert.deepEqual(timestampPrefixRange('1601-01-01'), { start: '1601-01-01T00:00:00.000Z', end: '1601-01-02T00:00:00.000Z' });
  assert.equal(timestampPrefixRange('0050')?.start, '0050-01-01T00:00:00.000Z');
});

test('timestamp filters reject text that is not a leading part of a timestamp', () => {
  assert.equal(timestampPrefixRange('2024-0'), null);
  assert.equal(timestampPrefixRange('2024-13'), null);
  assert.equal(timestampPrefixRange('2023-02-30'), null);
  assert.equal(timestampPrefixRange('2024-05-03 24'), null);
  assert.equal(timestampPrefixRange('yesterday'), null);
  assert.equal(columnCondition(COLS[4], 'May'), NO_MATCH);
  // Exact needs the full second
  assert.equal(columnCondition(COLS[4], '=2024-05-03'), NO_MATCH);
});

test('uuid filters: prefix of the hex digits, or exact', () => {
  assert.deepEqual(uuidPrefixRange('96a46bd6'), {
    gte: '96a46bd6-0000-0000-0000-000000000000', lte: '96a46bd6-ffff-ffff-ffff-ffffffffffff',
  });
  assert.deepEqual(uuidPrefixRange('96A46BD6-92'), {
    gte: '96a46bd6-9200-0000-0000-000000000000', lte: '96a46bd6-92ff-ffff-ffff-ffffffffffff',
  });
  assert.deepEqual(columnCondition(COLS[0], '=96A46BD6-92ED-4087-B75A-2F0485BFAD1F'), {
    originating_object_id: { _eq: '96a46bd6-92ed-4087-b75a-2f0485bfad1f' },
  });
  assert.equal(columnCondition(COLS[0], 'chrome'), NO_MATCH);
  assert.equal(columnCondition(COLS[0], '=96a46bd6'), NO_MATCH);
  assert.equal(uuidPrefixRange('0'.repeat(33)), null);
});

test('bytea filters: hex prefix as a byte range, or exact', () => {
  assert.deepEqual(hexPrefixRange('78'), { gte: '\\x78', lt: '\\x79' });
  assert.deepEqual(hexPrefixRange('7'), { gte: '\\x70', lt: '\\x80' });
  assert.deepEqual(hexPrefixRange('12ff'), { gte: '\\x12ff', lt: '\\x13' });
  assert.deepEqual(hexPrefixRange('ff'), { gte: '\\xff', lt: null });
  assert.equal(hexPrefixRange('xyz'), null);
  assert.deepEqual(columnCondition(COLS[5], 'AB'), { plaintext_key_sha1: { _gte: '\\xab', _lt: '\\xac' } });
  assert.deepEqual(columnCondition(COLS[5], 'f'), { plaintext_key_sha1: { _gte: '\\xf0' } });
  assert.deepEqual(columnCondition(COLS[5], '=00FF'), { plaintext_key_sha1: { _eq: '\\x00ff' } });
  assert.equal(columnCondition(COLS[5], '=abc'), NO_MATCH);
  assert.equal(columnCondition(COLS[5], 'not hex'), NO_MATCH);
});

test('buildHasuraWhere: search ORs the columns it can match, filters AND together', () => {
  assert.deepEqual(buildHasuraWhere(COLS, { globalFilter: '', columnFilters: [] }), {});
  assert.deepEqual(buildHasuraWhere(COLS, { globalFilter: 'Corp', columnFilters: [] }), {
    _or: [
      { source: { _ilike: '%corp%' } },
      { domain_controller: { _ilike: '%corp%' } },
    ],
  });
  // A number also matches the int column, a year the timestamp, hex the uuid and bytea prefixes
  const w = /** @type {{ _or: object[] }} */ (buildHasuraWhere(COLS, { globalFilter: '2024', columnFilters: [] }));
  assert.deepEqual(w._or.map(c => Object.keys(c)[0]), [
    'originating_object_id', 'source', 'times_used', 'last_access_utc', 'plaintext_key_sha1', 'domain_controller',
  ]);
  assert.deepEqual(
    buildHasuraWhere(COLS, { globalFilter: '', columnFilters: [{ id: '2', value: 'a' }, { id: '6', value: '=b' }, { id: '99', value: 'x' }] }),
    { _and: [{ source: { _ilike: '%a%' } }, { domain_controller: { _eq: 'b' } }] },
  );
  assert.deepEqual(
    buildHasuraWhere(COLS, { globalFilter: '', columnFilters: [{ id: '3', value: '7' }] }),
    { times_used: { _eq: '7' } },
  );
});

test('buildHasuraWhere: a filter that cannot match its column matches no rows', () => {
  assert.deepEqual(buildHasuraWhere(COLS, { globalFilter: '', columnFilters: [{ id: '3', value: 'abc' }] }), NONE);
  assert.deepEqual(buildHasuraWhere([COLS[3]], { globalFilter: 'abc', columnFilters: [] }), NONE);
  assert.deepEqual(buildHasuraWhere([COLS[3]], { globalFilter: 'abc', columnFilters: [] }, 'pk'), { pk: { _is_null: true } });
});

test('buildHasuraOrderBy: sort rules with NULLs last, a default, and the key as tiebreaker', () => {
  assert.deepEqual(buildHasuraOrderBy(COLS, [], DEFAULT_SORT), [{ last_access_utc: 'desc_nulls_last' }, { id: 'desc' }]);
  assert.deepEqual(
    buildHasuraOrderBy(COLS, [{ id: '2', desc: false }, { id: '3', desc: true }], DEFAULT_SORT),
    [{ source: 'asc_nulls_last' }, { times_used: 'desc_nulls_last' }, { id: 'asc' }],
  );
  assert.deepEqual(
    buildHasuraOrderBy([{ field: 'id', label: 'ID', type: /** @type {const} */ ('int') }], [{ id: '0', desc: true }], DEFAULT_SORT),
    [{ id: 'desc_nulls_last' }],
  );
  // Unknown column ids fall back to the default
  assert.deepEqual(buildHasuraOrderBy(COLS, [{ id: '42', desc: false }], DEFAULT_SORT), [{ last_access_utc: 'desc_nulls_last' }, { id: 'desc' }]);
});

test('queryFromParams reads filters, search and sort; old * wildcards at the ends become contains', () => {
  const q = queryFromParams(new URLSearchParams('source=*corp*&dc=dc01&q=admin&sort_column=source,times_used&sort_direction=asc,desc'), COLS, DEFAULT_SORT);
  assert.deepEqual(q, {
    sorting: [{ id: '2', desc: false }, { id: '3', desc: true }],
    globalFilter: 'admin',
    columnFilters: [{ id: '2', value: 'corp' }, { id: '6', value: 'dc01' }],
  });
});

test('queryFromParams ignores unknown sort columns and empty params, using the default sort', () => {
  const q = queryFromParams(new URLSearchParams('sort_column=bogus&sort_direction=asc&source=&host_key=x'), COLS, DEFAULT_SORT);
  assert.deepEqual(q, { sorting: [{ id: '4', desc: true }], globalFilter: '', columnFilters: [] });
  // A single direction applies to every column
  assert.deepEqual(
    queryFromParams(new URLSearchParams('sort_column=source,source,times_used&sort_direction=desc'), COLS, DEFAULT_SORT).sorting,
    [{ id: '2', desc: true }, { id: '3', desc: true }],
  );
});

test('paramsFromQuery round-trips through queryFromParams and keeps only the tab parameter', () => {
  const query = {
    sorting: [{ id: '3', desc: true }],
    globalFilter: 'x y',
    columnFilters: [{ id: '6', value: '=dc01' }, { id: '2', value: '' }],
  };
  const params = paramsFromQuery(query, COLS, new URLSearchParams('tab=masterKeys&host_key=old'));
  assert.equal(params.toString(), 'tab=masterKeys&q=x+y&dc=%3Ddc01&sort_column=times_used&sort_direction=desc');
  assert.deepEqual(queryFromParams(params, COLS, DEFAULT_SORT), {
    sorting: [{ id: '3', desc: true }], globalFilter: 'x y', columnFilters: [{ id: '6', value: '=dc01' }],
  });
  assert.equal(paramsFromQuery({ sorting: [], globalFilter: '', columnFilters: [] }, COLS).toString(), '');
});

test('cell values: booleans as Yes/No, timestamps as UTC seconds, bytea as hex', () => {
  assert.equal(cellValue(COLS[1], true), 'Yes');
  assert.equal(cellValue(COLS[1], null), 'No');
  assert.equal(cellValue(COLS[4], '2026-03-31T21:21:13.568822+00:00'), '2026-03-31 21:21:13');
  assert.equal(cellValue(COLS[4], '2026-03-31T23:30:00+02:00'), '2026-03-31 21:30:00');
  assert.equal(cellValue(COLS[4], null), null);
  assert.equal(formatTimestamp('not a date'), 'not a date');
  assert.equal(cellValue(COLS[5], '\\x78549BBD'), '78549bbd');
  assert.equal(formatBytea(null), null);
  assert.equal(cellValue(COLS[2], undefined), null);
  assert.equal(cellValue(COLS[3], 0), 0);
});

test('summary helpers: empty conditions per type, AND-ing, and grouping by displayed value', () => {
  assert.deepEqual(emptyCondition(COLS[2]), { _or: [{ source: { _is_null: true } }, { source: { _eq: '' } }] });
  assert.deepEqual(emptyCondition(COLS[3]), { times_used: { _is_null: true } });
  assert.equal(emptyCondition(COLS[1]), null);
  assert.deepEqual(andWhere({}, { a: 1 }), { a: 1 });
  assert.deepEqual(andWhere({ b: 2 }, null), { b: 2 });
  assert.deepEqual(andWhere({ b: 2 }, { a: 1 }), { _and: [{ b: 2 }, { a: 1 }] });
  assert.deepEqual(displayedValues(COLS[1], [true, false, null]), ['Yes', 'No']);
  assert.deepEqual(displayedValues(COLS[2], ['a', '', null, 'b', 'a']), ['a', 'b']);
  assert.deepEqual(displayedValues(COLS[4], ['2024-01-01T00:00:00.1+00:00', '2024-01-01T00:00:00.9+00:00']), ['2024-01-01 00:00:00']);
});

test('unmatchableFilters explains filters that cannot match their column type', () => {
  assert.deepEqual(unmatchableFilters(COLS, [{ id: '3', value: 'abc' }, { id: '2', value: 'abc' }, { id: '1', value: 'maybe' }]), [
    'Times Used needs a whole number', 'Decrypted needs Yes or No',
  ]);
  assert.deepEqual(unmatchableFilters(COLS, [{ id: '3', value: '5' }, { id: '42', value: 'x' }, { id: '4', value: '' }]), []);
  assert.deepEqual(unmatchableFilters(COLS, undefined), []);
});
