import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'vitest';
import initSqlJs from 'sql.js';
import {
  compareCells, matchesFilter, parseFilter, quoteIdent, sqlOrderBy, sqlSummaryQueries, sqlWhere, summarizeColumn,
  summaryFromSql,
} from './tableModel.js';

const require = createRequire(import.meta.url);
const any = (/** @type {any} */ v) => v;

test('parseFilter: contains by default, = for an exact match', () => {
  assert.equal(parseFilter(''), null);
  assert.deepEqual(parseFilter('Google'), { exact: false, text: 'google' });
  assert.deepEqual(parseFilter('=Google'), { exact: true, text: 'Google' });
});

test('matchesFilter covers text, numbers, NULL and BLOB hex', () => {
  assert.equal(matchesFilter('www.Google.com', parseFilter('google')), true);
  assert.equal(matchesFilter('www.google.com', parseFilter('=google')), false);
  assert.equal(matchesFilter(10, parseFilter('=1')), false);
  assert.equal(matchesFilter(10, parseFilter('1')), true);
  assert.equal(matchesFilter(null, parseFilter('x')), false);
  assert.equal(matchesFilter(null, null), true);
  assert.equal(matchesFilter(new Uint8Array([0xab, 0xcd]), parseFilter('bcd')), true);
});

test('compareCells: numbers numerically, natural text order, empties last', () => {
  const values = ['file10', 'file2', null, 10, '9', '', 'apple', 2.5];
  assert.deepEqual([...values].sort(compareCells), [2.5, '9', 10, 'apple', 'file2', 'file10', null, '']);
});

test('summarizeColumn counts, finds the most common values and numeric ranges', () => {
  const rows = [['a', 1], ['b', 2], ['a', null], ['', 4], ['a', 5]];
  const s = summarizeColumn(rows, 0, 2);
  assert.equal(s.rows, 5);
  assert.equal(s.empty, 1);
  assert.equal(s.distinct, 2);
  assert.deepEqual(s.top, [{ value: 'a', count: 3 }, { value: 'b', count: 1 }]);
  assert.equal(s.numeric, null);
  const n = summarizeColumn(rows, 1);
  assert.deepEqual(n.numeric, { min: 1, max: 5, avg: 3, count: 4 });
  assert.equal(summarizeColumn([], 0).rows, 0);
});

test('quoteIdent escapes embedded quotes', () => {
  assert.equal(quoteIdent('we"ird'), '"we""ird"');
});

// The SQL builders run against a real SQLite (sql.js) and must agree with the JavaScript rules
const loadDb = async () => {
  const SQL = await initSqlJs({ locateFile: (f) => require.resolve(`sql.js/dist/${f}`) });
  const db = new SQL.Database();
  db.run('CREATE TABLE "my table" (host TEXT, n INTEGER, blob BLOB, "we""ird" TEXT)');
  const rows = [
    ['www.google.com', 10, new Uint8Array([0xab, 0xcd]), '50%_off'],
    ['mail.google.com', 2, null, 'x'],
    ['example.org', null, new Uint8Array([0x01]), 'y'],
    ['Example.org', 7, null, null],
  ];
  const stmt = db.prepare('INSERT INTO "my table" VALUES (?, ?, ?, ?)');
  for (const r of rows) stmt.run(any(r));
  stmt.free();
  return { db, rows, columns: ['host', 'n', 'blob', 'we"ird'] };
};

/**
 * @param {import('sql.js').Database} db
 * @param {string} sql
 * @param {string[]} [params]
 */
const query = (db, sql, params) => {
  const res = db.exec(sql, params);
  return res[0]?.values ?? [];
};

test('sqlWhere matches the same rows as the JavaScript filters', async () => {
  const { db, rows, columns } = await loadDb();
  /** @type {Array<[string, Array<{id: string, value: string}>]>} */
  const cases = [
    ['google', []],
    ['=example.org', []],
    ['', [{ id: '0', value: 'EXAMPLE' }]],
    ['', [{ id: '2', value: 'bcd' }]],
    ['', [{ id: '3', value: '%_' }]],
    ['', [{ id: '1', value: '=7' }]],
    ['org', [{ id: '1', value: '7' }]],
    ['', [{ id: '99', value: 'ignored' }, { id: '0', value: '' }]],
  ];
  for (const [g, cf] of cases) {
    const w = sqlWhere(columns, g, cf);
    const sqlHosts = query(db, `SELECT host FROM "my table" ${w.sql} ORDER BY rowid`, w.params).map(r => r[0]);
    const gf = parseFilter(g);
    const jsHosts = rows
      .filter(r => (!gf || r.some(v => matchesFilter(v, gf)))
        && cf.every(f => columns[Number(f.id)] === undefined || matchesFilter(r[Number(f.id)], parseFilter(f.value))))
      .map(r => r[0]);
    assert.deepEqual(sqlHosts, jsHosts, `global=${g} filters=${JSON.stringify(cf)}`);
  }
  db.close();
});

test('sqlOrderBy sorts with NULLs last in both directions', async () => {
  const { db, columns } = await loadDb();
  const asc = query(db, `SELECT n FROM "my table" ${sqlOrderBy(columns, [{ id: '1', desc: false }])}`).map(r => r[0]);
  const desc = query(db, `SELECT n FROM "my table" ${sqlOrderBy(columns, [{ id: '1', desc: true }])}`).map(r => r[0]);
  assert.deepEqual(asc, [2, 7, 10, null]);
  assert.deepEqual(desc, [10, 7, 2, null]);
  assert.equal(sqlOrderBy(columns, []), '');
  assert.equal(sqlOrderBy(columns, [{ id: '42', desc: false }]), '');
  db.close();
});

test('SQL column summaries agree with summarizeColumn', async () => {
  const { db, rows, columns } = await loadDb();
  for (const index of [0, 1, 2, 3]) {
    const q = sqlSummaryQueries('my table', columns[index], { sql: '', params: [] });
    const stats = query(db, q.stats.sql, q.stats.params)[0];
    const top = query(db, q.top.sql, q.top.params);
    const fromSql = summaryFromSql(stats, top);
    const fromJs = summarizeColumn(rows, index);
    assert.equal(fromSql.rows, fromJs.rows, `rows ${index}`);
    assert.equal(fromSql.empty, fromJs.empty, `empty ${index}`);
    assert.equal(fromSql.distinct, fromJs.distinct, `distinct ${index}`);
    assert.deepEqual(new Set(fromSql.top.map(t => t.value)), new Set(fromJs.top.map(t => t.value)), `top ${index}`);
    assert.deepEqual(fromSql.numeric, fromJs.numeric, `numeric ${index}`);
  }
  // With a filter
  const w = sqlWhere(columns, 'google', []);
  const q = sqlSummaryQueries('my table', 'n', w);
  const s = summaryFromSql(query(db, q.stats.sql, q.stats.params)[0], query(db, q.top.sql, q.top.params));
  assert.equal(s.rows, 2);
  assert.deepEqual(s.numeric, { min: 2, max: 10, avg: 6, count: 2 });
  db.close();
});
