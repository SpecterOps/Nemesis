import assert from 'node:assert/strict';
import { test } from 'vitest';
import { inspect } from 'node:util';
import {
  DEFAULT_EXPIRATION_DAYS,
  MAX_EXPIRATION_DAYS,
  MAX_TIMER_DELAY_MS,
  expirationDate,
  msUntilDatePasses,
  normalizeExpiration,
  parseExpirationDate,
  parseExpirationDays,
} from './dataExpiration.js';

const NOW = new Date('2026-06-01T12:00:00Z').getTime();
const DAY = 24 * 60 * 60 * 1000;

test('parseExpirationDays accepts whole day counts in range', () => {
  assert.equal(parseExpirationDays('30'), '30');
  assert.equal(parseExpirationDays(' 7 '), '7');
  assert.equal(parseExpirationDays('007'), '7');
  assert.equal(parseExpirationDays(5), '5');
  assert.equal(parseExpirationDays('1'), '1');
  assert.equal(parseExpirationDays(String(MAX_EXPIRATION_DAYS)), String(MAX_EXPIRATION_DAYS));
});

test('parseExpirationDays rejects empty, NaN, zero, negative, fractional and huge values', () => {
  for (const bad of ['', '   ', 'abc', '0', '-5', '1.5', '1e3', '12abc', String(MAX_EXPIRATION_DAYS + 1),
    '999999999999', undefined, null, NaN, Infinity, -1, 2.5, {}, []]) {
    assert.equal(parseExpirationDays(bad), null, `expected ${inspect(bad)} to be rejected`);
  }
});

test('parseExpirationDate accepts future dates, including datetime-local values', () => {
  assert.equal(parseExpirationDate('2027-01-01T10:00', NOW), '2027-01-01T10:00');
  assert.equal(parseExpirationDate('2026-06-01T12:00:01Z', NOW), '2026-06-01T12:00:01Z');
});

test('parseExpirationDate rejects cleared, invalid and past dates', () => {
  for (const bad of ['', '  ', 'not a date', '2026-13-45T99:99', '2020-01-01T00:00', '2026-06-01T12:00:00Z',
    undefined, null, 12345]) {
    assert.equal(parseExpirationDate(bad, NOW), null, `expected ${inspect(bad)} to be rejected`);
  }
});

test('normalizeExpiration keeps a valid future date and clears days', () => {
  assert.deepEqual(normalizeExpiration({ days: '30', date: '2027-01-01T10:00' }, NOW), { days: '', date: '2027-01-01T10:00' });
});

test('normalizeExpiration keeps valid days', () => {
  assert.deepEqual(normalizeExpiration({ days: '30', date: '' }, NOW), { days: '30', date: '' });
});

test('normalizeExpiration falls back to the default days for a cleared picker (the reported bug)', () => {
  assert.deepEqual(normalizeExpiration({ days: '', date: '' }, NOW), { days: DEFAULT_EXPIRATION_DAYS, date: '' });
  assert.deepEqual(normalizeExpiration({ days: undefined, date: '' }, NOW), { days: DEFAULT_EXPIRATION_DAYS, date: '' });
});

test('normalizeExpiration falls back for past or invalid dates and bad days', () => {
  assert.deepEqual(normalizeExpiration({ days: '', date: '2020-01-01T00:00' }, NOW), { days: DEFAULT_EXPIRATION_DAYS, date: '' });
  assert.deepEqual(normalizeExpiration({ days: '', date: 'garbage' }, NOW), { days: DEFAULT_EXPIRATION_DAYS, date: '' });
  assert.deepEqual(normalizeExpiration({ days: 'NaN' }, NOW), { days: DEFAULT_EXPIRATION_DAYS, date: '' });
  assert.deepEqual(normalizeExpiration({ days: '-3', date: null }, NOW), { days: DEFAULT_EXPIRATION_DAYS, date: '' });
  assert.deepEqual(normalizeExpiration({}, NOW), { days: DEFAULT_EXPIRATION_DAYS, date: '' });
});

test('a past date falls back to the days the user had, if those are valid', () => {
  assert.deepEqual(normalizeExpiration({ days: '14', date: '2020-01-01T00:00' }, NOW), { days: '14', date: '' });
});

test('expirationDate always gives a valid future Date that serialises', () => {
  const cases = [
    { days: '', date: '' },
    { days: undefined, date: '' },
    { days: 'abc' },
    { days: '0' },
    { days: '999999999999' },
    { days: '', date: '2020-01-01T00:00' },
    { days: '', date: 'garbage' },
    { days: '30' },
    { date: '2027-01-01T10:00:00Z' },
  ];
  for (const setting of cases) {
    const result = expirationDate(setting, NOW);
    assert.ok(Number.isFinite(result.getTime()), JSON.stringify(setting));
    assert.ok(result.getTime() > NOW, JSON.stringify(setting));
    assert.doesNotThrow(() => result.toISOString());
  }
  assert.equal(expirationDate({ date: '2027-01-01T10:00:00Z' }, NOW).toISOString(), '2027-01-01T10:00:00.000Z');
  // Calendar days in local time, so allow an hour for a daylight saving change
  const near = (/** @type {number} */ actual, /** @type {number} */ expected) => assert.ok(Math.abs(actual - expected) <= 60 * 60 * 1000, `${actual} vs ${expected}`);
  near(expirationDate({ days: '30' }, NOW).getTime(), NOW + 30 * DAY);
  near(expirationDate({ days: '' }, NOW).getTime(), NOW + Number(DEFAULT_EXPIRATION_DAYS) * DAY);
  // The largest allowed day count still gives a valid Date
  assert.doesNotThrow(() => expirationDate({ days: String(MAX_EXPIRATION_DAYS) }, NOW).toISOString());
});

test('msUntilDatePasses', () => {
  assert.equal(msUntilDatePasses('', NOW), null);
  assert.equal(msUntilDatePasses('2026-06-01T12:00:05Z', NOW), 5000);
  assert.equal(msUntilDatePasses('2020-01-01T00:00:00Z', NOW), 0);
  assert.equal(msUntilDatePasses('garbage', NOW), 0);
  assert.equal(msUntilDatePasses('2030-01-01T00:00:00Z', NOW), MAX_TIMER_DELAY_MS);
});
