import assert from 'node:assert/strict';
import { test } from 'vitest';
import {
  getStorageWarningSnoozeUntil, isStorageWarningDismissed, saveStorageWarningDismissal,
  snoozeStorageWarning,
} from './storageWarningDismissal.js';

const storage = () => {
  /** @type {Map<string, string>} */
  const entries = new Map();
  return {
    getItem: (/** @type {string} */ key) => entries.get(key) ?? null,
    setItem: (/** @type {string} */ key, /** @type {string} */ value) => entries.set(key, value),
  };
};
const browser = () => ({ localStorage: storage(), sessionStorage: storage() });

test('close persists within the tab, including navigation and reloads', () => {
  const tab = browser();
  assert.equal(isStorageWarningDismissed(tab), false);
  saveStorageWarningDismissal(false, tab);
  assert.equal(isStorageWarningDismissed(tab), true);
  assert.equal(isStorageWarningDismissed({ ...tab }), true);
  assert.equal(isStorageWarningDismissed({ ...tab, sessionStorage: storage() }), false);
});

test('do not show again survives a new tab using the same browser storage', () => {
  const tab = browser();
  saveStorageWarningDismissal(true, tab);
  assert.equal(isStorageWarningDismissed({ ...tab, sessionStorage: storage() }), true);
  assert.equal(isStorageWarningDismissed(browser()), false);
});

test('restricted storage and server rendering never throw', () => {
  const restricted = {};
  for (const name of ['localStorage', 'sessionStorage']) {
    Object.defineProperty(restricted, name, { get() { throw new Error('Storage disabled'); } });
  }
  assert.equal(isStorageWarningDismissed(restricted), false);
  assert.doesNotThrow(() => saveStorageWarningDismissal(false, restricted));
  assert.doesNotThrow(() => saveStorageWarningDismissal(true, restricted));
  assert.equal(isStorageWarningDismissed(undefined), false);
});

test('failed persistent storage does not prevent tab dismissal', () => {
  const tab = browser();
  Object.defineProperty(tab, 'localStorage', { get() { throw new Error('Restricted'); } });
  saveStorageWarningDismissal(false, tab);
  assert.equal(isStorageWarningDismissed(tab), true);
});

for (const hours of [1, 4, 24]) {
  test(`${hours}-hour snooze survives reloads and expires at the exact deadline`, () => {
    const tab = browser();
    const now = 1_700_000_000_000;
    const until = snoozeStorageWarning(hours * 60 * 60 * 1000, tab, now);
    const nextTab = { ...tab, sessionStorage: storage() };
    assert.equal(getStorageWarningSnoozeUntil(nextTab, now), until);
    assert.equal(getStorageWarningSnoozeUntil(nextTab, until - 1), until);
    assert.equal(getStorageWarningSnoozeUntil(nextTab, until), 0);
    assert.equal(getStorageWarningSnoozeUntil(nextTab, until + 1), 0);
    assert.equal(isStorageWarningDismissed(nextTab), false);
  });
}

test('invalid or expired stored snoozes never suppress warnings', () => {
  const tab = browser();
  const now = 1_700_000_000_000;
  for (const value of ['invalid', 'Infinity', '-1', String(now), String(now + 86_400_001)]) {
    tab.localStorage.setItem('nemesis.storageWarning.snoozedUntil', value);
    assert.equal(getStorageWarningSnoozeUntil(tab, now), 0);
  }
  for (const duration of [0, -1, NaN, Infinity, 86_400_001]) {
    assert.throws(() => snoozeStorageWarning(duration, tab, now), RangeError);
  }
});

test('snooze still returns an in-memory deadline when persistence is unavailable', () => {
  const restricted = {};
  Object.defineProperty(restricted, 'localStorage', { get() { throw new Error('Storage disabled'); } });
  assert.equal(snoozeStorageWarning(3_600_000, restricted, 1_700_000_000_000), 1_700_003_600_000);
  assert.equal(getStorageWarningSnoozeUntil(restricted), 0);
});
