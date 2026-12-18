import assert from 'node:assert/strict';
import { describe, test } from 'vitest';
import { bannerDismissal, isHidden, MAX_SNOOZE_MS, SHOWN } from './bannerDismissal.js';

const storage = () => {
  /** @type {Map<string, string>} */
  const entries = new Map();
  return {
    getItem: (/** @type {string} */ key) => entries.get(key) ?? null,
    setItem: (/** @type {string} */ key, /** @type {string} */ value) => entries.set(key, value),
  };
};
const browser = () => ({ localStorage: storage(), sessionStorage: storage() });
const NOW = 1_700_000_000_000;
const banner = bannerDismissal('testBanner');

describe('dismissing', () => {
  test('until the tab is closed persists within the tab, including navigation and reloads', () => {
    const tab = browser();
    assert.equal(banner.read(tab, NOW).dismissed, false);
    banner.dismiss(false, null, tab);
    assert.equal(banner.read(tab, NOW).dismissed, true);
    assert.equal(banner.read({ ...tab }, NOW).dismissed, true);
    assert.equal(banner.read({ ...tab, sessionStorage: storage() }, NOW).dismissed, false);
  });

  test('for good survives a new tab using the same browser storage', () => {
    const tab = browser();
    banner.dismiss(true, null, tab);
    assert.equal(banner.read({ ...tab, sessionStorage: storage() }, NOW).dismissed, true);
    assert.equal(banner.read(browser(), NOW).dismissed, false);
  });

  test('is kept apart per banner', () => {
    const tab = browser();
    banner.dismiss(true, null, tab);
    assert.equal(bannerDismissal('otherBanner').read(tab, NOW).dismissed, false);
  });

  test('restricted storage and server rendering never throw', () => {
    const restricted = {};
    for (const name of ['localStorage', 'sessionStorage']) {
      Object.defineProperty(restricted, name, { get() { throw new Error('Storage disabled'); } });
    }
    assert.deepEqual(banner.read(restricted, NOW), SHOWN);
    assert.doesNotThrow(() => banner.dismiss(false, null, restricted));
    assert.doesNotThrow(() => banner.dismiss(true, null, restricted));
    assert.deepEqual(banner.read(undefined, NOW), SHOWN);
  });

  test('failed persistent storage does not prevent tab dismissal', () => {
    const tab = browser();
    Object.defineProperty(tab, 'localStorage', { get() { throw new Error('Restricted'); } });
    banner.dismiss(false, null, tab);
    assert.equal(banner.read(tab, NOW).dismissed, true);
  });

  test('returns the dismissal even when nothing can be stored', () => {
    assert.deepEqual(banner.dismiss(false, ['a'], {}), { dismissed: true, dismissCovers: ['a'] });
  });
});

describe('snoozing', () => {
  for (const hours of [1, 4, 24]) {
    test(`${hours} hours survives reloads and expires at the exact deadline`, () => {
      const tab = browser();
      const { snoozedUntil: until } = banner.snooze(hours * 60 * 60 * 1000, null, tab, NOW);
      const nextTab = { ...tab, sessionStorage: storage() };
      assert.equal(banner.read(nextTab, NOW).snoozedUntil, until);
      assert.equal(banner.read(nextTab, until - 1).snoozedUntil, until);
      assert.equal(banner.read(nextTab, until).snoozedUntil, 0);
      assert.equal(banner.read(nextTab, until + 1).snoozedUntil, 0);
      assert.equal(banner.read(nextTab, NOW).dismissed, false);
    });
  }

  test('invalid, expired or too distant stored snoozes never suppress the banner', () => {
    const tab = browser();
    for (const value of ['invalid', 'Infinity', '-1', String(NOW + 1000), '{"until":-1,"covers":null}',
      `{"until":${NOW},"covers":null}`, `{"until":${NOW + MAX_SNOOZE_MS + 1},"covers":null}`,
      `{"until":${NOW + 1000}}`, `{"until":${NOW + 1000},"covers":[1]}`]) {
      tab.localStorage.setItem('nemesis.testBanner.snoozed', value);
      assert.equal(banner.read(tab, NOW).snoozedUntil, 0, value);
    }
    for (const duration of [0, -1, NaN, Infinity, MAX_SNOOZE_MS + 1]) {
      assert.throws(() => banner.snooze(duration, null, tab, NOW), RangeError);
    }
  });

  test('still returns an in-memory deadline when persistence is unavailable', () => {
    const restricted = {};
    Object.defineProperty(restricted, 'localStorage', { get() { throw new Error('Storage disabled'); } });
    assert.deepEqual(banner.snooze(3_600_000, ['a'], restricted, NOW),
      { snoozedUntil: NOW + 3_600_000, snoozeCovers: ['a'] });
    assert.equal(banner.read(restricted, NOW).snoozedUntil, 0);
  });

  test('keeps what it covers', () => {
    const tab = browser();
    banner.snooze(3_600_000, ['a', 'b'], tab, NOW);
    assert.deepEqual(banner.read(tab, NOW).snoozeCovers, ['a', 'b']);
  });
});

describe('isHidden', () => {
  test('shows a banner that was neither snoozed nor dismissed', () => {
    assert.equal(isHidden(SHOWN, null), false);
    assert.equal(isHidden(SHOWN, ['a']), false);
  });

  test('hides what a snooze or dismissal covers, and shows something new', () => {
    for (const state of [
      { ...SHOWN, snoozedUntil: NOW, snoozeCovers: ['a', 'b'] },
      { ...SHOWN, dismissed: true, dismissCovers: ['a', 'b'] },
    ]) {
      assert.equal(isHidden(state, ['a', 'b']), true);
      assert.equal(isHidden(state, ['b']), true, 'one of them gone');
      assert.equal(isHidden(state, ['a', 'c']), false, 'something new');
    }
  });

  test('hides everything when it covers all, or the banner has no parts', () => {
    assert.equal(isHidden({ ...SHOWN, snoozedUntil: NOW, snoozeCovers: null }, ['x']), true);
    assert.equal(isHidden({ ...SHOWN, dismissed: true, dismissCovers: ['a'] }, null), true);
  });
});
