import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { defaultExpiry } from './tokenExpiry.js';

describe('defaultExpiry', () => {
  it('is the same day three months later', () => {
    assert.equal(defaultExpiry(new Date(2026, 0, 15)), '2026-04-15');
    assert.equal(defaultExpiry(new Date(2026, 4, 31)), '2026-08-31');
  });

  it('crosses into the next year', () => {
    assert.equal(defaultExpiry(new Date(2026, 10, 15)), '2027-02-15');
    assert.equal(defaultExpiry(new Date(2026, 9, 1)), '2027-01-01');
  });

  it('takes the last day of a shorter target month instead of overflowing', () => {
    assert.equal(defaultExpiry(new Date(2026, 10, 30)), '2027-02-28');
    assert.equal(defaultExpiry(new Date(2027, 10, 30)), '2028-02-29');
    assert.equal(defaultExpiry(new Date(2026, 2, 31)), '2026-06-30');
    assert.equal(defaultExpiry(new Date(2026, 11, 31)), '2027-03-31');
  });
});
