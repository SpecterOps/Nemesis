import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { lostReason } from './lostProject.js';
import { formatDay } from './projectLifecycle.js';

describe('lostReason', () => {
  const now = Date.parse('2026-06-01T00:00:00Z');
  const past = '2026-05-01T00:00:00Z';
  const future = '2026-07-01T00:00:00Z';

  it('says the project ended when its end date passed', () => {
    assert.equal(lostReason({ id: 'id-a', name: 'a', ends_at: past, access_ends_at: past }, now), `The project ended on ${formatDay(past)}.`);
  });

  it("says the user's access ended when only that date passed", () => {
    assert.equal(lostReason({ id: 'id-a', name: 'a', ends_at: future, access_ends_at: past }, now), `Your access ended on ${formatDay(past)}.`);
  });

  it("says nothing when the dates don't tell", () => {
    assert.equal(lostReason({ id: 'id-a', name: 'a', ends_at: future, access_ends_at: future }, now), '');
    assert.equal(lostReason(null, now), '');
  });
});
