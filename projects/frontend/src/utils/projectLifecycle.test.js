import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import {
  closedReason, dataDeletionDate, datesEditable, daysUntil, deletionText, endOfDay, endText, formatDay, lifecycleNotices, noticeLevel, phaseLabel,
  monthAfter, projectLabel, takesData, toDateInput,
} from './projectLifecycle.js';

const DAY = 24 * 60 * 60 * 1000;
const NOW = Date.parse('2026-06-01T12:00:00Z');
/** @param {number} days from NOW */
const at = (days) => new Date(NOW + days * DAY).toISOString();

const PHASES = ['active', 'retention', 'expunging_raw', 'raw_expunged', 'expunging_retained', 'expunged'];

describe('takesData', () => {
  it('is true only for an active project', () => {
    assert.deepEqual(PHASES.filter((phase) => takesData({ phase })), ['active']);
    assert.equal(takesData({ phase: 'something new' }), false);
  });
});

describe('datesEditable', () => {
  it('is true until deleting has started', () => {
    assert.deepEqual(PHASES.filter((phase) => datesEditable({ phase })), ['active', 'retention']);
  });
});

describe('phaseLabel', () => {
  it('names every phase in plain words', () => {
    assert.deepEqual(PHASES.map(phaseLabel), [
      'Active', 'Ended, in retention', 'Deleting data', 'Data deleted', 'Deleting remaining records', 'All data deleted',
    ]);
  });

  it('shows a phase it does not know as it is', () => {
    assert.equal(phaseLabel('something new'), 'something new');
  });
});

describe('projectLabel and closedReason', () => {
  it('adds the phase to a project that takes no new data', () => {
    assert.equal(projectLabel({ name: 'alpha', phase: 'active' }), 'alpha');
    assert.equal(projectLabel({ name: 'old', phase: 'retention' }), 'old (ended, in retention)');
    assert.equal(projectLabel({ name: 'gone', phase: 'raw_expunged' }), 'gone (data deleted)');
  });

  it('says why a project takes no new data', () => {
    assert.equal(closedReason({ name: 'old', phase: 'retention' }), 'old has ended and takes no new data.');
    assert.equal(closedReason({ name: 'gone', phase: 'expunged' }), 'gone is closed and takes no new data.');
  });
});

describe('daysUntil', () => {
  it('counts whole days, rounding up', () => {
    assert.equal(daysUntil(at(14), NOW), 14);
    assert.equal(daysUntil(at(13.2), NOW), 14);
    assert.equal(daysUntil(at(0.01), NOW), 1);
  });

  it('is zero or less once the date has passed', () => {
    assert.equal(daysUntil(at(0), NOW), 0);
    assert.equal(daysUntil(at(-0.5), NOW) === 0, true);
    assert.equal(daysUntil(at(-3), NOW), -3);
  });

  it('is null for something that is not a date', () => {
    assert.equal(daysUntil('soon', NOW), null);
    assert.equal(daysUntil('', NOW), null);
    assert.equal(daysUntil(null, NOW), null);
    assert.equal(daysUntil(undefined, NOW), null);
  });
});

describe('formatDay', () => {
  it('gives the local date, or says it is unknown', () => {
    assert.equal(formatDay(at(3)), new Date(at(3)).toLocaleDateString());
    assert.equal(formatDay('nonsense'), 'an unknown date');
    assert.equal(formatDay(null), 'an unknown date');
  });
});

describe('dataDeletionDate', () => {
  it('is the retention period after the end date', () => {
    assert.equal(dataDeletionDate(at(10), 90)?.toISOString(), at(100));
    assert.equal(dataDeletionDate(at(-5), 0)?.toISOString(), at(-5));
  });

  it('is null without a valid end date', () => {
    assert.equal(dataDeletionDate('nonsense', 90), null);
  });
});

describe('toDateInput and endOfDay', () => {
  it('round-trip a day in the local time zone', () => {
    const end = endOfDay('2027-03-09');
    assert.ok(end);
    const local = new Date(end);
    assert.deepEqual(
      [local.getFullYear(), local.getMonth(), local.getDate(), local.getHours(), local.getMinutes(), local.getSeconds()],
      [2027, 2, 9, 23, 59, 59],
    );
    assert.equal(toDateInput(end), '2027-03-09');
  });

  it('reject what is not a date', () => {
    for (const bad of ['', '2027-3-9', 'tomorrow', '2027-13-40']) {
      assert.equal(endOfDay(bad), null, bad);
    }
    assert.equal(toDateInput('nonsense'), '');
    assert.equal(toDateInput(null), '');
  });
});

describe('lifecycleNotices', () => {
  /** @param {Partial<import('./projectLifecycle.js').Project>} overrides */
  const project = (overrides = {}) => ({
    name: 'alpha', phase: /** @type {const} */ ('active'), ends_at: at(60), raw_expunge_at: at(150), ...overrides,
  });

  it('says nothing while the end and the deletion are far off', () => {
    assert.deepEqual(lifecycleNotices(project(), NOW), []);
    assert.deepEqual(lifecycleNotices(project({ ends_at: at(14.5) }), NOW), []);
  });

  it('warns from 14 days before the end', () => {
    assert.deepEqual(lifecycleNotices(project({ ends_at: at(14) }), NOW), [
      'alpha ends in 14 days. Access for most members stops then.',
    ]);
    assert.deepEqual(lifecycleNotices(project({ ends_at: at(0.5) }), NOW), [
      'alpha ends in less than a day. Access for most members stops then.',
    ]);
  });

  it('says a project in retention has ended, and when its data goes', () => {
    const ended = project({ phase: 'retention', ends_at: at(-10), raw_expunge_at: at(80) });
    assert.deepEqual(lifecycleNotices(ended, NOW), [
      `alpha has ended. Uploads are closed; its data will be deleted on ${formatDay(at(80))}.`,
    ]);
  });

  it('warns from 14 days before the data is deleted', () => {
    const ended = project({ phase: 'retention', ends_at: at(-80), raw_expunge_at: at(10) });
    assert.deepEqual(lifecycleNotices(ended, NOW), [
      `alpha has ended. Uploads are closed; its data will be deleted on ${formatDay(at(10))}.`,
      `All data in alpha will be permanently deleted in 10 days, on ${formatDay(at(10))}.`,
    ]);
    assert.equal(lifecycleNotices(project({ phase: 'retention', ends_at: at(-80), raw_expunge_at: at(15) }), NOW).length, 1);
  });

  it('gives both warnings for a short project without a retention period', () => {
    assert.deepEqual(lifecycleNotices(project({ ends_at: at(3), raw_expunge_at: at(3) }), NOW), [
      'alpha ends in 3 days. Access for most members stops then.',
      `All data in alpha will be permanently deleted in 3 days, on ${formatDay(at(3))}.`,
    ]);
  });

  it('does not count down to a date that has passed', () => {
    assert.deepEqual(lifecycleNotices(project({ ends_at: at(-0.1) }), NOW), []);
    assert.equal(lifecycleNotices(project({ phase: 'retention', ends_at: at(-91), raw_expunge_at: at(-1) }), NOW).length, 1);
  });

  it('counts down to the end of the user\'s own access when it comes first', () => {
    assert.deepEqual(lifecycleNotices(project({ access_ends_at: at(6.5) }), NOW), [
      `Your access to alpha ends in 7 days, on ${formatDay(at(6.5))}.`,
    ]);
    assert.deepEqual(lifecycleNotices(project({ access_ends_at: at(0.2) }), NOW), [
      `Your access to alpha ends in less than a day, on ${formatDay(at(0.2))}.`,
    ]);
    assert.deepEqual(lifecycleNotices(project({ access_ends_at: at(20) }), NOW), []);
    // In retention, before the data is deleted
    const ended = project({ phase: 'retention', ends_at: at(-10), raw_expunge_at: at(80), access_ends_at: at(1) });
    assert.deepEqual(lifecycleNotices(ended, NOW), [
      `alpha has ended. Uploads are closed; its data will be deleted on ${formatDay(at(80))}.`,
      `Your access to alpha ends in less than a day, on ${formatDay(at(1))}.`,
    ]);
  });

  it('says the user\'s access stops with the project, or not', () => {
    assert.deepEqual(lifecycleNotices(project({ ends_at: at(5), access_ends_at: at(5) }), NOW), [
      'alpha ends in 5 days. Your access stops then.',
    ]);
    // Kept during the retention: no separate notice
    assert.deepEqual(lifecycleNotices(project({ ends_at: at(5), access_ends_at: at(95) }), NOW), [
      'alpha ends in 5 days. Access for most members stops then.',
    ]);
  });

  it('says nothing once the data is being deleted or is gone', () => {
    for (const phase of /** @type {const} */ (['expunging_raw', 'raw_expunged', 'expunging_retained', 'expunged'])) {
      assert.deepEqual(lifecycleNotices(project({ phase, ends_at: at(-100), raw_expunge_at: at(-10) }), NOW), []);
    }
  });
});

describe('endText and deletionText', () => {
  const now = Date.parse('2026-06-01T00:00:00Z');
  const past = '2026-05-01T00:00:00Z';
  const future = '2026-07-01T00:00:00Z';
  const later = '2026-09-01T00:00:00Z';
  /** @param {string} phase @param {string} endsAt */
  const p = (phase, endsAt) => ({ phase, ends_at: endsAt, raw_expunge_at: later, retained_expunge_at: later });

  it('says when an active project ends, and when its data will be deleted', () => {
    assert.equal(endText(p('active', future), now), `Ends ${formatDay(future)}`);
    assert.equal(deletionText(p('active', future), 'raw', now), `to be deleted ${formatDay(later)}`);
  });

  it('says a project ended once its end date passed', () => {
    assert.equal(endText(p('retention', past), now), `Ended ${formatDay(past)}`);
  });

  it('gives no future "Ended" date for a project whose data was deleted early', () => {
    assert.equal(endText(p('expunging_raw', future), now), 'Closed early');
    assert.equal(deletionText(p('expunging_raw', future), 'raw', now), 'being deleted now');
    assert.equal(deletionText(p('expunged', future), 'raw', now), 'deleted early');
    assert.equal(deletionText(p('expunged', future), 'retained', now), 'deleted early');
  });

  it('dates data deleted on schedule', () => {
    const project = { phase: 'raw_expunged', ends_at: past, raw_expunge_at: past, retained_expunge_at: later };
    assert.equal(deletionText(project, 'raw', now), `deleted ${formatDay(past)}`);
    assert.equal(deletionText(project, 'retained', now), `to be deleted ${formatDay(later)}`);
  });
});

describe('noticeLevel', () => {
  /** @param {Partial<import('./projectLifecycle.js').Project>} overrides */
  const project = (overrides = {}) => ({
    name: 'alpha', phase: /** @type {const} */ ('active'), ends_at: at(60), raw_expunge_at: at(150), ...overrides,
  });

  it('informs within 14 days, warns within 7, and is urgent within a day', () => {
    assert.equal(noticeLevel(project({ ends_at: at(14) }), NOW), 'info');
    assert.equal(noticeLevel(project({ ends_at: at(8) }), NOW), 'info');
    assert.equal(noticeLevel(project({ ends_at: at(7) }), NOW), 'warning');
    assert.equal(noticeLevel(project({ ends_at: at(2) }), NOW), 'warning');
    assert.equal(noticeLevel(project({ ends_at: at(0.5) }), NOW), 'urgent');
  });

  it('follows the nearest date: the deletion of the data, or the end of the user\'s own access', () => {
    assert.equal(noticeLevel(project({ phase: 'retention', ends_at: at(-80), raw_expunge_at: at(0.5) }), NOW), 'urgent');
    assert.equal(noticeLevel(project({ ends_at: at(12), access_ends_at: at(5) }), NOW), 'warning');
  });

  it('only informs that the project has ended while its deletion is far off', () => {
    assert.equal(noticeLevel(project({ phase: 'retention', ends_at: at(-10), raw_expunge_at: at(80) }), NOW), 'info');
  });
});

describe('monthAfter', () => {
  it('gives the same day a month later, or the last day of a shorter month', () => {
    assert.equal(monthAfter('2026-06-10'), '2026-07-10');
    assert.equal(monthAfter('2026-12-15'), '2027-01-15');
    assert.equal(monthAfter('2027-01-31'), '2027-02-28');
    assert.equal(monthAfter('2028-01-31'), '2028-02-29');
    assert.equal(monthAfter('2026-03-31'), '2026-04-30');
  });

  it('gives nothing for a day that is not one', () => {
    assert.equal(monthAfter(''), '');
    assert.equal(monthAfter('2026-6-1'), '');
  });
});
