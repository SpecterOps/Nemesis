// @vitest-environment jsdom
// The banner about the active project's end and the deletion of its data.
import assert from 'node:assert/strict';
import { render, screen } from '@testing-library/react';
import { describe, it, vi } from 'vitest';

import { formatDay } from '@/utils/projectLifecycle';
import ProjectLifecycleBanner from './ProjectLifecycleBanner';

const DAY = 24 * 60 * 60 * 1000;
/** @param {number} days from now */
const at = (days) => new Date(Date.now() + days * DAY).toISOString();

const user = vi.hoisted(() => ({ project: 'alpha', projects: /** @type {Record<string, unknown>[]} */ ([]) }));
vi.mock('@/contexts/UserContext', () => ({ useUser: () => user }));

/** @param {Record<string, unknown>} overrides */
const show = (overrides) => {
  user.project = 'alpha';
  user.projects = [
    { name: 'alpha', phase: 'active', ends_at: at(60), raw_expunge_at: at(150), ...overrides },
    // Another project's dates never show
    { name: 'beta', phase: 'retention', ends_at: at(-1), raw_expunge_at: at(2) },
  ];
  render(<ProjectLifecycleBanner />);
};

describe('ProjectLifecycleBanner', () => {
  it('shows nothing while the active project is far from its end', () => {
    show({});
    assert.equal(screen.queryByRole('status'), null);
  });

  it('shows nothing 15 days before the end', () => {
    show({ ends_at: at(14.5) });
    assert.equal(screen.queryByRole('status'), null);
  });

  it('warns within 14 days of the end', () => {
    show({ ends_at: at(13.5) });
    assert.equal(screen.getByRole('status').textContent, 'alpha ends in 14 days. Access for most members stops then.');
  });

  it('says the project has ended while its data is kept', () => {
    show({ phase: 'retention', ends_at: at(-5), raw_expunge_at: at(85) });
    assert.equal(
      screen.getByRole('status').textContent,
      `alpha has ended. Uploads are closed; its data will be deleted on ${formatDay(at(85))}.`,
    );
  });

  it('warns within 14 days of the data being deleted', () => {
    show({ phase: 'retention', ends_at: at(-85), raw_expunge_at: at(4.5) });
    screen.getByText(`All data in alpha will be permanently deleted in 5 days, on ${formatDay(at(4.5))}.`);
    screen.getByText(/alpha has ended/);
  });

  it('counts down to the end of the user\'s access', () => {
    show({ access_ends_at: at(6.5) });
    assert.equal(screen.getByRole('status').textContent, `Your access to alpha ends in 7 days, on ${formatDay(at(6.5))}.`);
  });

  it('shows nothing once the data is deleted, or without an active project', () => {
    show({ phase: 'raw_expunged', ends_at: at(-100), raw_expunge_at: at(-10) });
    assert.equal(screen.queryByRole('status'), null);
    user.project = '';
    render(<ProjectLifecycleBanner />);
    assert.equal(screen.queryByRole('status'), null);
  });

  it('steps from information to a warning at 7 days and to urgent at 1 day', () => {
    show({ ends_at: at(10.5) });
    assert.equal(screen.getByRole('status').dataset.level, 'info');
  });

  it('warns within 7 days', () => {
    show({ ends_at: at(6.5) });
    assert.equal(screen.getByRole('status').dataset.level, 'warning');
  });

  it('is urgent within a day', () => {
    show({ ends_at: at(0.5) });
    const banner = screen.getByRole('status');
    assert.equal(banner.dataset.level, 'urgent');
    assert.equal(banner.textContent, 'alpha ends in less than a day. Access for most members stops then.');
  });
});
