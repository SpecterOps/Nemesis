// @vitest-environment jsdom
// The administrators' banner about project data that wasn't deleted on time.
import assert from 'node:assert/strict';
import { fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, it, vi } from 'vitest';

import { formatDay } from '@/utils/projectLifecycle';
import { MAX_SNOOZE_MS } from './bannerDismissal';
import ExpungeProblemsBanner, { COLLAPSED_NOTICES, expungeNotices } from './ExpungeProblemsBanner';

const api = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock('@/utils/api', () => api);

const DUE = '2026-01-10T00:00:00Z';
/** @type {import('./ExpungeProblemsBanner').ExpungeProblem} */
const failing = {
  project_id: 'id-alpha', project_name: 'alpha', stage: 'raw', due_at: DUE, attempts: 12, last_error_class: 'StepIncomplete',
  overdue: false, failing: true,
};
/** @type {import('./ExpungeProblemsBanner').ExpungeProblem} */
const late = { ...failing, project_id: 'id-beta', project_name: 'beta', stage: 'retained', attempts: 0, last_error_class: null, overdue: true, failing: false };

const SNOOZE_KEY = 'nemesis.expungeProblems.snoozed';

afterEach(() => {
  api.apiFetch.mockReset();
  window.localStorage.clear();
  window.sessionStorage.clear();
});

describe('expungeNotices', () => {
  it('says what is still stored and why', () => {
    assert.deepEqual(expungeNotices([failing, late]), [
      `alpha: its data was due for deletion on ${formatDay(DUE)} and is still stored; deleting it has failed 12 times in a row (last: StepIncomplete).`,
      `beta: its retained data was due for deletion on ${formatDay(DUE)} and is still stored; housekeeping has not deleted it yet.`,
    ]);
  });
});

describe('ExpungeProblemsBanner', () => {
  it('lists the deletions that need attention', async () => {
    api.apiFetch.mockResolvedValue(Response.json([failing]));
    render(<ExpungeProblemsBanner />);
    await screen.findByText(/alpha: its data was due/);
    assert.equal(api.apiFetch.mock.calls[0][0], '/api/system/project-expunges');
  });

  it('shows the first few of a long list, and all of them in a scrolling box on request', async () => {
    const many = Array.from({ length: 50 }, (_, i) => ({ ...late, project_id: `id-${i}`, project_name: `p${i}` }));
    api.apiFetch.mockResolvedValue(Response.json(many));
    render(<ExpungeProblemsBanner />);
    await screen.findByText('Project data not deleted on time (50 projects)');
    assert.equal(screen.getAllByRole('listitem').length, COLLAPSED_NOTICES);

    const toggle = screen.getByRole('button', { name: 'Show all 50' });
    assert.equal(toggle.getAttribute('aria-expanded'), 'false');
    fireEvent.click(toggle);
    assert.equal(screen.getAllByRole('listitem').length, 50);
    assert.match(screen.getByRole('list').className, /max-h-48 overflow-y-auto/);

    fireEvent.click(screen.getByRole('button', { name: 'Show fewer' }));
    assert.equal(screen.getAllByRole('listitem').length, COLLAPSED_NOTICES);
  });

  it('has no toggle when every notice fits', async () => {
    api.apiFetch.mockResolvedValue(Response.json([failing, late]));
    render(<ExpungeProblemsBanner />);
    await screen.findByText('Project data not deleted on time (2 projects)');
    assert.equal(screen.getAllByRole('listitem').length, 2);
    assert.equal(screen.queryByRole('button', { name: /^Show/ }), null);
  });

  for (const [how, control] of [['snoozed', '1 hour'], ['dismissed', 'Dismiss the deletion warning for this tab']]) {
    it(`stays ${how} while the list holds nothing new, in later page loads too`, async () => {
      api.apiFetch.mockResolvedValue(Response.json([failing, late]));
      const { unmount } = render(<ExpungeProblemsBanner />);
      fireEvent.click(await screen.findByRole('button', { name: control }));
      assert.equal(screen.queryByRole('alert'), null);
      unmount();

      // One of them deleted since: still nothing new
      api.apiFetch.mockResolvedValue(Response.json([late]));
      render(<ExpungeProblemsBanner />);
      await vi.waitFor(() => assert.equal(api.apiFetch.mock.calls.length, 2));
      assert.equal(screen.queryByRole('alert'), null);
    });
  }

  it("never offers Don't show again", async () => {
    api.apiFetch.mockResolvedValue(Response.json([late]));
    render(<ExpungeProblemsBanner />);
    await screen.findByRole('alert');
    assert.equal(screen.queryByRole('button', { name: /show the deletion warning again/ }), null);
  });

  it('comes back when the snooze ends', async () => {
    window.localStorage.setItem(SNOOZE_KEY, JSON.stringify({ until: Date.now() + 50, covers: ['id-beta:retained:overdue'] }));
    api.apiFetch.mockResolvedValue(Response.json([late]));
    render(<ExpungeProblemsBanner />);
    await vi.waitFor(() => assert.equal(api.apiFetch.mock.calls.length, 1));
    assert.equal(screen.queryByRole('alert'), null);
    await screen.findByRole('alert');
  });

  it('comes back early for a new late project, or a late one whose deletion starts failing', async () => {
    const snoozed = { until: Date.now() + MAX_SNOOZE_MS, covers: ['id-beta:retained:overdue'] };
    window.localStorage.setItem(SNOOZE_KEY, JSON.stringify(snoozed));
    const gamma = { ...late, project_id: 'id-gamma', project_name: 'gamma' };
    api.apiFetch.mockResolvedValue(Response.json([late, gamma]));
    const { unmount } = render(<ExpungeProblemsBanner />);
    await screen.findByText(/gamma: its retained data/);
    unmount();

    api.apiFetch.mockResolvedValue(Response.json([{ ...late, attempts: 5, failing: true }]));
    render(<ExpungeProblemsBanner />);
    await screen.findByText(/beta: .* failed 5 times/);
  });

  it('ignores a snooze it cannot read', async () => {
    window.localStorage.setItem(SNOOZE_KEY, '{not json');
    api.apiFetch.mockResolvedValue(Response.json([late]));
    render(<ExpungeProblemsBanner />);
    await screen.findByRole('alert');
  });

  it('shows nothing when all is well or the list cannot be fetched', async () => {
    api.apiFetch.mockResolvedValue(new Response('', { status: 503 }));
    render(<ExpungeProblemsBanner />);
    await vi.waitFor(() => assert.equal(api.apiFetch.mock.calls.length, 1));
    assert.equal(screen.queryByRole('alert'), null);
  });
});
