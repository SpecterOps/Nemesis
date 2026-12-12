// @vitest-environment jsdom
// The administrators' banner about project data that wasn't deleted on time.
import assert from 'node:assert/strict';
import { render, screen } from '@testing-library/react';
import { afterEach, describe, it, vi } from 'vitest';

import { formatDay } from '@/utils/projectLifecycle';
import ExpungeProblemsBanner, { expungeNotices } from './ExpungeProblemsBanner';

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

afterEach(() => api.apiFetch.mockReset());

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

  it('shows nothing when all is well or the list cannot be fetched', async () => {
    api.apiFetch.mockResolvedValue(new Response('', { status: 503 }));
    render(<ExpungeProblemsBanner />);
    await vi.waitFor(() => assert.equal(api.apiFetch.mock.calls.length, 1));
    assert.equal(screen.queryByRole('alert'), null);
  });
});
