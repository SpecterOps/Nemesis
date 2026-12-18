// @vitest-environment jsdom
// The batches list and the batch page against a stubbed API: filters and paging, the counts, failures and cancel,
// and polling that goes on while the batch is running and stops once it is completed or cancelled.
import assert from 'node:assert/strict';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import AgentBatchDetail from './AgentBatchDetail';
import AgentBatchesPage from './AgentBatchesPage';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));
const PROJECT_ID = '7d1c1e0e-0000-4000-8000-000000000001';
// What the user holds in the active project
let permissions = new Set(['files:List', 'findings:List']);
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    projects: [{ id: PROJECT_ID, name: 'red-team' }],
    can: (/** @type {string[]} */ ...names) => names.every((name) => permissions.has(name)),
  }),
}));
vi.mock('./batchModel.js', async (importOriginal) => ({ ...(await importOriginal()), POLL_MS: 20 }));

const BATCH_ID = '11111111-2222-3333-4444-555555555555';
const RUN_ID = 'aaaaaaaa-2222-3333-4444-555555555555';

const COUNTS = { queued: 0, running: 0, succeeded: 0, failed: 0, cancelled: 0, budget_exceeded: 0, skipped: 0 };
/** @param {Record<string, unknown>} [overrides] */
const batch = (overrides = {}) => ({
  id: BATCH_ID, agent_name: 'text-summarizer', started_by: 'alice', principal_user_id: 'u1', token_project_ids: null,
  project_id: PROJECT_ID, selection: { source: 'host1', rerun: false }, total: 10, status: 'running', stopped_reason: null,
  runs: { ...COUNTS, queued: 4, running: 1, succeeded: 4, failed: 1 }, created_at: '2026-12-08T10:00:00Z', failures: [],
  can_cancel: true, ...overrides,
});
const FAILURE = { run_id: RUN_ID, status: 'failed', error_kind: 'model', error: '<b>bad</b> output', object_id: 'obj-1', finding_id: null, finished_at: '2026-12-08T10:05:00Z' };

const Where = () => <p data-testid="where">{useLocation().pathname}{useLocation().search}</p>;

/** @param {string} url */
const renderAt = (url) => render(
  <MemoryRouter initialEntries={[url]}>
    <Routes>
      <Route path="/agent-batches" element={<AgentBatchesPage />} />
      <Route path="/agent-batches/:batchId" element={<AgentBatchDetail />} />
    </Routes>
    <Where />
  </MemoryRouter>,
);

beforeEach(() => {
  permissions = new Set(['files:List', 'findings:List']);
  vi.mocked(apiJson).mockReset();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

const detailCalls = () => vi.mocked(apiJson).mock.calls.filter(([path, options]) => path === `/api/agent-batches/${BATCH_ID}` && !options).length;
const sleep = (/** @type {number} */ ms) => new Promise((resolve) => setTimeout(resolve, ms));

describe('the batches list', () => {
  it('lists the batches with status, selection and progress, linking to each', async () => {
    vi.mocked(apiJson).mockResolvedValue({ batches: [batch(), batch({ id: 'b2', status: 'stopped', agent_name: 'translator' })], limit: 50, offset: 0, has_more: false });
    renderAt('/agent-batches');
    const rows = await screen.findAllByRole('row');
    assert.equal(rows.length, 3);
    assert.equal(within(rows[1]).getByRole('link', { name: 'text-summarizer' }).getAttribute('href'), `/agent-batches/${BATCH_ID}`);
    within(rows[1]).getByText('running');
    within(rows[1]).getByText('source: host1');
    within(rows[1]).getByText('5 of 10 runs ended');
    within(rows[2]).getByText('stopped');
    assert.equal(vi.mocked(apiJson).mock.calls[0][0], '/api/agent-batches?limit=50');
  });

  it('filters by status and pages', async () => {
    vi.mocked(apiJson).mockResolvedValue({ batches: [batch()], limit: 50, offset: 0, has_more: true });
    renderAt('/agent-batches');
    await screen.findAllByRole('row');
    await userEvent.selectOptions(screen.getByLabelText('Status'), 'completed');
    await waitFor(() => assert.equal(vi.mocked(apiJson).mock.calls.at(-1)?.[0], '/api/agent-batches?status=completed&limit=50'));
    await userEvent.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => assert.equal(vi.mocked(apiJson).mock.calls.at(-1)?.[0], '/api/agent-batches?status=completed&limit=50&offset=50'));
  });

  it('says when there are none, and shows an error with retry', async () => {
    vi.mocked(apiJson).mockResolvedValueOnce({ batches: [], limit: 50, offset: 0, has_more: false });
    const { unmount } = renderAt('/agent-batches');
    await screen.findByText('No agent batches match.');
    unmount();
    vi.mocked(apiJson).mockRejectedValueOnce(Object.assign(new Error('Boom'), { status: 500 }));
    renderAt('/agent-batches');
    await screen.findByText(/Couldn't load the agent batches/);
    screen.getByRole('button', { name: 'Retry' });
  });
});

describe('the batch page', () => {
  it('shows the counts, who started it, the selection and the link to its runs', async () => {
    vi.mocked(apiJson).mockResolvedValue(batch({ status: 'completed', runs: { ...COUNTS, succeeded: 9, failed: 1 }, failures: [FAILURE] }));
    renderAt(`/agent-batches/${BATCH_ID}`);
    await screen.findByText('text-summarizer batch');
    const bar = screen.getByRole('progressbar');
    assert.equal(bar.getAttribute('aria-valuetext'), '10 of 10 runs ended');
    screen.getByText(/9 succeeded/);
    screen.getByText('alice');
    screen.getByText('red-team');
    screen.getByText('source: host1');
    assert.equal(screen.getByRole('link', { name: /Show the 10 runs/ }).getAttribute('href'), `/agent-runs?batch_id=${BATCH_ID}`);
    assert.equal(screen.queryByRole('button', { name: 'Cancel batch' }), null);
  });

  it('lists the failures as text, each linking to its run', async () => {
    vi.mocked(apiJson).mockResolvedValue(batch({ status: 'completed', runs: { ...COUNTS, succeeded: 9, failed: 1 }, failures: [FAILURE] }));
    renderAt(`/agent-batches/${BATCH_ID}`);
    const section = await screen.findByRole('region', { name: 'Failed runs' });
    assert.equal(within(section).getByRole('link', { name: 'run aaaaaaaa' }).getAttribute('href'), `/agent-runs/${RUN_ID}`);
    assert.equal(within(section).getByRole('link', { name: 'file' }).getAttribute('href'), '/files/obj-1');
    // Markup in an error is text
    within(section).getByText('model error: <b>bad</b> output');
    assert.equal(section.querySelector('b'), null);
  });

  it('links a failure to its file or finding only for those who may open the lists', async () => {
    const onFinding = { ...FAILURE, run_id: 'bbbbbbbb-2222-3333-4444-555555555555', object_id: null, finding_id: 42 };
    vi.mocked(apiJson).mockResolvedValue(batch({ status: 'completed', runs: { ...COUNTS, failed: 2 }, failures: [FAILURE, onFinding] }));
    permissions = new Set();
    renderAt(`/agent-batches/${BATCH_ID}`);
    const section = await screen.findByRole('region', { name: 'Failed runs' });
    assert.equal(within(section).queryByRole('link', { name: 'file' }), null);
    assert.equal(within(section).queryByRole('link', { name: /finding/ }), null);
    within(section).getByText('finding #42');
    // the runs stay linked: only runs the caller may see are listed
    assert.equal(within(section).getAllByRole('link').length, 2);
  });

  it('offers no cancel to someone who may not cancel the batch', async () => {
    vi.mocked(apiJson).mockResolvedValue(batch({ can_cancel: false }));
    renderAt(`/agent-batches/${BATCH_ID}`);
    await screen.findByText('text-summarizer batch');
    assert.equal(screen.queryByRole('button', { name: 'Cancel batch' }), null);
  });

  it('notes that resuming the agent continues a stopped batch', async () => {
    vi.mocked(apiJson).mockResolvedValue(batch({ status: 'stopped', stopped_reason: 'The agent is paused: budget spent' }));
    renderAt(`/agent-batches/${BATCH_ID}`);
    await screen.findByText(/The agent is paused: budget spent/);
    screen.getByText(/resuming the agent continues the batch/);
  });

  it('cancels and shows what was cancelled and what still runs', async () => {
    vi.mocked(apiJson).mockImplementation(async (path, options) => {
      if (options?.method === 'POST') return { cancelled_runs: 4, still_running: 1 };
      return batch();
    });
    renderAt(`/agent-batches/${BATCH_ID}`);
    await userEvent.click(await screen.findByRole('button', { name: 'Cancel batch' }));
    await screen.findByText(/4 queued runs were cancelled/);
    screen.getByText(/1 is still running and will finish/);
    assert.equal(vi.mocked(apiJson).mock.calls.some(([path, o]) => path === `/api/agent-batches/${BATCH_ID}/cancel` && o?.method === 'POST'), true);
  });

  it('shows the refusal text when cancel is refused', async () => {
    vi.mocked(apiJson).mockImplementation(async (_path, options) => {
      if (options?.method === 'POST') throw Object.assign(new Error('Batch has completed'), { status: 409 });
      return batch();
    });
    renderAt(`/agent-batches/${BATCH_ID}`);
    await userEvent.click(await screen.findByRole('button', { name: 'Cancel batch' }));
    await screen.findByText(/Batch has completed/);
  });

  it('shows a load error with retry', async () => {
    vi.mocked(apiJson).mockRejectedValue(Object.assign(new Error('Batch not found'), { status: 404 }));
    renderAt(`/agent-batches/${BATCH_ID}`);
    await screen.findByText(/Batch not found/);
    screen.getByRole('button', { name: 'Retry' });
  });
});

describe('polling', () => {
  it('reads again while the batch is running and stops once it completes', async () => {
    let n = 0;
    vi.mocked(apiJson).mockImplementation(async () => (++n < 3 ? batch() : batch({ status: 'completed', runs: { ...COUNTS, succeeded: 10 } })));
    renderAt(`/agent-batches/${BATCH_ID}`);
    await waitFor(() => assert.equal(screen.getAllByText('completed').length > 0, true));
    const settled = detailCalls();
    assert.equal(settled, 3);
    await sleep(120);
    assert.equal(detailCalls(), settled);
  });

  it('does not poll a cancelled batch', async () => {
    vi.mocked(apiJson).mockResolvedValue(batch({ status: 'cancelled' }));
    renderAt(`/agent-batches/${BATCH_ID}`);
    await screen.findByText('cancelled');
    await sleep(120);
    assert.equal(detailCalls(), 1);
  });

  it('keeps polling a stopped batch', async () => {
    vi.mocked(apiJson).mockResolvedValue(batch({ status: 'stopped', stopped_reason: 'The agent is disabled' }));
    renderAt(`/agent-batches/${BATCH_ID}`);
    await screen.findByText(/The agent is disabled/);
    await waitFor(() => assert.ok(detailCalls() >= 3));
  });
});
