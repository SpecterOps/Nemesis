// @vitest-environment jsdom
// The runs list and detail against a stubbed API: filters and paging, the detail with its output shown as text, and
// the refusals of cancel and re-run.
import assert from 'node:assert/strict';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import AgentRunDetail from './AgentRunDetail';
import AgentRunsPage from './AgentRunsPage';

const PROJECT_ID = '7d1c1e0e-0000-4000-8000-000000000001';
// What the user holds in the active project
let permissions = new Set(['files:List', 'findings:List']);
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    projects: [{ id: PROJECT_ID, name: 'red-team' }],
    can: (/** @type {string[]} */ ...names) => names.every((name) => permissions.has(name)),
  }),
}));
vi.mock('@/utils/api', async (importOriginal) => ({
  ...(await importOriginal()),
  apiJson: vi.fn(),
}));

const RUN_ID = '11111111-2222-3333-4444-555555555555';
const OBJECT_ID = '99999999-2222-3333-4444-555555555555';

/** @param {Record<string, unknown>} [overrides] */
const summary = (overrides = {}) => ({
  id: RUN_ID, agent_name: 'text-summarizer', trigger_type: 'manual', trigger_key: null, parent_run_id: null, depth: 0,
  batch_id: null, started_by: 'alice', project_id: PROJECT_ID, object_id: OBJECT_ID, finding_id: null, status: 'succeeded',
  attempt: 1, max_attempts: 2, error_kind: null, error: null, created_at: '2026-12-08T10:00:00Z',
  started_at: '2026-12-08T10:00:01Z', finished_at: '2026-12-08T10:00:11Z', ...overrides,
});

/** @param {Record<string, unknown>} [overrides] */
const detail = (overrides = {}) => ({
  ...summary(),
  input: { object_id: OBJECT_ID },
  output: { summary: '<img src=x onerror=alert(1)> **bold**' },
  usage: { requests: 1, input_tokens: 1200, output_tokens: 80, cost: 0.0123 },
  tool_calls: [],
  definition_snapshot: {},
  can_cancel: true,
  can_rerun: true,
  ...overrides,
});

const httpError = (/** @type {number} */ status, /** @type {string} */ message) => Object.assign(new Error(message), { status });

/** Shows where the page went. */
const Where = () => <p data-testid="where">{useLocation().pathname}{useLocation().search}</p>;

/** @param {string} url */
const renderAt = (url) => render(
  <MemoryRouter initialEntries={[url]}>
    <Routes>
      <Route path="/agent-runs" element={<AgentRunsPage />} />
      <Route path="/agent-runs/:runId" element={<AgentRunDetail />} />
    </Routes>
    <Where />
  </MemoryRouter>,
);

beforeEach(() => {
  permissions = new Set(['files:List', 'findings:List']);
  vi.mocked(apiJson).mockReset();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

describe('the runs list', () => {
  it('shows only the runs of a batch from the address, linking to the batch', async () => {
    vi.mocked(apiJson).mockResolvedValue({ runs: [summary()], limit: 50, offset: 0, has_more: false });
    renderAt('/agent-runs?batch_id=b-1');
    await screen.findAllByRole('row');
    assert.equal(vi.mocked(apiJson).mock.calls[0][0], '/api/agent-runs?batch_id=b-1&limit=50');
    assert.equal(screen.getByRole('link', { name: 'Open the batch' }).getAttribute('href'), '/agent-batches/b-1');
  });

  it('lists the runs with their status, who started them and what they were about', async () => {
    vi.mocked(apiJson).mockResolvedValue({
      runs: [
        summary(),
        summary({ id: 'r2', agent_name: 'finding-validator', status: 'failed', started_by: 'trigger', trigger_type: 'finding', object_id: null, finding_id: 7 }),
      ],
      limit: 50, offset: 0, has_more: false,
    });
    renderAt('/agent-runs');

    const rows = await screen.findAllByRole('row');
    // The header, then a row per run
    assert.equal(rows.length, 3);
    within(rows[1]).getByRole('link', { name: 'text-summarizer' });
    within(rows[1]).getByText('succeeded');
    within(rows[1]).getByText('alice (manual)');
    assert.equal(within(rows[1]).getByRole('link', { name: 'file' }).getAttribute('href'), `/files/${OBJECT_ID}`);
    within(rows[1]).getByText('1 of 2');
    within(rows[1]).getByText('10 s');
    within(rows[2]).getByText('failed');
    within(rows[2]).getByText('a trigger (finding)');
    assert.equal(within(rows[2]).getByRole('link', { name: 'finding #7' }).getAttribute('href'), '/findings?triage_state=all&selected=7&modal=true');
    assert.equal(within(rows[1]).getByRole('link', { name: 'text-summarizer' }).getAttribute('href'), `/agent-runs/${RUN_ID}`);
    assert.deepEqual(vi.mocked(apiJson).mock.calls[0], ['/api/agent-runs?limit=50']);
    // One page: no paging
    assert.equal(screen.queryByRole('navigation', { name: 'Pagination' }), null);
  });

  it('pages with limit and offset, as far as has_more says', async () => {
    vi.mocked(apiJson).mockImplementation(async (path) => {
      const offset = Number(new URL(String(path), 'http://x').searchParams.get('offset') ?? 0);
      return { runs: [summary({ id: `r${offset}`, agent_name: `agent-${offset}` })], limit: 50, offset, has_more: offset < 50 };
    });
    const user = userEvent.setup();
    renderAt('/agent-runs');

    await screen.findByRole('link', { name: 'agent-0' });
    const previous = screen.getByRole('button', { name: 'Previous' });
    assert.equal(/** @type {HTMLButtonElement} */ (previous).disabled, true);
    await user.click(screen.getByRole('button', { name: 'Next' }));
    await screen.findByRole('link', { name: 'agent-50' });
    assert.equal(screen.getByTestId('where').textContent, '/agent-runs?offset=50');
    assert.deepEqual(vi.mocked(apiJson).mock.calls.at(-1), ['/api/agent-runs?limit=50&offset=50']);
    // No more after this page
    assert.equal(/** @type {HTMLButtonElement} */ (screen.getByRole('button', { name: 'Next' })).disabled, true);
    await user.click(screen.getByRole('button', { name: 'Previous' }));
    await screen.findByRole('link', { name: 'agent-0' });
  });

  it('filters by agent and status, from the first page', async () => {
    vi.mocked(apiJson).mockResolvedValue({ runs: [], limit: 50, offset: 0, has_more: false });
    const user = userEvent.setup();
    renderAt('/agent-runs?offset=50');

    await screen.findByText('No more runs.');
    await user.type(screen.getByLabelText('Agent'), 'translator');
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    await user.selectOptions(screen.getByLabelText('Status'), 'failed');
    await waitFor(() => assert.deepEqual(vi.mocked(apiJson).mock.calls.at(-1), ['/api/agent-runs?agent=translator&status=failed&limit=50']));
    await screen.findByText('No agent runs match.');
  });

  it('shows why the list could not be read, with a retry', async () => {
    vi.mocked(apiJson).mockRejectedValueOnce(httpError(503, 'The agents service is down'));
    vi.mocked(apiJson).mockResolvedValueOnce({ runs: [summary()], limit: 50, offset: 0, has_more: false });
    const user = userEvent.setup();
    renderAt('/agent-runs');

    assert.match((await screen.findByRole('alert')).textContent ?? '', /Couldn't load the agent runs\. The agents service is down/);
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    await screen.findByRole('link', { name: 'text-summarizer' });
  });
});

describe('a run', () => {
  it('shows its details, with the output and input as text and never as markup', async () => {
    vi.mocked(apiJson).mockResolvedValue(detail({ error: null }));
    const { container } = renderAt(`/agent-runs/${RUN_ID}`);

    await screen.findByRole('heading', { name: 'text-summarizer run' });
    screen.getByText('alice (manual)');
    screen.getByText('red-team');
    assert.equal(screen.getByRole('link', { name: OBJECT_ID }).getAttribute('href'), `/files/${OBJECT_ID}`);
    screen.getByText('1 of 2');
    screen.getByText('$0.0123');
    screen.getByText(/1 requests, 1,200 input and 80 output tokens/);
    const output = screen.getByRole('region', { name: 'Output' });
    assert.match(output.textContent ?? '', /<img src=x onerror=alert\(1\)> \*\*bold\*\*/);
    assert.equal(container.querySelectorAll('img').length, 0);
    assert.equal(within(output).queryByRole('img'), null);
    screen.getByRole('region', { name: 'Input' });
    assert.equal(screen.queryByRole('region', { name: 'Tool calls' }), null);
    // Ended: nothing to cancel
    assert.equal(screen.queryByRole('button', { name: 'Cancel run' }), null);
    assert.deepEqual(vi.mocked(apiJson).mock.calls[0], [`/api/agent-runs/${RUN_ID}`]);
  });

  it('shows the error kind and message of a failed run, and its tool calls', async () => {
    vi.mocked(apiJson).mockResolvedValue(detail({
      status: 'failed', error_kind: 'tool', error: 'the write was refused', output: null,
      tool_calls: [{ tool: 'tag_file', arguments: { tag: 'x' }, result_size: 12 }],
    }));
    renderAt(`/agent-runs/${RUN_ID}`);

    await screen.findByText('tool error: the write was refused');
    assert.match(screen.getByRole('region', { name: 'Tool calls' }).textContent ?? '', /"tool": "tag_file"/);
    assert.equal(screen.queryByRole('region', { name: 'Output' }), null);
  });

  it("shows the backend's refusal when cancelling fails", async () => {
    vi.mocked(apiJson).mockImplementation(async (path, options) => {
      if (options?.method === 'POST') throw httpError(409, `Run ${RUN_ID} has already ended (succeeded)`);
      return detail({ status: 'running', output: null });
    });
    const user = userEvent.setup();
    renderAt(`/agent-runs/${RUN_ID}`);

    await user.click(await screen.findByRole('button', { name: 'Cancel run' }));
    assert.match((await screen.findByRole('alert')).textContent ?? '', /Couldn't cancel the run\. Run .* has already ended \(succeeded\)/);
    assert.deepEqual(vi.mocked(apiJson).mock.calls.find(([, o]) => o?.method === 'POST'), [`/api/agent-runs/${RUN_ID}/cancel`, { method: 'POST' }]);
  });

  it('reads a cancelled run again', async () => {
    let status = 'running';
    vi.mocked(apiJson).mockImplementation(async (path, options) => {
      if (options?.method === 'POST') {
        status = 'cancelled';
        return { run_id: RUN_ID, status: 'cancelled', was: 'running' };
      }
      return detail({ status, output: null });
    });
    const user = userEvent.setup();
    renderAt(`/agent-runs/${RUN_ID}`);

    await user.click(await screen.findByRole('button', { name: 'Cancel run' }));
    await screen.findByText('cancelled');
    assert.equal(screen.queryByRole('button', { name: 'Cancel run' }), null);
  });

  it("shows the backend's refusal when running it again fails", async () => {
    vi.mocked(apiJson).mockImplementation(async (path, options) => {
      if (options?.method === 'POST') throw httpError(403, 'Text summarizer writes its results as you. Missing permission: files:AddTransform');
      return detail();
    });
    const user = userEvent.setup();
    renderAt(`/agent-runs/${RUN_ID}`);

    await user.click(await screen.findByRole('button', { name: 'Run again' }));
    assert.match((await screen.findByRole('alert')).textContent ?? '', /Missing permission: files:AddTransform/);
    assert.equal(screen.getByTestId('where').textContent, `/agent-runs/${RUN_ID}`);
  });

  it('opens the new run after running it again', async () => {
    vi.mocked(apiJson).mockImplementation(async (path, options) => {
      if (options?.method === 'POST') return { run_id: 'new-run', rerun_of: RUN_ID, status: 'queued', done: false };
      return detail({ id: String(path).split('/').at(-1) });
    });
    const user = userEvent.setup();
    renderAt(`/agent-runs/${RUN_ID}`);

    await user.click(await screen.findByRole('button', { name: 'Run again' }));
    await waitFor(() => assert.equal(screen.getByTestId('where').textContent, '/agent-runs/new-run'));
    await screen.findByText('new-run');
  });

  it('offers cancel and run again only when the server says the caller may', async () => {
    vi.mocked(apiJson).mockResolvedValue(detail({ status: 'running', output: null, can_cancel: false, can_rerun: false }));
    renderAt(`/agent-runs/${RUN_ID}`);
    await screen.findByRole('heading', { name: 'text-summarizer run' });
    assert.equal(screen.queryByRole('button', { name: 'Cancel run' }), null);
    assert.equal(screen.queryByRole('button', { name: 'Run again' }), null);
  });

  it('shows run again disabled, with the reason, while the agent is paused', async () => {
    const reason = 'text-summarizer is paused: budget spent';
    vi.mocked(apiJson).mockResolvedValue(detail({ can_rerun: false, rerun_waits: reason }));
    renderAt(`/agent-runs/${RUN_ID}`);
    const again = /** @type {HTMLButtonElement} */ (await screen.findByRole('button', { name: 'Run again' }));
    assert.equal(again.disabled, true);
    assert.equal(again.title, reason);
  });

  it('shows the file and finding as text to those who may not open the lists', async () => {
    permissions = new Set();
    vi.mocked(apiJson).mockResolvedValue(detail({ finding_id: 42 }));
    renderAt(`/agent-runs/${RUN_ID}`);
    await screen.findByText(OBJECT_ID);
    screen.getByText('#42');
    assert.equal(screen.queryByRole('link', { name: OBJECT_ID }), null);
    assert.equal(screen.queryByRole('link', { name: '#42' }), null);
  });

  it('says so when the run cannot be read (or is not the caller\'s to see)', async () => {
    vi.mocked(apiJson).mockRejectedValue(httpError(404, `Run ${RUN_ID} not found`));
    renderAt(`/agent-runs/${RUN_ID}`);
    assert.match((await screen.findByRole('alert')).textContent ?? '', /Couldn't load the run\. Run .* not found/);
    screen.getByRole('link', { name: /All agent runs/ });
  });
});
