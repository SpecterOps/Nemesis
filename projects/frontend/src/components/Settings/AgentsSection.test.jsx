// @vitest-environment jsdom
// The agents settings section against a stubbed API: the table with a row per agent, the way into an agent's page and
// a new agent's, controls only for holders of settings:Manage, and the global pause banner for each source.
import assert from 'node:assert/strict';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiFetch, apiJson } from '@/utils/api';
import AgentsSection from './sections/AgentsSection';

vi.mock('@/utils/api', async (importOriginal) => ({
  ...(await importOriginal()),
  apiFetch: vi.fn(),
  apiJson: vi.fn(),
}));
// What the user holds: assistants:RunAnalysis in the active project, settings:Manage through a system role
const permissions = new Set(['assistants:RunAnalysis', 'settings:Manage']);
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    canAny: (/** @type {string[]} */ ...names) => names.some((name) => !name.startsWith('settings:') && permissions.has(name)),
    canSystem: (/** @type {string[]} */ ...names) => names.every((name) => !name.startsWith('assistants:') && permissions.has(name)),
  }),
}));

/** @param {Record<string, unknown>} [definition] @param {Record<string, unknown>} [more] */
const view = (definition = {}, more = {}) => ({
  definition: {
    name: 'text-summarizer', display_name: 'Text summarizer', description: 'Summarizes a file', builtin: true,
    enabled: true, paused_reason: null, service_account: null, input_kind: 'object_id', ...definition,
  },
  effective: { write_policy: { tag_file: 'approve' }, write_permissions: ['files:AddTransform'] },
  status: { enabled: true, paused_reason: null, global_pause: null, runnable: true, dispatch: { can_dispatch: false, reason: 'it has no triggers', created: 0, checked_at: '2026-12-08T10:00:00Z' } },
  spend: { spent: 0.5, max_budget: 10, budget_duration: '30d', source: 'ledger', error: null },
  runs: { queued: 2, running: 1, recent: { window_hours: 24, ended: 10, failed: 3, failure_rate: 0.3 } },
  problems: null,
  ...more,
});

const SWITCH_OFF = { paused: false, reason: null, updated_by: null, updated_at: null };
const NOT_PAUSED = { paused: false, reason: null, setting: false, switch: SWITCH_OFF };

/**
 * Serve the section's reads.
 * @param {{ views?: unknown[], pause?: unknown }} [answers]
 */
function serve({ views = [view()], pause = NOT_PAUSED } = {}) {
  vi.mocked(apiJson).mockImplementation(async (path, options) => {
    if (path === '/api/agents/definitions') return { definitions: views, recent_window_hours: 24 };
    if (path === '/api/agents/pause' && !options?.method) return pause;
    if (path === '/api/agents/spend-data') throw Object.assign(new Error('no'), { status: 403 });
    throw new Error(`unexpected ${options?.method ?? 'GET'} ${path}`);
  });
}

const Where = () => {
  const location = useLocation();
  return <p data-testid="where">{location.pathname}</p>;
};

const renderSection = () => render(
  <MemoryRouter initialEntries={['/settings/agents']}>
    <Where />
    <Routes>
      <Route path="/settings/agents" element={<AgentsSection />} />
      <Route path="/settings/agents/new" element={<p>NEW AGENT PAGE</p>} />
      <Route path="/settings/agents/:name" element={<p>AN AGENT PAGE</p>} />
    </Routes>
  </MemoryRouter>,
);

beforeEach(() => {
  permissions.clear();
  for (const p of ['assistants:RunAnalysis', 'settings:Manage']) permissions.add(p);
  vi.mocked(apiJson).mockReset();
  vi.mocked(apiFetch).mockReset();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

/** @param {string} name */
const rowOf = (name) => /** @type {HTMLElement} */ (screen.getByRole('link', { name }).closest('tr'));

describe('the agent table', () => {
  it("has a row per agent with its status, triggers, runs, failures and spend", async () => {
    serve({ views: [
      view({ triggers: [{ type: 'manual' }, { type: 'finding' }, { type: 'file', extensions: ['.txt'], mime_types: [], tags: [] }] }),
      view({ name: 'translator', display_name: 'Translator', builtin: false, enabled: false, paused_reason: 'budget spent' }, { status: { enabled: false, paused_reason: 'budget spent', global_pause: null, runnable: false, dispatch: null }, spend: { spent: 12, max_budget: 10, budget_duration: '30d', source: 'ledger', error: 'LiteLLM could not be read' }, runs: null }),
      view({ name: 'stuck', display_name: 'Stuck', builtin: false }, { status: { enabled: true, paused_reason: 'breaker', global_pause: null, runnable: false, dispatch: null } }),
    ] });
    renderSection();

    await screen.findByRole('link', { name: 'Text summarizer' });
    const row = rowOf('Text summarizer');
    within(row).getByText('text-summarizer');
    within(row).getByText('Built in');
    within(row).getByText('Enabled');
    within(row).getByText('manual · finding · file: .txt');
    within(row).getByText('2 queued, 1 running');
    within(row).getByText('3 of 10');
    within(row).getByText('$0.50 of $10.00');

    const disabled = rowOf('Translator');
    within(disabled).getByText('UI-defined');
    within(disabled).getByText('Disabled');
    within(disabled).getByText('none');
    within(disabled).getByText('$12.00 of $10.00');

    const paused = rowOf('Stuck');
    within(paused).getByText('Paused');
    within(paused).getByText('breaker');
    // No card with the details: the page of the agent has them
    assert.equal(screen.queryByRole('article'), null);
  });

  it('marks an agent whose stored definition no longer passes', async () => {
    serve({ views: [view({}, { effective: null, problems: ["MCP server 'x' is not known"] })] });
    renderSection();
    await screen.findByRole('link', { name: 'Text summarizer' });
    const row = rowOf('Text summarizer');
    within(row).getByText('Broken');
    within(row).getByText("MCP server 'x' is not known");
  });

  it('opens the agent page on a click on the row, or on its name', async () => {
    serve();
    const user = userEvent.setup();
    renderSection();
    const row = (await screen.findByRole('link', { name: 'Text summarizer' })).closest('tr');
    await user.click(within(/** @type {HTMLElement} */ (row)).getByText('2 queued, 1 running'));
    await screen.findByText('AN AGENT PAGE');
    assert.equal(screen.getByTestId('where').textContent, '/settings/agents/text-summarizer');
  });

  it('filters by what is typed', async () => {
    serve({ views: [view(), view({ name: 'translator', display_name: 'Translator', builtin: false })] });
    const user = userEvent.setup();
    renderSection();
    await screen.findByRole('link', { name: 'Translator' });
    await user.type(screen.getByRole('searchbox', { name: 'Search agents' }), 'transl');
    assert.equal(screen.queryByRole('link', { name: 'Text summarizer' }), null);
    screen.getByRole('link', { name: 'Translator' });
  });

  it('says so when the agents service cannot be read', async () => {
    vi.mocked(apiJson).mockImplementation(async (path) => {
      if (path === '/api/agents/definitions') throw Object.assign(new Error('The agents service is down'), { status: 503 });
      if (path === '/api/agents/pause') return NOT_PAUSED;
      throw new Error('no');
    });
    renderSection();
    const alert = await screen.findByRole('alert');
    assert.match(alert.textContent ?? '', /Couldn't load the agents\. The agents service is down/);
  });
});

describe('who may change things', () => {
  it('offers New agent and the pause switch to settings:Manage, and a new agent opens its page', async () => {
    serve();
    const user = userEvent.setup();
    renderSection();
    await user.click(await screen.findByRole('button', { name: 'New agent' }));
    await screen.findByText('NEW AGENT PAGE');
    assert.equal(screen.getByTestId('where').textContent, '/settings/agents/new');
  });

  it('shows the pause switch to settings:Manage', async () => {
    serve();
    renderSection();
    await screen.findByRole('button', { name: 'Pause all agents' });
  });

  it('asks for no agents without a permission to run or manage them, and says why', async () => {
    permissions.clear();
    permissions.add('system:Read');
    serve();
    renderSection();
    await screen.findByText(/The agents are listed for those who can run them/);
    const paths = vi.mocked(apiJson).mock.calls.map(([path]) => path);
    assert.equal(paths.includes('/api/agents/definitions'), false);
    assert.equal(paths.includes('/api/agents/pause'), false);
  });

  it('shows no control without settings:Manage, only the table and the banner', async () => {
    permissions.delete('settings:Manage');
    serve({ views: [view({}, { status: { enabled: true, paused_reason: 'breaker', global_pause: null, runnable: false, dispatch: null } })], pause: { paused: true, reason: 'x', setting: false, switch: { paused: true, reason: null, updated_by: 'alice', updated_at: null } } });
    renderSection();

    await screen.findByRole('link', { name: 'Text summarizer' });
    screen.getByText('breaker');
    await screen.findByText('All agents are paused by the pause switch');
    for (const name of ['Edit', 'Resume', 'Reset to default', 'Delete', 'New agent', 'Pause all agents', 'Turn the pause switch off']) {
      assert.equal(screen.queryByRole('button', { name }), null, name);
    }
  });
});

describe('the global pause', () => {
  it('shows no banner while the agents run', async () => {
    serve();
    renderSection();
    await screen.findByRole('link', { name: 'Text summarizer' });
    assert.equal(screen.queryByRole('status', { name: 'Agents are paused' }), null);
  });

  it('names the switch as the source, with who and why', async () => {
    serve({ pause: { paused: true, reason: 'x', setting: false, switch: { paused: true, reason: 'LiteLLM is down', updated_by: 'alice', updated_at: null } } });
    renderSection();
    const banner = await screen.findByRole('status', { name: 'Agents are paused' });
    within(banner).getByText('All agents are paused by the pause switch');
    assert.match(banner.textContent ?? '', /by alice: LiteLLM is down/);
    screen.getByRole('button', { name: 'Turn the pause switch off' });
  });

  it("names the AGENTS_PAUSED setting and says the switch can't lift it", async () => {
    serve({ pause: { paused: true, reason: 'x', setting: true, switch: SWITCH_OFF } });
    renderSection();
    const banner = await screen.findByRole('status', { name: 'Agents are paused' });
    within(banner).getByText('All agents are paused by the AGENTS_PAUSED setting');
    assert.match(banner.textContent ?? '', /pause switch can't lift it/);
  });

  it('flips the switch with the reason given', async () => {
    serve();
    const user = userEvent.setup();
    renderSection();
    await user.type(await screen.findByLabelText('Why (optional)'), 'maintenance');
    vi.mocked(apiJson).mockResolvedValueOnce({ paused: true, reason: 'x', setting: false, switch: { paused: true, reason: 'maintenance', updated_by: 'me', updated_at: null } });
    await user.click(screen.getByRole('button', { name: 'Pause all agents' }));
    await screen.findByText('All agents are paused by the pause switch');
    assert.deepEqual(vi.mocked(apiJson).mock.calls.at(-1), ['/api/agents/pause', { method: 'PUT', body: { paused: true, reason: 'maintenance' } }]);
    screen.getByRole('button', { name: 'Turn the pause switch off' });
  });
});

describe('the LLM usage', () => {
  /** Serve the spend too. */
  const serveSpend = () => {
    vi.mocked(apiJson).mockImplementation(async (path) => {
      if (path === '/api/agents/spend-data') return { total_spend: 1.5, total_tokens: 10, total_prompt_tokens: 6, total_completion_tokens: 4, total_requests: 2 };
      if (path === '/api/agents/definitions') return { definitions: [], recent_window_hours: 24 };
      if (path === '/api/agents/pause') return NOT_PAUSED;
      throw new Error(`unexpected ${path}`);
    });
  };

  it('links the LLM tools through the operations page for holders of system:Operate', async () => {
    permissions.add('system:Read');
    permissions.add('system:Operate');
    serveSpend();
    renderSection();
    const litellm = await screen.findByRole('link', { name: 'LiteLLM Dashboard' });
    assert.equal(litellm.getAttribute('href'), `/operations?next=${encodeURIComponent('/llm/sso/key/generate')}`);
    const phoenix = screen.getByRole('link', { name: 'Phoenix Tracing' });
    assert.equal(phoenix.getAttribute('href'), `/operations?next=${encodeURIComponent('/phoenix/')}`);
  });

  it('shows the usage without the tool links to holders of system:Read alone', async () => {
    permissions.add('system:Read');
    serveSpend();
    renderSection();
    await screen.findByText('Total Spend');
    assert.equal(screen.queryByRole('link', { name: 'LiteLLM Dashboard' }), null);
    assert.equal(screen.queryByRole('link', { name: 'Phoenix Tracing' }), null);
    assert.equal(screen.queryByText(/For detailed tracking/), null);
  });
});
