// @vitest-environment jsdom
// The agents settings section against a stubbed API: the list, the editor's 422 problems, controls only for holders
// of settings:Manage, and the global pause banner for each source.
import assert from 'node:assert/strict';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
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

/** @param {number} status @param {unknown} body */
const answer = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const renderSection = () => render(<MemoryRouter><AgentsSection /></MemoryRouter>);

beforeEach(() => {
  permissions.clear();
  for (const p of ['assistants:RunAnalysis', 'settings:Manage']) permissions.add(p);
  vi.mocked(apiJson).mockReset();
  vi.mocked(apiFetch).mockReset();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

describe('the agent list', () => {
  it("shows each agent's status, runs, failure rate, spend and effective writes", async () => {
    serve({ views: [view(), view({ name: 'translator', display_name: 'Translator', builtin: false, enabled: false, paused_reason: 'budget spent' }, { status: { enabled: false, paused_reason: 'budget spent', global_pause: null, runnable: false, dispatch: null }, spend: { spent: 12, max_budget: 10, budget_duration: '30d', source: 'ledger', error: 'LiteLLM could not be read' } })] });
    renderSection();

    const card = await screen.findByRole('article', { name: 'Text summarizer' });
    within(card).getByText('Summarizes a file');
    within(card).getByText('Built in');
    within(card).getByText('Enabled');
    within(card).getByText('it has no triggers');
    within(card).getByText('2 queued, 1 running');
    within(card).getByText('3 of 10 failed in the last 24 h (30%)');
    within(card).getByText('$0.50 of $10.00 per 30d');
    within(card).getByText('tag_file: approve');
    within(card).getByText('files:AddTransform');

    const paused = screen.getByRole('article', { name: 'Translator' });
    within(paused).getByText('UI-defined');
    within(paused).getByText('Disabled');
    within(paused).getByText('Paused: budget spent');
    within(paused).getByText('LiteLLM could not be read');
  });

  it('shows the problems of a stored definition that no longer passes', async () => {
    serve({ views: [view({}, { effective: null, problems: ["MCP server 'x' is not known"] })] });
    renderSection();

    const card = await screen.findByRole('article', { name: 'Text summarizer' });
    within(card).getByText("MCP server 'x' is not known");
    assert.equal(within(card).queryByText('Write policy'), null);
  });

  it('says so when the agents service has none to list or cannot be read', async () => {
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
  it('offers edit, resume, reset, delete, new agent and the pause switch to settings:Manage', async () => {
    serve({ views: [view({}, { status: { enabled: true, paused_reason: 'breaker', global_pause: null, runnable: false, dispatch: null } }), view({ name: 'mine', display_name: 'Mine', builtin: false })] });
    renderSection();

    const builtin = await screen.findByRole('article', { name: 'Text summarizer' });
    within(builtin).getByRole('button', { name: 'Edit' });
    within(builtin).getByRole('button', { name: 'Resume' });
    within(builtin).getByRole('button', { name: 'Reset to default' });
    assert.equal(within(builtin).queryByRole('button', { name: 'Delete' }), null);
    const own = screen.getByRole('article', { name: 'Mine' });
    within(own).getByRole('button', { name: 'Delete' });
    assert.equal(within(own).queryByRole('button', { name: 'Reset to default' }), null);
    screen.getByRole('button', { name: 'New agent' });
    screen.getByRole('button', { name: 'Pause all agents' });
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

  it('shows no control without settings:Manage', async () => {
    permissions.delete('settings:Manage');
    serve({ views: [view({}, { status: { enabled: true, paused_reason: 'breaker', global_pause: null, runnable: false, dispatch: null } })], pause: { paused: true, reason: 'x', setting: false, switch: { paused: true, reason: null, updated_by: 'alice', updated_at: null } } });
    renderSection();

    await screen.findByRole('article', { name: 'Text summarizer' });
    // Reading is still allowed: the card, its status and the banner show
    screen.getByText('Paused: breaker');
    await screen.findByText('All agents are paused by the pause switch');
    for (const name of ['Edit', 'Resume', 'Reset to default', 'Delete', 'New agent', 'Pause all agents', 'Turn the pause switch off']) {
      assert.equal(screen.queryByRole('button', { name }), null, name);
    }
    // Nor is the chatbot's prompt: its panel isn't shown at all
    assert.equal(screen.queryByRole('heading', { name: 'Chatbot' }), null);
    assert.equal(screen.queryByText('Chatbot prompt'), null);
  });

  it("shows the chatbot's prompt to holders of settings:Manage", async () => {
    serve();
    renderSection();
    await screen.findByText('Chatbot prompt');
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

describe('the editor', () => {
  it('lists every problem of a 422 and keeps what was typed', async () => {
    serve();
    vi.mocked(apiFetch).mockResolvedValue(answer(422, { detail: "The definition can't be saved: a; b", problems: ['limits.max_requests: must be positive', "prompt_template uses {nope}"] }));
    const user = userEvent.setup();
    renderSection();

    const card = await screen.findByRole('article', { name: 'Text summarizer' });
    await user.click(within(card).getByRole('button', { name: 'Edit' }));
    const box = within(card).getByLabelText('Definition (JSON)');
    // The server's fields aren't in the editor
    assert.equal(JSON.parse(/** @type {HTMLTextAreaElement} */ (box).value).builtin, undefined);
    await user.click(within(card).getByRole('button', { name: 'Save' }));

    const alert = await within(card).findByRole('alert');
    within(alert).getByText('limits.max_requests: must be positive');
    within(alert).getByText('prompt_template uses {nope}');
    assert.equal(vi.mocked(apiFetch).mock.calls[0][0], '/api/agents/definitions/text-summarizer');
    assert.equal(vi.mocked(apiFetch).mock.calls[0][1]?.method, 'PUT');
    // Still open
    within(card).getByLabelText('Definition (JSON)');
  });

  it("shows the service's reason for a refused service account change", async () => {
    serve();
    vi.mocked(apiFetch).mockResolvedValue(answer(403, { detail: "Naming 'triage-agent' needs users:Manage. Missing permission: users:Manage" }));
    const user = userEvent.setup();
    renderSection();

    const card = await screen.findByRole('article', { name: 'Text summarizer' });
    await user.click(within(card).getByRole('button', { name: 'Edit' }));
    await user.click(within(card).getByRole('button', { name: 'Save' }));
    const alert = await within(card).findByRole('alert');
    assert.match(alert.textContent ?? '', /needs users:Manage\. Missing permission: users:Manage/);
  });

  it('does not send text that is not JSON', async () => {
    serve();
    const user = userEvent.setup();
    renderSection();

    const card = await screen.findByRole('article', { name: 'Text summarizer' });
    await user.click(within(card).getByRole('button', { name: 'Edit' }));
    const box = within(card).getByLabelText('Definition (JSON)');
    await user.clear(box);
    await user.type(box, 'not json');
    await user.click(within(card).getByRole('button', { name: 'Save' }));
    assert.match((await within(card).findByRole('alert')).textContent ?? '', /not valid JSON/);
    assert.equal(vi.mocked(apiFetch).mock.calls.length, 0);
  });

  it('shows the saved agent and closes', async () => {
    serve();
    vi.mocked(apiFetch).mockResolvedValue(answer(200, view({ display_name: 'Summarizer v2' })));
    const user = userEvent.setup();
    renderSection();

    const card = await screen.findByRole('article', { name: 'Text summarizer' });
    await user.click(within(card).getByRole('button', { name: 'Edit' }));
    await user.click(within(card).getByRole('button', { name: 'Save' }));
    await screen.findByRole('article', { name: 'Summarizer v2' });
    assert.equal(screen.queryByLabelText('Definition (JSON)'), null);
  });
});

describe('actions', () => {
  it('resumes a paused agent, and shows the refusal when it fails', async () => {
    serve({ views: [view({}, { status: { enabled: true, paused_reason: 'breaker', global_pause: null, runnable: false, dispatch: null } })] });
    const user = userEvent.setup();
    renderSection();

    const card = await screen.findByRole('article', { name: 'Text summarizer' });
    vi.mocked(apiJson).mockRejectedValueOnce(Object.assign(new Error('No agent named text-summarizer'), { status: 404 }));
    await user.click(within(card).getByRole('button', { name: 'Resume' }));
    assert.match((await within(card).findByRole('alert')).textContent ?? '', /No agent named text-summarizer/);

    vi.mocked(apiJson).mockResolvedValueOnce({ ...view(), resumed: true });
    await user.click(within(card).getByRole('button', { name: 'Resume' }));
    await waitFor(() => assert.equal(within(card).queryByText('Paused: breaker'), null));
    assert.deepEqual(vi.mocked(apiJson).mock.calls.at(-1), ['/api/agents/definitions/text-summarizer/resume', { method: 'POST' }]);
  });

  it('asks before it deletes a UI-defined agent, then removes it', async () => {
    serve({ views: [view({ name: 'mine', display_name: 'Mine', builtin: false })] });
    const user = userEvent.setup();
    renderSection();

    const card = await screen.findByRole('article', { name: 'Mine' });
    await user.click(within(card).getByRole('button', { name: 'Delete' }));
    vi.mocked(apiJson).mockResolvedValueOnce({ deleted: 'mine' });
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Delete' }));
    await waitFor(() => assert.equal(screen.queryByRole('article', { name: 'Mine' }), null));
    assert.deepEqual(vi.mocked(apiJson).mock.calls.at(-1), ['/api/agents/definitions/mine', { method: 'DELETE' }]);
  });
});

describe('the global pause', () => {
  it('shows no banner while the agents run', async () => {
    serve();
    renderSection();
    await screen.findByRole('article', { name: 'Text summarizer' });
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
