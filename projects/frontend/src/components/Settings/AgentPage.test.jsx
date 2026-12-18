// @vitest-environment jsdom
// The page of one agent against a stubbed API: its tabs and the draft they share, the problem markers, saving and
// its 422 problems, the unsaved-changes guard, a new agent and "start from", the test run read until it ends, and the
// page of a user without settings:Manage. The editor's rules (effective write policy, the override warning, the file
// trigger's guardrails) are tested here too, as the tabs show them.
import assert from 'node:assert/strict';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, it, vi } from 'vitest';

import { apiFetch, apiJson } from '@/utils/api';
import AgentPage from './AgentPage';
import { editorText } from './agentSettings.js';

vi.mock('@/utils/api', async (importOriginal) => ({
  ...(await importOriginal()),
  apiFetch: vi.fn(),
  apiJson: vi.fn(),
}));
const permissions = new Set(['assistants:RunAnalysis', 'settings:Manage']);
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    canAny: (/** @type {string[]} */ ...names) => names.some((name) => !name.startsWith('settings:') && permissions.has(name)),
    canSystem: (/** @type {string[]} */ ...names) => names.every((name) => !name.startsWith('assistants:') && permissions.has(name)),
  }),
}));

/** A built-in definition with a bit of everything, as the service returns it. */
const BUILTIN = {
  name: 'credential-analyzer', display_name: 'Credential analyzer', description: 'Looks at credentials', builtin: true,
  enabled: true, paused_reason: null, created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z', updated_by: null,
  run_permission: 'assistants:RunAnalysis', service_account: null, model: 'default', temperature: 0.2, max_output_tokens: 2000,
  input_kind: 'object_id', input_builder: 'file_text', output_handler: 'credential_analysis',
  system_prompt: 'You analyze.', prompt_template: 'Look at {content}',
  toolsets: [{ server: 'nemesis', tools: ['read_file', 'tag_file'] }],
  write_policy: { add_transform: 'auto', create_finding: 'auto', tag_file: 'auto' }, allow_auto_after_untrusted_read: false,
  output_schema: { type: 'object', 'x-nemesis-output-type': 'CredentialAnalysis' }, transform_type: 'cred', transform_title: 'Cred',
  chunking: { mode: 'map_reduce', chunk_chars: 400000 }, triggers: [{ type: 'manual' }],
  limits: { max_requests: 8, timeout_seconds: 900 }, budget: { max_budget: 5, budget_duration: '7d' },
};

/**
 * @param {Record<string, unknown>} [definition]
 * @param {Record<string, unknown>} [more]
 */
const view = (definition = {}, more = {}) => ({
  definition: { ...BUILTIN, ...definition },
  effective: { write_policy: { add_transform: 'auto', create_finding: 'approve', tag_file: 'auto' }, write_permissions: ['files:AddTransform'] },
  status: { enabled: true, paused_reason: null, global_pause: null, runnable: true, dispatch: { can_dispatch: false, reason: 'it has no triggers', created: 0, checked_at: '2026-12-08T10:00:00Z' } },
  spend: { spent: 0.5, max_budget: 10, budget_duration: '30d', source: 'ledger', error: null },
  runs: { queued: 2, running: 1, recent: { window_hours: 24, ended: 10, failed: 3, failure_rate: 0.3 } },
  problems: null,
  ...more,
});

/** @param {number} status @param {unknown} body */
const answer = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const RUN = {
  id: 'run-1', agent_name: 'credential-analyzer', trigger_type: 'manual', started_by: 'alice', status: 'succeeded', attempt: 1, max_attempts: 1,
  created_at: '2026-12-08T10:00:00Z', started_at: '2026-12-08T10:00:01Z', finished_at: '2026-12-08T10:00:09Z', object_id: null, finding_id: null,
  error: null, error_kind: null, output: 'The <b>answer</b>', tool_calls: [{ name: 'read_file' }], usage: null,
};

/** @type {ReturnType<typeof view>[]} */
let views;
/** @type {{ preview: () => Response, testRun: () => Response, save: (init: RequestInit | undefined) => Response }} */
let routes;
/** @type {(() => unknown)[]} */
let runReads;

beforeEach(() => {
  permissions.clear();
  for (const p of ['assistants:RunAnalysis', 'settings:Manage']) permissions.add(p);
  vi.mocked(apiJson).mockReset();
  vi.mocked(apiFetch).mockReset();
  vi.spyOn(console, 'error').mockImplementation(() => {});
  views = [view()];
  runReads = [];
  routes = {
    preview: () => answer(200, { last_7d: 14, last_24h: 2, projects: 1, trigger: {} }),
    testRun: () => answer(201, { run_id: 'run-1', status: 'queued', done: false, agent_name: 'x', trigger_type: 'test', project_id: 'p', write_policy: { tag_file: 'approve', create_finding: 'approve', add_transform: 'deny' } }),
    save: () => answer(200, view()),
  };
  vi.mocked(apiJson).mockImplementation(async (path, options) => {
    if (path === '/api/agents/definitions') return { definitions: views, recent_window_hours: 24 };
    if (typeof path === 'string' && path.startsWith('/api/agent-runs?')) return { runs: [RUN], limit: 8, offset: 0, has_more: false };
    if (path === '/api/agent-runs/run-1') return (runReads.shift() ?? (() => RUN))();
    throw new Error(`unexpected ${options?.method ?? 'GET'} ${path}`);
  });
  vi.mocked(apiFetch).mockImplementation(async (path, init) => {
    if (path === '/api/agents/file-trigger-preview') return routes.preview();
    if (path === '/api/agents/test-runs') return routes.testRun();
    return routes.save(init);
  });
});

afterEach(() => {
  vi.useRealTimers();
});

const Where = () => {
  const location = useLocation();
  return <p data-testid="where">{location.pathname}{location.search}</p>;
};

/**
 * Render the page at PATH (the agent's, or /settings/agents/new).
 * @param {string} [path]
 * @param {{ definition?: Record<string, unknown>, advance?: boolean }} [options]
 */
async function openPage(path = '/settings/agents/credential-analyzer', { definition, advance = false } = {}) {
  if (definition) views = [view(definition)];
  const user = userEvent.setup(advance ? { advanceTimers: vi.advanceTimersByTime } : undefined);
  render(
    <MemoryRouter initialEntries={[path]}>
      <Where />
      <Routes>
        <Route path="/settings/agents/new" element={<AgentPage />} />
        <Route path="/settings/agents/:name" element={<AgentPage />} />
        <Route path="/settings/agents" element={<p>THE AGENT LIST</p>} />
        <Route path="/agent-runs/:runId" element={<p>A RUN</p>} />
      </Routes>
    </MemoryRouter>,
  );
  await screen.findByRole('heading', { level: 1 });
  return { user };
}

/** @param {ReturnType<typeof userEvent.setup>} user @param {RegExp | string} name */
const goTo = (user, name) => user.click(screen.getByRole('tab', { name: typeof name === 'string' ? new RegExp(`^${name.replace(/[&]/g, '\\$&')}`) : name }));

/** @param {ReturnType<typeof userEvent.setup>} user */
const jsonOf = async (user) => {
  await goTo(user, /^JSON/);
  return JSON.parse(/** @type {HTMLTextAreaElement} */ (screen.getByLabelText('Definition (JSON)')).value);
};
const saveButton = () => /** @type {HTMLButtonElement} */ (screen.getByRole('button', { name: 'Save' }));
/** @param {RequestInit | undefined} init */
const bodyOf = (init) => JSON.parse(/** @type {string} */ (init?.body));
/** @param {unknown} path */
const isDefinitionsPath = (path) => typeof path === 'string' && path.startsWith('/api/agents/definitions');
const savedCall = () => vi.mocked(apiFetch).mock.calls.find(([p]) => isDefinitionsPath(p));

describe('the page', () => {
  it('shows the agent in a header and opens on its overview', async () => {
    await openPage();
    assert.equal(screen.getByRole('heading', { level: 1 }).textContent, 'Credential analyzer');
    screen.getByText('credential-analyzer', { selector: 'p' });
    screen.getByText('Built in');
    assert.ok(screen.getAllByText('Enabled').length > 0);
    assert.equal(screen.getByRole('tab', { name: 'Overview' }).getAttribute('aria-selected'), 'true');
    for (const name of ['Overview', 'Basics', 'Prompt', 'Tools & writes', 'Triggers', 'Limits & budget', 'Test run', 'JSON']) {
      screen.getByRole('tab', { name });
    }
    assert.equal(screen.getByRole('link', { name: /Agents/ }).getAttribute('href'), '/settings/agents');
  });

  it('keeps the tab in the address, and keeps every edit while the tabs are switched', async () => {
    const { user } = await openPage();
    await goTo(user, 'Basics');
    assert.equal(screen.getByTestId('where').textContent, '/settings/agents/credential-analyzer?tab=basics');
    const display = screen.getByLabelText('Display name');
    await user.clear(display);
    await user.type(display, 'Renamed');
    await goTo(user, /^Prompt/);
    await user.type(screen.getByLabelText('System prompt', { selector: 'textarea' }), ' Be brief.');
    await goTo(user, /^Limits/);
    await goTo(user, 'Basics');
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Display name')).value, 'Renamed');
    await goTo(user, /^Prompt/);
    assert.equal(/** @type {HTMLTextAreaElement} */ (screen.getByLabelText('System prompt', { selector: 'textarea' })).value, 'You analyze. Be brief.');
    const json = await jsonOf(user);
    assert.equal(json.display_name, 'Renamed');
    assert.equal(json.system_prompt, 'You analyze. Be brief.');
  });

  it('shows the status, runs, failures, spend, write policy, dispatch reason and recent runs on the overview', async () => {
    await openPage();
    const overview = screen.getByRole('tabpanel', { name: 'Overview' });
    within(overview).getByText('Looks at credentials');
    within(overview).getByText('it has no triggers');
    within(overview).getByText('2 queued, 1 running');
    within(overview).getByText('3 of 10 failed in the last 24 h (30%)');
    within(overview).getByText('$0.50 of $10.00 per 30d');
    within(overview).getByText('add_transform: auto, create_finding: approve, tag_file: auto');
    within(overview).getByText('files:AddTransform');
    const recent = await within(overview).findByRole('region', { name: 'Recent runs' });
    // The model's text is not shown here; the run links to its page, and all runs are filtered by the agent
    assert.equal(within(recent).getByRole('link', { name: 'All runs of this agent' }).getAttribute('href'), '/agent-runs?agent=credential-analyzer');
    within(recent).getByText('succeeded');
    assert.ok(vi.mocked(apiJson).mock.calls.some(([p]) => typeof p === 'string' && p.startsWith('/api/agent-runs?agent=credential-analyzer')));
  });

  it('shows the paused reason, and Resume', async () => {
    views = [view({}, { status: { enabled: true, paused_reason: 'breaker', global_pause: null, runnable: false, dispatch: null } })];
    await openPage();
    screen.getByText('Paused: breaker');
    screen.getByRole('button', { name: 'Resume' });
  });

  it('says so when there is no agent of that name, or the service is down', async () => {
    views = [view()];
    render(<MemoryRouter initialEntries={['/settings/agents/ghost']}><Routes><Route path="/settings/agents/:name" element={<AgentPage />} /></Routes></MemoryRouter>);
    await screen.findByText('There is no agent named ghost.');
  });

  it('shows the failure to load the agents', async () => {
    vi.mocked(apiJson).mockRejectedValue(Object.assign(new Error('The agents service is down'), { status: 503 }));
    render(<MemoryRouter initialEntries={['/settings/agents/credential-analyzer']}><Routes><Route path="/settings/agents/:name" element={<AgentPage />} /></Routes></MemoryRouter>);
    assert.match((await screen.findByRole('alert')).textContent ?? '', /Couldn't load the agents\. The agents service is down/);
  });
});

describe('the JSON tab', () => {
  it('round-trips a built-in definition unchanged, and an edit changes only its field', async () => {
    const { user } = await openPage();
    const expected = JSON.parse(editorText(BUILTIN));
    assert.deepEqual(await jsonOf(user), expected);
    assert.equal(saveButton().disabled, true);

    await goTo(user, 'Basics');
    const display = screen.getByLabelText('Display name');
    await user.clear(display);
    await user.type(display, 'Renamed');
    assert.deepEqual(await jsonOf(user), { ...expected, display_name: 'Renamed' });

    await user.click(saveButton());
    await waitFor(() => assert.ok(savedCall()));
    assert.deepEqual(bodyOf(savedCall()?.[1]), { ...expected, display_name: 'Renamed' });
    assert.equal(savedCall()?.[0], '/api/agents/definitions/credential-analyzer');
    assert.equal(savedCall()?.[1]?.method, 'PUT');
  });

  it('saves the text as it is, and takes it into the other tabs', async () => {
    const { user } = await openPage();
    await goTo(user, /^JSON/);
    const box = /** @type {HTMLTextAreaElement} */ (screen.getByLabelText('Definition (JSON)'));
    await user.click(box);
    await user.clear(box);
    await user.paste(JSON.stringify({ ...JSON.parse(editorText(BUILTIN)), display_name: 'From JSON' }));
    assert.equal(saveButton().disabled, false);
    await goTo(user, 'Basics');
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Display name')).value, 'From JSON');
  });

  it('does not send text that is not JSON, and stays on the tab', async () => {
    const { user } = await openPage();
    await goTo(user, /^JSON/);
    const box = screen.getByLabelText('Definition (JSON)');
    await user.clear(box);
    await user.type(box, 'not json');
    await user.click(saveButton());
    assert.match((await screen.findByRole('alert')).textContent ?? '', /not valid JSON/);
    assert.equal(vi.mocked(apiFetch).mock.calls.length, 0);
    await goTo(user, 'Basics');
    assert.equal(screen.getByRole('tab', { name: /^JSON/ }).getAttribute('aria-selected'), 'true');
  });
});

/** The real built-in chatbot: read tools only, no triggers, no output handler, answers in a chat */
const CHATBOT = {
  name: 'chatbot', display_name: 'Chatbot', description: 'Answers questions in the chat', builtin: true, run_permission: 'assistants:Chat',
  input_kind: 'text', input_builder: 'none', output_handler: 'none', output_schema: null, transform_type: null, transform_title: null,
  toolsets: [{ server: 'nemesis', tools: ['get_overview', 'read_file'] }], write_policy: null, triggers: [],
  limits: { max_requests: 20, timeout_seconds: 300 }, budget: {}, chunking: null, system_prompt: 'You answer.', prompt_template: '',
};

describe('the chatbot', () => {
  it('has a context limit on its Limits tab, empty meaning the model limit, saved in limits', async () => {
    const { user } = await openPage('/settings/agents/chatbot', { definition: CHATBOT });
    await goTo(user, /^Limits/);
    const field = /** @type {HTMLInputElement} */ (screen.getByLabelText('Context limit (tokens)'));
    assert.equal(field.value, '');
    screen.getByText(/Empty: the model's input limit if the gateway reports one, else 250,000 \(CHAT_DEFAULT_CONTEXT_TOKENS\)\./);
    await user.type(field, '150000');
    assert.equal((await jsonOf(user)).limits.max_context_tokens, 150000);
    await goTo(user, /^Limits/);
    await user.clear(screen.getByLabelText('Context limit (tokens)'));
    assert.equal('max_context_tokens' in (await jsonOf(user)).limits, false);
  });

  /** @param {object} contextLimit @param {object} [limits] */
  const withContextLimit = (contextLimit, limits = {}) => {
    views = [view({ ...CHATBOT, limits }, { effective: { ...view().effective, context_limit: contextLimit } })];
  };

  it('names the configured default in the help text, and shows the setting as the placeholder without a gateway limit', async () => {
    withContextLimit({ tokens: 300000, source: 'setting', model_input_tokens: null, default_tokens: 300000 });
    const { user } = await openPage('/settings/agents/chatbot');
    await goTo(user, /^Limits/);
    screen.getByText(/Empty: the model's input limit if the gateway reports one, else 300,000 \(CHAT_DEFAULT_CONTEXT_TOKENS\)\./);
    assert.equal(screen.getByLabelText('Context limit (tokens)').getAttribute('placeholder'), '300,000 (CHAT_DEFAULT_CONTEXT_TOKENS)');
  });

  it('shows the gateway limit as the placeholder when the gateway reports one', async () => {
    withContextLimit({ tokens: 1000000, source: 'gateway', model_input_tokens: 1000000, default_tokens: 250000 });
    const { user } = await openPage('/settings/agents/chatbot');
    await goTo(user, /^Limits/);
    assert.equal(screen.getByLabelText('Context limit (tokens)').getAttribute('placeholder'), "1,000,000 (the model's limit, from the gateway)");
    screen.getByText(/else 250,000 \(CHAT_DEFAULT_CONTEXT_TOKENS\)\./);
  });

  it('still shows what an empty field would give after the stored limit is cleared', async () => {
    withContextLimit({ tokens: 90000, source: 'definition', model_input_tokens: 128000, default_tokens: 250000 }, { max_context_tokens: 90000 });
    const { user } = await openPage('/settings/agents/chatbot');
    await goTo(user, /^Limits/);
    await user.clear(screen.getByLabelText('Context limit (tokens)'));
    assert.equal(screen.getByLabelText('Context limit (tokens)').getAttribute('placeholder'), "128,000 (the model's limit, from the gateway)");
  });

  it('shows its stored limit', async () => {
    const { user } = await openPage('/settings/agents/chatbot', { definition: { ...CHATBOT, limits: { max_context_tokens: 90000 } } });
    await goTo(user, /^Limits/);
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Context limit (tokens)')).value, '90000');
  });

  it('has no context limit field on any other agent', async () => {
    const { user } = await openPage();
    await goTo(user, /^Limits/);
    assert.equal(screen.queryByLabelText('Context limit (tokens)'), null);
  });

  it('has no Test run tab (it answers only in a chat) and takes no triggers, with its other tabs there', async () => {
    const { user } = await openPage('/settings/agents/chatbot', { definition: CHATBOT });
    assert.equal(screen.queryByRole('tab', { name: /^Test run/ }), null);
    for (const name of ['Overview', 'Basics', 'Prompt', 'Tools & writes', 'Triggers', 'Limits & budget', 'JSON']) {
      screen.getByRole('tab', { name: new RegExp(`^${name.replace('&', '\\&')}`) });
    }
    await goTo(user, /^Triggers/);
    screen.getByText(/runs only from a chat/);
    assert.equal(screen.queryByRole('button', { name: /Add/ }), null);
  });
});

describe('Save', () => {
  it('is off while nothing is changed, on after an edit, and off again when the edit is undone', async () => {
    const { user } = await openPage();
    assert.equal(saveButton().disabled, true);
    await goTo(user, 'Basics');
    await user.type(screen.getByLabelText('Display name'), '!');
    assert.equal(saveButton().disabled, false);
    screen.getByText('Unsaved changes');
    await user.type(screen.getByLabelText('Display name'), '{Backspace}');
    assert.equal(saveButton().disabled, true);
    assert.equal(screen.queryByText('Unsaved changes'), null);
  });

  it('is off while the draft has a problem of its own, and the tab holding it is marked', async () => {
    const { user } = await openPage('/settings/agents/credential-analyzer', { definition: { triggers: [] } });
    await goTo(user, 'Triggers');
    assert.equal(screen.getByRole('tab', { name: /^Triggers/ }).querySelector('[role=img]'), null);
    await user.click(screen.getByRole('button', { name: 'Add file trigger' }));
    // Marked on its tab, the others stay clean
    assert.ok(screen.getByRole('tab', { name: /^Triggers/ }).querySelector('[role=img]'));
    assert.equal(screen.getByRole('tab', { name: /^Prompt/ }).querySelector('[role=img]'), null);
    assert.equal(saveButton().disabled, true);
    screen.getByText(/Fix the 2 problems marked on the tabs before saving/);
  });

  it('shows a 422 problem under the field it names, a marker on its tab, and the rest under the header', async () => {
    routes.save = () => answer(422, { detail: 'x', problems: ['limits.max_requests: must be positive', 'prompt_template uses {nope}', 'something else'] });
    const { user } = await openPage();
    await goTo(user, 'Basics');
    await user.type(screen.getByLabelText('Display name'), '!');
    await user.click(saveButton());
    const top = await screen.findByRole('alert');
    within(top).getByText('something else');
    assert.equal(within(top).queryByText('prompt_template uses {nope}'), null);
    assert.ok(screen.getByRole('tab', { name: /^Prompt/ }).querySelector('[role=img]'));
    assert.ok(screen.getByRole('tab', { name: /^Limits/ }).querySelector('[role=img]'));
    assert.equal(screen.getByRole('tab', { name: /^Triggers/ }).querySelector('[role=img]'), null);
    await goTo(user, /^Prompt/);
    const template = screen.getByLabelText('Prompt template').closest('div');
    within(/** @type {HTMLElement} */ (template)).getByText('prompt_template uses {nope}');
    await goTo(user, /^Limits/);
    screen.getByText('limits.max_requests: must be positive');
    // Still there, with what was typed
    await goTo(user, 'Basics');
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Display name')).value, 'Credential analyzer!');
  });

  it("shows the service's reason for a refused service account change", async () => {
    routes.save = () => answer(403, { detail: "Naming 'triage-agent' needs users:Manage. Missing permission: users:Manage" });
    const { user } = await openPage();
    await goTo(user, 'Triggers');
    await user.type(screen.getByLabelText('Service account'), 'triage-agent');
    await user.click(saveButton());
    assert.match((await screen.findByRole('alert')).textContent ?? '', /needs users:Manage\. Missing permission: users:Manage/);
  });

  it('shows Saved, and the saved definition is the new baseline', async () => {
    routes.save = () => answer(200, view({ display_name: 'Summarizer v2' }));
    const { user } = await openPage();
    await goTo(user, 'Basics');
    await user.type(screen.getByLabelText('Display name'), '2');
    await user.click(saveButton());
    await screen.findByText('Saved');
    assert.equal(screen.getByRole('heading', { level: 1 }).textContent, 'Summarizer v2');
    assert.equal(saveButton().disabled, true);
  });
});

describe('the Prompt tab', () => {
  it('lists the placeholders of the input kind, puts one at the cursor, and warns about an unknown one', async () => {
    const { user } = await openPage();
    await goTo(user, /^Prompt/);
    const aside = screen.getByRole('complementary', { name: 'Placeholders' });
    within(aside).getByRole('button', { name: 'Insert {file_name}' });
    assert.equal(within(aside).queryByRole('button', { name: 'Insert {summary}' }), null);

    const template = /** @type {HTMLTextAreaElement} */ (screen.getByLabelText('Prompt template'));
    template.focus();
    template.setSelectionRange(5, 5);
    await user.click(within(aside).getByRole('button', { name: 'Insert {file_name}' }));
    assert.equal(template.value, 'Look {file_name}at {content}');
    // The cursor goes after it, once the page has drawn
    await waitFor(() => assert.equal(template.selectionStart, 'Look {file_name}'.length));
    assert.equal(document.activeElement, template);

    await user.type(template, ' {{nope}');
    screen.getByText(/uses \{nope\}, which input kind object_id doesn't fill/);
    assert.equal(screen.queryByText(/uses \{content\}/), null);
  });

  it('follows the input kind chosen on the Basics tab', async () => {
    const { user } = await openPage();
    await goTo(user, 'Basics');
    await user.selectOptions(screen.getByLabelText('Input kind'), 'finding_id');
    await goTo(user, /^Prompt/);
    within(screen.getByRole('complementary', { name: 'Placeholders' })).getByRole('button', { name: 'Insert {finding_name}' });
    screen.getByText(/uses \{content\}, which input kind finding_id doesn't fill/);
  });
});

describe('the Tools tab', () => {
  it('marks tools R or W and the content-returning ones', async () => {
    const { user } = await openPage();
    await goTo(user, /^Tools/);
    const readFile = screen.getByRole('checkbox', { name: 'nemesis read_file' }).closest('label');
    assert.ok(readFile);
    within(/** @type {HTMLElement} */ (readFile)).getByText('R');
    within(/** @type {HTMLElement} */ (readFile)).getByText('file content');
    const tag = screen.getByRole('checkbox', { name: 'nemesis tag_file' }).closest('label');
    within(/** @type {HTMLElement} */ (tag)).getByText('W');
    assert.equal(within(/** @type {HTMLElement} */ (tag)).queryByText('file content'), null);
  });

  it("uses the service's effective policy while the draft is as saved, and its own rule after an edit", async () => {
    const { user } = await openPage();
    await goTo(user, /^Tools/);
    assert.match(screen.getByTestId('effective-create_finding').textContent ?? '', /auto → approve \(reads file content\)/);
    assert.match(screen.getByTestId('effective-tag_file').textContent ?? '', /Effective: auto$/);
    await user.selectOptions(screen.getByLabelText('tag_file', { selector: 'select' }), 'deny');
    assert.match(screen.getByTestId('effective-tag_file').textContent ?? '', /deny$/);
    assert.match(screen.getByTestId('effective-create_finding').textContent ?? '', /auto → approve \(reads file content\)/);
  });

  it('lets a policy per write tool and per output handler tool be chosen, and follows the handler', async () => {
    const { user } = await openPage();
    await goTo(user, 'Basics');
    await user.selectOptions(screen.getByLabelText('Output handler'), 'none');
    await goTo(user, /^Tools/);
    assert.equal(screen.queryByLabelText('add_transform', { selector: 'select' }), null);
    screen.getByLabelText('tag_file', { selector: 'select' });
    await goTo(user, 'Basics');
    await user.selectOptions(screen.getByLabelText('Output handler'), 'findings');
    await goTo(user, /^Tools/);
    // A new handler tool starts at approve
    assert.equal(/** @type {HTMLSelectElement} */ (screen.getByLabelText('create_finding', { selector: 'select' })).value, 'approve');
  });

  it('shows no content marker when the agent reads no file text', async () => {
    const { user } = await openPage('/settings/agents/credential-analyzer', { definition: { input_builder: 'none', toolsets: [{ server: 'nemesis', tools: ['tag_file', 'create_finding'] }], output_handler: 'none', write_policy: { tag_file: 'auto', create_finding: 'auto' } } });
    await goTo(user, 'Basics');
    await user.type(screen.getByLabelText('Description'), '!');
    await goTo(user, /^Tools/);
    assert.match(screen.getByTestId('effective-create_finding').textContent ?? '', /Effective: auto$/);
  });

  it('asks with the warning before the override is turned on, and shows it once on', async () => {
    const { user } = await openPage();
    await goTo(user, /^Tools/);
    const box = screen.getByRole('checkbox', { name: /Allow auto writes after reading file content/ });
    await user.click(box);
    const dialog = await screen.findByRole('dialog');
    within(dialog).getByText(/lets this agent write without approval after reading file content; prompt injection in a file could then make it write/);
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    assert.equal(/** @type {HTMLInputElement} */ (box).checked, false);

    await user.click(box);
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Allow auto writes' }));
    await waitFor(() => assert.equal(/** @type {HTMLInputElement} */ (box).checked, true));
    screen.getByRole('alert');
    assert.match(screen.getByTestId('effective-create_finding').textContent ?? '', /Effective: auto$/);
    assert.equal((await jsonOf(user)).allow_auto_after_untrusted_read, true);
  });
});

describe('the Triggers tab', () => {
  it('offers manual, finding and file but never action_decided, and each trigger once', async () => {
    const { user } = await openPage('/settings/agents/credential-analyzer', { definition: { triggers: [] } });
    await goTo(user, 'Triggers');
    screen.getByRole('button', { name: 'Add manual trigger' });
    screen.getByRole('button', { name: 'Add finding trigger' });
    assert.equal(screen.queryByRole('button', { name: /action_decided/ }), null);
    await user.click(screen.getByRole('button', { name: 'Add finding trigger' }));
    assert.equal(screen.queryByRole('button', { name: 'Add finding trigger' }), null);
    screen.getByLabelText('Finding categories');
    screen.getByLabelText('Minimum severity (0-10)');
  });

  it('refuses a file trigger with no filter, no service account, or the wrong input kind', async () => {
    const { user } = await openPage('/settings/agents/credential-analyzer', { definition: { triggers: [] } });
    await goTo(user, 'Triggers');
    await user.click(screen.getByRole('button', { name: 'Add file trigger' }));
    screen.getByText(/at least one of mime types, extensions or tags/);
    screen.getByText(/needs a service account to act as/);
    assert.equal(saveButton().disabled, true);

    await user.type(screen.getByLabelText('Extensions'), '.ps1');
    await user.type(screen.getByLabelText('Service account'), 'triage-agent');
    assert.equal(screen.queryByText(/at least one of mime types/), null);
    assert.equal(screen.queryByText(/needs a service account/), null);
    assert.equal(saveButton().disabled, false);

    await goTo(user, 'Basics');
    await user.selectOptions(screen.getByLabelText('Input kind'), 'finding_id');
    await goTo(user, 'Triggers');
    screen.getByText(/input kind must be object_id/);
    assert.equal(saveButton().disabled, true);
  });

  it('shows how many files the trigger would have matched', async () => {
    const { user } = await openPage('/settings/agents/credential-analyzer', { definition: { triggers: [] } });
    await goTo(user, 'Triggers');
    await user.click(screen.getByRole('button', { name: 'Add file trigger' }));
    assert.equal(screen.queryByText(/Would have matched/), null);
    await user.type(screen.getByLabelText('Extensions'), '.ps1, .bat');
    await screen.findByText('Would have matched 14 files in the last 7 days (2 in the last 24 h), in this project', {}, { timeout: 3000 });
    const call = vi.mocked(apiFetch).mock.calls.find(([p]) => p === '/api/agents/file-trigger-preview');
    assert.deepEqual(bodyOf(call?.[1]).trigger.extensions, ['.ps1', '.bat']);
    // The saved agent's name keeps its own findings out of the count
    assert.equal(bodyOf(call?.[1]).agent, 'credential-analyzer');
  });

  it('shows nothing, and blocks nothing, when the preview fails', async () => {
    routes.preview = () => answer(500, { detail: 'down' });
    const { user } = await openPage('/settings/agents/credential-analyzer', { definition: { triggers: [], service_account: 'triage-agent' } });
    await goTo(user, 'Triggers');
    await user.click(screen.getByRole('button', { name: 'Add file trigger' }));
    await user.type(screen.getByLabelText('Mime types'), 'text/plain');
    await waitFor(() => assert.ok(vi.mocked(apiFetch).mock.calls.some(([p]) => p === '/api/agents/file-trigger-preview')), { timeout: 3000 });
    assert.equal(screen.queryByText(/Would have matched/), null);
    assert.equal(saveButton().disabled, false);
  });

  it('refuses more than 100 entries or an entry over 255 characters', async () => {
    const tags = Array.from({ length: 101 }, (_, i) => `t${i}`);
    const { user } = await openPage('/settings/agents/credential-analyzer', { definition: { triggers: [{ type: 'file', mime_types: [], extensions: [], tags }], service_account: 'svc' } });
    await goTo(user, 'Triggers');
    screen.getByText(/tags may have at most 100 entries/);
    assert.equal(saveButton().disabled, true);
  });

  it('refuses a long entry', async () => {
    const { user } = await openPage('/settings/agents/credential-analyzer', { definition: { triggers: [{ type: 'file', mime_types: [], extensions: ['x'.repeat(256)], tags: [] }], service_account: 'svc' } });
    await goTo(user, 'Triggers');
    screen.getByText(/extensions must be 1 to 255 characters/);
  });
});

describe('the output schema', () => {
  it('is validated as JSON, marks its tab and blocks saving while it is not valid, and keeps its text across tabs', async () => {
    const { user } = await openPage();
    await goTo(user, 'Basics');
    const box = screen.getByLabelText('Output schema (JSON)');
    await user.clear(box);
    await user.type(box, 'nope');
    screen.getByText(/The output schema is not valid JSON/);
    assert.equal(saveButton().disabled, true);
    assert.ok(screen.getByRole('tab', { name: /^Basics/ }).querySelector('[role=img]'));
    await goTo(user, /^Limits/);
    // The text typed stays while the tab is out of view, so does the problem
    assert.equal(saveButton().disabled, true);
    await goTo(user, 'Basics');
    assert.equal(/** @type {HTMLTextAreaElement} */ (box).value, 'nope');
    await user.clear(box);
    await user.click(box);
    await user.paste('{"type":"object"}');
    assert.equal(screen.queryByText(/not valid JSON/), null);
    assert.equal(saveButton().disabled, false);
  });
});

describe('the Test run tab', () => {
  it('sends the unsaved draft and the file, and links to the run', async () => {
    const { user } = await openPage();
    await goTo(user, 'Basics');
    const display = screen.getByLabelText('Display name');
    await user.clear(display);
    await user.type(display, 'Unsaved name');
    await goTo(user, /^Test run/);
    screen.getByText('Runs this draft once as you. Every write it tries is held for approval.');
    const run = screen.getByRole('button', { name: 'Test run' });
    assert.equal(/** @type {HTMLButtonElement} */ (run).disabled, true);
    await user.type(screen.getByLabelText('File object id'), 'obj-1');
    await user.click(run);

    const link = await screen.findByRole('link', { name: 'open the run' });
    assert.equal(link.getAttribute('href'), '/agent-runs/run-1');
    screen.getByText(/status: queued/);
    screen.getByText(/Held for approval: create_finding, tag_file\. Denied: add_transform\./);
    const call = vi.mocked(apiFetch).mock.calls.find(([p]) => p === '/api/agents/test-runs');
    const body = bodyOf(call?.[1]);
    assert.equal(body.definition.display_name, 'Unsaved name');
    assert.deepEqual(body.input, { object_id: 'obj-1' });
    assert.equal(vi.mocked(apiFetch).mock.calls.some(([p]) => isDefinitionsPath(p)), false);
  });

  it('reads the run until it ends, and shows its output (as text), tool calls and error here', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const { user } = await openPage('/settings/agents/credential-analyzer?tab=test', { advance: true });
    runReads = [
      () => ({ ...RUN, status: 'queued', output: null, tool_calls: null }),
      () => ({ ...RUN, status: 'running', output: null, tool_calls: null }),
      () => ({ ...RUN, status: 'failed', error: 'The model gave up', error_kind: 'model', output: 'The <b>answer</b>', tool_calls: [{ name: 'read_file' }] }),
    ];
    await user.type(screen.getByLabelText('File object id'), 'obj-1');
    await user.click(screen.getByRole('button', { name: 'Test run' }));
    const result = await screen.findByRole('region', { name: 'Test run result' });
    await within(result).findByText('queued');
    assert.equal(within(result).queryByRole('region', { name: 'Output' }), null);
    await act(async () => { await vi.advanceTimersByTimeAsync(3100); });
    await within(result).findByText('running');
    await act(async () => { await vi.advanceTimersByTimeAsync(3100); });
    await within(result).findByText('failed');
    // Plain text: the markup is shown, not run
    assert.equal(within(within(result).getByRole('region', { name: 'Output' })).getByText('The <b>answer</b>').tagName, 'PRE');
    within(result).getByRole('region', { name: 'Tool calls' });
    within(result).getByText(/The model gave up/);
    // It ended: no more reads
    const reads = vi.mocked(apiJson).mock.calls.filter(([p]) => p === '/api/agent-runs/run-1').length;
    await act(async () => { await vi.advanceTimersByTimeAsync(10000); });
    assert.equal(vi.mocked(apiJson).mock.calls.filter(([p]) => p === '/api/agent-runs/run-1').length, reads);
  });

  it('can be tried again after the prompt was edited on its tab', async () => {
    const { user } = await openPage('/settings/agents/credential-analyzer?tab=test');
    await user.type(screen.getByLabelText('File object id'), 'obj-1');
    await user.click(screen.getByRole('button', { name: 'Test run' }));
    await screen.findByRole('link', { name: 'open the run' });
    await goTo(user, /^Prompt/);
    await user.type(screen.getByLabelText('System prompt', { selector: 'textarea' }), ' More.');
    await goTo(user, /^Test run/);
    await user.click(screen.getByRole('button', { name: 'Test run' }));
    await waitFor(() => assert.equal(vi.mocked(apiFetch).mock.calls.filter(([p]) => p === '/api/agents/test-runs').length, 2));
    const call = vi.mocked(apiFetch).mock.calls.filter(([p]) => p === '/api/agents/test-runs')[1];
    assert.equal(bodyOf(call[1]).definition.system_prompt, 'You analyze. More.');
  });

  it('asks for a finding id when the input kind is finding_id', async () => {
    const { user } = await openPage('/settings/agents/credential-analyzer?tab=test', { definition: { input_kind: 'finding_id', input_builder: 'finding_summary', prompt_template: 'Review {summary}' } });
    await user.type(screen.getByLabelText('Finding id'), '42');
    await user.click(screen.getByRole('button', { name: 'Test run' }));
    await screen.findByRole('link', { name: 'open the run' });
    const call = vi.mocked(apiFetch).mock.calls.find(([p]) => p === '/api/agents/test-runs');
    assert.deepEqual(bodyOf(call?.[1]).input, { finding_id: 42 });
  });

  it('shows what the service refused', async () => {
    routes.testRun = () => answer(422, { detail: "The definition can't be saved: prompt_template uses {nope}", problems: ['prompt_template uses {nope}'] });
    const { user } = await openPage('/settings/agents/credential-analyzer?tab=test');
    await user.type(screen.getByLabelText('File object id'), 'obj-1');
    await user.click(screen.getByRole('button', { name: 'Test run' }));
    await screen.findByText("The draft can't be run");
    screen.getByText('prompt_template uses {nope}');
    assert.equal(screen.queryByRole('link', { name: 'open the run' }), null);
  });

  it('takes report data as a JSON object', async () => {
    const { user } = await openPage('/settings/agents/credential-analyzer?tab=test', { definition: { input_kind: 'report_data', input_builder: 'report_data', prompt_template: '{report_data}' } });
    const box = screen.getByLabelText('Report data (a JSON object)');
    await user.click(box);
    await user.paste('not json');
    assert.equal(/** @type {HTMLButtonElement} */ (screen.getByRole('button', { name: 'Test run' })).disabled, true);
    await user.clear(box);
    await user.paste('{"a":1}');
    await user.click(screen.getByRole('button', { name: 'Test run' }));
    await screen.findByRole('link', { name: 'open the run' });
    const call = vi.mocked(apiFetch).mock.calls.find(([p]) => p === '/api/agents/test-runs');
    assert.deepEqual(bodyOf(call?.[1]).input, { report_data: { a: 1 } });
  });
});

describe('leaving with unsaved changes', () => {
  it('asks before the back link is followed, and stays when declined', async () => {
    const { user } = await openPage();
    await goTo(user, 'Basics');
    await user.type(screen.getByLabelText('Display name'), '!');
    await user.click(screen.getByRole('link', { name: /Agents/ }));
    const dialog = await screen.findByRole('dialog');
    within(dialog).getByText('Leave without saving?');
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    assert.equal(screen.queryByText('THE AGENT LIST'), null);
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Display name')).value, 'Credential analyzer!');

    await user.click(screen.getByRole('link', { name: /Agents/ }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Leave' }));
    await screen.findByText('THE AGENT LIST');
  });

  it('asks before another agent is opened, and leaves without asking when nothing is changed', async () => {
    views = [view(), view({ name: 'other', display_name: 'Other', builtin: false })];
    const { user } = await openPage();
    await goTo(user, 'Basics');
    await user.type(screen.getByLabelText('Display name'), '!');
    await user.selectOptions(screen.getByLabelText('Switch agent'), 'other');
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Leave' }));
    await waitFor(() => assert.equal(screen.getByTestId('where').textContent, '/settings/agents/other'));
    await screen.findByRole('heading', { level: 1, name: 'Other' });
    // Unchanged now: no question
    await user.click(screen.getByRole('link', { name: /Agents/ }));
    await screen.findByText('THE AGENT LIST');
    assert.equal(screen.queryByRole('dialog'), null);
  });

  it('asks on closing or reloading the browser tab while there are edits, and not otherwise', async () => {
    const { user } = await openPage();
    const quiet = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(quiet);
    assert.equal(quiet.defaultPrevented, false);
    await goTo(user, 'Basics');
    await user.type(screen.getByLabelText('Display name'), '!');
    const asked = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(asked);
    assert.equal(asked.defaultPrevented, true);
  });
});

describe('the actions', () => {
  it('offers Reset to default, Enable or Disable and no Delete for a built-in agent, and Delete for a UI-defined one', async () => {
    await openPage();
    screen.getByRole('button', { name: 'Reset to default' });
    screen.getByRole('button', { name: 'Disable' });
    assert.equal(screen.queryByRole('button', { name: 'Delete' }), null);
    assert.equal(screen.queryByRole('button', { name: 'Resume' }), null);
  });

  it('offers Delete and no Reset for a UI-defined agent', async () => {
    await openPage('/settings/agents/credential-analyzer', { definition: { builtin: false } });
    screen.getByRole('button', { name: 'Delete' });
    assert.equal(screen.queryByRole('button', { name: 'Reset to default' }), null);
  });

  it('disables an agent at once with the stored definition, keeping the edits in the draft', async () => {
    routes.save = () => answer(200, view({ enabled: false }, { status: { enabled: false, paused_reason: null, global_pause: null, runnable: false, dispatch: null } }));
    const { user } = await openPage();
    await goTo(user, 'Basics');
    await user.type(screen.getByLabelText('Display name'), '!');
    await user.click(screen.getByRole('button', { name: 'Disable' }));
    await screen.findByRole('button', { name: 'Enable' });
    const call = savedCall();
    assert.equal(call?.[1]?.method, 'PUT');
    // The stored definition, not the draft's edit
    assert.equal(bodyOf(call?.[1]).display_name, 'Credential analyzer');
    assert.equal(bodyOf(call?.[1]).enabled, false);
    screen.getByText('Disabled', { selector: 'span' });
    // The edit is still there, unsaved
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Display name')).value, 'Credential analyzer!');
    screen.getByText('Unsaved changes');
  });

  it('resumes a paused agent, and shows the refusal when it fails', async () => {
    views = [view({}, { status: { enabled: true, paused_reason: 'breaker', global_pause: null, runnable: false, dispatch: null } })];
    const { user } = await openPage();
    vi.mocked(apiJson).mockRejectedValueOnce(Object.assign(new Error('No agent named credential-analyzer'), { status: 404 }));
    await user.click(screen.getByRole('button', { name: 'Resume' }));
    assert.match((await screen.findByRole('alert')).textContent ?? '', /No agent named credential-analyzer/);

    vi.mocked(apiJson).mockResolvedValueOnce({ ...view(), resumed: true });
    await user.click(screen.getByRole('button', { name: 'Resume' }));
    await waitFor(() => assert.equal(screen.queryByText('Paused: breaker'), null));
    assert.deepEqual(vi.mocked(apiJson).mock.calls.at(-1), ['/api/agents/definitions/credential-analyzer/resume', { method: 'POST' }]);
  });

  it('asks before it resets a built-in agent, and shows the default', async () => {
    const { user } = await openPage();
    await goTo(user, 'Basics');
    await user.type(screen.getByLabelText('Display name'), '!');
    await user.click(screen.getByRole('button', { name: 'Reset to default' }));
    vi.mocked(apiJson).mockResolvedValueOnce(view({ display_name: 'Default name' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Reset' }));
    await waitFor(() => assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Display name')).value, 'Default name'));
    assert.deepEqual(vi.mocked(apiJson).mock.calls.at(-1), ['/api/agents/definitions/credential-analyzer/reset', { method: 'POST' }]);
    assert.equal(saveButton().disabled, true);
  });

  it('asks before it deletes a UI-defined agent, then goes back to the list', async () => {
    const { user } = await openPage('/settings/agents/credential-analyzer', { definition: { builtin: false } });
    await user.click(screen.getByRole('button', { name: 'Delete' }));
    vi.mocked(apiJson).mockResolvedValueOnce({ deleted: 'credential-analyzer' });
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Delete' }));
    await screen.findByText('THE AGENT LIST');
    assert.deepEqual(vi.mocked(apiJson).mock.calls.at(-1), ['/api/agents/definitions/credential-analyzer', { method: 'DELETE' }]);
  });
});

describe('a new agent', () => {
  it('opens on Basics with the template, and has no Overview or delete', async () => {
    const { user } = await openPage('/settings/agents/new');
    assert.equal(screen.getByRole('heading', { level: 1 }).textContent, 'New agent');
    assert.equal(screen.queryByRole('tab', { name: 'Overview' }), null);
    assert.equal(screen.getByRole('tab', { name: /^Basics/ }).getAttribute('aria-selected'), 'true');
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Name')).value, 'my-agent');
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Name')).disabled, false);
    assert.equal(screen.queryByRole('button', { name: 'Delete' }), null);
    assert.equal(saveButton().disabled, false);
    await goTo(user, 'Basics');
  });

  it('saves with POST, then opens the new agent', async () => {
    routes.save = (init) => {
      const saved = bodyOf(init);
      views = [...views, view(saved)];
      return answer(201, view(saved));
    };
    const { user } = await openPage('/settings/agents/new');
    const name = screen.getByLabelText('Name');
    await user.clear(name);
    await user.type(name, 'fresh');
    await user.click(saveButton());
    await waitFor(() => assert.equal(screen.getByTestId('where').textContent, '/settings/agents/fresh'));
    assert.equal(savedCall()?.[0], '/api/agents/definitions');
    assert.equal(savedCall()?.[1]?.method, 'POST');
    assert.equal(bodyOf(savedCall()?.[1]).name, 'fresh');
    await screen.findByRole('heading', { level: 1, name: 'My agent' });
  });

  it('starts from an existing agent: a copy under a new name, switched off, with the hooks of built-ins reset', async () => {
    views = [view({ output_handler: 'credential_analysis' })];
    const { user } = await openPage('/settings/agents/new');
    await user.selectOptions(screen.getByLabelText('Start from (optional)'), 'credential-analyzer');
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Name')).value, 'credential-analyzer-copy');
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Display name')).value, 'Credential analyzer (copy)');
    assert.equal(/** @type {HTMLSelectElement} */ (screen.getByLabelText('Output handler')).value, 'none');
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByRole('checkbox', { name: /^Enabled/ })).checked, false);
    await goTo(user, /^Prompt/);
    assert.equal(/** @type {HTMLTextAreaElement} */ (screen.getByLabelText('Prompt template')).value, 'Look at {content}');
    assert.equal(screen.getByTestId('where').textContent, '/settings/agents/new?from=credential-analyzer&tab=prompt');
  });

  it('opens already copied with ?from=, and asks before a start-from replaces what was typed', async () => {
    const { user } = await openPage('/settings/agents/new?from=credential-analyzer');
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Name')).value, 'credential-analyzer-copy');
    // A copy as it is has nothing to leave behind
    await user.type(screen.getByLabelText('Display name'), '!');
    await user.selectOptions(screen.getByLabelText('Start from (optional)'), '');
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Display name')).value, 'Credential analyzer (copy)!');
    await user.selectOptions(screen.getByLabelText('Start from (optional)'), '');
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Replace' }));
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Name')).value, 'my-agent');
  });

  it('shows the problems of the service for the new agent under their tabs', async () => {
    routes.save = () => answer(422, { detail: 'x', problems: ["name: 'My Agent' must be lowercase", 'something else'] });
    const { user } = await openPage('/settings/agents/new');
    await user.click(saveButton());
    await screen.findByText('something else');
    assert.ok(screen.getByRole('tab', { name: /^Basics/ }).querySelector('[role=img]'));
    screen.getByText("name: 'My Agent' must be lowercase");
  });
});

describe('without settings:Manage', () => {
  beforeEach(() => permissions.delete('settings:Manage'));

  it('shows the overview and nothing to change', async () => {
    await openPage();
    screen.getByRole('tabpanel', { name: 'Overview' });
    assert.equal(screen.queryByRole('tab'), null);
    assert.equal(screen.queryByLabelText('Display name'), null);
    for (const name of ['Save', 'Reset to default', 'Delete', 'Disable', 'Enable', 'Resume']) {
      assert.equal(screen.queryByRole('button', { name }), null, name);
    }
    assert.equal(screen.queryByText('Unsaved changes'), null);
  });

  it('shows no editor even when the address names a tab, and cannot create an agent', async () => {
    await openPage('/settings/agents/credential-analyzer?tab=prompt');
    assert.equal(screen.queryByLabelText('Prompt template'), null);
  });

  it('refuses a new agent', async () => {
    render(<MemoryRouter initialEntries={['/settings/agents/new']}><Routes><Route path="/settings/agents/new" element={<AgentPage />} /></Routes></MemoryRouter>);
    const denied = await screen.findByRole('alert');
    within(denied).getByRole('heading', { name: 'Access denied' });
    assert.match(denied.textContent ?? '', /Requires the permission settings:Manage/);
  });
});

describe('without a permission to run or manage agents', () => {
  it('asks for no agents and says why', async () => {
    permissions.clear();
    render(<MemoryRouter initialEntries={['/settings/agents/credential-analyzer']}><Routes><Route path="/settings/agents/:name" element={<AgentPage />} /></Routes></MemoryRouter>);
    const denied = await screen.findByRole('alert');
    within(denied).getByRole('heading', { name: 'Access denied' });
    for (const permission of ['assistants:RunAnalysis', 'assistants:RunTriage', 'settings:Manage']) {
      assert.match(denied.textContent ?? '', new RegExp(permission));
    }
    assert.equal(vi.mocked(apiJson).mock.calls.length, 0);
  });
});
