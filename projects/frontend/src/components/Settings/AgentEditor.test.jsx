// @vitest-environment jsdom
// The agent editor's form against a stubbed API: a built-in definition round-trips, the effective policy and the
// override warning, the file trigger's guardrails and preview, the test run of the unsaved draft, and 422 problems.
import assert from 'node:assert/strict';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiFetch, apiJson } from '@/utils/api';
import { editorText } from './agentSettings.js';
import AgentsSection from './sections/AgentsSection';

vi.mock('@/utils/api', async (importOriginal) => ({
  ...(await importOriginal()),
  apiFetch: vi.fn(),
  apiJson: vi.fn(),
}));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({ canAny: () => true, canSystem: () => true }),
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

/** @param {Record<string, unknown>} [definition] */
const view = (definition = {}) => ({
  definition: { ...BUILTIN, ...definition },
  effective: { write_policy: { add_transform: 'auto', create_finding: 'approve', tag_file: 'auto' }, write_permissions: [] },
  status: { enabled: true, paused_reason: null, global_pause: null, runnable: true, dispatch: null },
  spend: null, runs: null, problems: null,
});

/** @param {number} status @param {unknown} body */
const answer = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

/** @type {{ preview: () => Response, testRun: () => Response, save: () => Response }} */
let routes;

beforeEach(() => {
  vi.mocked(apiJson).mockReset();
  vi.mocked(apiFetch).mockReset();
  vi.spyOn(console, 'error').mockImplementation(() => {});
  routes = {
    preview: () => answer(200, { last_7d: 14, last_24h: 2, projects: 1, trigger: {} }),
    testRun: () => answer(201, { run_id: 'run-1', status: 'queued', done: false, agent_name: 'x', trigger_type: 'test', project_id: 'p', write_policy: { tag_file: 'approve', create_finding: 'approve', add_transform: 'deny' } }),
    save: () => answer(200, view()),
  };
  vi.mocked(apiFetch).mockImplementation(async (path) => {
    if (path === '/api/agents/file-trigger-preview') return routes.preview();
    if (path === '/api/agents/test-runs') return routes.testRun();
    return routes.save();
  });
});

/** @param {Record<string, unknown>} [definition] */
async function openEditor(definition = {}) {
  vi.mocked(apiJson).mockImplementation(async (path) => {
    if (path === '/api/agents/definitions') return { definitions: [view(definition)], recent_window_hours: 24 };
    if (path === '/api/agents/pause') return { paused: false, reason: null, setting: false, switch: { paused: false, reason: null, updated_by: null, updated_at: null } };
    throw Object.assign(new Error('no'), { status: 403 });
  });
  const user = userEvent.setup();
  render(<MemoryRouter><AgentsSection /></MemoryRouter>);
  const card = await screen.findByRole('article', { name: /Credential analyzer|.*/ });
  await user.click(within(card).getByRole('button', { name: 'Edit' }));
  return { user, card };
}

/**
 * @param {ReturnType<typeof userEvent.setup>} user
 * @param {HTMLElement} card
 */
const jsonOf = async (user, card) => {
  await user.click(within(card).getByRole('tab', { name: 'JSON' }));
  return JSON.parse(/** @type {HTMLTextAreaElement} */ (within(card).getByLabelText('Definition (JSON)')).value);
};

/** @param {RequestInit | undefined} init */
const bodyOf = (init) => JSON.parse(/** @type {string} */ (init?.body));
/** @param {unknown} path */
const isDefinitionsPath = (path) => typeof path === 'string' && path.startsWith('/api/agents/definitions');
const saved = () => bodyOf(vi.mocked(apiFetch).mock.calls.find(([p]) => isDefinitionsPath(p))?.[1]);

describe('the form', () => {
  it('round-trips a built-in definition to JSON unchanged, and an edit changes only its field', async () => {
    const { user, card } = await openEditor();
    const expected = JSON.parse(editorText(BUILTIN));
    assert.deepEqual(await jsonOf(user, card), expected);

    await user.click(within(card).getByRole('tab', { name: 'Form' }));
    const display = within(card).getByLabelText('Display name');
    await user.clear(display);
    await user.type(display, 'Renamed');
    assert.deepEqual(await jsonOf(user, card), { ...expected, display_name: 'Renamed' });

    // Saving from the form sends the same
    await user.click(within(card).getByRole('tab', { name: 'Form' }));
    await user.click(within(card).getByRole('button', { name: 'Save' }));
    await waitFor(() => assert.ok(vi.mocked(apiFetch).mock.calls.length > 0));
    assert.deepEqual(saved(), { ...expected, display_name: 'Renamed' });
  });

  it('shows the placeholders of the input kind and warns about an unknown one', async () => {
    const { user, card } = await openEditor();
    within(card).getByText('{file_name}');
    const template = within(card).getByLabelText('Prompt template');
    await user.type(template, ' {{nope}');
    within(card).getByText(/uses \{nope\}, which input kind object_id doesn't fill/);
    assert.equal(within(card).queryByText(/uses \{content\}/), null);
  });

  it('marks tools R or W and the content-returning ones', async () => {
    const { card } = await openEditor();
    const readFile = within(card).getByRole('checkbox', { name: 'nemesis read_file' }).closest('label');
    assert.ok(readFile);
    within(/** @type {HTMLElement} */ (readFile)).getByText('R');
    within(/** @type {HTMLElement} */ (readFile)).getByText('file content');
    const tag = within(card).getByRole('checkbox', { name: 'nemesis tag_file' }).closest('label');
    within(/** @type {HTMLElement} */ (tag)).getByText('W');
    assert.equal(within(/** @type {HTMLElement} */ (tag)).queryByText('file content'), null);
  });
});

describe('the effective write policy', () => {
  it("uses the service's answer while the draft is as saved, and its own rule after an edit", async () => {
    const { user, card } = await openEditor();
    // The service's effective policy (create_finding auto -> approve) of the stored definition
    assert.match(within(card).getByTestId('effective-create_finding').textContent ?? '', /auto → approve \(reads file content\)/);
    assert.match(within(card).getByTestId('effective-tag_file').textContent ?? '', /Effective: auto$/);
    assert.match(within(card).getByTestId('effective-add_transform').textContent ?? '', /Effective: auto$/);

    await user.selectOptions(within(card).getByLabelText('tag_file', { selector: 'select' }), 'deny');
    assert.match(within(card).getByTestId('effective-tag_file').textContent ?? '', /deny$/);
    assert.match(within(card).getByTestId('effective-create_finding').textContent ?? '', /auto → approve \(reads file content\)/);
  });

  it('lets a policy per write tool and per output handler tool be chosen, and follows the handler', async () => {
    const { user, card } = await openEditor();
    within(card).getByLabelText('add_transform', { selector: 'select' });
    await user.selectOptions(within(card).getByLabelText('Output handler'), 'none');
    assert.equal(within(card).queryByLabelText('add_transform', { selector: 'select' }), null);
    assert.equal(within(card).queryByLabelText('create_finding', { selector: 'select' }), null);
    within(card).getByLabelText('tag_file', { selector: 'select' });
    await user.selectOptions(within(card).getByLabelText('Output handler'), 'findings');
    // A new handler tool starts at approve
    assert.equal(/** @type {HTMLSelectElement} */ (within(card).getByLabelText('create_finding', { selector: 'select' })).value, 'approve');
  });

  it('shows no content marker when the agent reads no file text', async () => {
    const { user, card } = await openEditor({ input_builder: 'none', toolsets: [{ server: 'nemesis', tools: ['tag_file', 'create_finding'] }], output_handler: 'none', write_policy: { tag_file: 'auto', create_finding: 'auto' } });
    // Saved effective is for the stored definition (input builder file_text): edit so the draft is its own
    await user.type(within(card).getByLabelText('Description'), '!');
    assert.match(within(card).getByTestId('effective-create_finding').textContent ?? '', /Effective: auto$/);
  });
});

describe('the untrusted-read override', () => {
  it('asks with the warning before it is turned on, and shows it once on', async () => {
    const { user, card } = await openEditor();
    const box = within(card).getByRole('checkbox', { name: /Allow auto writes after reading file content/ });
    await user.click(box);
    const dialog = await screen.findByRole('dialog');
    within(dialog).getByText(/lets this agent write without approval after reading file content; prompt injection in a file could then make it write/);
    // Declined: stays off
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    assert.equal(/** @type {HTMLInputElement} */ (box).checked, false);

    await user.click(box);
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Allow auto writes' }));
    await waitFor(() => assert.equal(/** @type {HTMLInputElement} */ (box).checked, true));
    within(card).getByText(/lets this agent write without approval after reading file content; prompt injection in a file could then make it write/i);
    // The draft's own rule now keeps auto
    assert.match(within(card).getByTestId('effective-create_finding').textContent ?? '', /Effective: auto$/);
    assert.equal((await jsonOf(user, card)).allow_auto_after_untrusted_read, true);
  });
});

describe('triggers', () => {
  it('offers manual, finding and file but never action_decided, and each trigger once', async () => {
    const { user, card } = await openEditor({ triggers: [] });
    within(card).getByRole('button', { name: 'Add manual trigger' });
    within(card).getByRole('button', { name: 'Add finding trigger' });
    assert.equal(within(card).queryByRole('button', { name: /action_decided/ }), null);
    await user.click(within(card).getByRole('button', { name: 'Add finding trigger' }));
    assert.equal(within(card).queryByRole('button', { name: 'Add finding trigger' }), null);
    within(card).getByLabelText('Finding categories');
    within(card).getByLabelText('Minimum severity (0-10)');
  });

  it('refuses a file trigger with no filter, no service account, or the wrong input kind', async () => {
    const { user, card } = await openEditor({ triggers: [] });
    await user.click(within(card).getByRole('button', { name: 'Add file trigger' }));
    within(card).getByText(/at least one of mime types, extensions or tags/);
    within(card).getByText(/needs a service account to act as/);
    const save = within(card).getByRole('button', { name: 'Save' });
    assert.equal(/** @type {HTMLButtonElement} */ (save).disabled, true);

    await user.type(within(card).getByLabelText('Extensions'), '.ps1');
    await user.type(within(card).getByLabelText('Service account'), 'triage-agent');
    assert.equal(within(card).queryByText(/at least one of mime types/), null);
    assert.equal(within(card).queryByText(/needs a service account/), null);
    assert.equal(/** @type {HTMLButtonElement} */ (save).disabled, false);

    await user.selectOptions(within(card).getByLabelText('Input kind'), 'finding_id');
    within(card).getByText(/input kind must be object_id/);
    assert.equal(/** @type {HTMLButtonElement} */ (save).disabled, true);
  });

  it('shows how many files the trigger would have matched', async () => {
    const { user, card } = await openEditor({ triggers: [] });
    await user.click(within(card).getByRole('button', { name: 'Add file trigger' }));
    assert.equal(within(card).queryByText(/Would have matched/), null);
    await user.type(within(card).getByLabelText('Extensions'), '.ps1, .bat');
    await within(card).findByText('Would have matched 14 files in the last 7 days (2 in the last 24 h), in this project', {}, { timeout: 3000 });
    const call = vi.mocked(apiFetch).mock.calls.find(([p]) => p === '/api/agents/file-trigger-preview');
    assert.deepEqual(bodyOf(call?.[1]).trigger.extensions, ['.ps1', '.bat']);
    // The saved agent's name keeps its own findings out of the count
    assert.equal(bodyOf(call?.[1]).agent, 'credential-analyzer');
  });

  it('shows nothing, and blocks nothing, when the preview fails', async () => {
    routes.preview = () => answer(500, { detail: 'down' });
    const { user, card } = await openEditor({ triggers: [], service_account: 'triage-agent' });
    await user.click(within(card).getByRole('button', { name: 'Add file trigger' }));
    await user.type(within(card).getByLabelText('Mime types'), 'text/plain');
    await waitFor(() => assert.ok(vi.mocked(apiFetch).mock.calls.some(([p]) => p === '/api/agents/file-trigger-preview')), { timeout: 3000 });
    assert.equal(within(card).queryByText(/Would have matched/), null);
    assert.equal(/** @type {HTMLButtonElement} */ (within(card).getByRole('button', { name: 'Save' })).disabled, false);
  });
});

describe('file trigger list limits', () => {
  it('refuses more than 100 entries or an entry over 255 characters', async () => {
    const tags = Array.from({ length: 101 }, (_, i) => `t${i}`);
    const { card } = await openEditor({ triggers: [{ type: 'file', mime_types: [], extensions: [], tags }], service_account: 'svc' });
    within(card).getByText(/tags may have at most 100 entries/);
    assert.equal(/** @type {HTMLButtonElement} */ (within(card).getByRole('button', { name: 'Save' })).disabled, true);
  });

  it('refuses a long entry', async () => {
    const { card } = await openEditor({ triggers: [{ type: 'file', mime_types: [], extensions: ['x'.repeat(256)], tags: [] }], service_account: 'svc' });
    within(card).getByText(/extensions must be 1 to 255 characters/);
  });
});

describe('the output schema', () => {
  it('is validated as JSON and blocks saving while it is not', async () => {
    const { user, card } = await openEditor();
    const box = within(card).getByLabelText('Output schema (JSON)');
    await user.clear(box);
    await user.type(box, 'nope');
    within(card).getByText(/The output schema is not valid JSON/);
    assert.equal(/** @type {HTMLButtonElement} */ (within(card).getByRole('button', { name: 'Save' })).disabled, true);
    await user.clear(box);
    await user.click(box);
    await user.paste('{"type":"object"}');
    assert.equal(within(card).queryByText(/not valid JSON/), null);
    assert.equal(/** @type {HTMLButtonElement} */ (within(card).getByRole('button', { name: 'Save' })).disabled, false);
  });
});

describe('the test run', () => {
  it('sends the unsaved draft and the file, and links to the run', async () => {
    const { user, card } = await openEditor();
    const display = within(card).getByLabelText('Display name');
    await user.clear(display);
    await user.type(display, 'Unsaved name');
    within(card).getByText('Runs this draft once as you. Every write it tries is held for approval.');
    const run = within(card).getByRole('button', { name: 'Test run' });
    assert.equal(/** @type {HTMLButtonElement} */ (run).disabled, true);
    await user.type(within(card).getByLabelText('File object id'), 'obj-1');
    await user.click(run);

    const link = await within(card).findByRole('link', { name: 'open the run' });
    assert.equal(link.getAttribute('href'), '/agent-runs/run-1');
    within(card).getByText(/status: queued/);
    within(card).getByText(/Held for approval: create_finding, tag_file\. Denied: add_transform\./);
    const call = vi.mocked(apiFetch).mock.calls.find(([p]) => p === '/api/agents/test-runs');
    const body = bodyOf(call?.[1]);
    assert.equal(body.definition.display_name, 'Unsaved name');
    assert.deepEqual(body.input, { object_id: 'obj-1' });
    // Nothing was saved
    assert.equal(vi.mocked(apiFetch).mock.calls.some(([p]) => isDefinitionsPath(p)), false);
  });

  it('asks for a finding id when the input kind is finding_id', async () => {
    const { user, card } = await openEditor({ input_kind: 'finding_id', input_builder: 'finding_summary', prompt_template: 'Review {summary}' });
    await user.type(within(card).getByLabelText('Finding id'), '42');
    await user.click(within(card).getByRole('button', { name: 'Test run' }));
    await within(card).findByRole('link', { name: 'open the run' });
    const call = vi.mocked(apiFetch).mock.calls.find(([p]) => p === '/api/agents/test-runs');
    assert.deepEqual(bodyOf(call?.[1]).input, { finding_id: 42 });
  });

  it('shows what the service refused', async () => {
    routes.testRun = () => answer(422, { detail: "The definition can't be saved: prompt_template uses {nope}", problems: ['prompt_template uses {nope}'] });
    const { user, card } = await openEditor();
    await user.type(within(card).getByLabelText('File object id'), 'obj-1');
    await user.click(within(card).getByRole('button', { name: 'Test run' }));
    await within(card).findByText("The draft can't be run");
    within(card).getByText('prompt_template uses {nope}');
    assert.equal(within(card).queryByRole('link', { name: 'open the run' }), null);
  });
});

describe('the report_data test run', () => {
  it('takes the data as a JSON object', async () => {
    const { user, card } = await openEditor({ input_kind: 'report_data', input_builder: 'report_data', prompt_template: '{report_data}' });
    const box = within(card).getByLabelText('Report data (a JSON object)');
    await user.click(box);
    await user.paste('not json');
    assert.equal(/** @type {HTMLButtonElement} */ (within(card).getByRole('button', { name: 'Test run' })).disabled, true);
    await user.clear(box);
    await user.paste('{"a":1}');
    await user.click(within(card).getByRole('button', { name: 'Test run' }));
    await within(card).findByRole('link', { name: 'open the run' });
    const call = vi.mocked(apiFetch).mock.calls.find(([p]) => p === '/api/agents/test-runs');
    assert.deepEqual(bodyOf(call?.[1]).input, { report_data: { a: 1 } });
  });
});

describe('saving', () => {
  it('shows a 422 problem under the field it names and the rest at the top', async () => {
    routes.save = () => answer(422, { detail: 'x', problems: ['limits.max_requests: must be positive', 'prompt_template uses {nope}', 'something else'] });
    const { user, card } = await openEditor();
    await user.click(within(card).getByRole('button', { name: 'Save' }));
    const top = await within(card).findByRole('alert');
    within(top).getByText('something else');
    assert.equal(within(top).queryByText('prompt_template uses {nope}'), null);
    const template = within(card).getByLabelText('Prompt template').closest('div');
    within(/** @type {HTMLElement} */ (template)).getByText('prompt_template uses {nope}');
    within(card).getByText('limits.max_requests: must be positive');
    // Still open, still on the form
    within(card).getByLabelText('Display name');
  });
});
