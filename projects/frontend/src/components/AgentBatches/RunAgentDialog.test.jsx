// @vitest-environment jsdom
// "Run agent on..." against a stubbed API: the agents it offers, the preview (counts, price, over the limit), a
// refusal on create, and the entry button hiding without a project, permission or the LLM services.
import assert from 'node:assert/strict';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import RunAgentDialog, { RunAgentButton } from './RunAgentDialog';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));
// What the user holds in the active project
const HELD = ['assistants:RunAnalysis', 'files:AddTransform', 'files:View', 'findings:View'];
let permissions = new Set(HELD);
const PROJECT_ID = '7d1c1e0e-0000-4000-8000-000000000001';
let project = PROJECT_ID;
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    projectId: project,
    projectName: project ? 'red-team' : '',
    can: (/** @type {string[]} */ ...names) => names.every((name) => permissions.has(name)),
    canAny: (/** @type {string[]} */ ...names) => names.some((name) => permissions.has(name)),
  }),
}));
let llm = true;
vi.mock('@/hooks/useFeatures', () => ({ useFeatures: () => [{ llm }, true] }));

/** @param {Record<string, unknown>} [definition] @param {Record<string, unknown>} [more] */
const view = (definition = {}, more = {}) => ({
  definition: { name: 'text-summarizer', display_name: 'Text summarizer', enabled: true, paused_reason: null, input_kind: 'object_id', ...definition },
  effective: { write_policy: {}, write_permissions: ['files:AddTransform'] },
  status: { enabled: true, paused_reason: null, global_pause: null, runnable: true, dispatch: null },
  spend: null, runs: null, problems: null,
  ...more,
});

const WORST = { model: 'm', tokens_per_run: 1000, tokens: 5000, price_per_token: 0.00001, price: 0.05, currency: 'USD', price_unavailable: null };
/** @param {Record<string, unknown>} [overrides] */
const preview = (overrides = {}) => ({
  agent: 'text-summarizer', project_id: PROJECT_ID, dry_run: true, matched: 6, skipped_done: 1, not_visible: 0, would_create: 5,
  max_batch_size: 1000, over_limit: false, worst_case: WORST, ...overrides,
});

const Where = () => <p data-testid="where">{useLocation().pathname}</p>;

/** @param {{ views?: unknown[], answer?: unknown, createError?: Error }} [options] */
function serve({ views = [view()], answer = preview(), createError } = {}) {
  vi.mocked(apiJson).mockImplementation(async (path, options) => {
    if (path === '/api/agents/definitions') return { definitions: views };
    const body = /** @type {{ dry_run: boolean }} */ (options?.body);
    if (body?.dry_run) return answer;
    if (createError) throw createError;
    return { batch_id: 'b-1', agent: 'text-summarizer', project_id: PROJECT_ID, total: 5, status: 'running' };
  });
}

/** @param {Partial<import('react').ComponentProps<typeof RunAgentDialog>>} [props] */
const renderDialog = (props = {}) => render(
  <MemoryRouter>
    <RunAgentDialog open onClose={() => {}} inputKind="object_id" initial={{ filter: { source: 'host1' } }} {...props} />
    <Where />
  </MemoryRouter>,
);

beforeEach(() => {
  vi.mocked(apiJson).mockReset();
  vi.spyOn(console, 'error').mockImplementation(() => {});
  permissions = new Set(HELD);
  project = PROJECT_ID;
  llm = true;
});

describe('the agent list', () => {
  it('offers only matching agents the user may run, and shows those that wait disabled with the reason', async () => {
    serve({
      views: [
        view(),
        view({ name: 'off', display_name: 'Off agent', enabled: false }),
        view({ name: 'writer', display_name: 'Writer' }, { effective: { write_policy: {}, write_permissions: ['tags:Create'] } }),
        view({ name: 'validator', display_name: 'Validator', input_kind: 'finding_id' }),
      ],
    });
    renderDialog();
    const select = await screen.findByLabelText('Agent');
    const options = within(select).getAllByRole('option');
    const labels = options.map((o) => o.textContent);
    assert.ok(labels.includes('Text summarizer'));
    assert.ok(labels.includes('Off agent (unavailable: disabled)'));
    assert.ok(!labels.some((l) => l?.includes('Writer')), 'an agent the user lacks a permission for is left out');
    assert.ok(!labels.some((l) => l?.includes('Validator')));
    assert.equal(/** @type {HTMLOptionElement} */ (options.find((o) => o.textContent === 'Text summarizer')).disabled, false);
    assert.equal(/** @type {HTMLOptionElement} */ (options.find((o) => o.textContent?.startsWith('Off agent'))).disabled, true);
  });

  it('shows the finding fields for a finding batch, and none for explicit ids', async () => {
    serve({ views: [view({ name: 'validator', display_name: 'Validator', input_kind: 'finding_id' })] });
    const { unmount } = renderDialog({ inputKind: 'finding_id' });
    await screen.findByLabelText('Minimum severity (0 to 10)');
    screen.getByLabelText('Untriaged only');
    unmount();
    renderDialog({ inputKind: 'finding_id', initial: { findingIds: [1, 2] } });
    await screen.findByLabelText('Agent');
    assert.equal(screen.queryByLabelText('Untriaged only'), null);
    screen.getByText(/2 findings chosen in the list/);
  });
});

describe('the preview', () => {
  it('previews with dry_run and the filled fields, and shows counts and price', async () => {
    serve();
    renderDialog();
    await userEvent.selectOptions(await screen.findByLabelText('Agent'), 'text-summarizer');
    await userEvent.type(screen.getByLabelText('Extensions'), 'txt, md');
    await userEvent.click(screen.getByRole('button', { name: 'Preview' }));

    const section = await screen.findByRole('region', { name: 'Preview' });
    within(section).getByText('5', { selector: 'strong' });
    within(section).getByText('6 matched');
    within(section).getByText(/1 skipped/);
    within(section).getByText(/5,000 tokens, at most \$0\.0500/);
    assert.deepEqual(vi.mocked(apiJson).mock.calls.at(-1), [
      '/api/agents/text-summarizer/batches',
      { method: 'POST', body: { selection: { source: 'host1', extensions: ['txt', 'md'] }, input: {}, rerun: false, dry_run: true } },
    ]);
    assert.equal(/** @type {HTMLButtonElement} */ (screen.getByRole('button', { name: 'Start the batch' })).disabled, false);
  });

  it('says when the price is unavailable', async () => {
    serve({ answer: preview({ worst_case: { ...WORST, price: null, price_unavailable: 'LiteLLM has no price' } }) });
    renderDialog();
    await userEvent.selectOptions(await screen.findByLabelText('Agent'), 'text-summarizer');
    await userEvent.click(screen.getByRole('button', { name: 'Preview' }));
    await screen.findByText(/the price is unavailable: LiteLLM has no price/);
    assert.equal(/** @type {HTMLButtonElement} */ (screen.getByRole('button', { name: 'Start the batch' })).disabled, false);
  });

  it('warns over the size limit and will not start', async () => {
    serve({ answer: preview({ over_limit: true, would_create: 1500, max_batch_size: 1000 }) });
    renderDialog();
    await userEvent.selectOptions(await screen.findByLabelText('Agent'), 'text-summarizer');
    await userEvent.click(screen.getByRole('button', { name: 'Preview' }));
    await screen.findByText(/more than the 1,000 runs one batch may create \(max_batch_size\)/);
    assert.equal(/** @type {HTMLButtonElement} */ (screen.getByRole('button', { name: 'Start the batch' })).disabled, true);
  });

  it('will not start with nothing to run, and drops the preview when the form changes', async () => {
    serve({ answer: preview({ would_create: 0, matched: 1, skipped_done: 1 }) });
    renderDialog();
    await userEvent.selectOptions(await screen.findByLabelText('Agent'), 'text-summarizer');
    await userEvent.click(screen.getByRole('button', { name: 'Preview' }));
    await screen.findByText('There is nothing to run.');
    assert.equal(/** @type {HTMLButtonElement} */ (screen.getByRole('button', { name: 'Start the batch' })).disabled, true);
    await userEvent.click(screen.getByLabelText(/Run again on files/));
    assert.equal(screen.queryByRole('region', { name: 'Preview' }), null);
  });
});

describe('creating', () => {
  it('creates the batch with dry_run false and opens its page', async () => {
    serve();
    renderDialog({ initial: { objectIds: ['o1', 'o2'] } });
    await userEvent.selectOptions(await screen.findByLabelText('Agent'), 'text-summarizer');
    await userEvent.click(screen.getByRole('button', { name: 'Preview' }));
    await screen.findByRole('region', { name: 'Preview' });
    await userEvent.click(screen.getByRole('button', { name: 'Start the batch' }));
    await waitFor(() => assert.equal(screen.getByTestId('where').textContent, '/agent-batches/b-1'));
    assert.deepEqual(vi.mocked(apiJson).mock.calls.at(-1)?.[1], {
      method: 'POST', body: { selection: { object_ids: ['o1', 'o2'] }, input: {}, rerun: false, dry_run: false },
    });
  });

  it('shows a refusal as text and stays', async () => {
    serve({ createError: Object.assign(new Error('Agent text-summarizer is paused: budget spent'), { status: 409 }) });
    renderDialog();
    await userEvent.selectOptions(await screen.findByLabelText('Agent'), 'text-summarizer');
    await userEvent.click(screen.getByRole('button', { name: 'Preview' }));
    await screen.findByRole('region', { name: 'Preview' });
    await userEvent.click(screen.getByRole('button', { name: 'Start the batch' }));
    await screen.findByText(/is paused: budget spent/);
    assert.equal(screen.getByTestId('where').textContent, '/');
  });

  it('sends the translator language', async () => {
    serve({ views: [view({ name: 'translator', display_name: 'Translator' })] });
    renderDialog();
    await userEvent.selectOptions(await screen.findByLabelText('Agent'), 'translator');
    await userEvent.type(screen.getByLabelText('Target language'), 'French');
    await userEvent.click(screen.getByRole('button', { name: 'Preview' }));
    await screen.findByRole('region', { name: 'Preview' });
    assert.deepEqual(/** @type {{ body: { input: unknown } }} */ (vi.mocked(apiJson).mock.calls.at(-1)?.[1] ?? {}).body.input, { target_language: 'French' });
  });
});

describe('the entry button', () => {
  const renderButton = () => render(
    <MemoryRouter><RunAgentButton inputKind="object_id" initial={{ objectIds: ['o1'] }} /></MemoryRouter>,
  );

  it('opens the dialog', async () => {
    serve();
    renderButton();
    await userEvent.click(await screen.findByRole('button', { name: 'Run agent on...' }));
    await screen.findByRole('dialog');
    screen.getByText(/1 file chosen in the list/);
  });

  it('is hidden without an active project', () => {
    project = '';
    renderButton();
    assert.equal(screen.queryByRole('button'), null);
  });

  it('is hidden without a permission to run agents', () => {
    permissions = new Set();
    renderButton();
    assert.equal(screen.queryByRole('button'), null);
  });

  it('is hidden without the LLM services', () => {
    llm = false;
    renderButton();
    assert.equal(screen.queryByRole('button'), null);
  });

  it('is hidden when no agent that takes the input is the user\'s to run', async () => {
    // A file agent whose writes need a permission the user lacks, and a finding agent
    serve({
      views: [
        view({}, { effective: { write_policy: {}, write_permissions: ['tags:Create'] } }),
        view({ name: 'validator', display_name: 'Validator', input_kind: 'finding_id' }),
      ],
    });
    renderButton();
    await waitFor(() => assert.ok(vi.mocked(apiJson).mock.calls.some(([path]) => path === '/api/agents/definitions')));
    await new Promise((resolve) => setTimeout(resolve, 0));
    assert.equal(screen.queryByRole('button'), null);
  });

  it('is hidden without files:View for a file agent', async () => {
    permissions = new Set(['assistants:RunAnalysis', 'files:AddTransform']);
    serve();
    renderButton();
    await waitFor(() => assert.ok(vi.mocked(apiJson).mock.calls.length > 0));
    await new Promise((resolve) => setTimeout(resolve, 0));
    assert.equal(screen.queryByRole('button'), null);
  });

  it('shows for a paused agent the user may run (the dialog says why it waits)', async () => {
    serve({ views: [view({}, { status: { enabled: true, paused_reason: 'budget spent', global_pause: null, runnable: false, dispatch: null } })] });
    renderButton();
    await screen.findByRole('button', { name: 'Run agent on...' });
  });

  it('is hidden when the agents can\'t be read', async () => {
    vi.mocked(apiJson).mockRejectedValue(new Error('down'));
    renderButton();
    await waitFor(() => assert.ok(vi.mocked(apiJson).mock.calls.length > 0));
    await new Promise((resolve) => setTimeout(resolve, 0));
    assert.equal(screen.queryByRole('button'), null);
  });
});
