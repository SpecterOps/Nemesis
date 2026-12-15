// @vitest-environment jsdom
// The Yara page against a stubbed Hasura: rules that don't compile are marked, and saves apply without a reload step.
import assert from 'node:assert/strict';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, it, vi } from 'vitest';

import { apiFetch } from '@/utils/api';
import YaraRulesManager from './YaraManager';

vi.mock('@/utils/api', async (importOriginal) => ({
  ...(await importOriginal()),
  apiFetch: vi.fn(),
}));
vi.mock('@/utils/monacoSetup', () => ({}));
vi.mock('@/components/ThemeProvider', () => ({ useTheme: () => ({ isDark: false }) }));
const me = vi.hoisted(() => ({ manage: true }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    username: 'analyst',
    projectId: 'project-1',
    can: (/** @type {string} */ name) => name === 'yara:View' || (name === 'yara:Manage' && me.manage),
  }),
}));
// Monaco can't run in jsdom: a textarea stands in for it
vi.mock('@monaco-editor/react', () => ({
  default: (/** @type {{ value: string, onChange: (v: string) => void }} */ { value, onChange }) => (
    <textarea aria-label="Rule" value={value} onChange={(e) => onChange(e.target.value)} />
  ),
}));

const ERROR = 'error[E009]: unknown identifier `nope`';

/** @param {Record<string, unknown>} overrides */
function rule(overrides) {
  return {
    name: 'rule_ok',
    source: 'test',
    enabled: true,
    compile_error: /** @type {string | null} */ (null),
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
    ...overrides,
  };
}

/** @type {{ rules: ReturnType<typeof rule>[], requests: string[], variables: Record<string, unknown>[] }} */
const db = { rules: [], requests: [], variables: [] };

/** @param {unknown} body */
const ok = (body) => /** @type {Response} */ (/** @type {unknown} */ ({ ok: true, json: async () => body }));

beforeEach(() => {
  me.manage = true;
  db.rules = [rule({ name: 'rule_ok' }), rule({ name: 'rule_broken', compile_error: ERROR })];
  db.requests = [];
  db.variables = [];
  vi.mocked(apiFetch).mockReset();
  vi.mocked(apiFetch).mockImplementation(async (url, init) => {
    assert.equal(url, '/hasura/v1/graphql');
    const { query, variables } = JSON.parse(/** @type {string} */ (init?.body));
    db.requests.push(query);
    db.variables.push(variables);
    if (query.includes('YaraQuery')) return ok({ data: { yara_rules: db.rules.map((r) => ({ ...r })) } });
    if (query.includes('GetYaraRuleContent')) return ok({ data: { yara_rules_by_pk: { content: 'rule x { condition: nope }' } } });
    if (query.includes('ToggleRule')) return ok({ data: { update_yara_rules: { affected_rows: 1 } } });
    if (query.includes('CreateRule')) {
      const created = { ...variables.rule, compile_error: null, created_at: '2026-12-02T00:00:00Z', updated_at: '2026-12-02T00:00:00Z' };
      return ok({ data: { insert_yara_rules_one: created } });
    }
    throw new Error(`unexpected query ${query}`);
  });
});

afterEach(() => {
  vi.useRealTimers();
});

/** @param {string} name */
const row = (name) => {
  const cell = screen.getByText(name);
  const tr = cell.closest('tr');
  assert.ok(tr);
  return tr;
};

const listFetches = () => db.requests.filter((q) => q.includes('YaraQuery')).length;

describe('YaraRulesManager', () => {
  it('says what the tool does', async () => {
    render(<YaraRulesManager />);
    await screen.findByText('rule_ok');
    assert.ok(screen.getByText("Scans this project's files and raises a finding for each rule that matches."));
  });

  it('names the on/off column Enabled and explains it on hover and focus', async () => {
    const user = userEvent.setup();
    render(<YaraRulesManager />);
    await screen.findByText('rule_ok');
    const header = screen.getByRole('columnheader', { name: 'Enabled' });
    assert.equal(screen.queryByRole('columnheader', { name: 'Status' }), null);
    const label = within(header).getByRole('button', { name: 'Enabled' });
    await user.hover(label);
    assert.match(screen.getByRole('tooltip').textContent ?? '', /An enabled rule scans every new file in this project\. Click/);
    await user.unhover(label);
    assert.equal(screen.queryByRole('tooltip'), null);
    await user.tab();
    while (document.activeElement !== label) await user.tab();
    assert.ok(screen.getByRole('tooltip'));
  });

  it('leaves out how to switch a rule for those who only read the rules', async () => {
    me.manage = false;
    const user = userEvent.setup();
    render(<YaraRulesManager />);
    await screen.findByText('rule_ok');
    await user.hover(within(screen.getByRole('columnheader', { name: 'Enabled' })).getByText('Enabled'));
    assert.equal(screen.getByRole('tooltip').textContent, 'An enabled rule scans every new file in this project.');
  });

  it('marks only the rules that do not compile', async () => {
    render(<YaraRulesManager />);
    await screen.findByText('rule_broken');
    const badge = within(row('rule_broken')).getByText("Doesn't compile");
    assert.equal(badge.getAttribute('title'), ERROR);
    assert.equal(within(row('rule_ok')).queryByText("Doesn't compile"), null);
  });

  it('shows the compile error in the editor of a failing rule', async () => {
    const user = userEvent.setup();
    render(<YaraRulesManager />);
    await screen.findByText('rule_broken');
    await user.click(within(row('rule_broken')).getByRole('button', { name: 'Edit Rule' }));
    const notice = await screen.findByRole('alert');
    assert.match(notice.textContent ?? '', /doesn't compile, so it isn't in use/);
    await user.click(within(notice).getByRole('button', { name: 'Details' }));
    assert.match(notice.textContent ?? '', /unknown identifier `nope`/);
  });

  it('has no reload step: a change refreshes the list until the compile status shows', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    render(<YaraRulesManager />);
    await screen.findByText('rule_ok');
    assert.equal(screen.queryByText(/Reload Yara Engine/), null);
    assert.equal(listFetches(), 1);

    // Disabling the broken rule: file enrichment then clears its error, which the next refresh picks up
    await user.click(within(row('rule_broken')).getByRole('button', { name: 'Enabled' }));
    db.rules = db.rules.map((r) => (r.name === 'rule_broken' ? { ...r, enabled: false, compile_error: null } : r));
    await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
    await waitFor(() => assert.equal(within(row('rule_broken')).queryByText("Doesn't compile"), null));
    assert.equal(listFetches(), 2);

    // The refreshes stop after a few
    for (let i = 0; i < 10; i += 1) {
      await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
    }
    assert.equal(listFetches(), 6);
  });

  it('applies a refresh that answers slowly', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    render(<YaraRulesManager />);
    await screen.findByText('rule_ok');

    // From now on the list takes a second to come back, as over the network
    const answer = vi.mocked(apiFetch).getMockImplementation();
    vi.mocked(apiFetch).mockImplementation(async (url, init) => {
      if (typeof init?.body === 'string' && init.body.includes('YaraQuery')) await new Promise((r) => { setTimeout(r, 1000); });
      return /** @type {NonNullable<typeof answer>} */ (answer)(url, init);
    });
    await user.click(within(row('rule_ok')).getByRole('button', { name: 'Enabled' }));
    db.rules = db.rules.map((r) => (r.name === 'rule_ok' ? { ...r, compile_error: ERROR } : r));
    // The refresh starts (and the page renders), then its answer comes, as in a browser: two steps
    await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
    await act(async () => { await vi.advanceTimersByTimeAsync(1000); });
    await waitFor(() => assert.ok(within(row('rule_ok')).getByText("Doesn't compile")), { timeout: 500 });
  });

  it('filters the rules that do not compile', async () => {
    const user = userEvent.setup();
    render(<YaraRulesManager />);
    await screen.findByText('rule_ok');
    await user.selectOptions(screen.getByRole('combobox'), 'failing');
    assert.ok(screen.getByText('rule_broken'));
    assert.equal(screen.queryByText('rule_ok'), null);
  });

  it('reads and changes the rules of the active project only', async () => {
    const user = userEvent.setup();
    render(<YaraRulesManager />);
    await screen.findByText('rule_broken');
    await user.click(within(row('rule_broken')).getByRole('button', { name: 'Edit Rule' }));
    await user.click(within(row('rule_ok')).getByRole('button', { name: 'Enabled' }));
    // The list, the rule's text and the change each name the project
    assert.deepEqual(db.variables.map((v) => v?.projectId), ['project-1', 'project-1', 'project-1']);
    assert.match(db.requests[0], /project_id: \{ _eq: \$projectId \}/);
    assert.match(db.requests[1], /yara_rules_by_pk\(project_id: \$projectId, name: \$name\)/);
  });

  it('creates a rule in the active project', async () => {
    const user = userEvent.setup();
    render(<YaraRulesManager />);
    await screen.findByText('rule_ok');
    await user.click(screen.getByRole('button', { name: 'New Rule' }));
    await user.type(screen.getByRole('textbox', { name: 'Rule' }), 'rule fresh {{ condition: true }');
    await user.click(screen.getByRole('button', { name: 'Create' }));
    await screen.findByText('fresh');
    const sent = db.variables[db.requests.findIndex((q) => q.includes('CreateRule'))];
    assert.deepEqual(sent, {
      rule: { project_id: 'project-1', name: 'fresh', content: 'rule fresh { condition: true }', source: 'Created manually by analyst', enabled: true },
    });
  });

  it('shows the marker to those who only read the rules', async () => {
    me.manage = false;
    render(<YaraRulesManager />);
    await screen.findByText('rule_broken');
    assert.ok(within(row('rule_broken')).getByText("Doesn't compile"));
  });

  it('shows read-only users the state and the rule, with no controls to change them', async () => {
    me.manage = false;
    db.rules = [rule({ name: 'rule_ok' }), rule({ name: 'rule_off', enabled: false })];
    const user = userEvent.setup();
    render(<YaraRulesManager />);
    await screen.findByText('rule_ok');
    assert.equal(within(row('rule_ok')).queryByRole('button', { name: 'Enabled' }), null);
    assert.ok(within(row('rule_ok')).getByRole('img', { name: 'Enabled' }));
    assert.ok(within(row('rule_off')).getByRole('img', { name: 'Disabled' }));
    assert.equal(within(row('rule_ok')).queryByRole('button', { name: 'Edit Rule' }), null);
    await user.click(within(row('rule_ok')).getByRole('button', { name: 'View Rule' }));
    assert.ok(await screen.findByRole('heading', { name: 'Yara Rule' }));
    assert.equal(screen.queryByText(/Editing rule/), null);
  });
});
