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
  useUser: () => ({ username: 'analyst', canSystem: () => me.manage }),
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
    alert_enabled: true,
    compile_error: null,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
    ...overrides,
  };
}

/** @type {{ rules: ReturnType<typeof rule>[], requests: string[] }} */
const db = { rules: [], requests: [] };

/** @param {unknown} body */
const ok = (body) => /** @type {Response} */ (/** @type {unknown} */ ({ ok: true, json: async () => body }));

beforeEach(() => {
  me.manage = true;
  db.rules = [rule({ name: 'rule_ok' }), rule({ name: 'rule_broken', compile_error: ERROR })];
  db.requests = [];
  vi.mocked(apiFetch).mockReset();
  vi.mocked(apiFetch).mockImplementation(async (url, init) => {
    assert.equal(url, '/hasura/v1/graphql');
    const { query } = JSON.parse(/** @type {string} */ (init?.body));
    db.requests.push(query);
    if (query.includes('YaraQuery')) return ok({ data: { yara_rules: db.rules.map((r) => ({ ...r })) } });
    if (query.includes('GetYaraRuleContent')) return ok({ data: { yara_rules_by_pk: { content: 'rule x { condition: nope }' } } });
    if (query.includes('ToggleRule')) return ok({ data: { update_yara_rules: { affected_rows: 1 } } });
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
    assert.ok(screen.getByText('Saved changes are in use within a few seconds.'));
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

  it('filters the rules that do not compile', async () => {
    const user = userEvent.setup();
    render(<YaraRulesManager />);
    await screen.findByText('rule_ok');
    await user.selectOptions(screen.getByRole('combobox'), 'failing');
    assert.ok(screen.getByText('rule_broken'));
    assert.equal(screen.queryByText('rule_ok'), null);
  });

  it('shows the marker to those who only read the rules', async () => {
    me.manage = false;
    render(<YaraRulesManager />);
    await screen.findByText('rule_broken');
    assert.ok(within(row('rule_broken')).getByText("Doesn't compile"));
    assert.equal(screen.queryByText('Saved changes are in use within a few seconds.'), null);
  });
});
