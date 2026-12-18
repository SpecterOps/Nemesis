// @vitest-environment jsdom
// "What the agent did" in an action's details: the run's tool calls, loaded when the details open, as plain text.
import assert from 'node:assert/strict';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import ActionRow from './ActionRow';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));
// The row links the files and findings an action names for those who may list them
vi.mock('@/contexts/UserContext', () => ({ useUser: () => ({ can: () => true }) }));

const RUN_ID = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';

/** @param {Record<string, unknown>} [overrides] */
const action = (overrides = {}) => ({
  id: 5,
  created_at: '2026-12-08T10:00:00Z',
  tool_name: 'tag_file',
  arguments: { add: ['x'] },
  summary: 'Tag it',
  user_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
  username: 'alice',
  principal_kind: 'user',
  credential_kind: 'api',
  token_project_ids: null,
  token_project_names: null,
  client_label: null,
  agent_name: 'triager',
  agent_run_id: RUN_ID,
  project_id: 'p',
  project_name: 'red-team',
  policy: 'approve',
  status: 'pending',
  running: false,
  decided_by_user_id: null,
  decided_by: null,
  decided_at: null,
  decision_note: null,
  executed_at: null,
  result: null,
  error: null,
  downstream_ref: null,
  content_expired_at: null,
  expires_at: null,
  can_decide: true,
  can_approve: true,
  ...overrides,
});

/** @param {Record<string, unknown>[]} calls */
const run = (calls) => ({ id: RUN_ID, agent_name: 'triager', status: 'succeeded', tool_calls: calls });

/** @param {ReturnType<typeof action>} act @param {() => void} [onDecide] */
const renderRow = (act, onDecide = () => {}) =>
  render(
    <MemoryRouter>
      <ul>
        <ActionRow action={/** @type {any} */ (act)} canDecide selected={false} onSelect={() => {}} onDecide={onDecide} busy={false} />
      </ul>
    </MemoryRouter>,
  );

const open = () => userEvent.click(screen.getByRole('button', { name: 'Details' }));

beforeEach(() => {
  vi.mocked(apiJson).mockReset();
});

describe('what the agent did', () => {
  it('has no section, and asks for no run, for an action no agent run queued', async () => {
    renderRow(action({ agent_name: null, agent_run_id: null }));
    await open();
    assert.equal(screen.queryByTestId('agent-run-calls'), null);
    assert.equal(vi.mocked(apiJson).mock.calls.length, 0);
  });

  it('asks for the run only when the details are opened', async () => {
    vi.mocked(apiJson).mockResolvedValue(run([]));
    renderRow(action());
    assert.equal(vi.mocked(apiJson).mock.calls.length, 0);
    await open();
    await screen.findByText('No tool calls recorded.');
    assert.equal(vi.mocked(apiJson).mock.calls[0][0], `/api/agent-runs/${RUN_ID}`);
  });

  it('lists the calls in order, highlights the one that queued this action, labels the handler and skips summaries', async () => {
    vi.mocked(apiJson).mockResolvedValue(
      run([
        { tool: 'get_file', arguments: { object_id: 'o' }, status: 'ok', attempt: 1, action_id: null },
        { tool: 'tag_file', arguments: { add: ['x'] }, status: 'pending_approval', attempt: 1, action_id: 5 },
        { tool: 'tag_file', arguments: {}, status: 'pending_approval', attempt: 2, action_id: 6, by: 'handler' },
        { status: 'ok', output: 'summary' },
      ]),
    );
    renderRow(action());
    await open();
    const calls = await screen.findAllByTestId('run-call');
    assert.equal(calls.length, 3);
    within(calls[0]).getByText('get_file');
    assert.equal(calls[0].dataset.current, undefined);
    assert.equal(calls[1].dataset.current, 'true');
    within(calls[1]).getByText('this action');
    assert.equal(calls[2].dataset.current, undefined);
    within(calls[2]).getByText('by the output handler');
    within(calls[2]).getByText('attempt 2');
    screen.getByText(/1 record without a tool/);
    assert.match(screen.getByTestId('agent-run-calls').textContent ?? '', /Agent triager, run status succeeded/);
  });

  for (const [code, text] of /** @type {[number, RegExp][]} */ ([[403, /aren't visible to you/], [404, /deleted, or its tool calls aren't visible/]])) {
    it(`shows a note when the run answers ${code}, and deciding still works`, async () => {
      vi.mocked(apiJson).mockRejectedValue(Object.assign(new Error('no'), { status: code }));
      const onDecide = vi.fn();
      renderRow(action(), onDecide);
      await open();
      const note = await screen.findByTestId('agent-run-note');
      assert.match(note.textContent ?? '', text);
      await userEvent.click(screen.getByRole('button', { name: 'Approve action 5' }));
      assert.equal(onDecide.mock.calls.length, 1);
    });
  }

  it('cuts a long argument and shows all of it on request', async () => {
    const long = 'a'.repeat(5000);
    vi.mocked(apiJson).mockResolvedValue(run([{ tool: 'get_file', arguments: { q: long }, status: 'ok', attempt: 1 }]));
    renderRow(action());
    await open();
    const call = await screen.findByTestId('run-call');
    const before = call.querySelector('pre')?.textContent ?? '';
    assert.ok(before.length < 2100, `got ${before.length}`);
    await userEvent.click(within(call).getByRole('button', { name: /Show all of the arguments of get_file/ }));
    await waitFor(() => assert.ok((call.querySelector('pre')?.textContent ?? '').includes(long)));
  });

  it('shows HTML and markdown in arguments and errors literally', async () => {
    const html = '<img src=x onerror=alert(1)> [click](http://evil.example) **bold**';
    vi.mocked(apiJson).mockResolvedValue(
      run([{ tool: 'get_file', arguments: { q: html }, status: 'failed', attempt: 1, error: '<b>bad</b> https://evil.example' }]),
    );
    const { container } = renderRow(action());
    await open();
    const call = await screen.findByTestId('run-call');
    assert.ok((call.querySelector('pre')?.textContent ?? '').includes(html));
    assert.ok((call.textContent ?? '').includes('<b>bad</b> https://evil.example'));
    assert.equal(call.querySelector('img, a, b, strong'), null);
    assert.equal(container.querySelector('[data-testid="run-call"] a'), null);
  });
});
