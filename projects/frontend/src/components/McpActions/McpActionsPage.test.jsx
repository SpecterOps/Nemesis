// @vitest-environment jsdom
// The approval page against a stubbed API: listing, states, paging, filters, deciding (one and many), and the
// untrusted text in an action shown as text, never as markup or links. The decision controls follow
// mcp:ApproveActions in the active project.
import assert from 'node:assert/strict';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import McpActionsPage from './McpActionsPage';
import { onDecision } from './mcpActionsApi.js';

vi.mock('@/utils/api', async (importOriginal) => ({
  ...(await importOriginal()),
  apiJson: vi.fn(),
}));

// What the signed-in user holds in the active project
const me = vi.hoisted(() => ({ held: /** @type {string[]} */ ([]) }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({ projectId: 'id-red-team', can: (/** @type {string[]} */ ...names) => names.every((n) => me.held.includes(n)) }),
}));

const OBJECT_ID = '11111111-2222-3333-4444-555555555555';

/** @param {Record<string, unknown>} [overrides] */
const action = (overrides = {}) => ({
  id: 5,
  created_at: '2026-12-08T10:00:00Z',
  tool_name: 'tag_file',
  arguments: { object_id: OBJECT_ID, add: ['interesting'] },
  summary: 'Tag the file with interesting',
  user_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
  username: 'alice',
  principal_kind: 'user',
  credential_kind: 'api',
  token_project_ids: null,
  token_project_names: null,
  client_label: 'claude-code',
  agent_name: null,
  agent_run_id: null,
  project_id: 'id-red-team',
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
  expires_at: '2026-12-11T10:00:00Z',
  can_decide: true,
  can_approve: true,
  ...overrides,
});

/** @param {unknown[]} actions @param {{ total?: number, next_before?: number | null }} [more] */
const pageOf = (actions, more = {}) => ({ actions, total: more.total ?? actions.length, next_before: more.next_before ?? null });

/** @param {number} status @param {string} [message] */
const httpError = (status, message = `Request failed (${status})`) => Object.assign(new Error(message), { status });

/**
 * Answer the list with LIST (a page, or an Error to throw) and each decision with DECIDE.
 * @param {unknown | ((path: string) => unknown)} list
 * @param {(path: string, body: unknown) => unknown} [decideWith]
 */
function serve(list, decideWith = () => action({ status: 'executed' })) {
  vi.mocked(apiJson).mockImplementation(async (path, options = {}) => {
    if (options.method === 'POST') {
      const answer = decideWith(path, options.body);
      if (answer instanceof Error) throw answer;
      return answer;
    }
    const answer = typeof list === 'function' ? list(path) : list;
    if (answer instanceof Error) throw answer;
    return answer;
  });
}

/** The list requests made so far, as their query strings. */
const listCalls = () =>
  vi.mocked(apiJson).mock.calls.filter(([, o]) => !o?.method || o.method === 'GET').map(([path]) => String(path).split('?')[1]);

/** The decision requests made so far. */
const posts = () => vi.mocked(apiJson).mock.calls.filter(([, o]) => o?.method === 'POST').map(([path, o]) => [path, o?.body]);

const Where = () => {
  const location = useLocation();
  return <output data-testid="location">{location.pathname + location.search}</output>;
};

/** @param {string} [url] */
function renderPage(url = '/mcp-actions') {
  return render(
    <MemoryRouter initialEntries={[url]}>
      <Routes>
        <Route path="/mcp-actions" element={<McpActionsPage />} />
        <Route path="*" element={<Where />} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  me.held = ['mcp:ApproveActions', 'files:List', 'findings:List'];
  vi.mocked(apiJson).mockReset();
  // The page logs the failures these tests cause on purpose
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

describe('the list', () => {
  it('shows each action: summary, tool, caller, project, times and status; waiting ones by default', async () => {
    serve(pageOf([
      action(),
      action({ id: 4, principal_kind: 'service', username: 'svc-bot', client_label: null, agent_name: 'triager', agent_run_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', running: true, decided_at: '2026-12-08T11:00:00Z', decided_by: 'bob', can_decide: false }),
    ]));
    renderPage();

    const row = await screen.findByTestId('action-5');
    within(row).getByText('Tag the file with interesting');
    within(row).getByText('tag_file');
    within(row).getByText('Waiting for a decision');
    within(row).getByText('alice (client claude-code, API token)');
    within(row).getByText('red-team');
    assert.match(row.textContent ?? '', /asked .* · expires /);

    const running = screen.getByTestId('action-4');
    within(running).getByText('Running');
    within(running).getByText('service account svc-bot (agent triager, API token)');
    within(running).getByText('bob');
    assert.doesNotMatch(running.textContent ?? '', /expires/);
    assert.deepEqual(listCalls(), ['status=pending&limit=50']);
  });

  it('shows a finished action: who decided, when, the note, and the result or error', async () => {
    serve(pageOf([
      action({ status: 'rejected', decided_at: '2026-12-08T11:00:00Z', decided_by: 'carol', decision_note: 'not this one', can_decide: false }),
      action({ id: 6, status: 'failed', decided_at: '2026-12-08T11:00:00Z', decided_by: 'carol', error: 'The user who asked for it is disabled', can_decide: false }),
      action({ id: 7, status: 'executed', policy: 'auto', result: { tagged: true }, executed_at: '2026-12-08T11:00:00Z', can_decide: false }),
    ]));
    const user = userEvent.setup();
    renderPage('/mcp-actions?status=all');

    const rejected = await screen.findByTestId('action-5');
    assert.match(rejected.textContent ?? '', /Rejected by carol .*: not this one/);
    const failed = screen.getByTestId('action-6');
    within(failed).getByText('The user who asked for it is disabled');
    const executed = screen.getByTestId('action-7');
    await user.click(within(executed).getByRole('button', { name: 'Details' }));
    assert.match(executed.textContent ?? '', /"tagged": true/);
    assert.deepEqual(listCalls(), ['limit=50']);
  });

  it('shows an action whose details expired as such, keeping who asked, the tool, the status and who decided', async () => {
    serve(pageOf([
      action({
        status: 'executed', arguments: {}, summary: '[expired]', decided_at: '2026-01-08T11:00:00Z', decided_by: 'carol',
        executed_at: '2026-01-08T11:00:01Z', content_expired_at: '2026-12-09T03:00:00Z', can_decide: false,
      }),
      action({ id: 6, status: 'executed', can_decide: false }),
    ]));
    const user = userEvent.setup();
    renderPage('/mcp-actions?status=all');

    const expired = await screen.findByTestId('action-5');
    assert.equal(within(expired).getByTestId('summary').textContent, 'Details expired');
    assert.doesNotMatch(expired.textContent ?? '', /\[expired\]/);
    within(expired).getByText('tag_file');
    within(expired).getByText('Executed');
    within(expired).getByText('alice (client claude-code, API token)');
    within(expired).getByText('carol');
    assert.equal(within(expired).queryByRole('button', { name: /Approve/ }), null);
    await user.click(within(expired).getByRole('button', { name: 'Details' }));
    assert.match(within(expired).getByTestId('details-expired').textContent ?? '', /Details expired: the arguments, summary, note, result and error were removed/);
    assert.equal(within(expired).queryByText('Arguments'), null);
    assert.equal(within(expired).queryByText('No arguments.'), null);
    within(expired).getByText('Policy'); // the record is still shown

    const kept = screen.getByTestId('action-6');
    within(kept).getByText('Tag the file with interesting');
    await user.click(within(kept).getByRole('button', { name: 'Details' }));
    assert.equal(within(kept).queryByTestId('details-expired'), null);
    within(kept).getByText('Arguments');
  });

  it('says so when nothing is waiting', async () => {
    serve(pageOf([]));
    renderPage();
    await screen.findByText('Nothing is waiting for a decision.');
  });

  it('shows a plain "not available" state when the queue is not there (500), and no error', async () => {
    serve(httpError(500, 'Internal Server Error'));
    renderPage();
    await screen.findByText(/MCP actions are not available on this deployment yet/);
    assert.equal(screen.queryByRole('alert'), null);
  });

  it('shows another failure with a retry', async () => {
    let fail = true;
    serve(() => (fail ? httpError(403, 'Missing permission') : pageOf([action()])));
    const user = userEvent.setup();
    renderPage();
    const alert = await screen.findByRole('alert');
    assert.match(alert.textContent ?? '', /Couldn't load the MCP actions\. Missing permission\./);
    fail = false;
    await user.click(within(alert).getByRole('button', { name: 'Retry' }));
    await screen.findByTestId('action-5');
  });

  it('pages with before, and back', async () => {
    serve((/** @type {string} */ path) => (path.includes('before=5')
      ? pageOf([action({ id: 3, summary: 'older' })], { total: 51 })
      : pageOf([action()], { total: 51, next_before: 5 })));
    const user = userEvent.setup();
    renderPage();

    await screen.findByText('Showing 1 to 1 of 51');
    assert.equal(screen.getByRole('button', { name: 'Previous' }).hasAttribute('disabled'), true);
    await user.click(screen.getByRole('button', { name: 'Next' }));
    await screen.findByText('older');
    screen.getByText('Showing 51 to 51 of 51');
    assert.equal(screen.getByRole('button', { name: 'Next' }).hasAttribute('disabled'), true);
    await user.click(screen.getByRole('button', { name: 'Previous' }));
    await screen.findByText('Tag the file with interesting');
    assert.deepEqual(listCalls(), ['status=pending&limit=50', 'status=pending&limit=50&before=5', 'status=pending&limit=50']);
  });

  it('filters by status, tool and user, from the first page', async () => {
    serve(pageOf([action()], { total: 60, next_before: 5 }));
    const user = userEvent.setup();
    renderPage();
    await screen.findByTestId('action-5');
    await user.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => assert.equal(listCalls().length, 2));

    await user.selectOptions(screen.getByLabelText('Status'), 'executed');
    await waitFor(() => assert.equal(listCalls().at(-1), 'status=executed&limit=50'));
    await user.type(screen.getByLabelText('Tool'), 'triage_finding');
    await user.type(screen.getByLabelText('User'), ' bob ');
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    await waitFor(() => assert.equal(listCalls().at(-1), 'status=executed&tool=triage_finding&user=bob&limit=50'));
    await user.selectOptions(screen.getByLabelText('Status'), 'all');
    await waitFor(() => assert.equal(listCalls().at(-1), 'tool=triage_finding&user=bob&limit=50'));
  });
});

describe('deciding one action', () => {
  it('shows the buttons only where the server says this user may decide', async () => {
    serve(pageOf([action(), action({ id: 4, can_decide: false })]));
    renderPage();
    await screen.findByTestId('action-5');
    screen.getByRole('button', { name: 'Approve action 5' });
    screen.getByRole('button', { name: 'Reject action 5' });
    screen.getByRole('checkbox', { name: 'Select action 5' });
    const other = screen.getByTestId('action-4');
    assert.equal(within(other).queryByRole('button', { name: /Approve|Reject/ }), null);
    assert.equal(within(other).queryByRole('checkbox'), null);
  });

  it('shows Approve disabled, saying why, for an action the server can not run now (write tools off)', async () => {
    serve(pageOf([action({ can_approve: false })]));
    renderPage();
    const row = await screen.findByTestId('action-5');
    assert.equal(/** @type {HTMLButtonElement} */ (within(row).getByRole('button', { name: 'Reject action 5' })).disabled, false);
    const approve = /** @type {HTMLButtonElement} */ (within(row).getByRole('button', { name: 'Approve action 5' }));
    assert.equal(approve.disabled, true);
    assert.match(approve.title, /MCP_ENABLE_WRITE_TOOLS is off/);
    within(row).getByRole('checkbox', { name: 'Select action 5' });
  });

  it('shows no decision controls without mcp:ApproveActions, whatever the server says', async () => {
    me.held = ['findings:Create', 'findings:Triage'];
    serve(pageOf([action(), action({ id: 4 })]));
    renderPage();
    await screen.findByTestId('action-5');
    assert.equal(screen.queryByRole('button', { name: /Approve|Reject/ }), null);
    assert.equal(screen.queryByRole('checkbox'), null);
    screen.getByText('Tag the file with interesting', { selector: '[data-testid="action-5"] *' });
  });

  it('approves without a note after confirming, then refreshes the list and the badge', async () => {
    serve(pageOf([action()]));
    const heard = vi.fn();
    const stop = onDecision(heard);
    const user = userEvent.setup();
    renderPage();

    await user.click(await screen.findByRole('button', { name: 'Approve action 5' }));
    const dialog = screen.getByRole('dialog');
    within(dialog).getByText('Tag the file with interesting');
    assert.deepEqual(posts(), []);
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));

    await screen.findByText('Action #5 approved (executed).');
    assert.deepEqual(posts(), [['/api/mcp-actions/5/approve', undefined]]);
    await waitFor(() => assert.equal(listCalls().length, 2));
    assert.equal(heard.mock.calls.length, 1);
    stop();
  });

  it('rejects with a note', async () => {
    serve(pageOf([action()]), () => action({ status: 'rejected' }));
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'Reject action 5' }));
    const dialog = screen.getByRole('dialog');
    await user.type(within(dialog).getByLabelText('Note (optional)'), ' looks steered ');
    await user.click(within(dialog).getByRole('button', { name: 'Reject' }));
    await screen.findByText('Action #5 rejected (rejected).');
    assert.deepEqual(posts(), [['/api/mcp-actions/5/reject', { note: 'looks steered' }]]);
  });

  it('cancels without deciding', async () => {
    serve(pageOf([action()]));
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'Approve action 5' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
    assert.equal(screen.queryByRole('dialog'), null);
    assert.deepEqual(posts(), []);
  });

  it.each([
    [403, /You can't decide this action/],
    [404, /not there any more/],
    [409, /not waiting for a decision any more/],
    [422, /The note was not accepted/],
  ])('explains a %i plainly', async (status, expected) => {
    serve(pageOf([action()]), () => httpError(status, 'The server said why'));
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'Approve action 5' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Approve' }));
    const alert = await screen.findByRole('alert');
    assert.match(alert.textContent ?? '', /Couldn't approve action #5\./);
    assert.match(alert.textContent ?? '', expected);
    within(alert).getByText('The server said why');
    // The list is read again: someone else may have decided it meanwhile
    await waitFor(() => assert.equal(listCalls().length, 2));
  });

  it('puts the weight of a large false-positive triage in the confirmation', async () => {
    const ids = Array.from({ length: 50 }, (_, i) => i + 1);
    serve(pageOf([action({ tool_name: 'triage_finding', summary: 'Triage 50 findings as false_positive', arguments: { finding_ids: ids, value: 'false_positive' } })]));
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'Approve action 5' }));
    const dialog = screen.getByRole('dialog');
    within(dialog).getByText('Triage 50 findings as false_positive');
    assert.equal(within(dialog).getByTestId('finding-count').textContent, '50 findings in all');
    assert.match(within(dialog).getByRole('alert').textContent ?? '', /marks 50 findings as false positive, which hides them from analysts/);
  });
});

describe('deciding many', () => {
  it('approves the selected ones in one request and shows each outcome', async () => {
    serve(pageOf([action({ id: 2 }), action({ id: 1 }), action({ id: 9, can_decide: false })]), () => ({
      results: [
        { id: 2, ok: true, status_code: 200, detail: null, action: action({ id: 2, status: 'executed' }) },
        { id: 1, ok: false, status_code: 409, detail: 'The action is no longer waiting for a decision (rejected)', action: null },
      ],
    }));
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('checkbox', { name: 'Select all you can decide on this page' }));
    screen.getByText('2 selected');
    await user.click(screen.getByRole('button', { name: 'Approve selected' }));
    const dialog = screen.getByRole('dialog');
    within(dialog).getByText('Approve 2 actions?');
    await user.type(within(dialog).getByLabelText('Note (optional)'), 'batch');
    await user.click(within(dialog).getByRole('button', { name: 'Approve 2' }));

    const outcomes = await screen.findByRole('status', { name: 'Outcomes' });
    within(outcomes).getByText('1 of 2 approved');
    within(outcomes).getByText('#2: approved (executed)');
    assert.match(within(outcomes).getByText(/^#1:/).textContent ?? '', /not approved\. This action is not waiting.*\(rejected\)/);
    assert.deepEqual(posts(), [['/api/mcp-actions/approve', { ids: [2, 1], note: 'batch' }]]);
    await waitFor(() => assert.equal(listCalls().length, 2));
  });

  it('enables Approve selected only when a selected one can be approved, and approves only those', async () => {
    serve(pageOf([action({ id: 2, can_approve: false }), action({ id: 1 })]), () => action({ id: 1, status: 'executed' }));
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('checkbox', { name: 'Select action 2' }));
    screen.getByText('1 selected');
    const approveSelected = /** @type {HTMLButtonElement} */ (screen.getByRole('button', { name: 'Approve selected' }));
    assert.equal(approveSelected.disabled, true);
    assert.match(approveSelected.title, /can only be rejected/);
    screen.getByRole('button', { name: 'Reject selected' });
    await user.click(screen.getByRole('checkbox', { name: 'Select action 1' }));
    await user.click(screen.getByRole('button', { name: 'Approve selected' }));
    const dialog = screen.getByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: /^Approve/ }));
    // Only the one that can be approved is sent
    await waitFor(() => assert.deepEqual(posts().map(([path]) => path), ['/api/mcp-actions/1/approve']));
  });

  it('rejects one picked by hand', async () => {
    serve(pageOf([action({ id: 2 }), action({ id: 1 })]), () => action({ id: 1, status: 'rejected' }));
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('checkbox', { name: 'Select action 1' }));
    await user.click(screen.getByRole('button', { name: 'Reject selected' }));
    // One selected: the single route
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Reject' }));
    await screen.findByText('Action #1 rejected (rejected).');
    assert.deepEqual(posts(), [['/api/mcp-actions/1/reject', undefined]]);
  });
});

describe('untrusted text', () => {
  const HOSTILE = '<img src=x onerror="window.pwned=1"><script>window.pwned=1</script>';

  it('shows HTML in the summary, caller and arguments as text', async () => {
    serve(pageOf([action({
      summary: HOSTILE,
      username: '<b>admin</b>',
      client_label: '<a href="https://evil.example">x</a>',
      arguments: { object_id: OBJECT_ID, note: HOSTILE, nested: { html: '<iframe src="https://evil.example"></iframe>' } },
      result: { html: HOSTILE },
      error: '<script>alert(1)</script>',
    })]));
    const user = userEvent.setup();
    const { container } = renderPage();
    const row = await screen.findByTestId('action-5');
    await user.click(within(row).getByRole('button', { name: 'Details' }));

    assert.equal(within(row).getByTestId('summary').textContent, HOSTILE);
    assert.match(row.textContent ?? '', /<b>admin<\/b> \(client <a href="https:\/\/evil.example">x<\/a>/);
    assert.match(row.textContent ?? '', /<iframe src=/);
    assert.equal(container.querySelector('img, script, iframe, b'), null);
    assert.equal(/** @type {any} */ (window).pwned, undefined);
  });

  it('never makes a link from a URL or an invalid id in the arguments', async () => {
    serve(pageOf([action({
      tool_name: 'triage_finding',
      arguments: {
        object_id: `javascript:alert(1)//${OBJECT_ID}`,
        finding_ids: ['javascript:alert(1)', 'https://evil.example/2', 7],
        url: 'https://evil.example',
        href: 'javascript:alert(1)',
      },
    })]));
    const user = userEvent.setup();
    const { container } = renderPage();
    const row = await screen.findByTestId('action-5');
    await user.click(within(row).getByRole('button', { name: 'Details' }));

    within(row).getByText('https://evil.example');
    const hrefs = [...container.querySelectorAll('a')].map((a) => a.getAttribute('href'));
    assert.deepEqual(hrefs, ['/findings?triage_state=all&selected=7&modal=true']);
  });

  it('links the file a valid object_id names, to its page', async () => {
    serve(pageOf([action()]));
    const user = userEvent.setup();
    renderPage();
    const row = await screen.findByTestId('action-5');
    await user.click(within(row).getByRole('button', { name: 'Details' }));
    await user.click(within(row).getByRole('link', { name: `File ${OBJECT_ID}` }));
    assert.equal(screen.getByTestId('location').textContent, `/files/${OBJECT_ID}`);
  });

  it('names the file and finding as text to those who may not open the lists', async () => {
    me.held = ['mcp:ApproveActions'];
    serve(pageOf([action({ arguments: { object_id: OBJECT_ID, finding_id: 7 } })]));
    const user = userEvent.setup();
    const { container } = renderPage();
    const row = await screen.findByTestId('action-5');
    await user.click(within(row).getByRole('button', { name: 'Details' }));
    within(row).getByText(`File ${OBJECT_ID}`);
    within(row).getByText('Finding 7');
    assert.equal(container.querySelectorAll('a').length, 0);
  });

  it('gives an invalid object_id no link', async () => {
    serve(pageOf([action({ arguments: { object_id: 'not-a-uuid' } })]));
    const user = userEvent.setup();
    const { container } = renderPage();
    const row = await screen.findByTestId('action-5');
    await user.click(within(row).getByRole('button', { name: 'Details' }));
    within(row).getByText('not-a-uuid');
    assert.equal(container.querySelectorAll('a').length, 0);
  });

  it('shows bidi overrides in the summary and tool name instead of letting them reorder the line', async () => {
    serve(pageOf([action({ summary: 'Tag file \u202Eexe.tnemucod\u202C as benign', tool_name: 'tag_file\u2066x' })]));
    renderPage();
    const row = await screen.findByTestId('action-5');
    assert.equal(within(row).getByTestId('summary').textContent, 'Tag file ⟨U+202E⟩exe.tnemucod⟨U+202C⟩ as benign');
    within(row).getByText('tag_file⟨U+2066⟩x');
    assert.ok(!(row.textContent ?? '').includes('\u202E'));
  });

  it('keeps a huge argument folded, with the buttons in reach', async () => {
    const text = 'A'.repeat(16_000);
    serve(pageOf([action({ tool_name: 'add_transform', arguments: { object_id: OBJECT_ID, text } })]));
    const user = userEvent.setup();
    renderPage();
    const row = await screen.findByTestId('action-5');
    await user.click(within(row).getByRole('button', { name: 'Details' }));
    const shown = within(row).getByText(/^A+…$/);
    assert.equal(shown.textContent?.length, 601);
    within(row).getByRole('button', { name: 'Approve action 5' });
    await user.click(within(row).getByRole('button', { name: 'Show all of text' }));
    assert.equal(within(row).getByText(/^A+$/).textContent?.length, 16_000);
  });
});

describe('one action by id (the link from a finding triaged via MCP)', () => {
  /** The GET paths requested so far. */
  const getPaths = () => vi.mocked(apiJson).mock.calls.filter(([, o]) => !o?.method).map(([path]) => String(path));

  it('shows only that action, whatever its status, from GET /api/mcp-actions/{id}', async () => {
    serve((/** @type {string} */ path) => (path === '/api/mcp-actions/3' ? action({ id: 3, status: 'executed', can_decide: false }) : pageOf([])));
    renderPage('/mcp-actions?id=3');
    await screen.findByTestId('action-3');
    assert.deepEqual(getPaths(), ['/api/mcp-actions/3']);
    screen.getByText(/Showing only MCP action #3/);
  });

  it('goes back to the list with "Show all actions"', async () => {
    serve((/** @type {string} */ path) => (path === '/api/mcp-actions/3' ? action({ id: 3 }) : pageOf([action()])));
    const user = userEvent.setup();
    renderPage('/mcp-actions?id=3');
    await screen.findByTestId('action-3');
    await user.click(screen.getByRole('button', { name: 'Show all actions' }));
    await screen.findByTestId('action-5');
    assert.equal(screen.queryByText(/Showing only/), null);
    assert.deepEqual(listCalls().slice(-1), ['status=pending&limit=50']);
  });

  it('says so when the action is not there, or not visible to this user', async () => {
    serve(httpError(404, 'MCP action not found'));
    renderPage('/mcp-actions?id=99');
    await screen.findByText('MCP action #99 was not found, or you may not see it.');
    assert.equal(screen.queryByText(/not available on this deployment/), null);
  });

  it('ignores an id that is not a positive integer', async () => {
    serve(pageOf([action()]));
    renderPage('/mcp-actions?id=../5');
    await screen.findByTestId('action-5');
    assert.deepEqual(getPaths().map((p) => p.split('?')[0]), ['/api/mcp-actions']);
    assert.equal(screen.queryByText(/Showing only/), null);
  });
});
