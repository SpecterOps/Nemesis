// @vitest-environment jsdom
// Who has access to a project, and the global access grants, against a stubbed API: the list with its global access grants and
// statuses, giving, changing and revoking a grant, and no actions for someone who may only look.
import assert from 'node:assert/strict';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import { endOfDay, toDateInput } from '@/utils/projectLifecycle';
import { startOfDay } from './access';
import GrantHistory, { HISTORY_PAGE } from './GrantHistory';
import GrantsPanel, { GRANTS_PAGE } from './GrantsPanel';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));
const me = vi.hoisted(() => ({ system: /** @type {string[]} */ ([]), managesMembers: true, tools: /** @type {string[]} */ ([]), userId: 'u-me' }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    canSystem: (/** @type {string[]} */ ...names) => names.every((n) => me.system.includes(n)),
    projects: [{ id: 'id-alpha', name: 'alpha', permissions: [...(me.managesMembers ? ['project:ManageMembers'] : []), ...me.tools] }],
    userId: me.userId,
  }),
}));

const DAY = 24 * 60 * 60 * 1000;
// The project is named in the API by its id, to people by its name
const ALPHA = { id: 'id-alpha', name: 'alpha' };
/** @param {number} days from now */
const at = (days) => new Date(Date.now() + days * DAY).toISOString();

/** @param {Record<string, unknown>} overrides */
const grant = (overrides = {}) => ({
  id: 'g1',
  kind: 'project',
  project_id: 'id-alpha',
  project_name: 'alpha',
  is_global: false,
  subject: { kind: 'user', id: 'u1', name: 'lee', display_name: 'Lee' },
  role: { id: 'r-op', name: 'Operator' },
  starts_at: at(-5),
  ends_at: null,
  retention_access: false,
  status: 'current',
  created_at: at(-5),
  changed_at: at(-5),
  changed_by: 'admin',
  revoked_at: null,
  ...overrides,
});

const ROLES = [
  { id: 'r-op', name: 'Operator', kind: 'project', description: 'Works in the project', retention_access_default: false },
  { id: 'r-sup', name: 'Support', kind: 'project', description: 'Supports', retention_access_default: true },
  { id: 'r-admin', name: 'Admin', kind: 'system', description: '', retention_access_default: false },
];
const PEOPLE = [
  { id: 'u1', username: 'lee', display_name: 'Lee', kind: 'user', roles: ['Operator'], disabled: false },
  { id: 'u2', username: 'kim', display_name: '', kind: 'user', roles: ['Operator'], disabled: false },
  { id: 'u3', username: 'gone', display_name: '', kind: 'user', roles: [], disabled: true },
];
const GROUPS = [{ id: 'g-red', name: 'Red team', description: '', oidc_group: null }];

/** @type {{ path: string, method: string, body: any }[]} any: each request has its own body */
let sent;

/**
 * Serve GETs from GETS (else []) and record every other request.
 * @param {Record<string, unknown>} gets
 */
const serve = (gets) => {
  sent = [];
  vi.mocked(apiJson).mockImplementation(async (path, /** @type {{ method?: string, body?: any }} */ { method = 'GET', body } = {}) => {
    if (method === 'GET') return gets[path] ?? [];
    sent.push({ path, method, body });
    return null;
  });
};

beforeEach(() => {
  me.system = [];
  me.managesMembers = true;
  me.tools = [];
  me.userId = 'u-me';
  vi.mocked(apiJson).mockReset();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

/** Go on from who gets the grant to its role and dates. @param {ReturnType<typeof within>} dialog */
const next = (dialog) => userEvent.click(dialog.getByRole('button', { name: 'Next' }));
/** The roles the dialog offers, in order. @param {ReturnType<typeof within>} dialog */
const offered = (dialog) => dialog.getAllByRole('radio').map((/** @type {HTMLElement} */ r) => r.getAttribute('aria-label'));

/** The table row of SUBJECT's grant. @param {string} subject */
const rowOf = async (subject) => /** @type {HTMLElement} */ ((await screen.findByText(subject)).closest('tr'));

describe("a project's grants", () => {
  it('searches the grants by person, group, role or status', async () => {
    serve({
      '/api/projects/id-alpha/grants': [
        grant(),
        grant({ id: 'g2', subject: { kind: 'group', id: 'g-red', name: 'Red team', display_name: '' }, status: 'scheduled', starts_at: at(3), role: { id: 'r-sup', name: 'Support' } }),
      ],
    });
    render(<GrantsPanel project={ALPHA} manage />);
    await rowOf('Lee (lee)');
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search who has access to alpha' }), 'support');
    await rowOf('Red team (group)');
    assert.equal(screen.queryByText('Lee (lee)'), null);
    await userEvent.clear(screen.getByRole('searchbox', { name: 'Search who has access to alpha' }));
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search who has access to alpha' }), 'current');
    await rowOf('Lee (lee)');
    assert.equal(screen.queryByText('Red team (group)'), null);
  });

  it('shows thousands of grants a page at a time in a scrolling table, searching all of them', async () => {
    const many = Array.from({ length: 3000 }, (_, i) => grant({
      id: `g${i}`, subject: { kind: 'user', id: `u${i}`, name: `user${i}`, display_name: '' },
    }));
    serve({ '/api/projects/id-alpha/grants': many });
    render(<GrantsPanel project={ALPHA} manage={false} />);
    await rowOf('user0');
    const table = screen.getByRole('table');
    assert.equal(within(table).getAllByRole('row').length, GRANTS_PAGE + 1);
    // The table scrolls in a box of its own, its header staying in view
    const box = /** @type {HTMLElement} */ (table.parentElement);
    assert.match(box.className, /max-h-\S+/);
    assert.match(box.className, /overflow-auto/);
    assert.match(/** @type {HTMLElement} */ (within(table).getAllByRole('rowgroup')[0]).className, /sticky/);
    screen.getByText(`Showing ${GRANTS_PAGE} of ${(3000).toLocaleString()}: search to narrow them down.`);
    await userEvent.click(screen.getByRole('button', { name: `Show ${GRANTS_PAGE} more` }));
    assert.equal(within(table).getAllByRole('row').length, 2 * GRANTS_PAGE + 1);
    // The search covers every grant, not only those shown
    fireEvent.change(screen.getByRole('searchbox', { name: 'Search who has access to alpha' }), { target: { value: 'user2999' } });
    await rowOf('user2999');
    assert.equal(within(screen.getByRole('table')).getAllByRole('row').length, 2);
    assert.equal(screen.queryByRole('button', { name: /Show \d+ more/ }), null);
  });

  it('lists the grants with their status and, when asked, the global access grants that reach it, marked', async () => {
    serve({
      '/api/projects/id-alpha/grants': [
        grant(),
        grant({ id: 'g2', subject: { kind: 'group', id: 'g-red', name: 'Red team', display_name: '' }, status: 'scheduled', starts_at: at(3) }),
        grant({ id: 'g3', project_id: null, project_name: null, is_global: true, subject: { kind: 'user', id: 'a', name: 'admin', display_name: '' }, role: { id: 'r-lead', name: 'Lead' }, retention_access: true }),
      ],
    });
    render(<GrantsPanel project={ALPHA} manage />);
    const lee = await rowOf('Lee (lee)');
    within(lee).getByText('Current');
    within(lee).getByText('Stops');
    within(lee).getByRole('button', { name: 'Edit the grant of Lee (lee)' });
    within(await rowOf('Red team (group)')).getByText('Scheduled');
    // Access given in every project is counted, and listed on request
    assert.equal(screen.queryByText('admin'), null);
    screen.getByText((_, el) => el?.tagName === 'P' && el.textContent === '1 more grant allows project access through global project access permissions.');
    // Linked only for those who manage the global access grants
    assert.equal(screen.queryByRole('link', { name: 'global project access' }), null);
    await userEvent.click(screen.getByRole('checkbox', { name: 'Show global project access (1)' }));
    const admin = await rowOf('admin');
    within(admin).getByText('Global');
    within(admin).getByText('Keeps access');
    // Managed with the global access grants
    assert.equal(within(admin).queryByRole('button', { name: /Change|Revoke/ }), null);
  });

  it('links the global access grants for those who manage them', async () => {
    me.system = ['projects:ManageGlobalAccess'];
    serve({ '/api/projects/id-alpha/grants': [grant({ id: 'g3', project_id: null, project_name: null, is_global: true })] });
    render(<GrantsPanel project={ALPHA} manage />);
    const link = await screen.findByRole('link', { name: 'global project access' });
    assert.equal(link.getAttribute('href'), '/settings/global-access/project');
  });

  it("offers no change of the user's own grant, nor them in the picker, without a tool permission in the project", async () => {
    // The server refuses: managing a project's people is no way to give oneself its data. Revoking stays.
    me.userId = 'u1';
    serve({ '/api/projects/id-alpha/grants': [grant(), grant({ id: 'g2', subject: { kind: 'user', id: 'u2', name: 'kim', display_name: '' } })], '/api/roles': ROLES, '/api/people': PEOPLE, '/api/people/groups': GROUPS });
    const { unmount } = render(<GrantsPanel project={ALPHA} manage />);
    const own = await rowOf('Lee (lee)');
    assert.equal(within(own).queryByRole('button', { name: 'Edit the grant of Lee (lee)' }), null);
    within(own).getByRole('button', { name: 'Revoke the grant of Lee (lee)' });
    within(await rowOf('kim')).getByRole('button', { name: 'Edit the grant of kim' });
    await userEvent.click(screen.getByRole('button', { name: 'Grant access' }));
    let dialog = within(screen.getByRole('dialog'));
    assert.equal(dialog.queryByRole('checkbox', { name: 'Lee (lee)' }), null);
    dialog.getByRole('checkbox', { name: 'kim (kim)' });
    unmount();

    // With a tool permission there, they may
    me.tools = ['files:List'];
    render(<GrantsPanel project={ALPHA} manage />);
    await screen.findByRole('button', { name: 'Edit the grant of Lee (lee)' });
    await userEvent.click(screen.getByRole('button', { name: 'Grant access' }));
    dialog = within(screen.getByRole('dialog'));
    await dialog.findByRole('checkbox', { name: 'Lee (lee)' });
  });

  it('explains the retention column on hover or focus', async () => {
    serve({ '/api/projects/id-alpha/grants': [grant()] });
    render(<GrantsPanel project={ALPHA} manage={false} />);
    const info = await screen.findByRole('button', { name: 'About access in retention' });
    assert.equal(screen.queryByText(/kept for the retention period/), null);
    await userEvent.hover(info);
    screen.getByText(/A grant that keeps access can still read the data during retention/);
    await userEvent.unhover(info);
    assert.equal(screen.queryByText(/kept for the retention period/), null);
    await userEvent.tab();
    while (document.activeElement !== info) await userEvent.tab();
    screen.getByText(/kept for the retention period/);
  });

  it('offers nothing to change to someone who may only look', async () => {
    serve({ '/api/projects/id-alpha/grants': [grant()] });
    render(<GrantsPanel project={ALPHA} manage={false} />);
    await rowOf('Lee (lee)');
    assert.equal(screen.queryByRole('button', { name: 'Grant access' }), null);
    assert.equal(screen.queryByRole('button', { name: /Change|Revoke/ }), null);
    // Nor loads the people and roles it would offer
    assert.deepEqual(vi.mocked(apiJson).mock.calls.map(([path]) => path), ['/api/projects/id-alpha/grants']);
  });

  it('shows the revoked grants on request', async () => {
    serve({
      '/api/projects/id-alpha/grants': [grant()],
      '/api/projects/id-alpha/grants?include_revoked=true': [grant(), grant({ id: 'g9', status: 'revoked', subject: { kind: 'user', id: 'u2', name: 'kim', display_name: '' } })],
    });
    render(<GrantsPanel project={ALPHA} manage />);
    await rowOf('Lee (lee)');
    assert.equal(screen.queryByText('kim'), null);
    await userEvent.click(screen.getByRole('checkbox', { name: 'Show revoked grants' }));
    const kim = await rowOf('kim');
    within(kim).getByText('Revoked');
    assert.equal(within(kim).queryByRole('button', { name: /Change|Revoke/ }), null);
  });

  it('gives an account a project role, with the role\'s retention default', async () => {
    serve({ '/api/roles': ROLES, '/api/people': PEOPLE, '/api/people/groups': GROUPS });
    render(<GrantsPanel project={ALPHA} manage />);
    await screen.findByText('No one has been granted access to this project.');
    await userEvent.click(screen.getByRole('button', { name: 'Grant access' }));
    const dialog = within(screen.getByRole('dialog'));
    // First who, picked from a searchable list, its search focused: enabled accounts, then groups
    assert.equal(document.activeElement, dialog.getByRole('searchbox', { name: 'Search accounts and groups' }));
    assert.deepEqual(dialog.getAllByRole('listitem').map((li) => within(li).getByRole('checkbox').getAttribute('aria-label')), [
      'Lee (lee)', 'kim (kim)', 'Red team (group)',
    ]);
    assert.equal(dialog.queryByRole('searchbox', { name: 'Search roles' }), null);
    await userEvent.type(dialog.getByRole('searchbox', { name: 'Search accounts and groups' }), 'kim{Enter}');
    assert.equal(dialog.queryByRole('checkbox', { name: 'Lee (lee)' }), null);
    // Enter in the search submits nothing
    assert.equal(dialog.queryByText('Choose an account or a group.'), null);
    await userEvent.click(dialog.getByRole('checkbox', { name: 'kim (kim)' }));
    await next(dialog);
    // Then the role, from a searchable list of the project roles with their descriptions
    dialog.getByText('For kim (kim)');
    assert.deepEqual(offered(dialog), ['Operator', 'Support']);
    dialog.getByText('Works in the project');
    await userEvent.type(dialog.getByRole('searchbox', { name: 'Search roles' }), 'supports');
    assert.deepEqual(offered(dialog), ['Support']);
    await userEvent.click(dialog.getByRole('radio', { name: 'Support' }));
    assert.equal(/** @type {HTMLInputElement} */ (dialog.getByRole('radio', { name: 'Support' })).checked, true);
    const retention = /** @type {HTMLInputElement} */ (dialog.getByRole('checkbox', { name: /Keeps access during retention/ }));
    assert.equal(retention.checked, true);
    const until = toDateInput(at(20));
    fireEvent.change(dialog.getByLabelText('Until'), { target: { value: until } });
    await userEvent.click(dialog.getByRole('button', { name: 'Grant access' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], {
      path: '/api/projects/id-alpha/grants',
      method: 'POST',
      body: { user_id: 'u2', role_id: 'r-sup', ends_at: endOfDay(until), retention_access: true },
    });
    await waitFor(() => assert.equal(screen.queryByRole('dialog'), null));
  });

  it('gives a group a grant, and refuses one without a subject or a role, or ending before it starts', async () => {
    serve({ '/api/roles': ROLES, '/api/people': PEOPLE, '/api/people/groups': GROUPS });
    render(<GrantsPanel project={ALPHA} manage />);
    await userEvent.click(await screen.findByRole('button', { name: 'Grant access' }));
    const dialog = screen.getByRole('dialog');
    await next(within(dialog));
    within(dialog).getByText('Choose an account or a group.');
    await userEvent.click(within(dialog).getByRole('checkbox', { name: 'Red team (group)' }));
    await next(within(dialog));
    await userEvent.click(within(dialog).getByRole('button', { name: 'Grant access' }));
    within(dialog).getByText('Choose a role.');
    await userEvent.click(within(dialog).getByRole('radio', { name: 'Operator' }));
    fireEvent.change(within(dialog).getByLabelText('From'), { target: { value: toDateInput(at(10)) } });
    fireEvent.change(within(dialog).getByLabelText('Until'), { target: { value: toDateInput(at(5)) } });
    await userEvent.click(within(dialog).getByRole('button', { name: 'Grant access' }));
    within(dialog).getByText('The grant must end after it starts.');
    assert.equal(sent.length, 0);
    fireEvent.change(within(dialog).getByLabelText('Until'), { target: { value: '' } });
    await userEvent.click(within(dialog).getByRole('button', { name: 'Grant access' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0].body, { group_id: 'g-red', role_id: 'r-op', starts_at: startOfDay(toDateInput(at(10))), retention_access: false });
  });

  it('gives each picked subject a grant of its own, keeping those refused picked with why', async () => {
    serve({ '/api/roles': ROLES, '/api/people': PEOPLE, '/api/people/groups': GROUPS });
    const serveGets = vi.mocked(apiJson).getMockImplementation();
    vi.mocked(apiJson).mockImplementation(async (path, /** @type {{ method?: string, body?: any }} */ options = {}) => {
      if (options.method === 'POST' && options.body?.user_id === 'u2') {
        sent.push({ path, method: 'POST', body: options.body });
        throw Object.assign(new Error('kim already has this role here'), { status: 409 });
      }
      return serveGets?.(path, options);
    });
    render(<GrantsPanel project={ALPHA} manage />);
    await userEvent.click(await screen.findByRole('button', { name: 'Grant access' }));
    const dialog = within(screen.getByRole('dialog'));
    for (const name of ['Lee (lee)', 'kim (kim)', 'Red team (group)']) await userEvent.click(dialog.getByRole('checkbox', { name }));
    dialog.getByText('3 selected: each gets a grant of its own');
    await next(dialog);
    dialog.getByText('For Lee (lee), kim (kim), Red team (group)');
    await userEvent.click(dialog.getByRole('radio', { name: 'Operator' }));
    await userEvent.click(dialog.getByRole('button', { name: 'Grant access' }));
    await dialog.findByText("Couldn't grant access to kim (kim). kim already has this role here.");
    assert.deepEqual(sent.map((r) => r.body.user_id ?? r.body.group_id), ['u1', 'u2', 'g-red']);
    // Only the refused one stays picked, to try again
    dialog.getByText('For kim (kim)');
    await userEvent.click(dialog.getByRole('button', { name: 'Change who' }));
    const picked = dialog.getAllByRole('listitem').map((li) => /** @type {HTMLInputElement} */ (within(li).getByRole('checkbox')))
      .filter((box) => box.checked).map((box) => box.getAttribute('aria-label'));
    assert.deepEqual(picked, ['kim (kim)']);
    screen.getByRole('dialog');
  });

  it('changes only what changed; an emptied end date lasts until the project ends', async () => {
    serve({ '/api/projects/id-alpha/grants': [grant({ ends_at: at(20) })], '/api/roles': ROLES, '/api/people': PEOPLE });
    render(<GrantsPanel project={ALPHA} manage />);
    await userEvent.click(await screen.findByRole('button', { name: 'Edit the grant of Lee (lee)' }));
    const dialog = screen.getByRole('dialog');
    // The subject stays: no picker; the role list is searchable, focused, the current role chosen
    assert.equal(within(dialog).queryByRole('searchbox', { name: 'Search accounts and groups' }), null);
    assert.equal(document.activeElement, within(dialog).getByRole('searchbox', { name: 'Search roles' }));
    assert.equal(/** @type {HTMLInputElement} */ (within(dialog).getByRole('radio', { name: 'Operator' })).checked, true);
    fireEvent.change(within(dialog).getByLabelText('Until'), { target: { value: '' } });
    await userEvent.click(within(dialog).getByRole('checkbox', { name: /Keeps access during retention/ }));
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/projects/id-alpha/grants/g1', method: 'PATCH', body: { ends_at: null, retention_access: true } });
  });

  it("gives access from today until the project's end by default, following the project's end", async () => {
    serve({ '/api/roles': ROLES, '/api/people': PEOPLE, '/api/people/groups': GROUPS });
    render(<GrantsPanel project={ALPHA} projectEnd={at(40)} manage />);
    await screen.findByText('No one has been granted access to this project.');
    await userEvent.click(screen.getByRole('button', { name: 'Grant access' }));
    const dialog = within(screen.getByRole('dialog'));
    await userEvent.click(dialog.getByRole('checkbox', { name: 'Lee (lee)' }));
    await next(dialog);
    const from = /** @type {HTMLInputElement} */ (dialog.getByLabelText('From'));
    const until = /** @type {HTMLInputElement} */ (dialog.getByLabelText('Until'));
    assert.equal(from.value, toDateInput(new Date().toISOString()));
    assert.equal(until.value, toDateInput(at(40)));
    dialog.getByText(/The project ends .*A grant until that day follows the project's end if it moves\./);
    // The project's end is a click away after choosing another day
    const projectEnd = /** @type {HTMLButtonElement} */ (dialog.getByRole('button', { name: 'Project end' }));
    assert.equal(projectEnd.disabled, true);
    fireEvent.change(until, { target: { value: toDateInput(at(10)) } });
    assert.equal(projectEnd.disabled, false);
    await userEvent.click(projectEnd);
    assert.equal(until.value, toDateInput(at(40)));
    await userEvent.click(dialog.getByRole('radio', { name: 'Operator' }));
    await userEvent.click(dialog.getByRole('button', { name: 'Grant access' }));
    await waitFor(() => assert.equal(sent.length, 1));
    // From today is from now, and until the project's end day is no end of its own
    assert.deepEqual(sent[0].body, { user_id: 'u1', role_id: 'r-op', retention_access: false });
  });

  it("shows a grant without an end of its own as lasting until the project's end, and can give it one", async () => {
    serve({ '/api/projects/id-alpha/grants': [grant()], '/api/roles': ROLES, '/api/people': PEOPLE });
    render(<GrantsPanel project={ALPHA} projectEnd={at(40)} manage />);
    await userEvent.click(await screen.findByRole('button', { name: 'Edit the grant of Lee (lee)' }));
    const dialog = within(screen.getByRole('dialog'));
    const until = /** @type {HTMLInputElement} */ (dialog.getByLabelText('Until'));
    assert.equal(until.value, toDateInput(at(40)));
    fireEvent.change(until, { target: { value: toDateInput(at(15)) } });
    await userEvent.click(dialog.getByRole('button', { name: 'Save' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0].body, { ends_at: endOfDay(toDateInput(at(15))) });
  });

  it('revokes a grant after asking, and shows the server\'s refusal', async () => {
    serve({ '/api/projects/id-alpha/grants': [grant()] });
    render(<GrantsPanel project={ALPHA} manage />);
    await userEvent.click(await screen.findByRole('button', { name: 'Revoke the grant of Lee (lee)' }));
    // The project is named by its name, the request by its id
    within(screen.getByRole('dialog')).getByText(/Operator in alpha stops at their next request/);
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Revoke' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/projects/id-alpha/grants/g1', method: 'DELETE', body: undefined });

    vi.mocked(apiJson).mockImplementation(async (path, /** @type {{ method?: string }} */ { method = 'GET' } = {}) => {
      if (method === 'GET') return path === '/api/projects/id-alpha/grants' ? [grant()] : [];
      throw Object.assign(new Error('The grant is already revoked'), { status: 409 });
    });
    await userEvent.click(await screen.findByRole('button', { name: 'Revoke the grant of Lee (lee)' }));
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Revoke' }));
    await screen.findByText("Couldn't revoke the grant. The grant is already revoked.");
  });
});

describe('global access grants', () => {
  it('are given at /global-project-access, choosing from /people when the user manages no project nor the accounts', async () => {
    me.system = ['projects:ManageGlobalAccess'];
    me.managesMembers = false;
    serve({ '/api/roles': ROLES, '/api/people': PEOPLE, '/api/people/groups': GROUPS });
    render(<GrantsPanel project={null} manage />);
    await screen.findByText('No one has access to every project.');
    await userEvent.click(screen.getByRole('button', { name: 'Grant access' }));
    const dialog = screen.getByRole('dialog');
    within(dialog).getByText('Grant access to every project');
    await userEvent.click(within(dialog).getByRole('checkbox', { name: 'Lee (lee)' }));
    await next(within(dialog));
    await userEvent.click(within(dialog).getByRole('radio', { name: 'Operator' }));
    await userEvent.click(within(dialog).getByRole('button', { name: 'Grant access' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/global-project-access', method: 'POST', body: { user_id: 'u1', role_id: 'r-op', retention_access: false } });
    const paths = vi.mocked(apiJson).mock.calls.map(([path]) => path);
    assert.ok(paths.includes('/api/people') && paths.includes('/api/people/groups'));
    assert.ok(!paths.includes('/api/users') && !paths.includes('/api/groups'));
  });

  it('can be changed and revoked in their own list', async () => {
    serve({ '/api/global-project-access': [grant({ project_id: null, project_name: null, is_global: true })] });
    render(<GrantsPanel project={null} manage />);
    const row = await rowOf('Lee (lee)');
    assert.equal(within(row).queryByText('Global'), null);
    await userEvent.click(within(row).getByRole('button', { name: 'Revoke the grant of Lee (lee)' }));
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Revoke' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.equal(sent[0].path, '/api/global-project-access/g1');
  });
});

describe('the access history', () => {
  /** @param {number} id */
  const event = (id) => ({
    id, grant_id: 'g1', kind: 'project', project_id: 'id-alpha', project_name: 'alpha', event: 'granted', at: at(-1), actor: 'admin', subject_kind: 'user',
    subject_id: 'u1', subject_name: `user${id}`, role_id: 'r-op', role_name: 'Operator', starts_at: at(-1), ends_at: null,
    retention_access: false,
  });

  it('loads older entries a page at a time', async () => {
    const first = Array.from({ length: HISTORY_PAGE }, (_, i) => event(1000 - i));
    serve({
      [`/api/projects/id-alpha/history?limit=${HISTORY_PAGE}`]: first,
      [`/api/projects/id-alpha/history?limit=${HISTORY_PAGE}&before=${1000 - HISTORY_PAGE + 1}`]: [event(3)],
    });
    render(<GrantHistory projectId="id-alpha" />);
    await screen.findByText('user1000');
    screen.getByText(`${HISTORY_PAGE} shown`);
    // However many pages are loaded, the table scrolls in a box of its own
    const region = screen.getByRole('region', { name: 'Access history' });
    assert.match(region.className, /overflow-auto/);
    assert.match(/** @type {HTMLElement} */ (region.parentElement).className, /max-h-/);
    await userEvent.click(screen.getByRole('button', { name: 'Load older' }));
    await screen.findByText('user3');
    // A short page is the last
    assert.equal(screen.queryByRole('button', { name: 'Load older' }), null);
  });

  it('reads the global access grants\' history from their own route', async () => {
    serve({ [`/api/global-project-access/history?limit=${HISTORY_PAGE}`]: [event(1)] });
    render(<GrantHistory projectId={null} />);
    await screen.findByText('user1');
  });
});
