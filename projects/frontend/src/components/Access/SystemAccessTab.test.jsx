// @vitest-environment jsdom
// System roles given through grants, against a stubbed API: listed without retention, given to an account or a group
// (only the roles whose permissions the user holds, never with retention), changed, revoked, their history, and the
// server's refusals shown.
import assert from 'node:assert/strict';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import { endOfDay, toDateInput } from '@/utils/projectLifecycle';
import { HISTORY_PAGE } from './GrantHistory';
import SystemAccessTab from './SystemAccessTab';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));
const me = vi.hoisted(() => ({ system: /** @type {string[]} */ ([]), userId: 'u-me' }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    canSystem: (/** @type {string[]} */ ...names) => names.every((n) => me.system.includes(n)),
    projects: [],
    userId: me.userId,
  }),
}));

const DAY = 24 * 60 * 60 * 1000;
/** @param {number} days from now */
const at = (days) => new Date(Date.now() + days * DAY).toISOString();

/** @param {Record<string, unknown>} overrides */
const grant = (overrides = {}) => ({
  id: 'sg1',
  kind: 'system',
  project_id: null,
  project_name: null,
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

/** @param {Record<string, unknown>} overrides */
const role = (overrides) => ({
  id: 'r', name: 'Role', kind: 'system', description: '', builtin: false, editable: true, permissions: [], grants: 0,
  retention_access_default: false, ...overrides,
});
const ROLES = [
  role({ id: 'r-admin', name: 'Admin', permissions: ['users:Manage', 'roles:Manage'] }),
  role({ id: 'r-op', name: 'Operator', permissions: ['tokens:Manage'], description: 'Uses the API' }),
  role({ id: 'r-none', name: 'Nobody' }),
  role({ id: 'r-lead', name: 'Lead', kind: 'project', permissions: ['project:View'] }),
];
const PEOPLE = [
  { id: 'u1', username: 'lee', display_name: 'Lee', kind: 'user', roles: ['Operator'], disabled: false },
  { id: 'u2', username: 'kim', display_name: '', kind: 'user', roles: [], disabled: false },
];
const GROUPS = [{ id: 'g-ops', name: 'Ops', description: '', oidc_group: null }];
const BASE = { '/api/roles': ROLES, '/api/people': PEOPLE, '/api/people/groups': GROUPS };

/** @type {{ path: string, method: string, body: any }[]} any: each request has its own body */
let sent;

/**
 * Serve GETs from GETS (else []) and record every other request; FAIL, when given, refuses them.
 * @param {Record<string, unknown>} gets
 * @param {Error} [fail]
 */
const serve = (gets, fail) => {
  sent = [];
  vi.mocked(apiJson).mockImplementation(async (path, /** @type {{ method?: string, body?: any }} */ { method = 'GET', body } = {}) => {
    if (method === 'GET') return gets[path] ?? [];
    sent.push({ path, method, body });
    if (fail) throw fail;
    return null;
  });
};

/** @param {string} message @param {number} status */
const refusal = (message, status) => Object.assign(new Error(message), { status });

beforeEach(() => {
  me.system = ['users:Manage', 'tokens:Manage'];
  me.userId = 'u-me';
  vi.mocked(apiJson).mockReset();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

/** The table row of SUBJECT's grant. @param {string} subject */
const rowOf = async (subject) => /** @type {HTMLElement} */ ((await screen.findByText(subject)).closest('tr'));

/** Open the dialog to give a system role. */
/** Go on from who gets the grant to its role and dates. @param {ReturnType<typeof within>} dialog */
const next = (dialog) => userEvent.click(dialog.getByRole('button', { name: 'Next' }));
/** The roles the dialog offers, in order. @param {ReturnType<typeof within>} dialog */
const offered = (dialog) => dialog.getAllByRole('radio').map((/** @type {HTMLElement} */ r) => r.getAttribute('aria-label'));

const openGive = async () => {
  await userEvent.click(await screen.findByRole('button', { name: 'Grant access' }));
  return within(screen.getByRole('dialog'));
};

describe('the system role grants', () => {
  it('introduces the tab in a sentence', async () => {
    serve(BASE);
    render(<SystemAccessTab />);
    const intro = await screen.findByText(/^Access granted here covers Nemesis itself, not project data\./);
    assert.equal(intro.textContent, 'Access granted here covers Nemesis itself, not project data.');
  });

  it("shows the server's refusal of a grant to the own account in the dialog", async () => {
    serve(BASE, refusal("You can't change your own system roles: ask another administrator", 409));
    render(<SystemAccessTab />);
    const dialog = await openGive();
    await userEvent.click(dialog.getByRole('checkbox', { name: 'Lee (lee)' }));
    await next(dialog);
    await userEvent.click(dialog.getByRole('radio', { name: 'Operator' }));
    await userEvent.click(dialog.getByRole('button', { name: 'Grant access' }));
    await dialog.findByText(/You can't change your own system roles: ask another administrator/);
    screen.getByRole('dialog');
  });

  it('lists them from /system-access with their status, no end shown as such, and no retention', async () => {
    serve({
      ...BASE,
      '/api/system-access': [
        grant(),
        grant({ id: 'sg2', subject: { kind: 'group', id: 'g-ops', name: 'Ops', display_name: '' }, status: 'scheduled', starts_at: at(3), ends_at: at(30) }),
      ],
    });
    render(<SystemAccessTab />);
    const lee = await rowOf('Lee (lee)');
    within(lee).getByText('Operator');
    within(lee).getByText('Current');
    within(lee).getByText(/– no end$/);
    within(await rowOf('Ops (group)')).getByText('Scheduled');
    assert.equal(screen.queryByRole('columnheader', { name: /In retention/ }), null);
    assert.equal(screen.queryByText('Stops'), null);
  });

  it('shows the revoked grants on request, without actions', async () => {
    serve({
      ...BASE,
      '/api/system-access': [grant()],
      '/api/system-access?include_revoked=true': [grant(), grant({ id: 'sg9', status: 'revoked', subject: { kind: 'user', id: 'u2', name: 'kim', display_name: '' } })],
    });
    render(<SystemAccessTab />);
    await rowOf('Lee (lee)');
    assert.equal(screen.queryByText('kim'), null);
    await userEvent.click(screen.getByRole('checkbox', { name: 'Show revoked grants' }));
    const kim = await rowOf('kim');
    within(kim).getByText('Revoked');
    assert.equal(within(kim).queryByRole('button', { name: /Edit|Revoke/ }), null);
  });

  it('says so when no one has been given a system role, and when the list fails to load', async () => {
    serve(BASE);
    const { unmount } = render(<SystemAccessTab />);
    await screen.findByText('No one has been granted a system role.');
    unmount();
    vi.mocked(apiJson).mockImplementation(async (path) => {
      if (path === '/api/system-access') throw refusal('Not allowed', 403);
      return [];
    });
    render(<SystemAccessTab />);
    await screen.findByText(/Couldn't load the system role grants/);
  });

  it('offers only the system roles whose permissions the user holds', async () => {
    serve(BASE);
    render(<SystemAccessTab />);
    const dialog = await openGive();
    dialog.getByRole('heading', { name: 'Grant a system role' });
    await userEvent.click(dialog.getByRole('checkbox', { name: 'kim (kim)' }));
    await next(dialog);
    // Not Admin (roles:Manage isn't held), nor a project role
    assert.deepEqual(offered(dialog), ['Operator', 'Nobody']);
    dialog.getByText('Uses the API');
  });

  it("shows a role's permissions, read only, over the dialog, and goes back to it", async () => {
    serve({
      ...BASE,
      '/api/permissions': [
        { name: 'tokens:Manage', group: 'system', read: false, description: 'Make API tokens' },
        { name: 'users:Manage', group: 'system', read: false, description: 'Manage accounts' },
      ],
    });
    render(<SystemAccessTab />);
    const dialog = await openGive();
    await userEvent.click(dialog.getByRole('checkbox', { name: 'kim (kim)' }));
    await next(dialog);
    await userEvent.click(dialog.getByRole('button', { name: 'Permissions of Operator' }));
    const shown = within(/** @type {HTMLElement} */ (screen.getAllByRole('dialog').at(-1)));
    shown.getByRole('heading', { name: 'Permissions of Operator' });
    assert.equal((await shown.findByRole('checkbox', { name: 'tokens:Manage' })).getAttribute('aria-checked'), 'true');
    assert.equal(shown.getByRole('checkbox', { name: 'users:Manage' }).getAttribute('aria-checked'), 'false');
    // Looking doesn't choose the role
    assert.equal(/** @type {HTMLInputElement} */ (dialog.getByRole('radio', { name: 'Operator' })).checked, false);
    await userEvent.click(shown.getByRole('button', { name: 'Close' }));
    assert.equal(screen.getAllByRole('dialog').length, 1);
  });

  it('says when there is no role the user could give', async () => {
    me.system = ['users:Manage'];
    serve({ ...BASE, '/api/roles': ROLES.filter((r) => r.id !== 'r-none') });
    render(<SystemAccessTab />);
    const dialog = await openGive();
    await userEvent.click(dialog.getByRole('checkbox', { name: 'kim (kim)' }));
    await next(dialog);
    dialog.getByText('No roles you can grant.');
    assert.equal(dialog.queryByRole('radio'), null);
  });

  it('gives an account a system role, never sending retention', async () => {
    serve(BASE);
    render(<SystemAccessTab />);
    const dialog = await openGive();
    assert.equal(document.activeElement, dialog.getByRole('searchbox', { name: 'Search accounts and groups' }));
    await userEvent.click(dialog.getByRole('checkbox', { name: 'kim (kim)' }));
    await next(dialog);
    assert.equal(dialog.queryByRole('checkbox', { name: /Keeps access during retention/ }), null);
    dialog.getByText('Empty: from now, with no end.');
    await userEvent.click(dialog.getByRole('radio', { name: 'Operator' }));
    const until = toDateInput(at(20));
    fireEvent.change(dialog.getByLabelText('Until'), { target: { value: until } });
    await userEvent.click(dialog.getByRole('button', { name: 'Grant access' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/system-access', method: 'POST', body: { user_id: 'u2', role_id: 'r-op', ends_at: endOfDay(until) } });
    assert.ok(!('retention_access' in sent[0].body));
    await waitFor(() => assert.equal(screen.queryByRole('dialog'), null));
  });

  it('gives a group a system role with no end, and refuses one without a role or ending before it starts', async () => {
    serve(BASE);
    render(<SystemAccessTab />);
    const dialog = await openGive();
    await userEvent.click(dialog.getByRole('checkbox', { name: 'Ops (group)' }));
    await next(dialog);
    await userEvent.click(dialog.getByRole('button', { name: 'Grant access' }));
    dialog.getByText('Choose a role.');
    await userEvent.click(dialog.getByRole('radio', { name: 'Nobody' }));
    fireEvent.change(dialog.getByLabelText('From'), { target: { value: toDateInput(at(10)) } });
    fireEvent.change(dialog.getByLabelText('Until'), { target: { value: toDateInput(at(5)) } });
    await userEvent.click(dialog.getByRole('button', { name: 'Grant access' }));
    dialog.getByText('The grant must end after it starts.');
    assert.equal(sent.length, 0);
    fireEvent.change(dialog.getByLabelText('From'), { target: { value: toDateInput(new Date().toISOString()) } });
    fireEvent.change(dialog.getByLabelText('Until'), { target: { value: '' } });
    await userEvent.click(dialog.getByRole('button', { name: 'Grant access' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0].body, { group_id: 'g-ops', role_id: 'r-none' });
  });

  it("keeps the dialog open with the server's reason when it refuses a role", async () => {
    serve(BASE, refusal("You can't give a role with permissions you don't hold: Operator", 403));
    render(<SystemAccessTab />);
    const dialog = await openGive();
    await userEvent.click(dialog.getByRole('checkbox', { name: 'Lee (lee)' }));
    await next(dialog);
    await userEvent.click(dialog.getByRole('radio', { name: 'Operator' }));
    await userEvent.click(dialog.getByRole('button', { name: 'Grant access' }));
    await dialog.findByText(/You can't give a role with permissions you don't hold: Operator/);
    screen.getByRole('dialog');
  });

  it('changes only what changed; an emptied end date is no end', async () => {
    serve({ ...BASE, '/api/system-access': [grant({ ends_at: at(20) })] });
    render(<SystemAccessTab />);
    await userEvent.click(await screen.findByRole('button', { name: 'Edit the grant of Lee (lee)' }));
    const dialog = within(screen.getByRole('dialog'));
    assert.equal(dialog.queryByRole('searchbox', { name: 'Search accounts and groups' }), null);
    fireEvent.change(dialog.getByLabelText('Until'), { target: { value: '' } });
    assert.equal(document.activeElement, dialog.getByRole('searchbox', { name: 'Search roles' }));
    await userEvent.click(dialog.getByRole('radio', { name: 'Nobody' }));
    await userEvent.click(dialog.getByRole('button', { name: 'Save' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/system-access/sg1', method: 'PATCH', body: { role_id: 'r-none', ends_at: null } });
  });

  it('revokes a grant after asking, without speaking of projects, and shows a refusal of the own account', async () => {
    serve({ ...BASE, '/api/system-access': [grant()] });
    render(<SystemAccessTab />);
    await userEvent.click(await screen.findByRole('button', { name: 'Revoke the grant of Lee (lee)' }));
    const confirm = within(screen.getByRole('dialog'));
    confirm.getByText('Operator stops at their next request. The grant stays in the history.');
    assert.equal(confirm.queryByText(/project/), null);
    await userEvent.click(confirm.getByRole('button', { name: 'Revoke' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/system-access/sg1', method: 'DELETE', body: undefined });

    serve({ ...BASE, '/api/system-access': [grant()] }, refusal("You can't change your own system roles", 409));
    await userEvent.click(await screen.findByRole('button', { name: 'Revoke the grant of Lee (lee)' }));
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Revoke' }));
    await screen.findByText(/Couldn't revoke the grant\. You can't change your own system roles/);
  });

  it('loads the history again after each grant given or revoked', async () => {
    const historyPath = `/api/system-access/history?limit=${HISTORY_PAGE}`;
    const historyLoads = () => vi.mocked(apiJson).mock.calls.filter(([path]) => path === historyPath).length;
    serve({ ...BASE, '/api/system-access': [grant()] });
    render(<SystemAccessTab />);
    await waitFor(() => assert.equal(historyLoads(), 1));
    const dialog = await openGive();
    await userEvent.click(dialog.getByRole('checkbox', { name: 'kim (kim)' }));
    await next(dialog);
    await userEvent.click(dialog.getByRole('radio', { name: 'Operator' }));
    await userEvent.click(dialog.getByRole('button', { name: 'Grant access' }));
    await waitFor(() => assert.equal(historyLoads(), 2));
    await userEvent.click(await screen.findByRole('button', { name: 'Revoke the grant of Lee (lee)' }));
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Revoke' }));
    await waitFor(() => assert.equal(historyLoads(), 3));
  });

  it('reads the history from /system-access/history, with no end shown as such', async () => {
    const event = {
      id: 7, grant_id: 'sg1', kind: 'system', project_id: null, project_name: null, event: 'granted', at: at(-1), actor: 'admin',
      subject_kind: 'group', subject_id: 'g-ops', subject_name: 'Ops', role_id: 'r-op', role_name: 'Operator', starts_at: at(-1),
      ends_at: null, retention_access: false,
    };
    serve({ ...BASE, [`/api/system-access/history?limit=${HISTORY_PAGE}`]: [event] });
    render(<SystemAccessTab />);
    const row = /** @type {HTMLElement} */ ((await screen.findByText('Ops (group)')).closest('tr'));
    within(row).getByText('Granted');
    within(row).getByText(/– no end$/);
    assert.equal(within(row).queryByText(/in retention/), null);
  });

  it("offers nothing to change on the user's own grants, and leaves them out of the picker", async () => {
    // The server refuses (409) any change to the user's own system roles
    me.userId = 'u1';
    serve({ ...BASE, '/api/system-access': [grant(), grant({ id: 'sg2', subject: { kind: 'user', id: 'u2', name: 'kim', display_name: '' } })] });
    render(<SystemAccessTab />);
    const own = await rowOf('Lee (lee)');
    assert.equal(within(own).queryByRole('button', { name: /Edit|Revoke/ }), null);
    within(await rowOf('kim')).getByRole('button', { name: 'Edit the grant of kim' });
    const dialog = await openGive();
    assert.equal(dialog.queryByRole('checkbox', { name: 'Lee (lee)' }), null);
    dialog.getByRole('checkbox', { name: 'kim (kim)' });
  });

  it('offers nothing to change on a grant of a role whose permissions the user lacks', async () => {
    serve({ ...BASE, '/api/system-access': [grant({ role: { id: 'r-admin', name: 'Admin' } })] });
    render(<SystemAccessTab />);
    const row = await rowOf('Lee (lee)');
    // Once the roles are loaded, still nothing to do
    await waitFor(() => assert.ok(vi.mocked(apiJson).mock.calls.some(([path]) => path === '/api/roles')));
    assert.equal(within(row).queryByRole('button', { name: /Edit|Revoke/ }), null);
    me.system = ['users:Manage', 'roles:Manage', 'tokens:Manage'];
    serve({ ...BASE, '/api/system-access': [grant({ role: { id: 'r-admin', name: 'Admin' } })] });
    render(<SystemAccessTab />);
    await screen.findByRole('button', { name: 'Revoke the grant of Lee (lee)' });
  });

  it('says why the history could not be loaded', async () => {
    vi.mocked(apiJson).mockImplementation(async (path) => {
      if (String(path).startsWith('/api/system-access/history')) throw refusal('History unavailable', 500);
      return [];
    });
    render(<SystemAccessTab />);
    await screen.findByText(/Couldn't load the history/);
  });
});
