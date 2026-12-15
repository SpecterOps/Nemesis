// @vitest-environment jsdom
// Roles against a stubbed API: listed in a table, added and edited in a dialog (project roles as a matrix of tools and
// actions, system roles as a list), Admin and the seeded roles protected, and nothing editable without roles:Manage.
// System roles are held through grants too: their holders are listed to those who manage the accounts.
import assert from 'node:assert/strict';
import { act, fireEvent, render as renderBare, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import RolesTab from './RolesTab';
import UsersTab from './UsersTab';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));
const me = vi.hoisted(() => ({ system: /** @type {string[]} */ ([]) }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    canSystem: (/** @type {string[]} */ ...names) => names.every((n) => me.system.includes(n)),
    projects: [],
  }),
}));
vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => ({ user: { id: 'me' } }) }));

/** In a router: the grants of a role link to their projects. @param {import('react').ReactElement} ui */
const render = (ui) => renderBare(ui, { wrapper: MemoryRouter });

/** @param {string} name @param {'system' | 'project' | 'tool'} group @param {string | null} [tool] @param {boolean} [read] */
const permission = (name, group, tool = null, read = false) => ({
  name, group, tool, workspace: tool ? 'file_triage' : null, read, description: `What ${name} allows.`,
});
const CATALOG = [
  permission('users:Manage', 'system'),
  permission('tokens:Manage', 'system'),
  permission('project:View', 'project'),
  permission('project:ManageMembers', 'project'),
  permission('files:List', 'tool', 'files', true),
  permission('files:Upload', 'tool', 'files'),
  permission('findings:List', 'tool', 'findings', true),
  permission('findings:Triage', 'tool', 'findings'),
];
const WORKSPACES = [{
  name: 'file_triage', title: 'File Triage',
  tools: [{ name: 'files', title: 'Files' }, { name: 'findings', title: 'Findings' }],
}];
/** @param {Record<string, unknown>} overrides */
const role = (overrides) => ({
  id: 'r', name: 'Role', kind: 'project', description: '', builtin: false, editable: true, permissions: [], grants: 0,
  retention_access_default: false, ...overrides,
});
const ROLES = [
  role({ id: 'admin', name: 'Admin', kind: 'system', builtin: true, editable: false, permissions: ['users:Manage', 'tokens:Manage'], grants: 1 }),
  role({ id: 'operator', name: 'Operator', kind: 'system', builtin: true, permissions: ['tokens:Manage'], grants: 3 }),
  role({ id: 'lead', name: 'Lead', builtin: true, permissions: ['project:View', 'files:List', 'files:Upload'], grants: 2 }),
  role({ id: 'custom', name: 'Triage only', permissions: ['findings:List'] }),
];

/** @type {{ path: string, method: string, body: any }[]} any: each request has its own body */
let sent;

/** @param {Record<string, unknown>} gets */
const serve = (gets) => {
  sent = [];
  vi.mocked(apiJson).mockImplementation(async (path, /** @type {{ method?: string, body?: any }} */ { method = 'GET', body } = {}) => {
    if (method === 'GET') return gets[path] ?? [];
    sent.push({ path, method, body });
    return null;
  });
};

const ALL = { '/api/roles': ROLES, '/api/permissions': CATALOG, '/api/workspaces': WORKSPACES };

/** The table row of the role NAME. @param {string} name */
const roleRow = async (name) => /** @type {HTMLElement} */ ((await screen.findByText(name)).closest('tr'));

/** Open the dialog of the role NAME with its Edit or View button. @param {string} name @param {'Edit' | 'View'} how */
const openRole = async (name, how) => {
  await userEvent.click(within(await roleRow(name)).getByRole('button', { name: `${how} ${name}` }));
  return within(screen.getByRole('dialog'));
};

beforeEach(() => {
  me.system = ['roles:Manage'];
  vi.mocked(apiJson).mockReset();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

describe('RolesTab', () => {
  it('lists project and system roles in separate tabs with their usage', async () => {
    serve(ALL);
    render(<RolesTab />);
    const project = screen.getByRole('tab', { name: 'Project', selected: true });
    await within(screen.getByRole('tabpanel', { name: 'Project' })).findByText('Triage only');
    assert.equal(screen.queryByText('Admin'), null);
    const lead = await roleRow('Lead');
    within(lead).getByText('2 grants');
    assert.equal(within(lead).getByText('Seeded').title, 'Seeded roles come with Nemesis: they can be neither changed nor deleted.');

    act(() => project.focus());
    await userEvent.keyboard('{ArrowRight}');
    screen.getByRole('tab', { name: 'System', selected: true });
    within(screen.getByRole('tabpanel', { name: 'System' })).getByText('Operator');
    assert.equal(screen.queryByText('Lead'), null);
    within(await roleRow('Admin')).getByText('1 grant');
    // Nothing is edited in the list itself
    assert.equal(screen.queryByRole('checkbox'), null);
    assert.equal(screen.queryByRole('button', { name: 'Save' }), null);
  });

  it('shows who holds a project role and where, counting the grants the user cannot see', async () => {
    me.system = ['roles:Manage', 'projects:ManageGlobalAccess'];
    /** @param {Record<string, unknown>} overrides */
    const grant = (overrides) => ({
      id: 'g', kind: 'project', project_id: 'p1', project_name: 'alpha', is_global: false,
      subject: { kind: 'user', id: 'u', name: 'bob', display_name: 'Bob' }, role: { id: 'lead', name: 'Lead' },
      starts_at: '2026-01-01T00:00:00Z', ends_at: null, retention_access: false, status: 'current',
      created_at: '2026-01-01T00:00:00Z', changed_at: '2026-01-01T00:00:00Z', changed_by: 'tester', revoked_at: null,
      ...overrides,
    });
    const LEAD_GRANTS = [
      grant({ id: 'g1', project_id: null, project_name: null, is_global: true, subject: { kind: 'group', id: 'gr', name: 'red', display_name: 'red' } }),
    ];
    serve({ ...ALL, '/api/roles': ROLES.map((r) => (r.id === 'lead' ? { ...r, grants: 3 } : r)), '/api/roles/lead/grants': [...LEAD_GRANTS, grant({ id: 'g2' })] });
    render(<RolesTab />);
    // A role nobody holds has nothing to show
    assert.equal(within(await roleRow('Triage only')).queryByRole('button', { name: /Who holds/ }), null);
    await userEvent.click(within(await roleRow('Lead')).getByRole('button', { name: 'Who holds Lead: 3 grants' }));
    const dialog = within(screen.getByRole('dialog'));
    const bob = /** @type {HTMLElement} */ ((await dialog.findByText('Bob (bob)')).closest('tr'));
    assert.equal(within(bob).getByRole('link', { name: 'alpha' }).getAttribute('href'), '/settings/projects/p1/access');
    const red = /** @type {HTMLElement} */ (dialog.getByText('red (group)').closest('tr'));
    assert.equal(within(red).getByRole('link', { name: 'Every project (global access)' }).getAttribute('href'), '/settings/global-access/project');
    dialog.getByText("1 more grant is in projects you can't see.");
    await userEvent.click(dialog.getByRole('button', { name: 'Close' }));
    assert.equal(screen.queryByRole('dialog'), null);
  });

  it('shows who holds a system role, linking to Global access grants › System, to those who manage the accounts', async () => {
    me.system = ['roles:Manage', 'users:Manage'];
    const held = {
      id: 'sg1', kind: 'system', project_id: null, project_name: null, is_global: false,
      subject: { kind: 'group', id: 'gr', name: 'ops', display_name: 'ops' }, role: { id: 'operator', name: 'Operator' },
      starts_at: '2026-01-01T00:00:00Z', ends_at: null, retention_access: false, status: 'current',
      created_at: '2026-01-01T00:00:00Z', changed_at: '2026-01-01T00:00:00Z', changed_by: 'tester', revoked_at: null,
    };
    serve({ ...ALL, '/api/roles/operator/grants': [held, { ...held, id: 'sg2', subject: { kind: 'user', id: 'u', name: 'bob', display_name: 'Bob' }, status: 'scheduled' }] });
    render(<RolesTab />);
    await roleRow('Lead');
    await userEvent.click(screen.getByRole('tab', { name: 'System' }));
    await userEvent.click(within(await roleRow('Operator')).getByRole('button', { name: 'Who holds Operator: 3 grants' }));
    const dialog = within(screen.getByRole('dialog'));
    const ops = /** @type {HTMLElement} */ ((await dialog.findByText('ops (group)')).closest('tr'));
    // No end of its own is no end at all, and no project column
    within(ops).getByText(/– no end$/);
    within(/** @type {HTMLElement} */ (dialog.getByText('Bob (bob)').closest('tr'))).getByText('Scheduled');
    assert.equal(dialog.queryByRole('columnheader', { name: 'Where' }), null);
    assert.equal(dialog.getByRole('link', { name: 'Global access grants › System' }).getAttribute('href'), '/settings/global-access/system');
    // Every grant of a system role is listed: none is said to be hidden in projects
    assert.equal(dialog.queryByText(/you can't see/), null);
  });

  it("doesn't open a system role's holders without users:Manage", async () => {
    serve(ALL);
    render(<RolesTab />);
    await roleRow('Lead');
    await userEvent.click(screen.getByRole('tab', { name: 'System' }));
    const operator = await roleRow('Operator');
    within(operator).getByText('3 grants');
    assert.equal(within(operator).queryByRole('button', { name: /Who holds/ }), null);
  });

  it("says why a system role's holders couldn't be loaded", async () => {
    me.system = ['roles:Manage', 'users:Manage'];
    vi.mocked(apiJson).mockImplementation(async (path) => {
      if (path === '/api/roles/operator/grants') throw new Error('Not allowed');
      return /** @type {Record<string, unknown>} */ (ALL)[path] ?? [];
    });
    render(<RolesTab />);
    await roleRow('Lead');
    await userEvent.click(screen.getByRole('tab', { name: 'System' }));
    await userEvent.click(within(await roleRow('Operator')).getByRole('button', { name: /Who holds Operator/ }));
    await within(screen.getByRole('dialog')).findByText(/Not allowed/);
  });

  it('searches the roles of each kind, keeping the search when switching kinds', async () => {
    serve(ALL);
    render(<RolesTab />);
    await roleRow('Lead');
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search project roles' }), 'triage');
    await roleRow('Triage only');
    assert.equal(screen.queryByText('Lead'), null);
    await userEvent.click(screen.getByRole('tab', { name: 'System' }));
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByRole('searchbox', { name: 'Search system roles' })).value, 'triage');
    screen.getByText('Nothing matches “triage”.');
  });

  it('shows an empty state for a tab without roles', async () => {
    serve({ ...ALL, '/api/roles': ROLES.filter((role) => role.kind === 'project') });
    render(<RolesTab />);
    await roleRow('Lead');
    await userEvent.click(screen.getByRole('tab', { name: 'System' }));
    within(screen.getByRole('tabpanel', { name: 'System' })).getByText('No system roles.');
    assert.equal(screen.queryByText('Lead'), null);
  });

  it('edits a project role as its project permissions and a matrix of tools and actions, reads marked', async () => {
    serve(ALL);
    render(<RolesTab />);
    const dialog = await openRole('Lead', 'Edit');
    dialog.getByRole('heading', { name: /^Role: Lead/ });
    dialog.getByText('File Triage');
    const files = /** @type {HTMLElement} */ (dialog.getByRole('rowheader', { name: 'Files' }).closest('tr'));
    assert.equal(/** @type {HTMLInputElement} */ (within(files).getByRole('checkbox', { name: 'files:Upload' })).checked, true);
    within(files).getByText('read');
    // No system permission in a project role; seeded: changed, never deleted
    assert.equal(dialog.queryByRole('checkbox', { name: 'users:Manage' }), null);
    assert.equal(dialog.queryByRole('button', { name: 'Delete' }), null);
    assert.equal(/** @type {HTMLButtonElement} */ (dialog.getByRole('button', { name: 'Save' })).disabled, true);
    const findings = /** @type {HTMLElement} */ (dialog.getByRole('rowheader', { name: 'Findings' }).closest('tr'));
    await userEvent.click(within(findings).getByRole('checkbox', { name: 'findings:Triage' }));
    fireEvent.change(dialog.getByLabelText('Description'), { target: { value: 'Runs it' } });
    await userEvent.click(dialog.getByRole('button', { name: 'Save' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], {
      path: '/api/roles/lead', method: 'PATCH',
      body: { description: 'Runs it', permissions: ['project:View', 'files:List', 'files:Upload', 'findings:Triage'] },
    });
    await waitFor(() => assert.equal(screen.queryByRole('dialog'), null));
  });

  it('says what a permission allows when it is pointed at or focused', async () => {
    serve(ALL);
    render(<RolesTab />);
    const dialog = await openRole('Lead', 'Edit');
    const upload = dialog.getByRole('checkbox', { name: 'files:Upload' });
    // An editable role keeps real checkboxes, accented like the read-only marks
    assert.equal(upload.tagName, 'INPUT');
    assert.match(upload.className, /accent-blue-600/);
    assert.equal(upload.getAttribute('aria-describedby') && document.getElementById(upload.getAttribute('aria-describedby') ?? '')?.textContent, 'What files:Upload allows.');
    assert.equal(screen.queryByRole('tooltip'), null);
    const label = /** @type {HTMLElement} */ (upload.closest('label'));
    fireEvent.mouseEnter(label);
    assert.equal(screen.getByRole('tooltip').textContent, 'What files:Upload allows.');
    fireEvent.mouseLeave(label);
    assert.equal(screen.queryByRole('tooltip'), null);
    // The keyboard too
    act(() => upload.focus());
    assert.equal(screen.getByRole('tooltip').textContent, 'What files:Upload allows.');
    act(() => upload.blur());
    assert.equal(screen.queryByRole('tooltip'), null);
  });

  it("shows Admin's system permissions read only", async () => {
    serve(ALL);
    render(<RolesTab />);
    await userEvent.click(screen.getByRole('tab', { name: 'System' }));
    const dialog = await openRole('Admin', 'View');
    dialog.getByRole('heading', { name: /^Role: Admin/ });
    dialog.getByText(/can't be changed/);
    assert.equal(dialog.queryByRole('button', { name: 'Save' }), null);
    assert.equal(dialog.queryByRole('button', { name: 'Delete' }), null);
    // Read only: a mark, not a greyed native checkbox, still a checkbox held and unchangeable to assistive technology
    const box = dialog.getByRole('checkbox', { name: 'users:Manage' });
    assert.equal(box.tagName, 'SPAN');
    assert.equal(box.getAttribute('aria-checked'), 'true');
    assert.equal(box.getAttribute('aria-disabled'), 'true');
    assert.ok(box.querySelector('svg'), 'a held permission shows its check');
    assert.ok(box.getAttribute('aria-describedby'));
    await userEvent.click(box);
    assert.equal(box.getAttribute('aria-checked'), 'true');
    const unheld = dialog.getAllByRole('checkbox').find((b) => b.getAttribute('aria-checked') === 'false');
    if (unheld) {
      assert.equal(unheld.querySelector('svg'), null);
      assert.match(/** @type {HTMLElement} */ (unheld.closest('label')).className, /text-gray-400/);
    }
    assert.equal(dialog.queryByRole('checkbox', { name: 'files:List' }), null);
    await userEvent.click(dialog.getByRole('button', { name: 'Close' }));
    assert.equal(screen.queryByRole('dialog'), null);
  });

  it("deletes a role that isn't seeded, after asking", async () => {
    serve(ALL);
    render(<RolesTab />);
    const dialog = await openRole('Triage only', 'Edit');
    await userEvent.click(dialog.getByRole('button', { name: 'Delete' }));
    await userEvent.click(screen.getByRole('button', { name: 'Delete role' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/roles/custom', method: 'DELETE', body: undefined });
    await waitFor(() => assert.equal(screen.queryByRole('dialog'), null));
  });

  it.each([
    { tab: 'Project', kind: 'project', allowed: 'files:List', excluded: 'tokens:Manage' },
    { tab: 'System', kind: 'system', allowed: 'tokens:Manage', excluded: 'files:List' },
  ])('adds a $kind role with permissions for the active tab', async ({ tab, kind, allowed, excluded }) => {
    me.system = ['roles:Manage', 'tokens:Manage'];
    serve(ALL);
    render(<RolesTab />);
    await roleRow('Lead');
    await userEvent.click(screen.getByRole('tab', { name: tab }));
    await userEvent.click(screen.getByRole('button', { name: `Add ${kind} role` }));
    const dialog = within(screen.getByRole('dialog'));
    dialog.getByRole('heading', { name: `New ${kind} role` });
    assert.equal(/** @type {HTMLButtonElement} */ (dialog.getByRole('button', { name: 'Create' })).disabled, true);
    fireEvent.change(dialog.getByLabelText('Name'), { target: { value: 'Auditor' } });
    assert.equal(dialog.queryByRole('checkbox', { name: excluded }), null);
    await userEvent.click(dialog.getByRole('checkbox', { name: allowed }));
    await userEvent.click(dialog.getByRole('button', { name: 'Create' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/roles', method: 'POST', body: { name: 'Auditor', kind, description: '', permissions: [allowed] } });
  });

  it('offers a new system role only the system permissions the user holds', async () => {
    me.system = ['roles:Manage', 'tokens:Manage'];
    serve(ALL);
    render(<RolesTab />);
    await roleRow('Lead');
    await userEvent.click(screen.getByRole('tab', { name: 'System' }));
    await userEvent.click(screen.getByRole('button', { name: 'Add system role' }));
    const dialog = within(screen.getByRole('dialog'));
    dialog.getByRole('checkbox', { name: 'tokens:Manage' });
    assert.equal(dialog.queryByRole('checkbox', { name: 'users:Manage' }), null);
  });

  it("lets a system role be edited or deleted only by someone holding all of its permissions", async () => {
    const roles = [...ROLES, role({ id: 'auditors', name: 'Auditors', kind: 'system', permissions: ['users:Manage', 'tokens:Manage'] })];
    me.system = ['roles:Manage', 'tokens:Manage'];
    serve({ ...ALL, '/api/roles': roles });
    const { unmount } = render(<RolesTab />);
    await userEvent.click(screen.getByRole('tab', { name: 'System' }));
    let dialog = await openRole('Auditors', 'View');
    assert.equal(dialog.queryByRole('button', { name: 'Save' }), null);
    assert.equal(dialog.queryByRole('button', { name: 'Delete' }), null);
    assert.equal(dialog.getByRole('checkbox', { name: 'users:Manage' }).getAttribute('aria-disabled'), 'true');
    unmount();

    me.system = ['roles:Manage', 'tokens:Manage', 'users:Manage'];
    render(<RolesTab />);
    await userEvent.click(screen.getByRole('tab', { name: 'System' }));
    dialog = await openRole('Auditors', 'Edit');
    dialog.getByRole('button', { name: 'Delete' });
    dialog.getByRole('checkbox', { name: 'users:Manage' });
  });

  it('keeps the dialog open with the reason when saving fails', async () => {
    serve(ALL);
    vi.mocked(apiJson).mockImplementation(async (path, /** @type {{ method?: string }} */ { method = 'GET' } = {}) => {
      if (method === 'GET') return /** @type {Record<string, unknown>} */ (ALL)[path] ?? [];
      throw new Error('A role of that name exists');
    });
    render(<RolesTab />);
    await roleRow('Lead');
    await userEvent.click(screen.getByRole('button', { name: 'Add project role' }));
    const dialog = within(screen.getByRole('dialog'));
    fireEvent.change(dialog.getByLabelText('Name'), { target: { value: 'Lead' } });
    await userEvent.click(dialog.getByRole('button', { name: 'Create' }));
    await dialog.findByText(/A role of that name exists/);
  });

  it('shows the roles read only without roles:Manage', async () => {
    me.system = [];
    serve(ALL);
    render(<RolesTab />);
    await roleRow('Triage only');
    assert.equal(screen.queryByRole('button', { name: /^Add .* role$/ }), null);
    assert.equal(screen.queryByRole('button', { name: /^Edit / }), null);
    const dialog = await openRole('Triage only', 'View');
    assert.equal(dialog.queryByRole('button', { name: 'Save' }), null);
    assert.equal(dialog.queryByRole('button', { name: 'Delete' }), null);
    assert.equal(dialog.getByRole('checkbox', { name: 'findings:List' }).getAttribute('aria-disabled'), 'true');
  });
});

describe('UsersTab', () => {
  it('lists the accounts without their roles or a role to set on the account itself', async () => {
    serve({
      '/api/roles': ROLES,
      '/api/users': [{ id: 'u1', username: 'lee', display_name: '', email: null, kind: 'user', roles: ['Admin', 'Operator'], disabled: false, has_password: true, sso: false, locked: false, last_login_at: null }],
    });
    render(<UsersTab />);
    await screen.findByText('lee');
    assert.equal(screen.queryByText('Admin, Operator'), null);
    assert.equal(screen.queryByRole('combobox'), null);
    assert.equal(screen.getByRole('link', { name: 'Manage system roles' }).getAttribute('href'), '/settings/global-access/system');
  });

  it("offers a service account's tokens the projects that account reaches", async () => {
    serve({
      '/api/roles': ROLES,
      '/api/users': [{ id: 's1', username: 'ci', display_name: '', email: null, kind: 'service', roles: [], disabled: false, has_password: false, sso: false, locked: false, last_login_at: null, permissions: [], manageable: true, agent_account: false, token_creatable: true }],
      '/api/users/s1/projects': [{ id: 'id-gamma', name: 'gamma', permissions: ['files:Upload'] }],
      '/api/users/s1/tokens': [{
        id: 't1', name: 'old', project_ids: ['id-delta'], project_names: ['delta'], created_at: '2026-01-01T00:00:00Z',
        expires_at: null, last_used_at: null, revoked_at: null,
      }],
    });
    render(<UsersTab />);
    await userEvent.click(await screen.findByRole('button', { name: 'Tokens' }));
    // A token's projects are shown by name
    await screen.findByText('delta');
    await userEvent.click(await screen.findByLabelText('Limit to projects (optional)'));
    const list = await screen.findByRole('listbox');
    assert.deepEqual(within(list).getAllByRole('option').map((o) => o.textContent), ['gamma']);
    // Picked by name, sent by id
    await userEvent.click(within(list).getByRole('button', { name: 'gamma' }));
    assert.equal(screen.getByLabelText('Limit to projects (optional)').textContent, 'gamma');
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'ci-token' } });
    await userEvent.click(screen.getByRole('button', { name: 'Create token' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.equal(sent[0].path, '/api/users/s1/tokens');
    assert.equal(sent[0].body.name, 'ci-token');
    assert.deepEqual(sent[0].body.project_ids, ['id-gamma']);
  });
});
