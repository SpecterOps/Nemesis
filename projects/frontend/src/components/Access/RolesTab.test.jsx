// @vitest-environment jsdom
// Roles against a stubbed API: project roles edited as a matrix of tools and actions, system roles as a list, Admin
// and the seeded roles protected, and nothing editable without roles:Manage. Accounts are given system roles only.
import assert from 'node:assert/strict';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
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

/** @param {string} name @param {'system' | 'project' | 'tool'} group @param {string | null} [tool] @param {boolean} [read] */
const permission = (name, group, tool = null, read = false) => ({ name, group, tool, workspace: tool ? 'file_triage' : null, read });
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
  id: 'r', name: 'Role', kind: 'project', description: '', builtin: false, editable: true, permissions: [], users: 0, grants: 0,
  retention_access_default: false, ...overrides,
});
const ROLES = [
  role({ id: 'admin', name: 'Admin', kind: 'system', builtin: true, editable: false, permissions: ['users:Manage', 'tokens:Manage'], users: 1 }),
  role({ id: 'member', name: 'Member', kind: 'system', builtin: true, permissions: ['tokens:Manage'], users: 3 }),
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

/** The list item of the role NAME. @param {string} name */
const roleItem = async (name) => /** @type {HTMLElement} */ ((await screen.findByText(name)).closest('li'));

beforeEach(() => {
  me.system = ['roles:Manage'];
  vi.mocked(apiJson).mockReset();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

describe('RolesTab', () => {
  it('shows a project role as its project permissions and a matrix of tools and actions, reads marked', async () => {
    serve(ALL);
    render(<RolesTab />);
    const lead = await roleItem('Lead');
    assert.equal(within(lead).getByText('Seeded').title, 'Seeded roles come with Nemesis: they can be changed but not deleted.');
    within(lead).getByText('2 grants');
    await userEvent.click(within(lead).getByRole('button', { name: 'Permissions of Lead' }));
    within(lead).getByText('File Triage');
    const files = /** @type {HTMLElement} */ (within(lead).getByRole('rowheader', { name: 'Files' }).closest('tr'));
    assert.equal(/** @type {HTMLInputElement} */ (within(files).getByRole('checkbox', { name: 'files:Upload' })).checked, true);
    within(files).getByText('read');
    const findings = /** @type {HTMLElement} */ (within(lead).getByRole('rowheader', { name: 'Findings' }).closest('tr'));
    assert.equal(/** @type {HTMLInputElement} */ (within(findings).getByRole('checkbox', { name: 'findings:Triage' })).checked, false);
    // No system permission in a project role
    assert.equal(within(lead).queryByRole('checkbox', { name: 'users:Manage' }), null);
    // Seeded: changed, never deleted
    assert.equal(within(lead).queryByRole('button', { name: 'Delete' }), null);
    await userEvent.click(within(findings).getByRole('checkbox', { name: 'findings:Triage' }));
    await userEvent.click(within(lead).getByRole('button', { name: 'Save' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], {
      path: '/api/roles/lead', method: 'PATCH',
      body: { description: '', permissions: ['project:View', 'files:List', 'files:Upload', 'findings:Triage'] },
    });
  });

  it('shows a system role as its system permissions; Admin can\'t be changed', async () => {
    serve(ALL);
    render(<RolesTab />);
    const admin = await roleItem('Admin');
    within(admin).getByText('1 account');
    assert.equal(within(admin).getByText("Can't be changed").title, "Admin comes with Nemesis and can't be changed or deleted.");
    screen.getByText("Seeded roles come with Nemesis: they can be changed but not deleted. Admin can't be changed.");
    assert.equal(within(admin).queryByRole('button', { name: 'Save' }), null);
    assert.equal(within(admin).queryByRole('button', { name: 'Delete' }), null);
    await userEvent.click(within(admin).getByRole('button', { name: 'Permissions of Admin' }));
    const box = /** @type {HTMLInputElement} */ (within(admin).getByRole('checkbox', { name: 'users:Manage' }));
    assert.equal(box.checked, true);
    assert.equal(box.disabled, true);
    assert.equal(within(admin).queryByRole('checkbox', { name: 'files:List' }), null);
  });

  it('deletes a role that isn\'t seeded', async () => {
    serve(ALL);
    render(<RolesTab />);
    const custom = await roleItem('Triage only');
    await userEvent.click(within(custom).getByRole('button', { name: 'Delete' }));
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete role' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/roles/custom', method: 'DELETE', body: undefined });
  });

  it('creates a role of the chosen kind with the permissions of that kind', async () => {
    serve(ALL);
    render(<RolesTab />);
    await roleItem('Lead');
    const form = /** @type {HTMLElement} */ (screen.getByRole('button', { name: 'Create role' }).closest('form'));
    fireEvent.change(within(form).getByLabelText('Name'), { target: { value: 'Auditor' } });
    fireEvent.change(within(form).getByLabelText('Kind'), { target: { value: 'system' } });
    assert.equal(within(form).queryByRole('checkbox', { name: 'files:List' }), null);
    await userEvent.click(within(form).getByRole('checkbox', { name: 'tokens:Manage' }));
    await userEvent.click(within(form).getByRole('button', { name: 'Create role' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/roles', method: 'POST', body: { name: 'Auditor', kind: 'system', description: '', permissions: ['tokens:Manage'] } });
  });

  it('shows the roles read only without roles:Manage', async () => {
    me.system = [];
    serve(ALL);
    render(<RolesTab />);
    const custom = await roleItem('Triage only');
    assert.equal(screen.queryByRole('button', { name: 'Create role' }), null);
    assert.equal(within(custom).queryByRole('button', { name: 'Save' }), null);
    assert.equal(within(custom).queryByRole('button', { name: 'Delete' }), null);
    await userEvent.click(within(custom).getByRole('button', { name: 'Permissions of Triage only' }));
    assert.equal(/** @type {HTMLInputElement} */ (within(custom).getByRole('checkbox', { name: 'findings:List' })).disabled, true);
  });
});

describe('UsersTab', () => {
  it('offers system roles only', async () => {
    serve({
      '/api/roles': ROLES,
      '/api/users': [{ id: 'u1', username: 'lee', display_name: '', email: null, kind: 'user', role: 'Member', disabled: false, has_password: true, sso: false, locked: false, last_login_at: null }],
    });
    render(<UsersTab />);
    const select = await screen.findByRole('combobox', { name: 'System role of lee' });
    await within(select).findByRole('option', { name: 'Admin' });
    assert.deepEqual(within(select).getAllByRole('option').map((o) => o.textContent), ['No role', 'Admin', 'Member']);
  });

  it("offers a service account's tokens the projects that account reaches", async () => {
    serve({
      '/api/roles': ROLES,
      '/api/users': [{ id: 's1', username: 'ci', display_name: '', email: null, kind: 'service', role: null, disabled: false, has_password: false, sso: false, locked: false, last_login_at: null }],
      '/api/users/s1/projects': [{ name: 'gamma', permissions: ['files:Upload'] }],
      '/api/users/s1/tokens': [],
    });
    render(<UsersTab />);
    await userEvent.click(await screen.findByRole('button', { name: 'Tokens' }));
    await userEvent.click(await screen.findByLabelText('Limit to projects (optional)'));
    const list = await screen.findByRole('listbox');
    assert.deepEqual(within(list).getAllByRole('option').map((o) => o.textContent), ['gamma']);
  });
});
