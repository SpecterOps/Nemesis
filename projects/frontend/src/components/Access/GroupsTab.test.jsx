// @vitest-environment jsdom
// Groups against a stubbed API: creating one that follows an identity provider group, editing members by hand only
// where it doesn't, and the global tool switches.
import assert from 'node:assert/strict';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import GroupsTab from './GroupsTab';
import ToolsTab from './ToolsTab';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));
const auth = vi.hoisted(() => ({ config: /** @type {{ sso: boolean, sso_name?: string } | null} */ ({ sso: true, sso_name: 'Entra' }) }));
vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => ({ config: auth.config }) }));
const reloadProjects = vi.hoisted(() => vi.fn(async () => {}));
const me = vi.hoisted(() => ({ system: ['groups:Manage', 'users:Manage', 'tools:ManageGlobal'] }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    reloadProjects,
    canSystem: (/** @type {string[]} */ ...names) => names.every((n) => me.system.includes(n)),
    projects: [],
  }),
}));

const GROUPS = [
  { id: 'g1', name: 'Red team', description: 'Operators', oidc_group: null, members: 1, created_at: '2026-01-01T00:00:00Z', permissions: [], manageable: true },
  { id: 'g2', name: 'Research', description: '', oidc_group: 'nemesis-research', members: 2, created_at: '2026-01-01T00:00:00Z', permissions: [], manageable: true },
];
// A group whose system roles give more than the user holds: its members, SSO group and existence aren't theirs
const ADMINS = { id: 'g3', name: 'Admins', description: '', oidc_group: null, members: 1, created_at: '2026-01-01T00:00:00Z', permissions: ['system:Reset'], manageable: false };
const LEE = { id: 'u1', username: 'lee', display_name: 'Lee', kind: 'user', roles: ['Operator'], disabled: false, email: 'lee@example.com' };
const KIM = { id: 'u2', username: 'kim', display_name: '', kind: 'user', roles: ['Operator'], disabled: false };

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

beforeEach(() => {
  auth.config = { sso: true, sso_name: 'Entra' };
  me.system = ['groups:Manage', 'users:Manage', 'tools:ManageGlobal'];
  vi.mocked(apiJson).mockReset();
  reloadProjects.mockClear();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

/** Where the page is now. */
const Where = () => <span data-testid="where">{useLocation().pathname}</span>;

/** The groups at PATH (a group's page: /settings/groups/<id>). @param {string} [path] */
const renderGroups = (path = '/settings/groups') => render(
  <MemoryRouter initialEntries={[path]}>
    <Routes><Route path="/settings/:section/:itemId?" element={<><GroupsTab /><Where /></>} /></Routes>
  </MemoryRouter>,
);

const where = () => screen.getByTestId('where').textContent;

describe('GroupsTab', () => {
  it('lists the groups in a table, searchable, each opening its page', async () => {
    serve({ '/api/groups': GROUPS });
    renderGroups();
    const research = /** @type {HTMLElement} */ ((await screen.findByText('Research')).closest('tr'));
    within(research).getByText('SSO: nemesis-research');
    within(research).getByText('2 members');
    within(/** @type {HTMLElement} */ (screen.getByText('Red team').closest('tr'))).getByRole('cell', { name: 'Operators' });
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search groups' }), 'operators');
    assert.equal(screen.queryByText('Research'), null);
    await userEvent.click(screen.getByRole('button', { name: 'Edit Red team' }));
    assert.equal(where(), '/settings/groups/g1');
  });

  it('creates a group that follows an identity provider group, then opens its page', async () => {
    serve({});
    vi.mocked(apiJson).mockImplementation(async (path, /** @type {{ method?: string, body?: any }} */ { method = 'GET', body } = {}) => {
      if (method === 'GET') return [];
      sent.push({ path, method, body });
      return { ...GROUPS[1], id: 'g9' };
    });
    renderGroups();
    await screen.findByText('No groups yet.');
    await userEvent.click(screen.getByRole('button', { name: 'Add group' }));
    const dialog = within(screen.getByRole('dialog'));
    fireEvent.change(dialog.getByLabelText('Name'), { target: { value: ' Blue ' } });
    fireEvent.change(dialog.getByLabelText('SSO group (optional)'), { target: { value: 'nemesis-blue' } });
    await userEvent.click(dialog.getByRole('button', { name: 'Create' }));
    await waitFor(() => assert.equal(where(), '/settings/groups/g9'));
    assert.deepEqual(sent[0], { path: '/api/groups', method: 'POST', body: { name: 'Blue', description: '', oidc_group: 'nemesis-blue' } });
  });

  it("adds members with the picker, and removes them, on the group's page", async () => {
    const ANN = { id: 'u3', username: 'ann', display_name: 'Ann', kind: 'service', roles: [], disabled: false, email: 'ann@example.com' };
    serve({ '/api/groups': GROUPS, '/api/groups/g1/members': [LEE], '/api/users': [LEE, KIM, ANN] });
    renderGroups('/settings/groups/g1');
    const members = within(await screen.findByRole('region', { name: 'Members' }));
    await members.findByRole('button', { name: 'Remove lee' });
    await userEvent.click(await members.findByRole('button', { name: 'Add members' }));
    const picker = within(screen.getByRole('dialog'));
    // The search takes the focus, to type a name at once
    assert.equal(document.activeElement, picker.getByRole('searchbox', { name: 'Search people' }));
    // Only those not in the group yet, searchable by email
    assert.equal(picker.queryByRole('checkbox', { name: 'Lee (lee)' }), null);
    await userEvent.type(picker.getByRole('searchbox', { name: 'Search people' }), 'example.com');
    assert.equal(picker.queryByRole('checkbox', { name: 'kim (kim)' }), null);
    await userEvent.click(picker.getByRole('checkbox', { name: 'Ann (ann, service account)' }));
    await userEvent.clear(picker.getByRole('searchbox', { name: 'Search people' }));
    await userEvent.click(picker.getByRole('checkbox', { name: 'kim (kim)' }));
    await userEvent.click(picker.getByRole('button', { name: 'Add 2 members' }));
    await waitFor(() => assert.equal(sent.length, 2));
    assert.deepEqual(sent.map((r) => [r.method, r.path]), [['PUT', '/api/groups/g1/members/u3'], ['PUT', '/api/groups/g1/members/u2']]);
    await waitFor(() => assert.equal(screen.queryByRole('dialog'), null));
    await userEvent.click(members.getByRole('button', { name: 'Remove lee' }));
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Remove' }));
    await waitFor(() => assert.equal(sent.length, 3));
    assert.deepEqual(sent[2], { path: '/api/groups/g1/members/u1', method: 'DELETE', body: undefined });
  });

  it('searches the members of a group, showing their system roles', async () => {
    const kim = { ...KIM, roles: [] };
    serve({ '/api/groups': GROUPS, '/api/groups/g1/members': [{ ...LEE, roles: ['Admin', 'Operator'] }, kim], '/api/users': [LEE, kim] });
    renderGroups('/settings/groups/g1');
    const lee = /** @type {HTMLElement} */ ((await screen.findByText('lee')).closest('tr'));
    // Username, display name, kind, email and system roles
    within(lee).getByText('Lee');
    within(lee).getByText('User');
    within(lee).getByText('lee@example.com');
    within(lee).getByText('Admin, Operator');
    await screen.findByText('kim');
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search the members of Red team' }), 'example.com');
    assert.equal(screen.queryByText('kim'), null);
    screen.getByText('lee');
    await userEvent.clear(screen.getByRole('searchbox', { name: 'Search the members of Red team' }));
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search the members of Red team' }), 'admin');
    assert.equal(screen.queryByText('kim'), null);
  });

  it('offers no member changes for a group that follows the identity provider', async () => {
    serve({ '/api/groups': GROUPS, '/api/groups/g2/members': [LEE, KIM], '/api/users': [LEE, KIM] });
    renderGroups('/settings/groups/g2');
    const members = within(await screen.findByRole('region', { name: 'Members' }));
    await members.findByText('Lee');
    members.getByText(/Members follow the identity provider group/);
    assert.equal(members.queryByRole('button', { name: /Remove/ }), null);
    assert.equal(members.queryByRole('button', { name: 'Add members' }), null);
    assert.equal(vi.mocked(apiJson).mock.calls.some(([path]) => path === '/api/users'), false);
  });

  it('edits the details only after Edit, and stops following the identity provider when the SSO group is emptied', async () => {
    serve({ '/api/groups': GROUPS });
    renderGroups('/settings/groups/g2');
    const details = within(await screen.findByRole('form', { name: 'Group details' }));
    assert.equal(/** @type {HTMLInputElement} */ (details.getByLabelText('SSO group (optional)')).disabled, true);
    await userEvent.click(details.getByRole('button', { name: 'Edit' }));
    assert.equal(/** @type {HTMLButtonElement} */ (details.getByRole('button', { name: 'Save' })).disabled, true);
    fireEvent.change(details.getByLabelText('SSO group (optional)'), { target: { value: '' } });
    await userEvent.click(details.getByRole('button', { name: 'Save' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/groups/g2', method: 'PATCH', body: { oidc_group: null } });
  });

  it('deletes a group from its page after asking, and goes back to the list', async () => {
    serve({ '/api/groups': GROUPS });
    renderGroups('/settings/groups/g1');
    await userEvent.click(await within(await screen.findByRole('region', { name: 'Delete group' })).findByRole('button', { name: 'Delete group' }));
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete group' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/groups/g1', method: 'DELETE', body: undefined });
    await waitFor(() => assert.equal(where(), '/settings/groups'));
  });

  it('offers no SSO group without single sign-on, but lets one already set be emptied', async () => {
    auth.config = { sso: false };
    serve({ '/api/groups': GROUPS });
    renderGroups();
    await userEvent.click(await screen.findByRole('button', { name: 'Add group' }));
    const sso = /** @type {HTMLInputElement} */ (within(screen.getByRole('dialog')).getByLabelText('SSO group (optional)'));
    assert.equal(sso.disabled, true);
    assert.equal(sso.placeholder, "Single sign-on isn't set up");
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
    await userEvent.click(screen.getByRole('button', { name: 'Edit Research' }));
    const details = within(await screen.findByRole('form', { name: 'Group details' }));
    await userEvent.click(details.getByRole('button', { name: 'Edit' }));
    assert.equal(/** @type {HTMLInputElement} */ (details.getByLabelText('SSO group (optional)')).disabled, false);
  });

  it('suggests an identity provider group name when single sign-on is set up', async () => {
    serve({ '/api/groups': GROUPS });
    renderGroups();
    await userEvent.click(await screen.findByRole('button', { name: 'Add group' }));
    const sso = /** @type {HTMLInputElement} */ (within(screen.getByRole('dialog')).getByLabelText('SSO group (optional)'));
    assert.equal(sso.disabled, false);
    assert.equal(sso.placeholder, 'Group name in Entra, e.g. nemesis-operators');
  });

  it('explains the SSO group field on hover', async () => {
    serve({ '/api/groups': GROUPS });
    renderGroups();
    await userEvent.click(await screen.findByRole('button', { name: 'Add group' }));
    await userEvent.hover(within(screen.getByRole('dialog')).getByRole('button', { name: 'About the SSO group' }));
    await screen.findByText(/Ties this group to a group in Entra/);
  });

  it('adds members from /people for a holder of groups:Manage without users:Manage', async () => {
    me.system = ['groups:Manage'];
    serve({ '/api/groups': GROUPS, '/api/groups/g1/members': [LEE], '/api/people': [LEE, KIM] });
    renderGroups('/settings/groups/g1');
    await userEvent.click(await screen.findByRole('button', { name: 'Add members' }));
    const picker = within(screen.getByRole('dialog'));
    picker.getByRole('checkbox', { name: 'kim (kim)' });
    assert.equal(vi.mocked(apiJson).mock.calls.some(([path]) => path === '/api/users'), false);
  });

  it("offers no member changes, SSO group or deletion for a group whose system roles exceed the user's", async () => {
    serve({ '/api/groups': [...GROUPS, ADMINS], '/api/groups/g3/members': [LEE], '/api/users': [LEE, KIM] });
    renderGroups('/settings/groups/g3');
    await screen.findByText('lee');
    assert.equal(screen.queryByRole('button', { name: 'Add members' }), null);
    assert.equal(screen.queryByRole('button', { name: 'Remove lee' }), null);
    assert.equal(screen.queryByRole('region', { name: 'Delete group' }), null);
    assert.equal(screen.queryByRole('button', { name: 'Delete group' }), null);
    // Its name and description can still be changed; the SSO group not
    await userEvent.click(screen.getByRole('button', { name: 'Edit' }));
    screen.getByLabelText('Name');
    assert.equal(screen.queryByLabelText('SSO group (optional)'), null);
    assert.equal(vi.mocked(apiJson).mock.calls.some(([path]) => path === '/api/users'), false);
  });

  it('says so for a group that does not exist', async () => {
    serve({ '/api/groups': GROUPS });
    renderGroups('/settings/groups/gone');
    await screen.findByText("That group doesn't exist.");
  });
});

describe('ToolsTab', () => {
  const WORKSPACES = [{
    name: 'file_triage', title: 'File Triage', tools: [
      { name: 'files', title: 'Files', description: 'Submitted files', workspace: 'file_triage', sends_data_out: false, default_in_project: true, enabled: true, permissions: [], read_permissions: [] },
      { name: 'assistants', title: 'AI assistants', description: 'The chatbot', workspace: 'file_triage', sends_data_out: true, default_in_project: false, enabled: true, permissions: [], read_permissions: [] },
    ],
  }];

  it('switches a tool off for the deployment, and says which send data out', async () => {
    serve({ '/api/workspaces': WORKSPACES });
    render(<ToolsTab />);
    screen.getByText(/Turning a tool off here turns it off in every project/);
    const assistants = await screen.findByRole('checkbox', { name: /AI assistants/ });
    screen.getByText('Sends data outside Nemesis');
    screen.getByText('The chatbot.');
    screen.getByText('Starts off in new projects');
    await userEvent.click(assistants);
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/tools/assistants', method: 'PUT', body: { enabled: false } });
    await waitFor(() => assert.equal(reloadProjects.mock.calls.length, 1));
  });
});
