// @vitest-environment jsdom
// Groups against a stubbed API: creating one that follows an identity provider group, editing members by hand only
// where it doesn't, and the global tool switches.
import assert from 'node:assert/strict';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import GroupsTab from './GroupsTab';
import ToolsTab from './ToolsTab';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));
const reloadProjects = vi.hoisted(() => vi.fn(async () => {}));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({
    reloadProjects,
    canSystem: (/** @type {string[]} */ ...names) => names.every((n) => ['groups:Manage', 'users:Manage', 'tools:ManageGlobal'].includes(n)),
    projects: [],
  }),
}));

const GROUPS = [
  { id: 'g1', name: 'Red team', description: 'Operators', oidc_group: null, members: 1, created_at: '2026-01-01T00:00:00Z' },
  { id: 'g2', name: 'Research', description: '', oidc_group: 'nemesis-research', members: 2, created_at: '2026-01-01T00:00:00Z' },
];
const LEE = { id: 'u1', username: 'lee', display_name: 'Lee', kind: 'user', role: 'Operator', disabled: false };
const KIM = { id: 'u2', username: 'kim', display_name: '', kind: 'user', role: 'Operator', disabled: false };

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
  vi.mocked(apiJson).mockReset();
  reloadProjects.mockClear();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

describe('GroupsTab', () => {
  it('creates a group that follows an identity provider group', async () => {
    serve({});
    render(<GroupsTab />);
    await screen.findByText('No groups yet.');
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: ' Blue ' } });
    fireEvent.change(screen.getByLabelText('SSO group (optional)'), { target: { value: 'nemesis-blue' } });
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/groups', method: 'POST', body: { name: 'Blue', description: '', oidc_group: 'nemesis-blue' } });
  });

  it('adds and removes members of a group kept by hand', async () => {
    serve({ '/api/groups': GROUPS, '/api/groups/g1/members': [LEE], '/api/users': [LEE, KIM] });
    render(<GroupsTab />);
    await userEvent.click(await screen.findByRole('button', { name: 'Members of Red team' }));
    await screen.findByRole('button', { name: 'Remove lee' });
    await screen.findByRole('option', { name: 'kim (kim)' });
    fireEvent.change(screen.getByLabelText('Add a member to Red team'), { target: { value: 'u2' } });
    await userEvent.click(screen.getByRole('button', { name: 'Add' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/groups/g1/members/u2', method: 'PUT', body: undefined });
    await userEvent.click(screen.getByRole('button', { name: 'Remove lee' }));
    await waitFor(() => assert.equal(sent.length, 2));
    assert.deepEqual(sent[1], { path: '/api/groups/g1/members/u1', method: 'DELETE', body: undefined });
  });

  it('offers no member changes for a group that follows the identity provider', async () => {
    serve({ '/api/groups': GROUPS, '/api/groups/g2/members': [LEE, KIM], '/api/users': [LEE, KIM] });
    render(<GroupsTab />);
    const row = /** @type {HTMLElement} */ ((await screen.findByText('Research')).closest('li'));
    within(row).getByText('SSO: nemesis-research');
    await userEvent.click(within(row).getByRole('button', { name: 'Members of Research' }));
    await within(row).findByText('Lee (lee)');
    within(row).getByText(/Members follow the identity provider group/);
    assert.equal(within(row).queryByRole('button', { name: /Remove/ }), null);
    assert.equal(within(row).queryByLabelText('Add a member to Research'), null);
    assert.equal(vi.mocked(apiJson).mock.calls.some(([path]) => path === '/api/users'), false);
  });

  it('stops following the identity provider when the SSO group is emptied', async () => {
    serve({ '/api/groups': GROUPS });
    render(<GroupsTab />);
    await userEvent.click(await screen.findByRole('button', { name: 'Edit Research' }));
    const row = /** @type {HTMLElement} */ (screen.getByRole('button', { name: 'Save' }).closest('li'));
    fireEvent.change(within(row).getByLabelText('SSO group (optional)'), { target: { value: '' } });
    await userEvent.click(within(row).getByRole('button', { name: 'Save' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/groups/g2', method: 'PATCH', body: { oidc_group: null } });
  });

  it('deletes a group after asking', async () => {
    serve({ '/api/groups': GROUPS });
    render(<GroupsTab />);
    await userEvent.click(await screen.findByRole('button', { name: 'Delete Red team' }));
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete group' }));
    await waitFor(() => assert.equal(sent.length, 1));
    assert.deepEqual(sent[0], { path: '/api/groups/g1', method: 'DELETE', body: undefined });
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
