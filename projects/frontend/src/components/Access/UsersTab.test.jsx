// @vitest-environment jsdom
// The new-account form against a stubbed API: it opens from the list of accounts and says what each system role allows.
import assert from 'node:assert/strict';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import UsersTab from './UsersTab';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));
const auth = vi.hoisted(() => ({ config: /** @type {{ sso: boolean, sso_name: string } | null} */ (null) }));
vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => ({ user: { id: 'me' }, config: auth.config }) }));
const me = vi.hoisted(() => ({ system: /** @type {string[]} */ (['users:Manage']) }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({ canSystem: (/** @type {string[]} */ ...names) => names.every((n) => me.system.includes(n)) }),
}));

const ROLES = [
  { id: 'r1', name: 'Admin', kind: 'system', description: 'Runs the deployment', permissions: [] },
  { id: 'r2', name: 'Operator', kind: 'system', description: 'Signs in', permissions: [] },
  { id: 'r3', name: 'Lead', kind: 'project', description: 'Everything in the project', permissions: [] },
];

beforeEach(() => {
  auth.config = null;
  me.system = ['users:Manage'];
  vi.mocked(apiJson).mockReset();
  vi.mocked(apiJson).mockImplementation(async (path) => (path === '/api/roles' ? ROLES : []));
});

describe('UsersTab', () => {
  it('lists the accounts without their roles, linking to where system roles are granted', async () => {
    const accounts = [
      { id: 'u1', username: 'lee', display_name: 'Lee', email: null, kind: 'user', roles: ['Admin', 'Operator'], disabled: false },
      { id: 'u2', username: 'kim', display_name: '', email: null, kind: 'user', roles: [], disabled: false },
    ];
    vi.mocked(apiJson).mockImplementation(async (path) => (path === '/api/roles' ? ROLES : path === '/api/users' ? accounts : []));
    render(<UsersTab />);
    await screen.findByText('lee');
    assert.equal(screen.queryByRole('columnheader', { name: 'System roles' }), null);
    assert.equal(screen.queryByText('Admin, Operator'), null);
    assert.equal(screen.queryByText('No system role'), null);
    // Changed in Global access grants › System, not on the account
    assert.equal(screen.queryByRole('combobox'), null);
    assert.equal(screen.getByRole('link', { name: 'Manage system roles' }).getAttribute('href'), '/settings/global-access/system');
  });

  it('searches the accounts by name, email or kind, not by role', async () => {
    const accounts = [
      { id: 'u1', username: 'lee', display_name: 'Lee', email: 'lee@example.com', kind: 'user', roles: ['Operator'], disabled: false },
      { id: 'u2', username: 'svc', display_name: '', email: null, kind: 'service', roles: ['Admin'], disabled: false },
    ];
    vi.mocked(apiJson).mockImplementation(async (path) => (path === '/api/roles' ? ROLES : path === '/api/users' ? accounts : []));
    render(<UsersTab />);
    await screen.findByText('lee');
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search accounts' }), 'example.com');
    assert.equal(screen.queryByText('svc'), null);
    screen.getByText('lee');
    await userEvent.clear(screen.getByRole('searchbox', { name: 'Search accounts' }));
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search accounts' }), 'service account');
    screen.getByText('svc');
    assert.equal(screen.queryByText('lee'), null);
    await userEvent.clear(screen.getByRole('searchbox', { name: 'Search accounts' }));
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search accounts' }), 'operator');
    assert.equal(screen.queryByText('lee'), null);
  });

  it('opens the new-account dialog from the list, with a card saying what each system role allows', async () => {
    render(<UsersTab />);
    await screen.findByText('Accounts');
    assert.equal(screen.queryByRole('dialog'), null);
    await userEvent.click(screen.getByRole('button', { name: 'Add account' }));
    within(screen.getByRole('dialog')).getByRole('form', { name: 'New account' });
    const roles = within(screen.getByRole('group', { name: 'System role' }));
    const none = /** @type {HTMLInputElement} */ (await roles.findByRole('radio', { name: /No role/ }));
    assert.equal(none.checked, true);
    const member = /** @type {HTMLInputElement} */ (await roles.findByRole('radio', { name: /^Operator\s*Signs in$/ }));
    roles.getByRole('radio', { name: /^Admin\s*Runs the deployment$/ });
    assert.equal(roles.queryByText('Everything in the project'), null);
    await userEvent.click(member);
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'kim' } });
    assert.equal(screen.queryByLabelText('Password'), null);
    screen.getByText(/Nemesis generates the account's password/);
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    const post = vi.mocked(apiJson).mock.calls.find(([, options]) => options?.method === 'POST');
    assert.deepEqual(post, ['/api/users', { method: 'POST', body: { username: 'kim', kind: 'user', display_name: '', role: 'Operator' } }]);
  });

  it('shows the generated password of a new account once, to copy', async () => {
    vi.mocked(apiJson).mockImplementation(async (path, options) =>
      options?.method === 'POST' ? { id: 'u9', username: 'kim', password: 'abcde-fghjk-mnpqr-stuvw' } : path === '/api/roles' ? ROLES : [],
    );
    render(<UsersTab />);
    await userEvent.click(await screen.findByRole('button', { name: 'Add account' }));
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'kim' } });
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    const shown = within(await screen.findByRole('dialog'));
    shown.getByText('Account kim created');
    assert.equal(/** @type {HTMLInputElement} */ (shown.getByLabelText('The password of kim')).value, 'abcde-fghjk-mnpqr-stuvw');
    shown.getByRole('button', { name: 'Copy' });
    await userEvent.click(shown.getByRole('button', { name: 'Done' }));
    assert.equal(screen.queryByRole('dialog'), null);
  });

  it('resets a password after asking, and shows the generated one', async () => {
    const lee = { id: 'u1', username: 'lee', display_name: 'Lee', email: null, kind: 'user', roles: ['Operator'], disabled: false, has_password: true, sso: false, sso_pending: false, locked: false, last_login_at: null, password_must_change: false, manageable: true };
    const kim = { ...lee, id: 'u2', username: 'kim', password_must_change: true };
    vi.mocked(apiJson).mockImplementation(async (path, options) =>
      options?.method === 'POST' ? { password: 'vwxyz-abcde-fghjk-mnpqr' } : path === '/api/roles' ? ROLES : path === '/api/users' ? [lee, kim] : [],
    );
    render(<UsersTab />);
    // The account still to choose its password says so
    await screen.findByText(/must choose a password/);
    await userEvent.click((await screen.findAllByRole('button', { name: 'Reset password' }))[0]);
    within(screen.getByRole('dialog')).getByText(/sessions, CLI sign-ins and API tokens are ended/);
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Reset password' }));
    const shown = within(await screen.findByRole('dialog'));
    await waitFor(() => shown.getByText('New password for lee'));
    assert.equal(/** @type {HTMLInputElement} */ (shown.getByLabelText('The password of lee')).value, 'vwxyz-abcde-fghjk-mnpqr');
    const post = vi.mocked(apiJson).mock.calls.find(([, options]) => options?.method === 'POST');
    assert.deepEqual(post, ['/api/users/u1/password', { method: 'POST' }]);
  });

  it('makes an account that waits for a single sign-on: an email address and no password', async () => {
    auth.config = { sso: true, sso_name: 'Okta' };
    render(<UsersTab />);
    await userEvent.click(await screen.findByRole('button', { name: 'Add account' }));
    fireEvent.change(screen.getByLabelText('Signs in with'), { target: { value: 'sso' } });
    assert.equal(screen.queryByLabelText('Password'), null);
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Email')).required, true);
    screen.getByText(/waits for this person's first sign-in with Okta/);
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'kim' } });
    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'kim@example.test' } });
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => assert.equal(screen.queryByRole('dialog'), null));
    const post = vi.mocked(apiJson).mock.calls.find(([, options]) => options?.method === 'POST');
    assert.deepEqual(post?.[1]?.body, { username: 'kim', kind: 'user', display_name: '', email: 'kim@example.test', sso: true });
  });

  it('moves a local account to single sign-on after asking', async () => {
    auth.config = { sso: true, sso_name: 'Okta' };
    const lee = { id: 'u1', username: 'lee', display_name: 'Lee', email: 'lee@example.test', kind: 'user', roles: ['Operator'], disabled: false, has_password: true, sso: false, sso_pending: false, locked: false, last_login_at: null, manageable: true };
    const noMail = { ...lee, id: 'u2', username: 'kim', email: null };
    const linked = { ...lee, id: 'u3', username: 'ann', has_password: false, sso: true };
    vi.mocked(apiJson).mockImplementation(async (path) => (path === '/api/roles' ? ROLES : path === '/api/users' ? [lee, noMail, linked] : []));
    render(<UsersTab />);
    const buttons = await screen.findAllByRole('button', { name: 'Use Okta' });
    assert.equal(buttons.length, 2); // not for the account that already signs in with it
    assert.equal(/** @type {HTMLButtonElement} */ (buttons[1]).disabled, true); // no address to wait for
    await userEvent.click(buttons[0]);
    within(screen.getByRole('dialog')).getByText(/password, sessions, API tokens and connections are removed/);
    await userEvent.click(screen.getByRole('button', { name: 'Move account' }));
    await waitFor(() => assert.ok(vi.mocked(apiJson).mock.calls.some(([path, options]) => path === '/api/users/u1' && options?.method === 'PATCH')));
    const patch = vi.mocked(apiJson).mock.calls.find(([, options]) => options?.method === 'PATCH');
    assert.deepEqual(patch?.[1]?.body, { sso: true });
  });

  it('asks a service account for no email address or password', async () => {
    render(<UsersTab />);
    await userEvent.click(await screen.findByRole('button', { name: 'Add account' }));
    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'ci@example.test' } });
    fireEvent.change(screen.getByLabelText('Kind'), { target: { value: 'service' } });
    assert.equal(screen.queryByLabelText('Email'), null);
    assert.equal(screen.queryByLabelText('Password'), null);
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'ci' } });
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => assert.equal(screen.queryByRole('dialog'), null));
    const post = vi.mocked(apiJson).mock.calls.find(([, options]) => options?.method === 'POST');
    assert.deepEqual(post?.[1]?.body, { username: 'ci', kind: 'service', display_name: '' });
  });

  it('offers only a password where single sign-on is not set up', async () => {
    render(<UsersTab />);
    await userEvent.click(await screen.findByRole('button', { name: 'Add account' }));
    assert.equal(screen.queryByLabelText('Signs in with'), null);
    screen.getByText(/Nemesis generates the account's password/);
  });

  it("offers no change of an account whose system permissions exceed the user's", async () => {
    const base = { display_name: '', email: 'x@example.test', kind: 'user', roles: [], disabled: false, has_password: true, sso: false, sso_pending: false, locked: false, last_login_at: null };
    const accounts = [
      { ...base, id: 'u1', username: 'lee', manageable: true },
      { ...base, id: 'u2', username: 'root', manageable: false },
    ];
    auth.config = { sso: true, sso_name: 'Okta' };
    vi.mocked(apiJson).mockImplementation(async (path) => (path === '/api/roles' ? ROLES : path === '/api/users' ? accounts : []));
    render(<UsersTab />);
    const row = async (/** @type {string} */ name) => within(/** @type {HTMLElement} */ ((await screen.findByText(name)).closest('tr')));
    const lee = await row('lee');
    for (const name of ['Reset password', 'Use Okta', 'Disable', 'Delete']) lee.getByRole('button', { name });
    const root = await row('root');
    assert.equal(root.queryByRole('button'), null);
  });

  it('offers a new account only the system roles whose permissions the user holds', async () => {
    const roles = [
      { id: 'r1', name: 'Admin', kind: 'system', description: 'Runs the deployment', permissions: ['users:Manage', 'system:Reset'] },
      { id: 'r2', name: 'Operator', kind: 'system', description: 'Signs in', permissions: ['tokens:Manage'] },
    ];
    me.system = ['users:Manage', 'tokens:Manage'];
    vi.mocked(apiJson).mockImplementation(async (path) => (path === '/api/roles' ? roles : []));
    render(<UsersTab />);
    await userEvent.click(await screen.findByRole('button', { name: 'Add account' }));
    const group = within(screen.getByRole('group', { name: 'System role' }));
    await group.findByRole('radio', { name: /^Operator/ });
    assert.equal(group.queryByRole('radio', { name: /^Admin/ }), null);
  });

  it("offers a service account's token form and Revoke only where the server allows them", async () => {
    const base = { display_name: '', email: null, kind: 'service', roles: [], disabled: false, has_password: false, sso: false, locked: false, last_login_at: null, manageable: true };
    const token = { id: 't1', name: 'old', project_ids: null, project_names: null, created_at: '2026-01-01T00:00:00Z', expires_at: null, last_used_at: null, revoked_at: null };
    const accounts = [
      { ...base, id: 's1', username: 'triage-agent', permissions: [], agent_account: true, token_creatable: false },
      { ...base, id: 's2', username: 'sync', permissions: ['system:Reset'], agent_account: false, token_creatable: false, manageable: false },
    ];
    vi.mocked(apiJson).mockImplementation(async (path) => (
      path === '/api/roles' ? ROLES : path === '/api/users' ? accounts : String(path).endsWith('/tokens') ? [token] : []));
    render(<UsersTab />);
    const [agentTokens] = await screen.findAllByRole('button', { name: 'Tokens' });
    await userEvent.click(agentTokens);
    await screen.findByText(/An agent acts as this account: it takes no API tokens/);
    assert.equal(screen.queryByRole('button', { name: 'Create token' }), null);
    // Its tokens (from before) can still be revoked
    await screen.findByText('old');
    screen.getByRole('button', { name: 'Revoke' });
    await userEvent.click(screen.getAllByRole('button', { name: 'Tokens' })[1]);
    await screen.findByText(/more access than yours/);
    assert.equal(screen.queryByRole('button', { name: 'Create token' }), null);
    await screen.findByText('old');
    assert.equal(screen.queryByRole('button', { name: 'Revoke' }), null);
    // The projects a token could be limited to aren't asked for
    assert.ok(!vi.mocked(apiJson).mock.calls.some(([path]) => String(path).endsWith('/projects')));
  });

  it('closes the dialog on Cancel', async () => {
    render(<UsersTab />);
    await userEvent.click(await screen.findByRole('button', { name: 'Add account' }));
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    assert.equal(screen.queryByRole('dialog'), null);
    screen.getByRole('button', { name: 'Add account' });
  });
});
