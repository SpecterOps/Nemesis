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

const ROLES = [
  { id: 'r1', name: 'Admin', kind: 'system', description: 'Runs the deployment', permissions: [] },
  { id: 'r2', name: 'Member', kind: 'system', description: 'Signs in', permissions: [] },
  { id: 'r3', name: 'Lead', kind: 'project', description: 'Everything in the project', permissions: [] },
];

beforeEach(() => {
  auth.config = null;
  vi.mocked(apiJson).mockReset();
  vi.mocked(apiJson).mockImplementation(async (path) => (path === '/api/roles' ? ROLES : []));
});

describe('UsersTab', () => {
  it('opens the new-account dialog from the list, with a card saying what each system role allows', async () => {
    render(<UsersTab />);
    await screen.findByText('Accounts');
    assert.equal(screen.queryByRole('dialog'), null);
    await userEvent.click(screen.getByRole('button', { name: 'Add account' }));
    within(screen.getByRole('dialog')).getByRole('form', { name: 'New account' });
    const roles = within(screen.getByRole('group', { name: 'System role' }));
    const none = /** @type {HTMLInputElement} */ (await roles.findByRole('radio', { name: /No role/ }));
    assert.equal(none.checked, true);
    const member = /** @type {HTMLInputElement} */ (await roles.findByRole('radio', { name: /^Member\s*Signs in$/ }));
    roles.getByRole('radio', { name: /^Admin\s*Runs the deployment$/ });
    assert.equal(roles.queryByText('Everything in the project'), null);
    await userEvent.click(member);
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'kim' } });
    assert.equal(/** @type {HTMLInputElement} */ (screen.getByLabelText('Password')).required, true);
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'a-long-password' } });
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => assert.equal(screen.queryByRole('dialog'), null));
    const post = vi.mocked(apiJson).mock.calls.find(([, options]) => options?.method === 'POST');
    assert.deepEqual(post, ['/api/users', { method: 'POST', body: { username: 'kim', kind: 'user', display_name: '', role: 'Member', password: 'a-long-password' } }]);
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
    const lee = { id: 'u1', username: 'lee', display_name: 'Lee', email: 'lee@example.test', kind: 'user', role: 'Member', disabled: false, has_password: true, sso: false, sso_pending: false, locked: false, last_login_at: null };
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
    screen.getByLabelText('Password');
  });

  it('closes the dialog on Cancel', async () => {
    render(<UsersTab />);
    await userEvent.click(await screen.findByRole('button', { name: 'Add account' }));
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    assert.equal(screen.queryByRole('dialog'), null);
    screen.getByRole('button', { name: 'Add account' });
  });
});
