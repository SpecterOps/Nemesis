import { KeyRound, UserPlus, Users } from 'lucide-react';
import { useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import Dialog from '@/components/ui/dialog';
import { useAuth } from '@/contexts/AuthContext';
import { apiJson } from '@/utils/api';

import { Button, cellClass, formatDate, headClass, inputClass, labelClass, Panel, useAction, useConfirm, useRows } from './shared';
import TokenList from './TokenList';

/**
 * A service account's tokens. A token can be limited to the projects the account reaches (those the signed-in user
 * reaches too, as GET /users/{id}/projects lists them).
 * @param {{ account: { id: string } }} props
 */
const ServiceAccountTokens = ({ account }) => {
  const projects = useRows(`/api/users/${encodeURIComponent(account.id)}/projects`, "Couldn't load the account's projects");
  return (
    <>
      {projects.error && <ErrorNotice message={projects.error.message} details={projects.error.details} />}
      <TokenList path={`/api/users/${account.id}/tokens`} projects={projects.loading ? null : projects.rows} />
    </>
  );
};

const EMPTY = { username: '', kind: 'user', signin: 'password', display_name: '', email: '', role: '', password: '' };

const UsersTab = () => {
  const { user: me, config } = useAuth();
  const users = useRows('/api/users', "Couldn't load the accounts");
  const roles = useRows('/api/roles', "Couldn't load the roles");
  // An account holds a system role; project roles are given through grants in projects
  const systemRoles = /** @type {import('./access').Role[]} */ (roles.rows).filter((r) => r.kind === 'system');
  const [form, setForm] = useState(EMPTY);
  const [adding, setAdding] = useState(false);
  const ssoName = config?.sso_name || 'Single sign-on';
  // A person who will use single sign-on: the account has no password and waits for their first sign-in
  const viaSso = Boolean(config?.sso) && form.kind === 'user' && form.signin === 'sso';
  const [tokensFor, setTokensFor] = useState(/** @type {string | null} */ (null));
  const tokenAccount = users.rows.find((u) => u.id === tokensFor);
  const action = useAction();
  const confirm = useConfirm();

  const closeForm = () => {
    setAdding(false);
    setForm(EMPTY);
  };

  /** @param {keyof typeof EMPTY} field */
  const set = (field) => (/** @type {import('react').ChangeEvent<HTMLInputElement | HTMLSelectElement>} */ e) => setForm((f) => ({ ...f, [field]: e.target.value }));

  /** @param {import('react').FormEvent} e */
  const create = async (e) => {
    e.preventDefault();
    const ok = await action.run("Couldn't create the account", async () => {
      /** @type {{ username: string, kind: string, display_name: string, email?: string, role?: string, password?: string, sso?: boolean }} */
      const body = { username: form.username.trim(), kind: form.kind, display_name: form.display_name.trim() };
      if (form.kind === 'user' && form.email.trim()) body.email = form.email.trim();
      if (form.role) body.role = form.role;
      if (viaSso) body.sso = true;
      else if (form.kind === 'user' && form.password) body.password = form.password;
      await apiJson('/api/users', { method: 'POST', body });
      await users.reload();
    });
    if (ok) {
      setForm(EMPTY);
      setAdding(false);
    }
  };

  /**
   * @param {{ id: string, username: string }} u
   * @param {{ role?: string | null, disabled?: boolean, password?: string, sso?: true }} body
   */
  const update = (u, body) => {
    const what =
      body.sso ? 'move to single sign-on' : body.password !== undefined ? 'set the password of' : body.disabled !== undefined ? (body.disabled ? 'disable' : 'enable') : 'change the role of';
    return action.run(`Couldn't ${what} ${u.username}`, async () => {
      await apiJson(`/api/users/${u.id}`, { method: 'PATCH', body });
      await users.reload();
    });
  };

  /** @param {{ id: string, username: string }} u */
  const resetPassword = (u) => {
    const password = window.prompt(`New password for ${u.username} (at least 12 characters). Their sessions are ended.`);
    if (password) void update(u, { password });
  };

  /** @param {{ id: string, username: string, email?: string | null }} u */
  const moveToSso = async (u) => {
    const sure = await confirm.ask({
      title: `Move ${u.username} to ${ssoName}?`,
      message: `Their password, sessions, API tokens and connections are removed. The account then waits for their first sign-in with ${ssoName} as ${u.email}.`,
      confirmLabel: 'Move account',
    });
    if (sure) void update(u, { sso: true });
  };

  /** @param {{ id: string, username: string }} u */
  const remove = async (u) => {
    const sure = await confirm.ask({
      title: `Delete ${u.username}?`,
      message: 'Their sessions and API tokens stop working.',
      confirmLabel: 'Delete account',
    });
    if (!sure) return;
    void action.run(`Couldn't delete ${u.username}`, async () => {
      await apiJson(`/api/users/${u.id}`, { method: 'DELETE' });
      await users.reload();
    });
  };

  const failure = action.error ?? users.error ?? roles.error;

  return (
    <div className="space-y-6">
      {confirm.dialog}
      <Dialog open={adding} onOpenChange={closeForm} size="lg">
          <form onSubmit={(e) => void create(e)} aria-label="New account" className="grid grid-cols-1 sm:grid-cols-2 gap-3 max-h-[85vh] overflow-y-auto p-1">
            <div className="sm:col-span-2">
              <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">New account</h2>
            </div>
            {action.error && <div className="sm:col-span-2"><ErrorNotice message={action.error.message} details={action.error.details} /></div>}
            <div>
              <label htmlFor="user-kind" className={labelClass}>Kind</label>
              <select id="user-kind" value={form.kind} onChange={set('kind')} className={inputClass}>
                <option value="user">Person</option>
                <option value="service">Service account (API tokens only)</option>
              </select>
            </div>
            <div>
              <label htmlFor="user-username" className={labelClass}>Username</label>
              <input id="user-username" value={form.username} onChange={set('username')} className={inputClass} required maxLength={255} autoComplete="off" />
            </div>
            <div>
              <label htmlFor="user-display" className={labelClass}>Display name</label>
              <input id="user-display" value={form.display_name} onChange={set('display_name')} className={inputClass} maxLength={255} />
            </div>
            {form.kind === 'user' && (
              <div>
                <label htmlFor="user-email" className={labelClass}>Email</label>
                <input id="user-email" type="email" value={form.email} onChange={set('email')} className={inputClass} maxLength={320} required={viaSso} />
              </div>
            )}
            {form.kind === 'user' && config?.sso && (
              <div>
                <label htmlFor="user-signin" className={labelClass}>Signs in with</label>
                <select id="user-signin" value={form.signin} onChange={set('signin')} className={inputClass}>
                  <option value="password">A password</option>
                  <option value="sso">{ssoName}</option>
                </select>
              </div>
            )}
            {viaSso && (
              <p className="sm:col-span-2 text-sm text-gray-500 dark:text-gray-400">
                The account waits for this person&apos;s first sign-in with {ssoName} under this email address, so they can be
                given access beforehand. Someone who signs in without an account made here gets one of their own.
              </p>
            )}
            {form.kind === 'user' && !viaSso && (
              <div>
                <label htmlFor="user-password" className={labelClass}>Password</label>
                <input id="user-password" type="password" value={form.password} onChange={set('password')} className={inputClass} required minLength={12} autoComplete="new-password" />
              </div>
            )}
            <fieldset className="sm:col-span-2">
              <legend className={labelClass}>System role</legend>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {[...systemRoles, { id: '', name: '', description: 'Can do nothing in Nemesis until given a role' }].map((r) => (
                  <label
                    key={r.id}
                    className={`flex items-start gap-2 p-3 rounded-lg border cursor-pointer ${form.role === r.name
                      ? 'border-blue-500 bg-blue-50 dark:bg-blue-900/30'
                      : 'border-gray-200 dark:border-gray-700 hover:border-gray-400 dark:hover:border-gray-500'}`}
                  >
                    <input type="radio" name="user-role" className="mt-1" value={r.name} checked={form.role === r.name} onChange={set('role')} />
                    <span className="text-sm font-medium text-gray-900 dark:text-gray-100">
                      {r.name || 'No role'}
                      <span className="block text-xs font-normal text-gray-600 dark:text-gray-400">{r.description}</span>
                    </span>
                  </label>
                ))}
              </div>
              <p className="mt-2 text-xs text-gray-500 dark:text-gray-400">
                A system role gives no access to project data: that comes from grants, given in Projects.
              </p>
            </fieldset>
            <div className="sm:col-span-2 flex justify-end gap-2">
              <Button kind="primary" type="submit" disabled={action.busy || !form.username.trim()}>Create</Button>
              <Button type="button" onClick={closeForm}>Cancel</Button>
            </div>
          </form>
      </Dialog>
      <Panel
        title="Accounts" icon={Users}
        description="A system role gives Nemesis-wide permissions only: access to a project's data comes from grants in Projects."
        actions={<Button kind="primary" icon={UserPlus} onClick={() => setAdding(true)}>Add account</Button>}
      >
        {failure && <ErrorNotice message={failure.message} details={failure.details} />}
        <div className="overflow-x-auto">
          <table className="min-w-full">
            <thead>
              <tr>
                <th className={headClass}>Account</th>
                <th className={headClass}>System role</th>
                <th className={headClass}>Signs in with</th>
                <th className={headClass}>Last sign-in</th>
                <th className={headClass}><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
              {users.rows.map((u) => {
                const self = u.id === me?.id;
                return (
                  <tr key={u.id} className={u.disabled ? 'opacity-60' : ''}>
                    <td className={cellClass}>
                      <span className="font-medium">{u.username}</span>{self && ' (you)'}
                      <div className="text-xs text-gray-500 dark:text-gray-400">
                        {[u.display_name, u.email, u.kind === 'service' && 'service account', u.disabled && 'disabled', u.locked && 'locked after failed sign-ins']
                          .filter(Boolean).join(' · ')}
                      </div>
                    </td>
                    <td className={cellClass}>
                      <select
                        aria-label={`System role of ${u.username}`}
                        value={u.role ?? ''}
                        disabled={self || action.busy}
                        onChange={(e) => void update(u, { role: e.target.value || null })}
                        className={inputClass}
                      >
                        <option value="">No role</option>
                        {systemRoles.map((r) => <option key={r.id} value={r.name}>{r.name}</option>)}
                      </select>
                    </td>
                    <td className={cellClass}>
                      {u.kind === 'service' ? 'API tokens' : [u.has_password && 'password', u.sso && 'single sign-on', u.sso_pending && 'single sign-on (not signed in yet)'].filter(Boolean).join(', ') || 'nothing yet'}
                    </td>
                    <td className={cellClass}>{formatDate(u.last_login_at)}</td>
                    <td className={`${cellClass} text-right whitespace-nowrap space-x-2`}>
                      {u.kind === 'service' && (
                        <Button size="sm" onClick={() => setTokensFor(tokensFor === u.id ? null : u.id)} aria-expanded={tokensFor === u.id}>Tokens</Button>
                      )}
                      {u.kind === 'user' && !self && <Button size="sm" disabled={action.busy} onClick={() => resetPassword(u)}>Set password</Button>}
                      {config?.sso && u.kind === 'user' && !self && !u.sso && !u.sso_pending && (
                        <Button
                          size="sm" disabled={action.busy || !u.email} onClick={() => void moveToSso(u)}
                          title={u.email ? undefined : 'The account needs an email address first'}
                        >
                          Use {ssoName}
                        </Button>
                      )}
                      {!self && (
                        <>
                          <Button size="sm" disabled={action.busy} onClick={() => void update(u, { disabled: !u.disabled })}>
                            {u.disabled ? 'Enable' : 'Disable'}
                          </Button>
                          <Button size="sm" kind="danger" disabled={action.busy} onClick={() => void remove(u)}>Delete</Button>
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Panel>

      {tokenAccount && (
        <Panel icon={KeyRound} title={`API tokens of ${tokenAccount.username}`}>
          <ServiceAccountTokens key={tokenAccount.id} account={tokenAccount} />
        </Panel>
      )}
    </div>
  );
};

export default UsersTab;
