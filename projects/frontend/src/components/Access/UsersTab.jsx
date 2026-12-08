import { KeyRound, UserPlus, Users } from 'lucide-react';
import { useEffect, useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import { useAuth } from '@/contexts/AuthContext';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';

import { accountProjects } from './accountProjects.js';

import { Button, cellClass, formatDate, headClass, inputClass, labelClass, Panel, useAction, useConfirm, useRows } from './shared';
import TokenList from './TokenList';

/**
 * A service account's tokens, which can be limited to the projects it reaches (not the signed-in user's). Its
 * projects are read from project memberships, which takes projects:Manage: without it, the signed-in user's projects
 * are offered and the server refuses one the account isn't assigned to.
 * @param {{ account: { id: string, permissions: string[] } }} props
 */
const ServiceAccountTokens = ({ account }) => {
  const { can } = useAuth();
  const { projects, projectsLoaded } = useUser();
  const canListMembers = can('projects:Manage');
  const [reachable, setReachable] = useState(/** @type {any[] | null} */ (null));

  useEffect(() => {
    if (!projectsLoaded) return undefined;
    let cancelled = false;
    /** @param {string} name */
    const listMembers = (name) => apiJson(`/api/projects/${encodeURIComponent(name)}/members`);
    void (async () => {
      let found = projects;
      if (canListMembers || account.permissions.includes('projects:AccessAll')) {
        try {
          found = await accountProjects(account, projects, listMembers);
        } catch {
          // Offer the signed-in user's projects; the server checks the choice
        }
      }
      if (!cancelled) setReachable(found);
    })();
    return () => {
      cancelled = true;
    };
  }, [account, projects, projectsLoaded, canListMembers]);

  return <TokenList path={`/api/users/${account.id}/tokens`} projects={reachable} />;
};

const EMPTY = { username: '', kind: 'user', display_name: '', email: '', role: '', password: '' };

const UsersTab = () => {
  const { user: me } = useAuth();
  const users = useRows('/api/users', "Couldn't load the accounts");
  const roles = useRows('/api/roles', "Couldn't load the roles");
  const [form, setForm] = useState(EMPTY);
  const [tokensFor, setTokensFor] = useState(/** @type {string | null} */ (null));
  const tokenAccount = users.rows.find((u) => u.id === tokensFor);
  const action = useAction();
  const confirm = useConfirm();

  /** @param {keyof typeof EMPTY} field */
  const set = (field) => (/** @type {import('react').ChangeEvent<HTMLInputElement | HTMLSelectElement>} */ e) => setForm((f) => ({ ...f, [field]: e.target.value }));

  /** @param {import('react').FormEvent} e */
  const create = async (e) => {
    e.preventDefault();
    const ok = await action.run("Couldn't create the account", async () => {
      /** @type {{ username: string, kind: string, display_name: string, email?: string, role?: string, password?: string }} */
      const body = { username: form.username.trim(), kind: form.kind, display_name: form.display_name.trim() };
      if (form.email.trim()) body.email = form.email.trim();
      if (form.role) body.role = form.role;
      if (form.kind === 'user' && form.password) body.password = form.password;
      await apiJson('/api/users', { method: 'POST', body });
      await users.reload();
    });
    if (ok) setForm(EMPTY);
  };

  /**
   * @param {{ id: string, username: string }} u
   * @param {{ role?: string | null, disabled?: boolean, password?: string }} body
   */
  const update = (u, body) => {
    const what =
      body.password !== undefined ? 'set the password of' : body.disabled !== undefined ? (body.disabled ? 'disable' : 'enable') : 'change the role of';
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
      <Panel title="New account" icon={UserPlus}>
        <form onSubmit={(e) => void create(e)} className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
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
          <div>
            <label htmlFor="user-email" className={labelClass}>Email</label>
            <input id="user-email" type="email" value={form.email} onChange={set('email')} className={inputClass} maxLength={320} />
          </div>
          <div>
            <label htmlFor="user-role" className={labelClass}>Role</label>
            <select id="user-role" value={form.role} onChange={set('role')} className={inputClass}>
              <option value="">No role (no access)</option>
              {roles.rows.map((r) => <option key={r.id} value={r.name}>{r.name}</option>)}
            </select>
          </div>
          {form.kind === 'user' && (
            <div>
              <label htmlFor="user-password" className={labelClass}>Password (leave empty for single sign-on only)</label>
              <input id="user-password" type="password" value={form.password} onChange={set('password')} className={inputClass} minLength={12} autoComplete="new-password" />
            </div>
          )}
          <div>
            <Button kind="primary" type="submit" disabled={action.busy || !form.username.trim()}>Create</Button>
          </div>
        </form>
      </Panel>

      <Panel title="Accounts" icon={Users}>
        {failure && <ErrorNotice variant="banner" message={failure.message} details={failure.details} />}
        <div className="overflow-x-auto">
          <table className="min-w-full">
            <thead>
              <tr>
                <th className={headClass}>Account</th>
                <th className={headClass}>Role</th>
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
                        aria-label={`Role of ${u.username}`}
                        value={u.role ?? ''}
                        disabled={self || action.busy}
                        onChange={(e) => void update(u, { role: e.target.value || null })}
                        className={inputClass}
                      >
                        <option value="">No role</option>
                        {roles.rows.map((r) => <option key={r.id} value={r.name}>{r.name}</option>)}
                      </select>
                    </td>
                    <td className={cellClass}>
                      {u.kind === 'service' ? 'API tokens' : [u.has_password && 'password', u.sso && 'single sign-on'].filter(Boolean).join(', ') || 'nothing yet'}
                    </td>
                    <td className={cellClass}>{formatDate(u.last_login_at)}</td>
                    <td className={`${cellClass} text-right whitespace-nowrap space-x-2`}>
                      {u.kind === 'service' && (
                        <Button size="sm" onClick={() => setTokensFor(tokensFor === u.id ? null : u.id)} aria-expanded={tokensFor === u.id}>Tokens</Button>
                      )}
                      {u.kind === 'user' && !self && <Button size="sm" disabled={action.busy} onClick={() => resetPassword(u)}>Set password</Button>}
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
