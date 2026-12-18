import { KeyRound, UserPlus, Users } from 'lucide-react';
import { useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import Dialog from '@/components/ui/dialog';
import { useAuth } from '@/contexts/AuthContext';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';

import { grantableSystemRoles, SYSTEM_ACCESS_PATH } from './access';
import {
  Button, cellClass, CopyButton, formatDate, headClass, inputClass, labelClass, linkClass, NoMatches, Panel, SearchBox, useAction, useConfirm,
  useRows, useSearch,
} from './shared';
import TokenList from './TokenList';

/**
 * A password Nemesis generated for an account, shown once for the administrator to hand over.
 * @param {{ given: { username: string, password: string, created: boolean } | null, onClose: () => void }} props
 */
const GeneratedPassword = ({ given, onClose }) => (
  <Dialog open={given !== null} onOpenChange={onClose}>
    {given && (
      <div className="space-y-3">
        <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">
          {given.created ? `Account ${given.username} created` : `New password for ${given.username}`}
        </h2>
        <p className="text-sm text-gray-700 dark:text-gray-300">
          Give {given.username} this password: they choose their own when they first sign in with it. Copy it now: it is
          not shown again.
        </p>
        <div className="flex gap-2">
          <input
            readOnly value={given.password} aria-label={`The password of ${given.username}`}
            className={`${inputClass} font-mono`} onFocus={(e) => e.target.select()}
          />
          <CopyButton text={given.password} />
        </div>
        <div className="flex justify-end">
          <Button kind="primary" onClick={onClose}>Done</Button>
        </div>
      </div>
    )}
  </Dialog>
);

/**
 * An account as GET /api/users lists it, with what the user may do with it (the server decides: `manageable`, its
 * system permissions within the user's, scheduled grants included; `token_creatable`, a service account no agent acts
 * as, whose access is within the user's).
 * @typedef {{ id: string, username: string, kind: 'user' | 'service', display_name: string, email: string | null,
 *   disabled: boolean, has_password?: boolean, sso?: boolean, sso_pending?: boolean, locked?: boolean,
 *   password_must_change?: boolean, last_login_at?: string | null, permissions?: string[], manageable?: boolean,
 *   agent_account?: boolean, token_creatable?: boolean }} Account
 */

/**
 * A service account's tokens. A token can be limited to the projects the account reaches (those the signed-in user
 * reaches too, as GET /users/{id}/projects lists them). Created only where the server allows it (`token_creatable`),
 * revoked by someone holding every system permission the account holds now.
 * @param {{ account: Account }} props
 */
const ServiceAccountTokens = ({ account }) => {
  const { canSystem } = useUser();
  const canCreate = account.token_creatable === true;
  const projects = useRows(
    canCreate ? `/api/users/${encodeURIComponent(account.id)}/projects` : null, "Couldn't load the account's projects",
  );
  const createNote = account.agent_account
    ? 'An agent acts as this account: it takes no API tokens. Create a separate service account for the tool that needs one.'
    : 'The account has more access than yours: you can\'t create its tokens.';
  return (
    <>
      {projects.error && <ErrorNotice message={projects.error.message} details={projects.error.details} />}
      <TokenList
        path={`/api/users/${account.id}/tokens`} projects={projects.loading ? null : projects.rows}
        canCreate={canCreate} canRevoke={canSystem(...(account.permissions ?? []))} createNote={createNote}
      />
    </>
  );
};

const EMPTY = { username: '', kind: 'user', signin: 'password', display_name: '', email: '', role: '' };

const UsersTab = () => {
  const { user: me, config } = useAuth();
  const { canSystem } = useUser();
  const users = useRows('/api/users', "Couldn't load the accounts");
  const search = useSearch(/** @type {Account[]} */ (users.rows), (u) => [
    u.username, u.display_name, u.email, u.kind === 'service' && 'service account',
    u.disabled && 'disabled', u.locked && 'locked',
  ]);
  const roles = useRows('/api/roles', "Couldn't load the roles");
  // A new account can start with a system role the user could give (they hold all its permissions); after that, roles
  // are given and taken in Global access grants › System
  const systemRoles = grantableSystemRoles(/** @type {import('./access').Role[]} */ (roles.rows), canSystem);
  const [form, setForm] = useState(EMPTY);
  const [adding, setAdding] = useState(false);
  const ssoName = config?.sso_name || 'Single sign-on';
  // A person who will use single sign-on: the account has no password and waits for their first sign-in
  const viaSso = Boolean(config?.sso) && form.kind === 'user' && form.signin === 'sso';
  const [tokensFor, setTokensFor] = useState(/** @type {string | null} */ (null));
  const tokenAccount = /** @type {Account[]} */ (users.rows).find((u) => u.id === tokensFor);
  const action = useAction();
  const confirm = useConfirm();
  const [given, setGiven] = useState(/** @type {{ username: string, password: string, created: boolean } | null} */ (null));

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
      /** @type {{ username: string, kind: string, display_name: string, email?: string, role?: string, sso?: boolean }} */
      const body = { username: form.username.trim(), kind: form.kind, display_name: form.display_name.trim() };
      if (form.kind === 'user' && form.email.trim()) body.email = form.email.trim();
      if (form.role) body.role = form.role;
      if (viaSso) body.sso = true;
      const created = await apiJson('/api/users', { method: 'POST', body });
      // A person's local account gets a generated password, answered this once
      if (created?.password) setGiven({ username: created.username, password: created.password, created: true });
      await users.reload();
    });
    if (ok) {
      setForm(EMPTY);
      setAdding(false);
    }
  };

  /**
   * @param {{ id: string, username: string }} u
   * @param {{ disabled: boolean } | { sso: true }} body
   */
  const update = (u, body) => {
    const what = 'sso' in body ? 'move to single sign-on' : body.disabled ? 'disable' : 'enable';
    return action.run(`Couldn't ${what} ${u.username}`, async () => {
      await apiJson(`/api/users/${u.id}`, { method: 'PATCH', body });
      await users.reload();
    });
  };

  /** @param {{ id: string, username: string, sso_pending?: boolean }} u */
  const resetPassword = async (u) => {
    const sure = await confirm.ask({
      title: `Reset the password of ${u.username}?`,
      message: `Nemesis generates a new password for you to give them; they choose their own when they sign in with it. Their sessions, CLI sign-ins and API tokens are ended.${u.sso_pending ? ' The account stops waiting for its first single sign-on.' : ''}`,
      confirmLabel: 'Reset password',
    });
    if (!sure) return;
    void action.run(`Couldn't reset the password of ${u.username}`, async () => {
      const { password } = await apiJson(`/api/users/${u.id}/password`, { method: 'POST' });
      setGiven({ username: u.username, password, created: false });
      await users.reload();
    });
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
      <GeneratedPassword given={given} onClose={() => setGiven(null)} />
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
              <p className="sm:col-span-2 text-sm text-gray-500 dark:text-gray-400">
                Nemesis generates the account&apos;s password and shows it once, for you to give this person. They choose
                their own when they first sign in.
              </p>
            )}
            <fieldset className="sm:col-span-2">
              <legend className={labelClass}>System role</legend>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {[...systemRoles, { id: '', name: '', description: 'Can do nothing in Nemesis until granted a role' }].map((r) => (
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
                A system role gives no access to project data: that comes from grants in Projects. More system roles
                are granted in Global access grants › System.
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
      >
        <p className="text-sm text-gray-600 dark:text-gray-400">
          System roles are granted to accounts and groups.{' '}
          <a href={SYSTEM_ACCESS_PATH} className={linkClass}>Manage system roles</a>
        </p>
        {failure && <ErrorNotice message={failure.message} details={failure.details} />}
        <SearchBox
          label="Search accounts" placeholder="Search by name or email…" className="mb-3"
          query={search.query} onChange={search.setQuery} shown={search.shown.length} total={users.rows.length}
          action={<Button kind="primary" icon={UserPlus} onClick={() => setAdding(true)}>Add account</Button>}
        />
        {search.query.trim() && search.shown.length === 0 && <NoMatches query={search.query} />}
        {search.shown.length > 0 && <div className="overflow-x-auto">
          <table className="min-w-full">
            <thead>
              <tr>
                <th className={headClass}>Account</th>
                <th className={headClass}>Signs in with</th>
                <th className={headClass}>Last sign-in</th>
                <th className={headClass}><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
              {search.shown.map((u) => {
                const self = u.id === me?.id;
                // Changed only by someone holding every system permission it has or is scheduled to have
                const manageable = u.manageable === true;
                return (
                  <tr key={u.id} className={u.disabled ? 'opacity-60' : ''}>
                    <td className={cellClass}>
                      <span className="font-medium">{u.username}</span>{self && ' (you)'}
                      <div className="text-xs text-gray-500 dark:text-gray-400">
                        {[u.display_name, u.email, u.kind === 'service' && 'service account', u.disabled && 'disabled', u.locked && 'locked after failed sign-ins', u.password_must_change && 'must choose a password']
                          .filter(Boolean).join(' · ')}
                      </div>
                    </td>
                    <td className={cellClass}>
                      {u.kind === 'service' ? 'API tokens' : [u.has_password && 'password', u.sso && 'single sign-on', u.sso_pending && 'single sign-on (not signed in yet)'].filter(Boolean).join(', ') || 'nothing yet'}
                    </td>
                    <td className={cellClass}>{formatDate(u.last_login_at)}</td>
                    <td className={`${cellClass} text-right whitespace-nowrap space-x-2`}>
                      {u.kind === 'service' && (
                        <Button size="sm" onClick={() => setTokensFor(tokensFor === u.id ? null : u.id)} aria-expanded={tokensFor === u.id}>Tokens</Button>
                      )}
                      {u.kind === 'user' && !self && manageable && <Button size="sm" disabled={action.busy} onClick={() => void resetPassword(u)}>Reset password</Button>}
                      {config?.sso && u.kind === 'user' && !self && manageable && !u.sso && !u.sso_pending && (
                        <Button
                          size="sm" disabled={action.busy || !u.email} onClick={() => void moveToSso(u)}
                          title={u.email ? undefined : 'The account needs an email address first'}
                        >
                          Use {ssoName}
                        </Button>
                      )}
                      {!self && manageable && (
                        <>
                          <Button size="sm" disabled={action.busy} onClick={() => void update(u, { disabled: !u.disabled })}>
                            {u.disabled ? 'Enable' : 'Disable'}
                          </Button>
                          <Button size="sm" kind="subtleDanger" disabled={action.busy} onClick={() => void remove(u)}>Delete</Button>
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>}
      </Panel>

      {tokenAccount && (
        <Panel icon={KeyRound} title={`API tokens of ${tokenAccount.username}`} description="Tokens the service account uses in place of a sign-in.">
          <ServiceAccountTokens key={tokenAccount.id} account={tokenAccount} />
        </Panel>
      )}
    </div>
  );
};

export default UsersTab;
