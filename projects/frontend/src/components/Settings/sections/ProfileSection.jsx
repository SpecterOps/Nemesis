import { FolderOpen, Lock, LogOut, User } from 'lucide-react';
import { useState } from 'react';

import { Button, inputClass, labelClass, Panel, successClass, useAction } from '@/components/Access/shared';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { ActiveProjectCard } from '@/components/shared/ProjectSelect';
import { useAuth, useCurrentUser } from '@/contexts/AuthContext';
import { apiJson } from '@/utils/api';

/**
 * The form to replace one's password with the current one. ONCHANGED: called once it is changed (the page shown
 * before a generated password is replaced then loads the signed-in user again).
 * @param {{ currentLabel?: string, submitLabel?: string, onChanged?: () => Promise<void> | void }} props
 */
export const ChangePassword = ({ currentLabel = 'Current password', submitLabel = 'Change password', onChanged }) => {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [repeat, setRepeat] = useState('');
  const [done, setDone] = useState(false);
  const action = useAction();
  const mismatch = repeat !== '' && next !== repeat;

  /** @param {import('react').FormEvent} e */
  const submit = async (e) => {
    e.preventDefault();
    setDone(false);
    const ok = await action.run("Couldn't change your password", () =>
      apiJson('/api/auth/password', { method: 'PUT', body: { current_password: current, new_password: next } }),
    );
    if (ok) {
      setCurrent('');
      setNext('');
      setRepeat('');
      setDone(true);
      await onChanged?.();
    }
  };

  return (
    <form onSubmit={(e) => void submit(e)} className="space-y-3 max-w-sm">
      {action.error && <ErrorNotice message={action.error.message} details={action.error.details} />}
      {done && <p role="status" className={successClass}>Password changed. Your other sessions were signed out.</p>}
      <div>
        <label htmlFor="password-current" className={labelClass}>{currentLabel}</label>
        <input id="password-current" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} className={inputClass} required />
      </div>
      <div>
        <label htmlFor="password-new" className={labelClass}>New password (at least 12 characters)</label>
        <input id="password-new" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} className={inputClass} required minLength={12} />
      </div>
      <div>
        <label htmlFor="password-repeat" className={labelClass}>New password again</label>
        <input id="password-repeat" type="password" autoComplete="new-password" value={repeat} onChange={(e) => setRepeat(e.target.value)} className={inputClass} required aria-invalid={mismatch} />
        {mismatch && <ErrorNotice variant="field" message="The passwords differ." className="mt-1" />}
      </div>
      <Button kind="primary" type="submit" disabled={action.busy || mismatch || !current || !next}>{submitLabel}</Button>
    </form>
  );
};

// Who is signed in, how, and with which system roles
export const ProfileSection = () => {
  const user = useCurrentUser();
  const { logout } = useAuth();
  return (
    <Panel icon={User} title={user.display_name || user.username} description="Your Nemesis account." actions={<Button icon={LogOut} onClick={() => void logout()}>Sign out</Button>}>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm text-gray-900 dark:text-gray-100">
        <dt className="text-gray-500 dark:text-gray-400">Username</dt><dd>{user.username}</dd>
        <dt className="text-gray-500 dark:text-gray-400">System roles</dt><dd>{user.roles.length ? user.roles.join(', ') : 'None'}</dd>
        <dt className="text-gray-500 dark:text-gray-400">Signs in with</dt>
        <dd>{[user.has_password && 'password', user.sso && 'single sign-on'].filter(Boolean).join(', ')}</dd>
      </dl>
    </Panel>
  );
};

// The project the pages show and new data goes to
export const ActiveProjectSection = () => (
  <Panel icon={FolderOpen} title="Active project" description="What every page shows, and where new data goes.">
    <ActiveProjectCard id="profile-active-project" />
  </Panel>
);

export const PasswordSection = () => (
  <Panel title="Password" icon={Lock} description="Changing it signs out your other sessions."><ChangePassword /></Panel>
);
