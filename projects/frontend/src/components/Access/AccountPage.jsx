import { useState } from 'react';

import { useAuth } from '@/contexts/AuthContext';
import { apiJson } from '@/utils/api';

import Connections from './Connections';
import { Button, ErrorNote, Panel, inputClass, labelClass, useAction } from './shared';
import TokenList from './TokenList';

const ChangePassword = () => {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [repeat, setRepeat] = useState('');
  const [done, setDone] = useState(false);
  const action = useAction();
  const mismatch = repeat !== '' && next !== repeat;

  const submit = async (e) => {
    e.preventDefault();
    setDone(false);
    const ok = await action.run(() =>
      apiJson('/api/auth/password', { method: 'PUT', body: { current_password: current, new_password: next } }),
    );
    if (ok) {
      setCurrent('');
      setNext('');
      setRepeat('');
      setDone(true);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-3 max-w-sm">
      <ErrorNote>{action.error}</ErrorNote>
      {done && <p role="status" className="text-sm text-green-700 dark:text-green-400">Password changed. Your other sessions were signed out.</p>}
      <div>
        <label htmlFor="password-current" className={labelClass}>Current password</label>
        <input id="password-current" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} className={inputClass} required />
      </div>
      <div>
        <label htmlFor="password-new" className={labelClass}>New password (at least 12 characters)</label>
        <input id="password-new" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} className={inputClass} required minLength={12} />
      </div>
      <div>
        <label htmlFor="password-repeat" className={labelClass}>New password again</label>
        <input id="password-repeat" type="password" autoComplete="new-password" value={repeat} onChange={(e) => setRepeat(e.target.value)} className={inputClass} required aria-invalid={mismatch} />
        {mismatch && <p className="text-xs text-red-600 dark:text-red-400 mt-1">The passwords differ.</p>}
      </div>
      <Button kind="primary" type="submit" disabled={action.busy || mismatch || !current || !next}>Change password</Button>
    </form>
  );
};

const AccountPage = () => {
  const { user, can, logout } = useAuth();
  return (
    <div className="max-w-4xl mx-auto px-4 py-6 space-y-4">
      <h1 className="text-2xl font-bold text-gray-800 dark:text-white">Your account</h1>
      <Panel title={user.display_name || user.username} actions={<Button onClick={logout}>Sign out</Button>}>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm text-gray-900 dark:text-gray-100">
          <dt className="text-gray-500 dark:text-gray-400">Username</dt><dd>{user.username}</dd>
          <dt className="text-gray-500 dark:text-gray-400">Role</dt><dd>{user.role ?? 'None: ask an administrator for access'}</dd>
          <dt className="text-gray-500 dark:text-gray-400">Signs in with</dt>
          <dd>{[user.has_password && 'password', user.sso && 'single sign-on'].filter(Boolean).join(', ')}</dd>
        </dl>
      </Panel>
      {user.has_password && (
        <Panel title="Password"><ChangePassword /></Panel>
      )}
      {can('chatbot:Use') && (
        <Panel title="Connections"><Connections /></Panel>
      )}
      {can('tokens:Manage') && (
        <Panel title="API tokens"><TokenList path="/api/tokens" /></Panel>
      )}
    </div>
  );
};

export default AccountPage;
