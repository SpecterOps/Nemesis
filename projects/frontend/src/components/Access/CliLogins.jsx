import ErrorNotice from '@/components/shared/ErrorNotice';
import { apiJson } from '@/utils/api';

import { Button, cellClass, formatDate, headClass, useAction, useConfirm, useRows } from './shared';

/** The signed-in user's command-line sign-ins (`nemesis login`): list and revoke. */
const CliLogins = () => {
  const logins = useRows('/api/auth/cli/logins', "Couldn't load your CLI sign-ins");
  const action = useAction();
  const confirm = useConfirm();

  /** @param {{ id: string | number, name: string }} login */
  const revoke = async (login) => {
    const sure = await confirm.ask({
      title: `Sign out ${login.name}?`,
      message: 'The CLI there stops working until it signs in again (nemesis login).',
      confirmLabel: 'Sign out',
    });
    if (!sure) return;
    void action.run(`Couldn't sign out ${login.name}`, async () => {
      await apiJson(`/api/auth/cli/logins/${login.id}`, { method: 'DELETE' });
      await logins.reload();
    });
  };

  const failure = action.error ?? logins.error;

  return (
    <div className="space-y-3">
      {confirm.dialog}
      {failure && <ErrorNotice variant="banner" message={failure.message} details={failure.details} />}
      <p className="text-xs text-gray-500 dark:text-gray-400">
        <code>nemesis login</code> signs the CLI in through this browser. It acts as you, with your current role and
        all of your projects, and renews itself while it is used: unused for 30 days, it signs out.
      </p>
      {logins.rows.length === 0 ? (
        <p className="text-sm text-gray-500 dark:text-gray-400">No CLI is signed in.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="min-w-full">
            <thead>
              <tr>
                <th className={headClass}>Name</th>
                <th className={headClass}>Signed in</th>
                <th className={headClass}>Last used</th>
                <th className={headClass}>Ends unless used</th>
                <th className={headClass}><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
              {logins.rows.map((l) => (
                <tr key={l.id}>
                  <td className={cellClass}>{l.name}</td>
                  <td className={cellClass}>{formatDate(l.created_at)}</td>
                  <td className={cellClass}>{formatDate(l.last_used_at)}</td>
                  <td className={cellClass}>{formatDate(l.expires_at)}</td>
                  <td className={`${cellClass} text-right`}>
                    <Button size="sm" kind="danger" disabled={action.busy} onClick={() => void revoke(l)}>Sign out</Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

export default CliLogins;
