import { useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import ProjectMultiSelect from '@/components/shared/ProjectMultiSelect';
import { apiJson } from '@/utils/api';

import { Button, cellClass, CopyButton, formatDate, headClass, inputClass, labelClass, useAction, useConfirm, useRows } from './shared';

import { defaultExpiry } from './tokenExpiry.js';

/**
 * API tokens at `path` ('/api/tokens' for your own, '/api/users/{id}/tokens' for a service account): list, create
 * (the token is shown once), revoke. A token can be limited to `projects`, the owner's (default: the signed-in
 * user's; null while they load).
 * @param {{ path: string, projects?: { name: string, archived: boolean }[] | null }} props
 */
const TokenList = ({ path, projects }) => {
  const tokens = useRows(path, "Couldn't load the API tokens");
  const [name, setName] = useState('');
  const [limit, setLimit] = useState(/** @type {string[]} */ ([]));
  const [expires, setExpires] = useState(() => defaultExpiry());
  const [created, setCreated] = useState(/** @type {{ name: string, token: string } | null} */ (null));
  const action = useAction();
  const confirm = useConfirm();

  /** @param {import('react').FormEvent} e */
  const create = async (e) => {
    e.preventDefault();
    const ok = await action.run("Couldn't create the token", async () => {
      /** @type {{ name: string, projects?: string[], expires_at?: string }} */
      const body = { name: name.trim() };
      if (limit.length) body.projects = limit;
      // The end of the chosen day, in this browser's time zone
      if (expires) body.expires_at = new Date(`${expires}T23:59:59`).toISOString();
      setCreated(await apiJson(path, { method: 'POST', body }));
      await tokens.reload();
    });
    if (ok) {
      setName('');
      setLimit([]);
      setExpires(defaultExpiry());
    }
  };

  /** @param {{ id: string | number, name: string }} token */
  const revoke = async (token) => {
    const sure = await confirm.ask({
      title: `Revoke ${token.name}?`,
      message: 'Anything using this token stops working.',
      confirmLabel: 'Revoke token',
    });
    if (!sure) return;
    void action.run(`Couldn't revoke ${token.name}`, async () => {
      await apiJson(`${path}/${token.id}`, { method: 'DELETE' });
      await tokens.reload();
    });
  };

  const failure = action.error ?? tokens.error;

  return (
    <div className="space-y-3">
      {confirm.dialog}
      {failure && <ErrorNotice variant="banner" message={failure.message} details={failure.details} />}

      {created && (
        <div className="rounded-md border border-green-300 dark:border-green-700 bg-green-50 dark:bg-green-900/20 p-3 space-y-2">
          <p className="text-sm text-gray-900 dark:text-gray-100">
            Token <strong>{created.name}</strong> created. Copy it now: it is not shown again.
          </p>
          <div className="flex gap-2">
            <input readOnly value={created.token} aria-label="The new API token" className={`${inputClass} font-mono`} onFocus={(e) => e.target.select()} />
            <CopyButton text={created.token} />
            <Button size="sm" onClick={() => setCreated(null)}>Done</Button>
          </div>
        </div>
      )}

      <form onSubmit={(e) => void create(e)} className="flex flex-wrap items-end gap-3">
        <div className="flex-1 min-w-40">
          <label htmlFor={`token-name-${path}`} className={labelClass}>Name</label>
          <input id={`token-name-${path}`} value={name} onChange={(e) => setName(e.target.value)} className={inputClass} placeholder="What will use it" required maxLength={255} />
        </div>
        <div className="flex-1 min-w-40">
          <label htmlFor={`token-projects-${path}`} className={labelClass}>Limit to projects (optional)</label>
          <ProjectMultiSelect
            id={`token-projects-${path}`}
            value={limit}
            onChange={setLimit}
            options={projects}
            emptyLabel="All of the owner’s projects"
            className={inputClass}
          />
        </div>
        <div>
          <label htmlFor={`token-expires-${path}`} className={labelClass}>Expires (optional)</label>
          <input id={`token-expires-${path}`} type="date" value={expires} onChange={(e) => setExpires(e.target.value)} className={inputClass} />
        </div>
        <Button kind="primary" type="submit" disabled={action.busy || !name.trim()}>Create token</Button>
      </form>
      <p className="text-xs text-gray-500 dark:text-gray-400">
        A token acts as its owner, with the owner&apos;s current role and projects. Limited to projects, it reaches only
        those and can&apos;t be used for GraphQL.
      </p>

      {tokens.rows.length > 0 && (
        <div className="overflow-x-auto">
          <table className="min-w-full">
            <thead>
              <tr>
                <th className={headClass}>Name</th>
                <th className={headClass}>Projects</th>
                <th className={headClass}>Created</th>
                <th className={headClass}>Expires</th>
                <th className={headClass}>Last used</th>
                <th className={headClass}><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
              {tokens.rows.map((t) => (
                <tr key={t.id} className={t.revoked_at ? 'opacity-60' : ''}>
                  <td className={cellClass}>{t.name}{t.revoked_at && ' (revoked)'}</td>
                  <td className={cellClass}>{t.projects ? t.projects.join(', ') : 'All of the owner’s'}</td>
                  <td className={cellClass}>{formatDate(t.created_at)}</td>
                  <td className={cellClass}>{t.expires_at ? formatDate(t.expires_at) : 'Never'}</td>
                  <td className={cellClass}>{formatDate(t.last_used_at)}</td>
                  <td className={`${cellClass} text-right`}>
                    {!t.revoked_at && <Button size="sm" kind="danger" disabled={action.busy} onClick={() => void revoke(t)}>Revoke</Button>}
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

export default TokenList;
