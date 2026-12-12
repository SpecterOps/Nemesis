import { Info } from 'lucide-react';
import { useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import Tooltip from '@/components/shared/Tooltip';
import { apiJson } from '@/utils/api';
import { formatDay } from '@/utils/projectLifecycle';

import { GRANT_STATUS_LABELS, subjectLabel } from './access';
import GrantDialog, { grantsPath } from './GrantDialog';
import {
  Badge, Button, cellClass, headClass, linkClass, NoMatches, SearchBox, useAction, useConfirm, useRows, useSearch,
} from './shared';

/** @typedef {import('./access').Grant} Grant */
/** @typedef {import('./access').Role} Role */

/** @type {Record<import('./access').GrantStatus, 'green' | 'blue' | 'gray'>} */
export const STATUS_TONES = { current: 'green', scheduled: 'blue', ended: 'gray', revoked: 'gray' };

// What the "In retention" column says about a grant
const RETENTION_HELP =
  "After a project's end date its data is kept for the retention period, then permanently deleted. Access normally stops at the end date. A grant that keeps access can still read the data during retention, for people who support or review the project afterwards.";

/**
 * When a grant holds, in words.
 * @param {Grant} grant
 */
export const grantDates = (grant) =>
  `${formatDay(grant.starts_at)} – ${grant.ends_at ? formatDay(grant.ends_at) : 'project end'}`;

/**
 * Who has access: a project's grants and the global access grants that reach it (PROJECT), or the global access grants
 * (PROJECT null). With MANAGE, grants can be given, changed and revoked here; a project's list shows the global
 * grants, when asked to, without those actions (they are managed in Settings › Global project access).
 * @param {{ project: { id: string, name: string } | null, projectEnd?: string | null, manage: boolean,
 *   onChanged?: () => void }} props
 */
const GrantsPanel = ({ project, projectEnd = null, manage, onChanged }) => {
  const [showRevoked, setShowRevoked] = useState(false);
  // In a project: also list who reaches it through access given in every project
  const [showGlobal, setShowGlobal] = useState(false);
  const grants = useRows(
    `${grantsPath(project?.id ?? null)}${showRevoked ? '?include_revoked=true' : ''}`,
    project === null ? "Couldn't load the global access grants" : `Couldn't load who has access to ${project.name}`,
  );
  // Those who give grants (in a project, or global ones) choose whom from /people
  const people = useRows(manage ? '/api/people' : null, "Couldn't load the accounts");
  const groups = useRows(manage ? '/api/people/groups' : null, "Couldn't load the groups");
  const roles = useRows(manage ? '/api/roles' : null, "Couldn't load the roles");
  const projectRoles = /** @type {Role[]} */ (roles.rows).filter((r) => r.kind === 'project');
  const [editing, setEditing] = useState(/** @type {Grant | 'new' | null} */ (null));
  const action = useAction();
  const confirm = useConfirm();

  const reload = async () => {
    await grants.reload();
    onChanged?.();
  };

  /** @param {Grant} grant */
  const revoke = async (grant) => {
    const sure = await confirm.ask({
      title: `Revoke the grant of ${subjectLabel(grant.subject)}?`,
      message: `${grant.role.name}${project === null ? ' in every project' : ` in ${project.name}`} stops at their next request. The grant stays in the history.`,
      confirmLabel: 'Revoke',
    });
    if (!sure) return;
    void action.run("Couldn't revoke the grant", async () => {
      await apiJson(`${grantsPath(project?.id ?? null)}/${grant.id}`, { method: 'DELETE' });
      await reload();
    });
  };

  const failure = action.error ?? grants.error ?? roles.error ?? people.error ?? groups.error;
  const all = /** @type {Grant[]} */ (grants.rows);
  const fromGlobal = project === null ? 0 : all.filter((g) => g.is_global).length;
  const listed = project === null || showGlobal ? all : all.filter((g) => !g.is_global);
  const search = useSearch(listed, (g) => [
    g.subject.name, g.subject.display_name, g.subject.kind === 'group' && 'group', g.role.name, GRANT_STATUS_LABELS[g.status],
    g.is_global && 'global',
  ]);
  const rows = search.shown;

  return (
    <div className="space-y-3">
      {confirm.dialog}
      {editing && (
        <GrantDialog
          project={project}
          projectEnd={projectEnd}
          grant={editing === 'new' ? null : editing}
          roles={projectRoles}
          people={people.rows}
          groups={groups.rows}
          onClose={() => setEditing(null)}
          onSaved={reload}
        />
      )}
      {failure && <ErrorNotice message={failure.message} details={failure.details} />}
      <SearchBox
        label={project === null ? 'Search global access grants' : `Search who has access to ${project.name}`}
        placeholder="Search by person, group, role or status…"
        query={search.query} onChange={search.setQuery} shown={rows.length} total={listed.length}
        action={manage && <Button kind="primary" onClick={() => setEditing('new')}>Give access</Button>}
      />
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <label className="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
            <input type="checkbox" checked={showRevoked} onChange={(e) => setShowRevoked(e.target.checked)} />
            Show revoked grants
          </label>
          {project !== null && (
            <label className="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
              <input type="checkbox" checked={showGlobal} onChange={(e) => setShowGlobal(e.target.checked)} />
              Show global project access ({fromGlobal})
            </label>
          )}
        </div>
      </div>
      {search.query.trim() && rows.length === 0 && <NoMatches query={search.query} />}
      {!grants.loading && listed.length === 0 && (
        <p className="text-sm text-gray-600 dark:text-gray-400">
          {project === null ? 'No one has access to every project.' : 'No one has been given access to this project.'}
        </p>
      )}
      {project !== null && fromGlobal > 0 && !showGlobal && (
        <p className="text-xs text-gray-500 dark:text-gray-400">
          {`${fromGlobal} more ${fromGlobal === 1 ? 'grant allows' : 'grants allow'} project access through `}
          <a href="/settings/global-project-access" className={linkClass}>global project access</a> permissions.
        </p>
      )}
      {rows.length > 0 && (
        <div className="overflow-x-auto">
          <table className="min-w-full">
            <thead>
              <tr>
                <th className={headClass}>Who</th>
                <th className={headClass}>Role</th>
                <th className={headClass}>When</th>
                <th className={headClass}>
                  <span className="inline-flex items-center gap-1">
                    In retention
                    <Tooltip content={<span className="block p-2 font-normal">{RETENTION_HELP}</span>}>
                      <button type="button" aria-label="About access in retention" className="align-middle text-gray-400 hover:text-gray-600 dark:hover:text-gray-200">
                        <Info className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                    </Tooltip>
                  </span>
                </th>
                <th className={headClass}>Status</th>
                <th className={headClass}><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
              {rows.map((g) => {
                // A global access grant in a project's list is managed with the global access grants
                const actionable = manage && g.status !== 'revoked' && (project === null || !g.is_global);
                return (
                  <tr key={g.id} className={g.status === 'revoked' || g.status === 'ended' ? 'opacity-60' : ''}>
                    <td className={cellClass}>
                      <span>{subjectLabel(g.subject)}</span>
                      {project !== null && g.is_global && <Badge tone="amber">Global</Badge>}
                    </td>
                    <td className={cellClass}>{g.role.name}</td>
                    <td className={`${cellClass} whitespace-nowrap`}>{grantDates(g)}</td>
                    <td className={cellClass}>{g.retention_access ? 'Keeps access' : 'Stops'}</td>
                    <td className={cellClass}><Badge tone={STATUS_TONES[g.status]}>{GRANT_STATUS_LABELS[g.status] ?? g.status}</Badge></td>
                    <td className={`${cellClass} text-right whitespace-nowrap space-x-2`}>
                      {actionable && (
                        <>
                          <Button size="sm" disabled={action.busy} onClick={() => setEditing(g)} aria-label={`Edit the grant of ${subjectLabel(g.subject)}`}>Edit</Button>
                          <Button size="sm" kind="subtleDanger" disabled={action.busy} onClick={() => void revoke(g)} aria-label={`Revoke the grant of ${subjectLabel(g.subject)}`}>Revoke</Button>
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

export default GrantsPanel;
