import { useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import { apiJson } from '@/utils/api';
import { formatDay } from '@/utils/projectLifecycle';

import { GRANT_STATUS_LABELS, subjectLabel } from './access';
import GrantDialog, { grantsPath } from './GrantDialog';
import { Badge, Button, cellClass, headClass, useAction, useConfirm, useRows } from './shared';

/** @typedef {import('./access').Grant} Grant */
/** @typedef {import('./access').Role} Role */

/** @type {Record<import('./access').GrantStatus, 'green' | 'blue' | 'gray'>} */
const STATUS_TONES = { current: 'green', scheduled: 'blue', ended: 'gray', revoked: 'gray' };

/**
 * When a grant holds, in words.
 * @param {Grant} grant
 */
export const grantDates = (grant) =>
  `${formatDay(grant.starts_at)} – ${grant.ends_at ? formatDay(grant.ends_at) : 'project end'}`;

/**
 * Who has access: a project's grants and the standing grants that reach it (PROJECT), or the standing grants
 * (PROJECT null). With MANAGE, grants can be given, changed and revoked here; a project's list shows the standing
 * grants without those actions (they are managed in Settings › Standing grants).
 * @param {{ project: string | null, manage: boolean, onChanged?: () => void }} props
 */
const GrantsPanel = ({ project, manage, onChanged }) => {
  const [showRevoked, setShowRevoked] = useState(false);
  const grants = useRows(
    `${grantsPath(project)}${showRevoked ? '?include_revoked=true' : ''}`,
    project === null ? "Couldn't load the standing grants" : `Couldn't load who has access to ${project}`,
  );
  // Those who give grants (in a project, or standing ones) choose whom from /people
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
      message: `${grant.role.name}${project === null ? ' in every project' : ` in ${project}`} stops at their next request. The grant stays in the history.`,
      confirmLabel: 'Revoke',
    });
    if (!sure) return;
    void action.run("Couldn't revoke the grant", async () => {
      await apiJson(`${grantsPath(project)}/${grant.id}`, { method: 'DELETE' });
      await reload();
    });
  };

  const failure = action.error ?? grants.error ?? roles.error ?? people.error ?? groups.error;
  const rows = /** @type {Grant[]} */ (grants.rows);

  return (
    <div className="space-y-3">
      {confirm.dialog}
      {editing && (
        <GrantDialog
          project={project}
          grant={editing === 'new' ? null : editing}
          roles={projectRoles}
          people={people.rows}
          groups={groups.rows}
          onClose={() => setEditing(null)}
          onSaved={reload}
        />
      )}
      {failure && <ErrorNotice message={failure.message} details={failure.details} />}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label className="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
          <input type="checkbox" checked={showRevoked} onChange={(e) => setShowRevoked(e.target.checked)} />
          Show revoked grants
        </label>
        {manage && <Button size="sm" kind="primary" onClick={() => setEditing('new')}>Give access</Button>}
      </div>
      {!grants.loading && rows.length === 0 && (
        <p className="text-sm text-gray-600 dark:text-gray-400">{project === null ? 'No standing grants.' : 'No one has access yet.'}</p>
      )}
      {rows.length > 0 && (
        <div className="overflow-x-auto">
          <table className="min-w-full">
            <thead>
              <tr>
                <th className={headClass}>Who</th>
                <th className={headClass}>Role</th>
                <th className={headClass}>When</th>
                <th className={headClass}>In retention</th>
                <th className={headClass}>Status</th>
                <th className={headClass}><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
              {rows.map((g) => {
                // A standing grant in a project's list is managed with the standing grants
                const actionable = manage && g.status !== 'revoked' && (project === null || !g.standing);
                return (
                  <tr key={g.id} className={g.status === 'revoked' || g.status === 'ended' ? 'opacity-60' : ''}>
                    <td className={cellClass}>
                      <span>{subjectLabel(g.subject)}</span>
                      {project !== null && g.standing && <Badge tone="amber">Standing</Badge>}
                    </td>
                    <td className={cellClass}>{g.role.name}</td>
                    <td className={`${cellClass} whitespace-nowrap`}>{grantDates(g)}</td>
                    <td className={cellClass}>{g.retention_access ? 'Keeps access' : 'Stops'}</td>
                    <td className={cellClass}><Badge tone={STATUS_TONES[g.status]}>{GRANT_STATUS_LABELS[g.status] ?? g.status}</Badge></td>
                    <td className={`${cellClass} text-right whitespace-nowrap space-x-2`}>
                      {actionable && (
                        <>
                          <Button size="sm" disabled={action.busy} onClick={() => setEditing(g)} aria-label={`Change the grant of ${subjectLabel(g.subject)}`}>Change</Button>
                          <Button size="sm" kind="danger" disabled={action.busy} onClick={() => void revoke(g)} aria-label={`Revoke the grant of ${subjectLabel(g.subject)}`}>Revoke</Button>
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
