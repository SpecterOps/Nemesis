import { useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import Dialog from '@/components/ui/dialog';
import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';
import { endOfDay, formatDay, toDateInput } from '@/utils/projectLifecycle';

import { groupItem, personItem, projectPath, roleItem, startOfDay, subjectLabel } from './access';
import { RolePermissionsDialog } from './PermissionEditor';
import { Button, DateInput, labelClass, PickList, useAction } from './shared';

/** @typedef {import('./access').Grant} Grant */
/** @typedef {import('./access').Role} Role */
/** @typedef {import('./access').Person} Person */
/** @typedef {import('./access').Group} Group */

/**
 * Where a grant is created: a project's grants (by the project's id), the global access grants (every project), or
 * the system-role grants (KIND 'system', no project).
 * @param {string | null} projectId
 * @param {import('./access').GrantKind} [kind]
 */
export const grantsPath = (projectId, kind = 'project') => {
  if (kind === 'system') return '/api/system-access';
  return projectId === null ? '/api/global-project-access' : `${projectPath(projectId)}/grants`;
};

// A picked subject's id in the picker: its kind and id, as accounts and groups share the list
const USER = 'user:';
const GROUP = 'group:';

/**
 * Give grants, or change one: accounts and groups, picked from a searchable list (each gets a grant of its own), a
 * project role, from and until, and whether it keeps access while the project is in retention. A new grant runs from today until the project's end (PROJECTEND). Until on the
 * project's end day is sent as no end: the grant then follows the project's end if it moves. Empty dates: from now,
 * until the project ends (global access grants: each project's own end).
 * KIND 'system' (PROJECT null): a system role instead, with no end when the end is empty, and no retention: no
 * project ends.
 * @param {{ project: { id: string, name: string } | null, projectEnd?: string | null, kind?: import('./access').GrantKind,
 *   grant: Grant | null, roles: Role[], people: Person[], groups: Group[], onClose: () => void,
 *   onSaved: () => Promise<void> }} props
 */
const GrantDialog = ({ project, projectEnd = null, kind: grantKind = 'project', grant, roles, people, groups, onClose, onSaved }) => {
  const system = grantKind === 'system';
  const today = toDateInput(new Date().toISOString());
  const endDay = toDateInput(projectEnd ?? '');
  // An end on the project's end day, or none, shows as the project's end
  const initialUntil = grant?.ends_at ? toDateInput(grant.ends_at) : endDay;
  const [picked, setPicked] = useState(/** @type {string[]} */ ([]));
  // Giving to several: what failed, one per subject that didn't get its grant
  const [failures, setFailures] = useState(/** @type {import('@/utils/failure').Failure[]} */ ([]));
  const [giving, setGiving] = useState(false);
  const [roleId, setRoleId] = useState(grant?.role.id ?? '');
  const [from, setFrom] = useState(grant ? toDateInput(grant.starts_at) : today);
  const [until, setUntil] = useState(initialUntil);
  const [retention, setRetention] = useState(grant?.retention_access ?? false);
  // Once the user sets it, choosing another role no longer changes it
  const [retentionTouched, setRetentionTouched] = useState(grant !== null);
  const [problem, setProblem] = useState('');
  // A new grant in two steps, each with a list of its own to search: who gets it, then the role and dates. A grant
  // being changed keeps its subject: the second step only.
  const [step, setStep] = useState(/** @type {'who' | 'what'} */ (grant ? 'what' : 'who'));
  // The role whose permissions are shown over the dialog
  const [viewing, setViewing] = useState(/** @type {Role | null} */ (null));
  const action = useAction();
  const where = project === null ? 'every project' : project.name;

  // Accounts first, then groups; disabled accounts can't get a grant
  const items = [
    ...people.filter((p) => !p.disabled).map((p) => personItem(p, `${USER}${p.id}`)),
    ...groups.map((g) => groupItem(g, `${GROUP}${g.id}`)),
  ];
  const labels = new Map(items.map((item) => [item.id, item.label]));
  const busy = action.busy || giving;

  /** @param {string} id */
  const chooseRole = (id) => {
    setRoleId(id);
    const role = roles.find((r) => r.id === id);
    if (role && !retentionTouched) setRetention(role.retention_access_default);
  };

  /** @param {import('react').FormEvent} e */
  const save = async (e) => {
    e.preventDefault();
    if (!grant && picked.length === 0) return setProblem('Choose an account or a group.');
    if (step === 'who') {
      setProblem('');
      return setStep('what');
    }
    if (!roleId) return setProblem('Choose a role.');
    if (from && !startOfDay(from)) return setProblem('Choose a valid start date.');
    if (until && !endOfDay(until)) return setProblem('Choose a valid end date.');
    // A new grant from today starts now
    const startsAt = from && !(grant === null && from === today) ? startOfDay(from) : null;
    // Until the project's end day: no end of its own, so it follows the project's (a system grant: no end)
    const endsAt = until && until !== endDay ? endOfDay(until) : null;
    if (from && until && until < from) return setProblem('The grant must end after it starts.');
    setProblem('');

    /** @type {Record<string, unknown>} */
    const body = {};
    if (grant) {
      if (roleId !== grant.role.id) body.role_id = roleId;
      if (from !== toDateInput(grant.starts_at) && startsAt) body.starts_at = startsAt;
      // Cleared: until the project ends (a system grant: no end)
      if (until !== initialUntil) body.ends_at = endsAt;
      if (!system && retention !== grant.retention_access) body.retention_access = retention;
      if (Object.keys(body).length === 0) return onClose();
    } else {
      body.role_id = roleId;
      if (startsAt) body.starts_at = startsAt;
      if (endsAt) body.ends_at = endsAt;
      // The server refuses retention on a system grant
      if (!system) body.retention_access = retention;
      return give(body);
    }
    const ok = await action.run("Couldn't change the grant", async () => {
      await apiJson(`${grantsPath(project?.id ?? null, grantKind)}/${grant.id}`, { method: 'PATCH', body });
      await onSaved();
    });
    if (ok) onClose();
    return undefined;
  };

  /**
   * A grant of BODY to each picked subject, one request each. Those that fail stay picked, with why, to try again;
   * the rest are given and listed.
   * @param {Record<string, unknown>} body
   */
  const give = async (body) => {
    setGiving(true);
    setFailures([]);
    action.clear();
    const path = grantsPath(project?.id ?? null, grantKind);
    /** @type {string[]} */
    const left = [];
    /** @type {import('@/utils/failure').Failure[]} */
    const failed = [];
    for (const id of picked) {
      const user = id.startsWith(USER);
      const subjectId = id.slice((user ? USER : GROUP).length);
      try {
        await apiJson(path, { method: 'POST', body: { ...body, [user ? 'user_id' : 'group_id']: subjectId } });
      } catch (e) {
        left.push(id);
        failed.push(reportFailure(e, `Couldn't grant access to ${labels.get(id) ?? subjectId}`));
      }
    }
    if (left.length < picked.length) {
      try {
        await onSaved();
      } catch (e) {
        failed.push(reportFailure(e, "Couldn't reload the grants"));
      }
    }
    setGiving(false);
    if (failed.length === 0) return onClose();
    setPicked(left);
    setFailures(failed);
    return undefined;
  };


  return (
    <Dialog open onOpenChange={onClose} size="lg">
      {viewing && <RolePermissionsDialog key={viewing.id} role={viewing} onClose={() => setViewing(null)} />}
      <form onSubmit={(e) => void save(e)} noValidate className="space-y-4">
        <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">
          {grant ? `Edit the grant of ${subjectLabel(grant.subject)}` : system ? 'Grant a system role' : `Grant access to ${where}`}
        </h2>
        {step === 'who' ? (
          <fieldset className="space-y-3">
            <legend className={labelClass}>Grant it to</legend>
            <PickList
              label="Search accounts and groups" placeholder="Search by username, name, email or group…"
              empty="No accounts or groups to grant access to." items={items} picked={picked}
              onChange={(ids) => { setPicked(ids); setProblem(''); }}
            />
            {picked.length > 0 && <p className="text-sm text-gray-600 dark:text-gray-400">{picked.length} selected: each gets a grant of its own</p>}
          </fieldset>
        ) : (
          <>
            {!grant && (
              <div className="flex items-start justify-between gap-3 text-sm text-gray-700 dark:text-gray-300">
                <p className="min-w-0">For {picked.map((id) => labels.get(id) ?? id).join(', ')}</p>
                <button type="button" onClick={() => { setStep('who'); setProblem(''); }} disabled={busy} className="shrink-0 text-blue-600 dark:text-blue-400 hover:underline">
                  Change who
                </button>
              </div>
            )}
            <fieldset className="space-y-3">
              <legend className={labelClass}>{system ? 'System role' : 'Project role'}</legend>
              <PickList
                single label="Search roles" placeholder="Search by name or description…"
                empty={system ? 'No roles you can grant.' : 'No project roles.'}
                items={roles.map(roleItem)} picked={roleId ? [roleId] : []}
                onChange={([id]) => { if (id) chooseRole(id); setProblem(''); }}
                renderAction={(item) => (
                  <button
                    type="button" onClick={() => setViewing(roles.find((r) => r.id === item.id) ?? null)}
                    aria-label={`Permissions of ${item.name}`} className="text-xs text-blue-600 dark:text-blue-400 hover:underline"
                  >
                    Permissions
                  </button>
                )}
              />
              {system && <p className="text-xs text-gray-500 dark:text-gray-400">Only the roles whose permissions you hold yourself.</p>}
            </fieldset>
        <div className="flex gap-3">
          <div className="flex-1">
            <label htmlFor="grant-from" className={labelClass}>From</label>
            <DateInput id="grant-from" value={from} onChange={(e) => setFrom(e.target.value)} />
          </div>
          <div className="flex-1">
            <div className="flex items-baseline justify-between gap-2">
              <label htmlFor="grant-until" className={labelClass}>Until</label>
              {endDay && (
                <button
                  type="button" onClick={() => setUntil(endDay)} disabled={until === endDay}
                  className="text-xs text-blue-600 dark:text-blue-400 hover:underline disabled:text-gray-400 disabled:no-underline dark:disabled:text-gray-500"
                >
                  Project end
                </button>
              )}
            </div>
            <DateInput id="grant-until" value={until} onChange={(e) => setUntil(e.target.value)} />
          </div>
        </div>
        <p className="text-xs text-gray-500 dark:text-gray-400">
          {system
            ? 'Empty: from now, with no end.'
            : endDay
              ? `The project ends ${formatDay(projectEnd)}. A grant until that day follows the project's end if it moves.`
              : `Empty: from now, until the project ends${project === null ? ' (each project its own end)' : ''}.`}
        </p>
        {!system && (
          <label className="flex items-start gap-2 text-sm text-gray-900 dark:text-gray-100">
            <input
              type="checkbox" className="mt-1" checked={retention}
              onChange={(e) => { setRetention(e.target.checked); setRetentionTouched(true); }}
            />
            <span>Keeps access during retention, after the project ends and until its data is deleted</span>
          </label>
        )}
          </>
        )}
        {problem && <ErrorNotice variant="field" message={problem} />}
        {action.error && <ErrorNotice message={action.error.message} details={action.error.details} />}
        {failures.map((f) => <ErrorNotice key={f.message} message={f.message} details={f.details} />)}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose} disabled={busy}>Cancel</Button>
          <Button kind="primary" type="submit" disabled={busy}>{grant ? 'Save' : step === 'who' ? 'Next' : 'Grant access'}</Button>
        </div>
      </form>
    </Dialog>
  );
};

export default GrantDialog;
