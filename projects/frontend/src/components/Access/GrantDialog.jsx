import { useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import Dialog from '@/components/ui/dialog';
import { apiJson } from '@/utils/api';
import { endOfDay, formatDay, toDateInput } from '@/utils/projectLifecycle';

import { personLabel, projectPath, startOfDay, subjectLabel } from './access';
import { Button, DateInput, inputClass, labelClass, useAction } from './shared';

/** @typedef {import('./access').Grant} Grant */
/** @typedef {import('./access').Role} Role */
/** @typedef {import('./access').Person} Person */
/** @typedef {import('./access').Group} Group */

/**
 * Where a grant is created: a project's grants (by the project's id), or the global access grants (every project).
 * @param {string | null} projectId
 */
export const grantsPath = (projectId) => (projectId === null ? '/api/global-project-access' : `${projectPath(projectId)}/grants`);

/**
 * Give a grant, or change one: an account or a group, a project role, from and until, and whether it keeps access
 * while the project is in retention. A new grant runs from today until the project's end (PROJECTEND). Until on the
 * project's end day is sent as no end: the grant then follows the project's end if it moves. Empty dates: from now,
 * until the project ends (global access grants: each project's own end).
 * @param {{ project: { id: string, name: string } | null, projectEnd?: string | null, grant: Grant | null, roles: Role[], people: Person[],
 *   groups: Group[], onClose: () => void, onSaved: () => Promise<void> }} props
 */
const GrantDialog = ({ project, projectEnd = null, grant, roles, people, groups, onClose, onSaved }) => {
  const today = toDateInput(new Date().toISOString());
  const endDay = toDateInput(projectEnd ?? '');
  // An end on the project's end day, or none, shows as the project's end
  const initialUntil = grant?.ends_at ? toDateInput(grant.ends_at) : endDay;
  const [kind, setKind] = useState(/** @type {'user' | 'group'} */ (grant?.subject.kind ?? 'user'));
  const [subject, setSubject] = useState('');
  const [roleId, setRoleId] = useState(grant?.role.id ?? '');
  const [from, setFrom] = useState(grant ? toDateInput(grant.starts_at) : today);
  const [until, setUntil] = useState(initialUntil);
  const [retention, setRetention] = useState(grant?.retention_access ?? false);
  // Once the user sets it, choosing another role no longer changes it
  const [retentionTouched, setRetentionTouched] = useState(grant !== null);
  const [problem, setProblem] = useState('');
  const action = useAction();
  const where = project === null ? 'every project' : project.name;

  /** @param {string} id */
  const chooseRole = (id) => {
    setRoleId(id);
    const role = roles.find((r) => r.id === id);
    if (role && !retentionTouched) setRetention(role.retention_access_default);
  };

  /** @param {import('react').FormEvent} e */
  const save = async (e) => {
    e.preventDefault();
    if (!grant && !subject) return setProblem(kind === 'user' ? 'Choose an account.' : 'Choose a group.');
    if (!roleId) return setProblem('Choose a role.');
    if (from && !startOfDay(from)) return setProblem('Choose a valid start date.');
    if (until && !endOfDay(until)) return setProblem('Choose a valid end date.');
    // A new grant from today starts now
    const startsAt = from && !(grant === null && from === today) ? startOfDay(from) : null;
    // Until the project's end day: no end of its own, so it follows the project's
    const endsAt = until && until !== endDay ? endOfDay(until) : null;
    if (from && until && until < from) return setProblem('The grant must end after it starts.');
    setProblem('');

    /** @type {Record<string, unknown>} */
    const body = {};
    if (grant) {
      if (roleId !== grant.role.id) body.role_id = roleId;
      if (from !== toDateInput(grant.starts_at) && startsAt) body.starts_at = startsAt;
      // Cleared: until the project ends
      if (until !== initialUntil) body.ends_at = endsAt;
      if (retention !== grant.retention_access) body.retention_access = retention;
      if (Object.keys(body).length === 0) return onClose();
    } else {
      body[kind === 'user' ? 'user_id' : 'group_id'] = subject;
      body.role_id = roleId;
      if (startsAt) body.starts_at = startsAt;
      if (endsAt) body.ends_at = endsAt;
      body.retention_access = retention;
    }
    const ok = await action.run(grant ? "Couldn't change the grant" : "Couldn't give the grant", async () => {
      await apiJson(grant ? `${grantsPath(project?.id ?? null)}/${grant.id}` : grantsPath(project?.id ?? null), { method: grant ? 'PATCH' : 'POST', body });
      await onSaved();
    });
    if (ok) onClose();
    return undefined;
  };

  const choices = kind === 'user' ? people.filter((p) => !p.disabled) : groups;

  return (
    <Dialog open onOpenChange={onClose}>
      <form onSubmit={(e) => void save(e)} noValidate className="space-y-4">
        <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">
          {grant ? `Change the grant of ${subjectLabel(grant.subject)}` : `Give access to ${where}`}
        </h2>
        {!grant && (
          <>
            <fieldset className="flex gap-4 text-sm text-gray-900 dark:text-gray-100">
              <legend className="sr-only">Give it to</legend>
              <label className="flex items-center gap-2">
                <input type="radio" name="grant-kind" checked={kind === 'user'} onChange={() => { setKind('user'); setSubject(''); }} />
                An account
              </label>
              <label className="flex items-center gap-2">
                <input type="radio" name="grant-kind" checked={kind === 'group'} onChange={() => { setKind('group'); setSubject(''); }} />
                A group
              </label>
            </fieldset>
            <div>
              <label htmlFor="grant-subject" className={labelClass}>{kind === 'user' ? 'Account' : 'Group'}</label>
              <select id="grant-subject" value={subject} onChange={(e) => setSubject(e.target.value)} className={inputClass}>
                <option value="">{choices.length === 0 ? `No ${kind === 'user' ? 'accounts' : 'groups'} to choose` : 'Choose...'}</option>
                {kind === 'user'
                  ? people.filter((p) => !p.disabled).map((p) => <option key={p.id} value={p.id}>{personLabel(p)}</option>)
                  : groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
              </select>
            </div>
          </>
        )}
        <div>
          <label htmlFor="grant-role" className={labelClass}>Project role</label>
          <select id="grant-role" value={roleId} onChange={(e) => chooseRole(e.target.value)} className={inputClass}>
            <option value="">Choose...</option>
            {roles.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
          </select>
          {roles.find((r) => r.id === roleId)?.description && (
            <p className="mt-1 text-xs text-gray-500 dark:text-gray-400">{roles.find((r) => r.id === roleId)?.description}</p>
          )}
        </div>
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
          {endDay
            ? `The project ends ${formatDay(projectEnd)}. A grant until that day follows the project's end if it moves.`
            : `Empty: from now, until the project ends${project === null ? ' (each project its own end)' : ''}.`}
        </p>
        <label className="flex items-start gap-2 text-sm text-gray-900 dark:text-gray-100">
          <input
            type="checkbox" className="mt-1" checked={retention}
            onChange={(e) => { setRetention(e.target.checked); setRetentionTouched(true); }}
          />
          <span>Keeps access during retention, after the project ends and until its data is deleted</span>
        </label>
        {problem && <ErrorNotice variant="field" message={problem} />}
        {action.error && <ErrorNotice message={action.error.message} details={action.error.details} />}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose} disabled={action.busy}>Cancel</Button>
          <Button kind="primary" type="submit" disabled={action.busy}>{grant ? 'Save' : 'Give access'}</Button>
        </div>
      </form>
    </Dialog>
  );
};

export default GrantDialog;
