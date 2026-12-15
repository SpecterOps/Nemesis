// A project's name, description, dates and data: renaming and describing it, the start and end dates and retention
// period, and deleting the data now.
import { AlertTriangle, Pencil } from 'lucide-react';
import { useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import Dialog from '@/components/ui/dialog';
import { apiJson } from '@/utils/api';
import {
  dataDeletionDate, datesEditable, DEFAULT_RAW_RETENTION_DAYS, deletionText, endOfDay,
  endText, formatDay, toDateInput,
} from '@/utils/projectLifecycle';

import { projectPath, startOfDay } from './access';
import { Button, DateInput, inputClass, labelClass, requiredLabelClass, useAction } from './shared';

/** @typedef {import('@/utils/projectLifecycle').Project} Project */
/** @typedef {import('@/utils/failure').Failure} Failure */

/**
 * A retention field's text as a number of days: undefined when left empty, null when it isn't a whole number.
 * @param {string} text
 * @returns {number | null | undefined}
 */
export const parseDays = (text) => {
  const trimmed = text.trim();
  if (!trimmed) return undefined;
  return /^\d{1,6}$/.test(trimmed) ? Number(trimmed) : null;
};

export const RETENTION_PROBLEM = 'Enter how long to keep the data as a whole number of days.';
/** @param {number} retained the days the anonymized records are kept: not a field of these forms */
export const retentionOrderProblem = (retained) => `The data can't be kept for more than ${retained} days, the time its anonymized records are kept.`;

/**
 * A project's dates and how long its data is kept, as fields of a form: the start date only where one is given. How
 * long the anonymized records are kept is not asked: the deployment's setting. `ids` keeps the labels of two forms on
 * the page apart; `placeholders` shows what an empty retention field means; `disabled` shows them without editing.
 * @param {{ ids: string, startDate?: string, endDate: string, raw: string, placeholders?: boolean, disabled?: boolean,
 *   onChange: (field: 'startDate' | 'endDate' | 'raw', value: string) => void }} props
 */
export const LifetimeFields = ({ ids, startDate, endDate, raw, placeholders = false, disabled = false, onChange }) => (
  <>
    {startDate !== undefined && (
      <div>
        <label htmlFor={`${ids}-start`} className={requiredLabelClass}>Start date</label>
        <DateInput id={`${ids}-start`} value={startDate} onChange={(e) => onChange('startDate', e.target.value)} required disabled={disabled} />
      </div>
    )}
    <div>
      <label htmlFor={`${ids}-end`} className={requiredLabelClass}>End date</label>
      <DateInput id={`${ids}-end`} value={endDate} onChange={(e) => onChange('endDate', e.target.value)} required disabled={disabled} />
    </div>
    <div>
      <label htmlFor={`${ids}-raw`} className={labelClass}>Keep data for (days after the end)</label>
      <input
        id={`${ids}-raw`} type="number" min="0" max="365" step="1" value={raw} onChange={(e) => onChange('raw', e.target.value)} disabled={disabled}
        className={inputClass} placeholder={placeholders ? String(DEFAULT_RAW_RETENTION_DAYS) : undefined}
      />
    </div>
  </>
);

/**
 * Ask before deleting a project's data: the user types the project's name to go on.
 * @param {{ name: string, title: string, message: string, confirmLabel: string, busy: boolean, failure: Failure | null,
 *   onConfirm: () => void, onCancel: () => void }} props
 */
const NameConfirmation = ({ name, title, message, confirmLabel, busy, failure, onConfirm, onCancel }) => {
  const [typed, setTyped] = useState('');
  /** @param {import('react').FormEvent} e */
  const submit = (e) => {
    e.preventDefault();
    if (typed === name) onConfirm();
  };
  return (
    <form onSubmit={submit} className="space-y-4 p-2">
      <div className="flex flex-col items-center text-center">
        <AlertTriangle className="w-12 h-12 text-red-500 mb-2" aria-hidden="true" />
        <h2 className="text-xl font-semibold text-gray-900 dark:text-gray-100">{title}</h2>
        <p className="text-gray-600 dark:text-gray-400 mt-2">{message}</p>
      </div>
      <div>
        <label htmlFor="confirm-project-name" className={labelClass}>
          Type <span className="font-mono">{name}</span> to confirm
        </label>
        <input id="confirm-project-name" value={typed} onChange={(e) => setTyped(e.target.value)} className={inputClass} autoComplete="off" />
      </div>
      {failure && <ErrorNotice message={failure.message} details={failure.details} />}
      <div className="flex justify-center gap-4">
        <Button onClick={onCancel} disabled={busy}>Cancel</Button>
        <Button kind="danger" type="submit" disabled={busy || typed !== name}>{confirmLabel}</Button>
      </div>
    </form>
  );
};

/**
 * Why a project name can't be used ('' when it can): the server's rule, checked before it is asked. Whether another
 * project has it, only the server knows (409).
 * @param {string} name trimmed
 */
export const projectNameProblem = (name) => {
  if (!name) return 'Enter a name.';
  if (name.includes('/')) return "A project name can't contain a slash (/).";
  return '';
};

/** Why dates that bring the data's deletion forward can't be saved by someone without project:DeleteData. */
export const SOONER_DELETION_PROBLEM =
  "These dates delete the project's data sooner, which needs project:DeleteData: keep the data until the same day or later, or ask someone who may delete it.";

/**
 * A project's name, description, start and end dates and retention period as a form (project:ManageDates), its
 * fields locked until Edit: Save sends what changed, Cancel puts them back. Dates that leave its data due for deletion
 * already are only saved after the user types the project's current name. Without DELETEDATA (project:DeleteData),
 * dates that bring the data's deletion forward are refused here, as the server refuses them. The end date stays where
 * it is when the start moves.
 * @param {{ project: Project, deleteData: boolean, onSaved: () => Promise<void> }} props
 */
const LifetimeForm = ({ project, deleteData, onSaved }) => {
  const saved = {
    name: project.name, description: project.description ?? '', startDate: toDateInput(project.starts_at),
    endDate: toDateInput(project.ends_at), raw: String(project.raw_retention_days),
  };
  const [fields, setFields] = useState(saved);
  const [editing, setEditing] = useState(false);
  const [problem, setProblem] = useState('');
  // The change waiting for the user to type the project's name
  const [unconfirmed, setUnconfirmed] = useState(/** @type {Record<string, unknown> | null} */ (null));
  const action = useAction();
  const changed = Object.keys(saved).some((k) => fields[/** @type {keyof typeof saved} */ (k)] !== saved[/** @type {keyof typeof saved} */ (k)]);

  /** @param {Record<string, unknown>} body */
  const send = async (body) => {
    const ok = await action.run(`Couldn't save ${project.name}`, async () => {
      await apiJson(projectPath(project.id), { method: 'PATCH', body });
      await onSaved();
    });
    if (ok) {
      setUnconfirmed(null);
      setEditing(false);
    }
  };

  const cancel = () => {
    setFields(saved);
    setProblem('');
    action.clear();
    setEditing(false);
  };

  /** @param {import('react').FormEvent} e */
  const save = (e) => {
    e.preventDefault();
    const startsAt = startOfDay(fields.startDate);
    const endsAt = endOfDay(fields.endDate);
    const raw = parseDays(fields.raw);
    const retained = project.retained_retention_days;
    const newName = fields.name.trim();
    const nameProblem = projectNameProblem(newName);
    if (nameProblem) return setProblem(nameProblem);
    if (!startsAt) return setProblem('Choose a start date.');
    if (!endsAt) return setProblem('Choose an end date.');
    if (fields.endDate < fields.startDate) return setProblem("The end date can't be before the start date.");
    if (raw == null) return setProblem(RETENTION_PROBLEM);
    if (retained < raw) return setProblem(retentionOrderProblem(retained));
    setProblem('');

    /** @type {Record<string, unknown>} */
    const body = {};
    if (newName !== project.name) body.name = newName;
    const description = fields.description.trim();
    if (description !== (project.description ?? '')) body.description = description;
    // The stored dates keep their time of day unless another day is chosen
    if (fields.startDate !== saved.startDate) body.starts_at = startsAt;
    const dayChanged = fields.endDate !== saved.endDate;
    if (dayChanged) body.ends_at = endsAt;
    if (raw !== project.raw_retention_days) body.raw_retention_days = raw;
    if (Object.keys(body).length === 0) return setEditing(false);

    const deletion = dataDeletionDate(dayChanged ? endsAt : project.ends_at, raw);
    const movesDeletion = 'ends_at' in body || 'raw_retention_days' in body;
    const current = dataDeletionDate(project.ends_at, project.raw_retention_days);
    if (movesDeletion && !deleteData && deletion && current && deletion.getTime() < current.getTime()) {
      return setProblem(SOONER_DELETION_PROBLEM);
    }
    if (deletion && deletion.getTime() <= Date.now()) return setUnconfirmed(body);
    return void send(body);
  };

  return (
    <form onSubmit={save} noValidate aria-label="Project settings" className="space-y-3">
      {unconfirmed && (
        <Dialog open onOpenChange={() => setUnconfirmed(null)}>
          <NameConfirmation
            name={project.name}
            title={`Delete the data in ${project.name}?`}
            message={`With these dates the data in ${project.name} is already due to be deleted. Saving deletes it now, and it can't be recovered.`}
            confirmLabel="Save and delete data"
            busy={action.busy}
            failure={action.error}
            onConfirm={() => void send({ ...unconfirmed, confirm_name: project.name })}
            onCancel={() => {
              action.clear();
              setUnconfirmed(null);
            }}
          />
        </Dialog>
      )}
      <div className="flex flex-wrap items-end gap-3">
        <div className="flex-1 min-w-48 max-w-sm">
          <label htmlFor="edit-project-name" className={requiredLabelClass}>Name</label>
          <input
            id="edit-project-name" value={fields.name} onChange={(e) => setFields({ ...fields, name: e.target.value })}
            className={inputClass} required maxLength={255} disabled={!editing}
          />
        </div>
        <div className="flex-[2] min-w-48">
          <label htmlFor="edit-project-description" className={labelClass}>Description</label>
          <input
            id="edit-project-description" value={fields.description}
            onChange={(e) => setFields({ ...fields, description: e.target.value })}
            className={inputClass} maxLength={2000} disabled={!editing}
          />
        </div>
      </div>
      <div className="flex flex-wrap items-end gap-3">
        <LifetimeFields
          ids="edit-project" startDate={fields.startDate} endDate={fields.endDate} raw={fields.raw} disabled={!editing}
          onChange={(field, value) => setFields((current) => ({ ...current, [field]: value }))}
        />
      </div>
      {problem && <ErrorNotice variant="field" message={problem} />}
      {!unconfirmed && action.error && <ErrorNotice message={action.error.message} details={action.error.details} />}
      <div className="flex justify-end gap-2">
        {editing ? (
          <>
            <Button size="sm" disabled={action.busy} onClick={cancel}>Cancel</Button>
            <Button size="sm" kind="primary" type="submit" disabled={!changed || action.busy}>Save</Button>
          </>
        ) : (
          <Button size="sm" icon={Pencil} onClick={() => setEditing(true)}>Edit</Button>
        )}
      </div>
    </form>
  );
};

/**
 * Delete a project's data now instead of at the end of its retention period, after the user types its name.
 * @param {{ project: Project, onClose: () => void, onDone: () => Promise<void> }} props
 */
const DeleteDataDialog = ({ project, onClose, onDone }) => {
  const action = useAction();
  const expunge = async () => {
    const ok = await action.run(`Couldn't delete the data in ${project.name}`, async () => {
      await apiJson(`${projectPath(project.id)}/expunge`, { method: 'POST', body: { confirm_name: project.name } });
      await onDone();
    });
    if (ok) onClose();
  };
  return (
    <Dialog open onOpenChange={onClose}>
      <NameConfirmation
        name={project.name}
        title={`Delete the data in ${project.name}?`}
        message="Every file and result in this project is permanently deleted, starting now. The project takes no new data afterwards. This can't be undone."
        confirmLabel="Delete data now"
        busy={action.busy}
        failure={action.error}
        onConfirm={() => void expunge()}
        onCancel={onClose}
      />
    </Dialog>
  );
};

/**
 * A project's dates and retention: a form to rename the project and change them (project:ManageDates; bringing the
 * data's deletion forward also needs project:DeleteData, which the server checks), or what they are to anyone else.
 * The form starts afresh whenever the saved values change.
 * @param {{ project: Project, onSaved: () => Promise<void> }} props
 */
const ProjectSettings = ({ project, onSaved }) => {
  const held = project.permissions ?? [];
  const open = datesEditable(project);
  const manageDates = open && held.includes('project:ManageDates');
  const deleteData = open && held.includes('project:DeleteData');
  return (
    <div className="space-y-3">
      {manageDates ? (
        <LifetimeForm
          key={`${project.name}|${project.description}|${project.starts_at}|${project.ends_at}|${project.raw_retention_days}`}
          project={project} deleteData={deleteData} onSaved={onSaved}
        />
      ) : (
        <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
          <dt className="text-gray-500 dark:text-gray-400">Start</dt>
          <dd className="text-gray-900 dark:text-gray-100">{formatDay(project.starts_at)}</dd>
          <dt className="text-gray-500 dark:text-gray-400">End</dt>
          <dd className="text-gray-900 dark:text-gray-100">{endText(project)}</dd>
          <dt className="text-gray-500 dark:text-gray-400">Data kept for</dt>
          <dd className="text-gray-900 dark:text-gray-100">{project.raw_retention_days} days after the end</dd>
        </dl>
      )}
      <p className="text-xs text-gray-500 dark:text-gray-400">
        Created {formatDay(project.created_at)}. It takes new data until its end date; its data is deleted when the
        retention period after that is over ({deletionText(project, 'raw')}).
        {manageDates && !deleteData && (
          " You can move the dates but not bring the data's deletion forward: ending the project sooner or keeping its data for less time needs someone who may delete it."
        )}
      </p>
    </div>
  );
};

/**
 * Deleting a project's data now, at the bottom of its page, for those who may (project:DeleteData) while its data
 * stays.
 * @param {{ project: Project, onDone: () => Promise<void> }} props
 */
export const DeleteData = ({ project, onDone }) => {
  const [deleting, setDeleting] = useState(false);
  if (!datesEditable(project) || !(project.permissions ?? []).includes('project:DeleteData')) return null;
  return (
    <section aria-label="Delete project data" className="rounded-lg border border-red-300 dark:border-red-800 p-6 flex flex-wrap sm:flex-nowrap items-center justify-between gap-4">
      {deleting && <DeleteDataDialog project={project} onClose={() => setDeleting(false)} onDone={onDone} />}
      <div className="min-w-0 flex-1">
        <h3 className="text-lg font-semibold text-red-700 dark:text-red-400">Delete project data</h3>
        <p className="text-sm text-gray-600 dark:text-gray-400">
          Permanently deletes every file and result in the project now, instead of when its retention period ends. It takes no new data afterwards.
        </p>
      </div>
      <Button size="sm" kind="danger" className="ml-auto shrink-0" onClick={() => setDeleting(true)}>Delete project data now</Button>
    </section>
  );
};

export default ProjectSettings;
