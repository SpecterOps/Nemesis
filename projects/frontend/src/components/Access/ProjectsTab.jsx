import { FolderOpen, FolderPlus } from 'lucide-react';
import { useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';
import {
  DEFAULT_RAW_RETENTION_DAYS, DEFAULT_RETAINED_RETENTION_DAYS, deletionText, endOfDay, endText, formatDay, phaseLabel,
} from '@/utils/projectLifecycle';

import { personLabel } from './access';
import ProjectDetail from './ProjectDetail';
import { LifetimeFields, parseDays, RETENTION_ORDER_PROBLEM, RETENTION_PROBLEM } from './ProjectSettings';
import { Badge, Button, inputClass, labelClass, Panel, useAction, useRows } from './shared';

/** @typedef {import('@/utils/projectLifecycle').Project} Project */
/** @typedef {import('./access').WorkspaceInfo} WorkspaceInfo */
/** @typedef {import('./access').Person} Person */

const NEW_PROJECT = { name: '', description: '', endDate: '', raw: '', retained: '', lead: '' };

/**
 * The tools a new project starts with, by name: each tool's default (on, unless it sends data outside Nemesis).
 * @param {WorkspaceInfo[]} workspaces
 * @returns {Record<string, boolean>}
 */
export const defaultTools = (workspaces) =>
  Object.fromEntries(workspaces.flatMap((w) => w.tools.map((t) => [t.name, t.default_in_project])));

/**
 * Create a project (projects:Create): its name, dates, first Lead and the tools it starts with.
 * @param {{ onCreated: () => Promise<void> }} props
 */
const NewProject = ({ onCreated }) => {
  const [draft, setDraft] = useState(NEW_PROJECT);
  // The tools ticked by the user; the defaults for those left alone
  const [toolChoices, setToolChoices] = useState(/** @type {Record<string, boolean>} */ ({}));
  const [problem, setProblem] = useState('');
  // The project just created, for the notice that says so
  const [created, setCreated] = useState(/** @type {Project | null} */ (null));
  const action = useAction();
  const workspaces = useRows('/api/workspaces', "Couldn't load the tools");
  // The first Lead is chosen from /people, open to those who may create projects
  const people = useRows('/api/people', "Couldn't load the accounts");
  const tools = { ...defaultTools(workspaces.rows), ...toolChoices };

  /** @param {import('react').FormEvent} e */
  const create = async (e) => {
    e.preventDefault();
    const endsAt = endOfDay(draft.endDate);
    const raw = parseDays(draft.raw);
    const retained = parseDays(draft.retained);
    if (!endsAt) return setProblem('Choose an end date.');
    if (new Date(endsAt).getTime() <= Date.now()) return setProblem('The end date must be in the future.');
    if (raw === null || retained === null) return setProblem(RETENTION_PROBLEM);
    if ((retained ?? DEFAULT_RETAINED_RETENTION_DAYS) < (raw ?? DEFAULT_RAW_RETENTION_DAYS)) return setProblem(RETENTION_ORDER_PROBLEM);
    setProblem('');
    setCreated(null);
    const ok = await action.run("Couldn't create the project", async () => {
      /** @type {Project} */
      const project = await apiJson('/api/projects', {
        method: 'POST',
        // An empty retention field, or no Lead, is left out: the server then uses its default
        body: {
          name: draft.name.trim(),
          description: draft.description.trim(),
          ends_at: endsAt,
          raw_retention_days: raw,
          retained_retention_days: retained,
          lead: draft.lead || undefined,
          tools: Object.keys(tools).length > 0 ? tools : undefined,
        },
      });
      setCreated(project);
      await onCreated();
    });
    if (ok) {
      setDraft(NEW_PROJECT);
      setToolChoices({});
    }
    return undefined;
  };

  return (
    <Panel title="New project" icon={FolderPlus}>
      <form onSubmit={(e) => void create(e)} noValidate className="space-y-3">
        <div className="flex flex-wrap items-end gap-3">
          <div className="flex-1 min-w-48">
            <label htmlFor="project-name" className={labelClass}>Name</label>
            <input id="project-name" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} className={inputClass} placeholder="ASSESS-123" required maxLength={255} />
          </div>
          <div className="flex-[2] min-w-48">
            <label htmlFor="project-description" className={labelClass}>Description</label>
            <input id="project-description" value={draft.description} onChange={(e) => setDraft({ ...draft, description: e.target.value })} className={inputClass} maxLength={2000} />
          </div>
        </div>
        <div className="flex flex-wrap items-end gap-3">
          <LifetimeFields
            ids="project" endDate={draft.endDate} raw={draft.raw} retained={draft.retained} placeholders
            onChange={(field, value) => setDraft({ ...draft, [field]: value })}
          />
        </div>
        <div className="max-w-md">
          <label htmlFor="project-lead" className={labelClass}>First Lead (optional)</label>
          <select id="project-lead" value={draft.lead} onChange={(e) => setDraft({ ...draft, lead: e.target.value })} className={inputClass}>
            <option value="">No one yet</option>
            {/** @type {Person[]} */ (people.rows).filter((p) => !p.disabled).map((p) => (
              <option key={p.id} value={p.id}>{personLabel(p)}</option>
            ))}
          </select>
        </div>
        {workspaces.rows.length > 0 && (
          <fieldset>
            <legend className={labelClass}>Tools</legend>
            {/** @type {WorkspaceInfo[]} */ (workspaces.rows).map((w) => (
              <div key={w.name} className="space-y-1">
                <p className="text-xs font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400">{w.title}</p>
                <div className="flex flex-wrap gap-x-6 gap-y-1">
                  {w.tools.map((t) => (
                    <label key={t.name} className="flex items-center gap-2 text-sm text-gray-900 dark:text-gray-100">
                      <input
                        type="checkbox" checked={tools[t.name] ?? false}
                        onChange={(e) => setToolChoices({ ...toolChoices, [t.name]: e.target.checked })}
                      />
                      {t.title}
                      {t.sends_data_out && <span className="text-xs text-gray-500 dark:text-gray-400">(sends data outside Nemesis)</span>}
                      {!t.enabled && <span className="text-xs text-gray-500 dark:text-gray-400">(off for the deployment)</span>}
                    </label>
                  ))}
                </div>
              </div>
            ))}
          </fieldset>
        )}
        {problem && <ErrorNotice variant="field" message={problem} />}
        {(action.error ?? workspaces.error ?? people.error) && (
          <ErrorNotice
            message={(action.error ?? workspaces.error ?? people.error)?.message ?? ''}
            details={(action.error ?? workspaces.error ?? people.error)?.details}
          />
        )}
        <Button kind="primary" type="submit" disabled={action.busy || !draft.name.trim()}>Create</Button>
        {created && (
          <p role="status" className="rounded-md bg-green-50 dark:bg-green-900/30 p-3 text-sm text-green-800 dark:text-green-200">
            Created the project <span className="font-medium">{created.name}</span>.
            {(created.permissions ?? []).length === 0 && (
              ' Creating a project gives you no access to it, so it isn\'t among your projects. An Admin, or someone with access to it, must give its members access.'
            )}
          </p>
        )}
      </form>
    </Panel>
  );
};

const ProjectsTab = () => {
  const { reloadProjects, canSystem } = useUser();
  const canCreate = canSystem('projects:Create');
  const projects = useRows('/api/projects', "Couldn't load the projects");
  // The project whose details are open: ?open=<name> opens one (where a user who only runs a project is sent)
  const [open, setOpen] = useState(() => new URLSearchParams(globalThis.location?.search ?? '').get('open'));

  // The project picker elsewhere in the app reads the user's projects too
  const reload = async () => {
    await Promise.all([projects.reload(), reloadProjects()]);
  };

  return (
    <div className="space-y-6">
      {canCreate && <NewProject onCreated={reload} />}

      <Panel title="Projects" icon={FolderOpen}>
        {projects.error && <ErrorNotice message={projects.error.message} details={projects.error.details} />}
        {!projects.loading && projects.rows.length === 0 && (
          <p className="text-sm text-gray-600 dark:text-gray-400">
            {canCreate ? 'No projects yet. Data can only be uploaded to a project.' : 'You have access to no project.'}
          </p>
        )}
        <ul className="divide-y divide-gray-200 dark:divide-gray-700">
          {/** @type {Project[]} */ (projects.rows).map((p) => {
            return (
              <li key={p.name} className="py-3 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0">
                    <p className="font-medium text-gray-900 dark:text-gray-100">
                      {p.name}
                      <Badge>{phaseLabel(p.phase)}</Badge>
                    </p>
                    <p className="text-sm text-gray-600 dark:text-gray-400">
                      {p.description || 'No description'} · {p.members} {p.members === 1 ? 'grant' : 'grants'}
                    </p>
                    <p className="text-sm text-gray-600 dark:text-gray-400">
                      {endText(p)}
                      {` · Data ${deletionText(p, 'raw')}`}
                      {p.access_ends_at && ` · Your access ends ${formatDay(p.access_ends_at)}`}
                    </p>
                  </div>
                  <Button size="sm" onClick={() => setOpen(open === p.name ? null : p.name)} aria-expanded={open === p.name} aria-label={`Details of ${p.name}`}>
                    {open === p.name ? 'Close' : 'Details'}
                  </Button>
                </div>
                {open === p.name && <ProjectDetail project={p} onChanged={reload} />}
              </li>
            );
          })}
        </ul>
        <p className="text-xs text-gray-500 dark:text-gray-400">
          A project takes new data until its end date. Its data is then kept for the retention period and permanently deleted after it.
        </p>
      </Panel>
    </div>
  );
};

export default ProjectsTab;
