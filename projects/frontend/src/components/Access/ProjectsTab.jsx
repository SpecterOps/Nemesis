import { ArrowLeft, FolderOpen, FolderPlus } from 'lucide-react';
import { useState } from 'react';
import { useSearchParams } from 'react-router-dom';

import ErrorNotice from '@/components/shared/ErrorNotice';
import Dialog from '@/components/ui/dialog';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';
import {
  deletionText, endOfDay, endText, formatDay, phaseLabel, toDateInput,
} from '@/utils/projectLifecycle';

import { personLabel, startOfDay } from './access';
import ProjectDetail from './ProjectDetail';
import { LifetimeFields, parseDays, RETENTION_PROBLEM } from './ProjectSettings';
import { Badge, Button, inputClass, labelClass, Panel, useAction, useRows } from './shared';
import ToolSections from './ToolSections';

/** @typedef {import('@/utils/projectLifecycle').Project} Project */
/** @typedef {import('./access').WorkspaceInfo} WorkspaceInfo */
/** @typedef {import('./access').Person} Person */

const NEW_PROJECT = { name: '', description: '', startDate: '', endDate: '', raw: '', lead: '' };

/**
 * The tools a new project starts with, by name: each tool's default (on, unless it sends data outside Nemesis).
 * @param {WorkspaceInfo[]} workspaces
 * @returns {Record<string, boolean>}
 */
export const defaultTools = (workspaces) =>
  Object.fromEntries(workspaces.flatMap((w) => w.tools.map((t) => [t.name, t.default_in_project])));

/**
 * The dialog that creates a project (projects:Create): its name, dates, first Lead and the tools it starts with.
 * @param {{ onCreated: (project: Project) => Promise<void>, onClose: () => void }} props
 */
const NewProject = ({ onCreated, onClose }) => {
  // A project starts today unless another day is chosen
  const [draft, setDraft] = useState(() => ({ ...NEW_PROJECT, startDate: toDateInput(new Date().toISOString()) }));
  // The tools ticked by the user; the defaults for those left alone
  const [toolChoices, setToolChoices] = useState(/** @type {Record<string, boolean>} */ ({}));
  const [problem, setProblem] = useState('');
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
    const startsAt = startOfDay(draft.startDate);
    if (!startsAt) return setProblem('Choose a start date.');
    if (!endsAt) return setProblem('Choose an end date.');
    if (new Date(endsAt).getTime() <= Date.now()) return setProblem('The end date must be in the future.');
    if (draft.endDate < draft.startDate) return setProblem("The end date can't be before the start date.");
    if (raw === null) return setProblem(RETENTION_PROBLEM);
    setProblem('');
    await action.run("Couldn't create the project", async () => {
      /** @type {Project} */
      const project = await apiJson('/api/projects', {
        method: 'POST',
        // An empty retention field, or no Lead, is left out: the server then uses its default, as it does for how
        // long the anonymized records are kept
        body: {
          name: draft.name.trim(),
          description: draft.description.trim(),
          starts_at: startsAt,
          ends_at: endsAt,
          raw_retention_days: raw,
          lead: draft.lead || undefined,
          tools: Object.keys(tools).length > 0 ? tools : undefined,
        },
      });
      await onCreated(project);
    });
    return undefined;
  };

  return (
    <Dialog open onOpenChange={onClose} size="lg">
      <form onSubmit={(e) => void create(e)} noValidate aria-label="New project" className="space-y-3 max-h-[80vh] overflow-y-auto p-1">
        <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">New project</h2>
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
            ids="project" startDate={draft.startDate} endDate={draft.endDate} raw={draft.raw} placeholders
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
            <ToolSections
              workspaces={/** @type {WorkspaceInfo[]} */ (workspaces.rows)}
              checked={(t) => tools[t.name] ?? false} onToggle={(t, on) => setToolChoices({ ...toolChoices, [t.name]: on })}
            />
          </fieldset>
        )}
        {problem && <ErrorNotice variant="field" message={problem} />}
        {(action.error ?? workspaces.error ?? people.error) && (
          <ErrorNotice
            message={(action.error ?? workspaces.error ?? people.error)?.message ?? ''}
            details={(action.error ?? workspaces.error ?? people.error)?.details}
          />
        )}
        {/* Always in view: the list of tools is longer than the window */}
        <div className="sticky bottom-0 flex justify-end gap-2 pt-3 border-t border-gray-200 dark:border-gray-700 bg-white dark:bg-gray-800">
          <Button kind="primary" type="submit" disabled={action.busy || !draft.name.trim()}>Create</Button>
          <Button onClick={onClose}>Cancel</Button>
        </div>
      </form>
    </Dialog>
  );
};

const ProjectsTab = () => {
  const { reloadProjects, canSystem } = useUser();
  const canCreate = canSystem('projects:Create');
  const projects = useRows('/api/projects', "Couldn't load the projects");
  // The project whose page is shown in place of the list: ?open=<name>, so it has an address and the browser's Back
  // returns to the list (a user who only runs a project is sent straight to theirs)
  const [params, setParams] = useSearchParams();
  const open = params.get('open');
  /** @param {string | null} name */
  const setOpen = (name) => setParams(name ? { open: name } : {});
  const [adding, setAdding] = useState(false);
  // The project just created, for the notice that says so
  const [created, setCreated] = useState(/** @type {Project | null} */ (null));

  // The project picker elsewhere in the app reads the user's projects too
  const reload = async () => {
    await Promise.all([projects.reload(), reloadProjects()]);
  };

  /** A project was created: open its page, where its members are given access. @param {Project} project */
  const onCreated = async (project) => {
    await reload();
    setCreated(project);
    setOpen(project.name);
    setAdding(false);
  };

  const createdNotice = created && (
    <p role="status" className="rounded-md bg-green-50 dark:bg-green-900/30 p-3 text-sm text-green-800 dark:text-green-200">
      Created the project <span className="font-medium">{created.name}</span>.
      {(created.permissions ?? []).length === 0 && (
        ' Creating a project gives you no access to it, so it isn\'t among your projects. An Admin, or someone with access to it, must give its members access.'
      )}
    </p>
  );

  const shown = open === null ? undefined : /** @type {Project[]} */ (projects.rows).find((p) => p.name === open);
  if (open !== null && (shown || projects.loading)) {
    return (
      <div className="space-y-4">
        <Button size="sm" icon={ArrowLeft} onClick={() => setOpen(null)}>All projects</Button>
        {shown && (
          <Panel
            title={shown.name} icon={FolderOpen}
            description={`${phaseLabel(shown.phase)} · ${endText(shown)} · Data ${deletionText(shown, 'raw')}${shown.description ? ` · ${shown.description}` : ''}`}
          >
            {created?.name === shown.name && createdNotice}
            <ProjectDetail project={shown} onChanged={reload} />
          </Panel>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {adding && <NewProject onCreated={onCreated} onClose={() => setAdding(false)} />}

      <Panel
        title="Projects" icon={FolderOpen}
        actions={canCreate && <Button kind="primary" icon={FolderPlus} onClick={() => { setCreated(null); setAdding(true); }}>Add project</Button>}
      >
        {createdNotice}
        {open !== null && <ErrorNotice message={`There is no project named ${open}, or you have no access to it.`} />}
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
                  <Button size="sm" onClick={() => setOpen(p.name)} aria-label={`Details of ${p.name}`}>Details</Button>
                </div>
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
