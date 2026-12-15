import { ArrowLeft, FolderOpen, FolderPlus } from 'lucide-react';
import { useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';

import ErrorNotice from '@/components/shared/ErrorNotice';
import Tooltip from '@/components/shared/Tooltip';
import Dialog from '@/components/ui/dialog';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';
import {
  DEFAULT_RAW_RETENTION_DAYS, deletionText, endOfDay, endText, formatDay, monthAfter, phaseHint, phaseLabel, toDateInput,
} from '@/utils/projectLifecycle';

import { personLabel, PROJECTS_PATH, projectSettingsPath, startOfDay } from './access';
import { ALERT_OPTIONS, ALERTS_TOOL, DestinationFields, readDestination } from './AlertDestination';
import ProjectDetail from './ProjectDetail';
import { LifetimeFields, parseDays, RETENTION_PROBLEM } from './ProjectSettings';
import {
  Badge, Button, inputClass, labelClass, NoMatches, Panel, requiredLabelClass, SearchBox, useAction, useRows, useSearch,
} from './shared';
import ToolSections from './ToolSections';

/** @typedef {import('@/utils/projectLifecycle').Project} Project */
/** @typedef {import('./access').WorkspaceInfo} WorkspaceInfo */
/** @typedef {import('./access').Person} Person */

const NEW_PROJECT = { name: '', description: '', startDate: '', endDate: '', raw: String(DEFAULT_RAW_RETENTION_DAYS), lead: '' };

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
  const { userId } = useUser();
  // A project starts today unless another day is chosen, and ends a month after its start unless another day is
  // chosen after the start
  const [draft, setDraft] = useState(() => {
    const startDate = toDateInput(new Date().toISOString());
    return { ...NEW_PROJECT, startDate, endDate: monthAfter(startDate) };
  });
  // The tools ticked by the user; the defaults for those left alone
  // A new project sends no alerts unless a destination is chosen
  const [toolChoices, setToolChoices] = useState(/** @type {Record<string, boolean>} */ ({ [ALERTS_TOOL]: false }));
  const [problem, setProblem] = useState('');
  const action = useAction();
  const workspaces = useRows('/api/workspaces', "Couldn't load the tools");
  // The first Lead is chosen from /people, open to those who may create projects
  const people = useRows('/api/people', "Couldn't load the accounts");
  const alertProviders = useRows(ALERT_OPTIONS, "Couldn't load the alert providers");
  const tools = { ...defaultTools(workspaces.rows), ...toolChoices };
  const failure = action.error ?? workspaces.error ?? people.error ?? alertProviders.error;

  /** @param {import('react').FormEvent<HTMLFormElement>} e */
  const create = async (e) => {
    e.preventDefault();
    const alertDestination = readDestination(e.currentTarget);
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
          alert_destination: alertDestination ?? undefined,
        },
      });
      await onCreated(project);
    });
    return undefined;
  };

  return (
    <Dialog open onOpenChange={onClose} size="xl">
      {/* As tall as the window allows (its 8vh margins and the dialog's padding): the form scrolls past that */}
      <form onSubmit={(e) => void create(e)} noValidate aria-label="New project" className="space-y-3 max-h-[calc(84vh-3rem)] overflow-y-auto p-1">
        <div className="flex items-baseline justify-between gap-3">
          <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">New project</h2>
          <p className="text-xs text-gray-500 dark:text-gray-400"><span className="text-red-500" aria-hidden="true">*</span> Required</p>
        </div>
        {/* Wide screens: the project's details on the left, its tools beside them */}
        <div className="space-y-3 lg:space-y-0 lg:grid lg:grid-cols-2 lg:gap-6 lg:items-start">
          <div className="space-y-3">
            <div className="flex flex-wrap items-end gap-3">
              <div className="flex-1 min-w-48">
                <label htmlFor="project-name" className={requiredLabelClass}>Name</label>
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
                onChange={(field, value) =>
                  // A new start moves the end to a month after it
                  setDraft({ ...draft, [field]: value, ...(field === 'startDate' && monthAfter(value) ? { endDate: monthAfter(value) } : {}) })}
              />
            </div>
            <div>
              <label htmlFor="project-lead" className={labelClass}>First Lead (optional)</label>
              <select id="project-lead" value={draft.lead} onChange={(e) => setDraft({ ...draft, lead: e.target.value })} className={inputClass}>
                <option value="">No one yet</option>
                {/* Not the user: naming oneself the Lead is refused unless global access grants already give them the
                    new project's data, which can't be told before it exists */}
                {/** @type {Person[]} */ (people.rows).filter((p) => !p.disabled && p.id !== userId).map((p) => (
                  <option key={p.id} value={p.id}>{personLabel(p)}</option>
                ))}
              </select>
            </div>
            {alertProviders.rows.length > 0 && (
              <DestinationFields
                options={/** @type {import('./AlertDestination').AlertProvider[]} */ (alertProviders.rows)}
                // "No alerts" is the Alert notifications tool switched off, ticked or not in the tools beside
                noAlerts={ALERTS_TOOL in tools
                  ? { on: !tools[ALERTS_TOOL], onChange: (off) => setToolChoices({ ...toolChoices, [ALERTS_TOOL]: !off }) }
                  : undefined}
              />
            )}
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
        </div>
        {/* Always in view, with what is wrong beside the buttons: the list of tools is longer than the window. Held
            at the very bottom (-bottom-1, over the form's p-1), so nothing shows through below it while scrolling */}
        <div className="sticky -bottom-1 flex items-start gap-3 pt-3 pb-1 border-t border-gray-200 dark:border-gray-700 bg-white dark:bg-gray-800">
          <div className="flex-1 min-w-0">
            {problem && <ErrorNotice variant="field" message={problem} />}
            {!problem && failure && <ErrorNotice message={failure.message} details={failure.details} />}
          </div>
          <div className="flex shrink-0 gap-2">
            <Button kind="primary" type="submit" disabled={action.busy || !draft.name.trim()}>Create</Button>
            <Button onClick={onClose}>Cancel</Button>
          </div>
        </div>
      </form>
    </Dialog>
  );
};

const ProjectsTab = () => {
  const { reloadProjects, canSystem, projectId: activeId, projects: workable, setProjectId } = useUser();
  const canCreate = canSystem('projects:Create');
  // Holders of projects:ViewAll see every project's details without access to its data, those whose data is being
  // deleted or is gone included: their dates, grants and history stay on record
  const seesAll = canSystem('projects:ViewAll');
  const projects = useRows(seesAll ? '/api/projects?include_closed=true' : '/api/projects', "Couldn't load the projects");
  // The project whose page is shown in place of the list, and the part to scroll to: /settings/projects/<id>/<part>, an
  // address that survives a rename; the browser's Back returns to the list (a user who only runs a project is sent
  // straight to theirs)
  const { itemId: open = null, tab } = useParams();
  const navigate = useNavigate();
  /** @param {string | null} projectId @param {string} [toTab] */
  const setOpen = (projectId, toTab) => void navigate(projectId ? projectSettingsPath(projectId, toTab) : PROJECTS_PATH);
  const [adding, setAdding] = useState(false);
  // The project just created, for the notice that says so
  const [created, setCreated] = useState(/** @type {Project | null} */ (null));
  const search = useSearch(/** @type {Project[]} */ (projects.rows), (p) => [
    p.name, p.description, phaseLabel(p.phase), p.id === activeId && 'active project',
  ]);

  // The project picker elsewhere in the app reads the user's projects too
  const reload = async () => {
    await Promise.all([projects.reload(), reloadProjects()]);
  };

  /** A project was created: open its page, where its members are given access. @param {Project} project */
  const onCreated = async (project) => {
    await reload();
    setCreated(project);
    setOpen(project.id);
    setAdding(false);
  };

  const createdNotice = created && (
    <p role="status" className="rounded-md bg-green-50 dark:bg-green-900/30 p-3 text-sm text-green-800 dark:text-green-200">
      Created the project <span className="font-medium">{created.name}</span>.
      {(created.permissions ?? []).length === 0 && (
        seesAll
          ? ' Creating a project gives you no access to its data. An Admin, or someone who manages its members, must give them access.'
          : ' Creating a project gives you no access to it, so it isn\'t among your projects. An Admin, or someone with access to it, must give its members access.'
      )}
    </p>
  );

  const shown = open === null ? undefined : /** @type {Project[]} */ (projects.rows).find((p) => p.id === open);
  if (open !== null && (shown || projects.loading)) {
    return (
      <div className="space-y-4">
        {shown && (
          <ProjectDetail
            project={shown} onChanged={reload} seesAll={seesAll} tab={tab}
            actions={<Button size="sm" icon={ArrowLeft} onClick={() => setOpen(null)}>All projects</Button>}
            nameExtra={shown.id === activeId ? (
              <Tooltip content={<span className="block p-2">Your active project: every page shows its data. Choose another here or in the project picker.</span>}>
                <span className="text-sm text-green-700 dark:text-green-400 cursor-default">(active)</span>
              </Tooltip>
            ) : workable.some((p) => p.id === shown.id) && (
              <Tooltip content={<span className="block p-2">Make this the project every page shows the data of (files, findings, reports).</span>}>
                <button type="button" onClick={() => setProjectId(shown.id)} className="text-sm text-blue-600 dark:text-blue-400 hover:underline">
                  (Make active project)
                </button>
              </Tooltip>
            )}
            intro={created?.id === shown.id && createdNotice}
          />
        )}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {adding && <NewProject onCreated={onCreated} onClose={() => setAdding(false)} />}

      <Panel
        title="Projects" icon={FolderOpen}
      >
        {createdNotice}
        {open !== null && <ErrorNotice message="That project doesn't exist, or you have no access to it." />}
        {projects.error && <ErrorNotice message={projects.error.message} details={projects.error.details} />}
        {!projects.loading && projects.rows.length === 0 && (
          <p className="text-sm text-gray-600 dark:text-gray-400">
            {canCreate ? 'No projects yet. Data can only be uploaded to a project.' : 'You have access to no project.'}
          </p>
        )}
        <SearchBox
          label="Search projects" placeholder="Search by name, description or phase…"
          query={search.query} onChange={search.setQuery} shown={search.shown.length} total={projects.rows.length}
          action={canCreate && <Button kind="primary" icon={FolderPlus} onClick={() => { setCreated(null); setAdding(true); }}>Add project</Button>}
        />
        {search.query.trim() && search.shown.length === 0 && <NoMatches query={search.query} />}
        {/* A card per project, so each stands apart from the next */}
        <ul className="space-y-3">
          {search.shown.map((p) => {
            return (
              <li
                key={p.id}
                // The user's active project stands out: the one every page shows the data of
                className={`rounded-lg border p-4 transition-colors ${p.id === activeId
                  ? 'border-green-400 dark:border-green-700 bg-green-50/50 dark:bg-green-900/10'
                  : 'border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-800/60 hover:border-blue-300 dark:hover:border-blue-700'}`}
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="min-w-0 space-y-0.5">
                    <p className="text-base font-semibold text-gray-900 dark:text-gray-100">
                      {p.name}
                      {p.id === activeId && <Badge tone="green" title="Every page shows this project's data">Active project</Badge>}
                      <Tooltip content={<span className="block p-2">{phaseHint(p.phase)}</span>}>
                        <span className="cursor-default"><Badge>{phaseLabel(p.phase)}</Badge></span>
                      </Tooltip>
                      {seesAll && (p.permissions ?? []).length === 0 && (
                        <Badge title="You see this project's details, not its data">Details only</Badge>
                      )}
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
                  <Button onClick={() => setOpen(p.id)} aria-label={`Details of ${p.name}`}>Details</Button>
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
