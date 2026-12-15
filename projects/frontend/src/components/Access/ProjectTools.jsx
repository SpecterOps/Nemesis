import { Wrench } from 'lucide-react';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';

import { projectPath } from './access';
import AlertDestination, { ALERTS_TOOL } from './AlertDestination';
import { Panel, useAction, useRows } from './shared';
import ToolSections from './ToolSections';

/** @typedef {import('./access').ProjectTool} ProjectTool */
/** @typedef {import('./access').WorkspaceInfo} WorkspaceInfo */

/**
 * The tools of a project, switched on and off here with project:ManageTools (MANAGE; without it, each says On or Off). A tool is usable only while it
 * is on in the project and for the deployment; off, its data is hidden from everyone in the project (it is kept).
 * Each is a card; after them its Alerts card: where its finding alerts go (which can switch Alert notifications too),
 * and while they are on, which of its findings are alerted on.
 * @param {{ project: import('@/utils/projectLifecycle').Project, manage: boolean, onChanged: () => Promise<void> }} props
 */
const ProjectTools = ({ project, manage, onChanged }) => {
  const projectId = project.id;
  const { reloadProjects } = useUser();
  const tools = useRows(`${projectPath(projectId)}/tools`, "Couldn't load the project's tools");
  const workspaces = useRows('/api/workspaces', "Couldn't load the tools");
  const action = useAction();

  /** @param {{ name: string, title: string }} tool @param {boolean} enabled */
  const set = (tool, enabled) =>
    action.run(`Couldn't switch ${tool.title} ${enabled ? 'on' : 'off'}`, async () => {
      await apiJson(`${projectPath(projectId)}/tools/${encodeURIComponent(tool.name)}`, { method: 'PUT', body: { enabled } });
      // What the user may do there changes with it
      await Promise.all([tools.reload(), reloadProjects()]);
    });

  /** @type {Map<string, ProjectTool>} */
  const switches = new Map(/** @type {ProjectTool[]} */ (tools.rows).map((t) => [t.name, t]));
  // The catalogue's sections and descriptions, for the tools this project lists
  const sections = /** @type {WorkspaceInfo[]} */ (workspaces.rows)
    .map((w) => ({ ...w, tools: w.tools.filter((t) => switches.has(t.name)) }))
    .filter((w) => w.tools.length > 0);
  const failure = action.error ?? tools.error ?? workspaces.error;
  const alerts = switches.get(ALERTS_TOOL);
  return (
    <>
      <Panel id="project-tools" title="Tools" icon={Wrench} description="What can be used in the project, and what may send its data outside Nemesis.">
        {failure && <ErrorNotice message={failure.message} details={failure.details} />}
        <ToolSections
          workspaces={sections} readOnly={!manage} disabled={action.busy}
          checked={(t) => switches.get(t.name)?.enabled ?? false} onToggle={(t, on) => void set(t, on)}
        />
        <p className="text-xs text-gray-500 dark:text-gray-400">
          A tool switched off hides its data from everyone in the project. The data is kept and comes back when it is switched on.
        </p>
      </Panel>
      <AlertDestination
        project={project} manage={manage} onChanged={onChanged}
        alertsOn={alerts?.enabled ?? true} setAlertsOn={alerts && ((on) => set(alerts, on))}
      />
    </>
  );
};

export default ProjectTools;
