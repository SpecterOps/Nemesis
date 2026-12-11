import ErrorNotice from '@/components/shared/ErrorNotice';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';

import { projectPath } from './access';
import { useAction, useRows } from './shared';
import ToolSections from './ToolSections';

/** @typedef {import('./access').ProjectTool} ProjectTool */
/** @typedef {import('./access').WorkspaceInfo} WorkspaceInfo */

/**
 * The tools of a project, switched on and off here with project:ManageTools (MANAGE). A tool is usable only while it
 * is on in the project and for the deployment; off, its data is hidden from everyone in the project (it is kept).
 * @param {{ projectId: string, manage: boolean }} props
 */
const ProjectTools = ({ projectId, manage }) => {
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
  return (
    <div className="space-y-3">
      {failure && <ErrorNotice message={failure.message} details={failure.details} />}
      <ToolSections
        workspaces={sections} disabled={!manage || action.busy}
        checked={(t) => switches.get(t.name)?.enabled ?? false} onToggle={(t, on) => void set(t, on)}
      />
      <p className="text-xs text-gray-500 dark:text-gray-400">
        A tool switched off hides its data from everyone in the project. The data is kept and comes back when it is switched on.
      </p>
    </div>
  );
};

export default ProjectTools;
