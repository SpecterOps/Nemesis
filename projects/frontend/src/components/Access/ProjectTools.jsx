import ErrorNotice from '@/components/shared/ErrorNotice';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';

import { projectPath } from './access';
import { Badge, useAction, useRows } from './shared';

/** @typedef {import('./access').ProjectTool} ProjectTool */

/**
 * The tools of a project, switched on and off here with project:ManageTools (MANAGE). A tool is usable only while it
 * is on in the project and for the deployment; off, its data is hidden from everyone in the project (it is kept).
 * @param {{ project: string, manage: boolean }} props
 */
const ProjectTools = ({ project, manage }) => {
  const { reloadProjects } = useUser();
  const tools = useRows(`${projectPath(project)}/tools`, `Couldn't load the tools of ${project}`);
  const action = useAction();

  /** @param {ProjectTool} tool @param {boolean} enabled */
  const set = (tool, enabled) =>
    action.run(`Couldn't switch ${tool.title} ${enabled ? 'on' : 'off'}`, async () => {
      await apiJson(`${projectPath(project)}/tools/${encodeURIComponent(tool.name)}`, { method: 'PUT', body: { enabled } });
      // What the user may do there changes with it
      await Promise.all([tools.reload(), reloadProjects()]);
    });

  const failure = action.error ?? tools.error;
  return (
    <div className="space-y-3">
      {failure && <ErrorNotice message={failure.message} details={failure.details} />}
      <ul className="divide-y divide-gray-200 dark:divide-gray-700">
        {/** @type {ProjectTool[]} */ (tools.rows).map((tool) => (
          <li key={tool.name} className="py-2">
            <label className="flex items-start gap-2 text-sm text-gray-900 dark:text-gray-100">
              <input
                type="checkbox" className="mt-1" checked={tool.enabled} disabled={!manage || action.busy}
                onChange={(e) => void set(tool, e.target.checked)}
              />
              <span>
                {tool.title}
                {!tool.enabled_globally && <Badge tone="amber">Off for the whole deployment</Badge>}
                {tool.sends_data_out && (
                  <span className="block text-xs text-gray-500 dark:text-gray-400">Sends project data outside Nemesis.</span>
                )}
              </span>
            </label>
          </li>
        ))}
      </ul>
      <p className="text-xs text-gray-500 dark:text-gray-400">
        A tool switched off hides its data from everyone in the project. The data is kept and comes back when it is switched on.
      </p>
    </div>
  );
};

export default ProjectTools;
