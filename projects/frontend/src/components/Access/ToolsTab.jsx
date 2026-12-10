import { Wrench } from 'lucide-react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';

import { Badge, Panel, useAction, useRows } from './shared';

/** @typedef {import('./access').WorkspaceInfo} WorkspaceInfo */
/** @typedef {import('./access').ToolInfo} ToolInfo */

/**
 * The tools of each workspace, switched on and off for the whole deployment (tools:ManageGlobal). Off, a tool's data
 * is hidden from everyone in every project, whatever the project says; it is kept, and processing goes on.
 */
const ToolsTab = () => {
  const { reloadProjects } = useUser();
  const workspaces = useRows('/api/workspaces', "Couldn't load the tools");
  const action = useAction();

  /** @param {ToolInfo} tool @param {boolean} enabled */
  const set = (tool, enabled) =>
    action.run(`Couldn't switch ${tool.title} ${enabled ? 'on' : 'off'}`, async () => {
      await apiJson(`/api/tools/${encodeURIComponent(tool.name)}`, { method: 'PUT', body: { enabled } });
      await Promise.all([workspaces.reload(), reloadProjects()]);
    });

  const failure = action.error ?? workspaces.error;
  return (
    <Panel
      title="Tools"
      icon={Wrench}
      description="Switched off here, a tool is off in every project: its data is hidden from everyone, and kept. Each project switches its tools too."
    >
      {failure && <ErrorNotice message={failure.message} details={failure.details} />}
      {/** @type {WorkspaceInfo[]} */ (workspaces.rows).map((w) => (
        <div key={w.name} className="space-y-1">
          <h4 className="text-sm font-semibold text-gray-700 dark:text-gray-300">{w.title}</h4>
          <ul className="divide-y divide-gray-200 dark:divide-gray-700">
            {w.tools.map((t) => (
              <li key={t.name} className="py-2">
                <label className="flex items-start gap-2 text-sm text-gray-900 dark:text-gray-100">
                  <input type="checkbox" className="mt-1" checked={t.enabled} disabled={action.busy} onChange={(e) => void set(t, e.target.checked)} />
                  <span>
                    {t.title}
                    {t.sends_data_out && <Badge tone="amber">Sends data outside Nemesis</Badge>}
                    <span className="block text-xs text-gray-500 dark:text-gray-400">
                      {t.description}.{t.sends_data_out ? ' Starts off in new projects.' : ''}
                    </span>
                  </span>
                </label>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </Panel>
  );
};

export default ToolsTab;
