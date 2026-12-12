import { Wrench } from 'lucide-react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';

import { Panel, useAction, useRows } from './shared';
import ToolSections from './ToolSections';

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
      description="Turning a tool off here turns it off in every project. Its data is hidden, not deleted. Each project can also turn its own tools on or off."
    >
      {failure && <ErrorNotice message={failure.message} details={failure.details} />}
      <ToolSections
        deployment workspaces={/** @type {WorkspaceInfo[]} */ (workspaces.rows)} disabled={action.busy}
        checked={(t) => t.enabled} onToggle={(t, on) => void set(t, on)}
      />
    </Panel>
  );
};

export default ToolsTab;
