import { useState } from 'react';

import GrantHistory from './GrantHistory';
import GrantsPanel from './GrantsPanel';
import ProjectSettings from './ProjectSettings';
import ProjectTools from './ProjectTools';
import { TabBar } from './shared';

/** @typedef {import('@/utils/projectLifecycle').Project} Project */

/**
 * The parts of a project the user may see, as tabs: who has access (and giving it, with project:ManageMembers), its
 * tools (switched with project:ManageTools), its dates and data, and its access history. Access, tools and history
 * need project:View.
 * @param {{ project: Project, onChanged: () => Promise<void> }} props
 */
const ProjectDetail = ({ project, onChanged }) => {
  const held = new Set(project.permissions ?? []);
  const view = held.has('project:View');
  const tabs = [
    ...(view ? [{ id: 'access', label: 'Access' }, { id: 'tools', label: 'Tools' }] : []),
    { id: 'settings', label: 'Settings' },
    ...(view ? [{ id: 'history', label: 'History' }] : []),
  ];
  const [current, setCurrent] = useState(tabs[0].id);

  return (
    <div className="space-y-3 border-t dark:border-gray-700 pt-3">
      <TabBar label={`Project ${project.name}`} tabs={tabs} current={current} onChange={setCurrent} />
      <div role="tabpanel" aria-label={tabs.find((t) => t.id === current)?.label}>
        {current === 'access' && (
          <GrantsPanel project={project.name} manage={held.has('project:ManageMembers')} onChanged={() => void onChanged()} />
        )}
        {current === 'tools' && <ProjectTools project={project.name} manage={held.has('project:ManageTools')} />}
        {current === 'settings' && <ProjectSettings project={project} onSaved={onChanged} />}
        {current === 'history' && <GrantHistory project={project.name} />}
      </div>
    </div>
  );
};

export default ProjectDetail;
