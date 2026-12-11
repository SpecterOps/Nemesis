import GrantHistory from './GrantHistory';
import AlertDestination from './AlertDestination';
import GrantsPanel from './GrantsPanel';
import ProjectSettings from './ProjectSettings';
import ProjectTools from './ProjectTools';
import { TabBar } from './shared';

/** @typedef {import('@/utils/projectLifecycle').Project} Project */

/**
 * The parts of a project the user may see, as tabs: who has access (and giving it, with project:ManageMembers), its
 * tools (switched with project:ManageTools), its dates and data, and its access history. Access, tools and history
 * need project:View. SEESALL (projects:ViewAll) shows them, read-only, for a project the user has no access to,
 * whatever its phase. The tab shown is TAB, the one in the page's address (the first when it names none the user may
 * see); ONTAB takes the user to another.
 * @param {{ project: Project, onChanged: () => Promise<void>, seesAll?: boolean, tab?: string, onTab: (id: string) => void }} props
 */
const ProjectDetail = ({ project, onChanged, seesAll = false, tab, onTab }) => {
  const held = new Set(project.permissions ?? []);
  // A project the user has no access to at all: its details, read-only, for those who see every project
  const view = held.has('project:View') || (seesAll && held.size === 0);
  const tabs = [
    ...(view ? [{ id: 'access', label: 'Access' }, { id: 'tools', label: 'Tools' }] : []),
    { id: 'settings', label: 'Settings' },
    ...(view ? [{ id: 'history', label: 'History' }] : []),
  ];
  const current = tabs.some((t) => t.id === tab) ? /** @type {string} */ (tab) : tabs[0].id;

  return (
    <div className="space-y-3 border-t dark:border-gray-700 pt-3">
      <TabBar label={`Project ${project.name}`} tabs={tabs} current={current} onChange={onTab} />
      <div role="tabpanel" aria-label={tabs.find((t) => t.id === current)?.label}>
        {current === 'access' && (
          <GrantsPanel project={project} projectEnd={project.ends_at} manage={held.has('project:ManageMembers')} onChanged={() => void onChanged()} />
        )}
        {current === 'tools' && (
          <div className="space-y-4">
            <ProjectTools projectId={project.id} manage={held.has('project:ManageTools')} />
            <AlertDestination project={project} manage={held.has('project:ManageTools')} onChanged={onChanged} />
          </div>
        )}
        {current === 'settings' && <ProjectSettings project={project} onSaved={onChanged} />}
        {current === 'history' && <GrantHistory projectId={project.id} />}
      </div>
    </div>
  );
};

export default ProjectDetail;
