import { FolderOpen, History, Users } from 'lucide-react';
import { useEffect, useState } from 'react';

import { phaseLabel } from '@/utils/projectLifecycle';

import GrantHistory from './GrantHistory';
import GrantsPanel from './GrantsPanel';
import ProjectSettings, { DeleteData } from './ProjectSettings';
import ProjectTools from './ProjectTools';
import { Panel } from './shared';

/** @typedef {import('@/utils/projectLifecycle').Project} Project */

/**
 * A project's page, one card under another: its name (NAMEEXTRA beside it, ACTIONS at the right, INTRO under it) with
 * its dates and retention; who has access (and giving it, with project:ManageMembers); its tools (switched with
 * project:ManageTools) and where its alerts go; its access history; and, last, deleting its data now
 * (project:DeleteData). Access, tools and history need project:View. SEESALL (projects:ViewAll) shows them, read-only,
 * for a project the user has no access to, whatever its phase.
 * TAB is the part in the page's address (access, tools, alerts, history): it is scrolled to.
 * @param {{
 *   project: Project, onChanged: () => Promise<void>, seesAll?: boolean, tab?: string,
 *   nameExtra?: import('react').ReactNode, actions?: import('react').ReactNode, intro?: import('react').ReactNode,
 * }} props
 */
const ProjectDetail = ({ project, onChanged, seesAll = false, tab, nameExtra, actions, intro }) => {
  // Each grant given, changed or revoked reloads the history
  const [historyVersion, setHistoryVersion] = useState(0);
  const held = new Set(project.permissions ?? []);
  // A project the user has no access to at all: its details, read-only, for those who see every project
  const view = held.has('project:View') || (seesAll && held.size === 0);

  // A part named in the address is scrolled into view
  useEffect(() => {
    if (tab) document.getElementById(`project-${tab}`)?.scrollIntoView({ block: 'start' });
  }, [tab]);

  return (
    <div className="space-y-6">
      <Panel
        id="project-settings" title={project.name} titleExtra={nameExtra} icon={FolderOpen} actions={actions}
        description={`${phaseLabel(project.phase)}${project.description ? ` · ${project.description}` : ''}`}
      >
        {intro}
        <ProjectSettings project={project} onSaved={onChanged} />
      </Panel>
      {view && (
        <>
          <Panel id="project-access" title="Access grants" icon={Users} description="Who may work in the project, with which role, and until when.">
            <GrantsPanel project={project} projectEnd={project.ends_at} manage={held.has('project:ManageMembers')} onChanged={() => { setHistoryVersion((v) => v + 1); void onChanged(); }} />
          </Panel>
          <ProjectTools project={project} manage={held.has('project:ManageTools')} onChanged={onChanged} />
          <Panel id="project-history" title="History" icon={History} description="Every grant given, changed, revoked or removed, kept after the data is deleted.">
            <GrantHistory projectId={project.id} version={historyVersion} />
          </Panel>
        </>
      )}
      <DeleteData project={project} onDone={onChanged} />
    </div>
  );
};

export default ProjectDetail;
