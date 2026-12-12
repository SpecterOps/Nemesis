import { History, Infinity as Everywhere } from 'lucide-react';

import GrantHistory from './GrantHistory';
import GrantsPanel from './GrantsPanel';
import { linkClass, Panel } from './shared';

// Grants in every project (projects:ManageGlobalAccess): for those who support every project, such as administrators,
// operations support and analytic bots
const GlobalAccessTab = () => (
  <div className="space-y-6">
    <Panel
      title="Global project access"
      icon={Everywhere}
      description="Access given here spans across all projects, including projects created later."
    >
      <p className="text-sm text-gray-600 dark:text-gray-400">
        To give access to one project only, open its details under <a href="/settings/projects" className={linkClass}>Projects</a>.
      </p>
      <GrantsPanel project={null} manage />
    </Panel>
    <Panel title="History" icon={History} description="Every grant in every project given, changed or revoked, newest first.">
      <GrantHistory projectId={null} />
    </Panel>
  </div>
);

export default GlobalAccessTab;
