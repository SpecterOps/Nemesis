import { History } from 'lucide-react';
import { useState } from 'react';

import GrantHistory from './GrantHistory';
import GrantsPanel from './GrantsPanel';
import { HistoryHeading, linkClass } from './shared';

// Grants in every project (projects:ManageGlobalAccess): for those who support every project, such as administrators,
// operations support and analytic bots. The Project tab of Settings › Global access grants.
const GlobalAccessTab = () => {
  // Each grant given, changed or revoked reloads the history
  const [version, setVersion] = useState(0);
  return (
    <div className="space-y-6">
      <div className="space-y-3">
        <p className="text-sm text-gray-600 dark:text-gray-400">
          Access granted here covers every project, including projects created later. To grant access to one project
          only, open its details under <a href="/settings/projects" className={linkClass}>Projects</a>.
        </p>
        <GrantsPanel project={null} manage onChanged={() => setVersion((v) => v + 1)} />
      </div>
      <section aria-labelledby="global-project-history" className="space-y-3">
        <HistoryHeading id="global-project-history" icon={History} description="Every grant in every project, granted, changed or revoked, newest first." />
        <GrantHistory projectId={null} version={version} />
      </section>
    </div>
  );
};

export default GlobalAccessTab;
