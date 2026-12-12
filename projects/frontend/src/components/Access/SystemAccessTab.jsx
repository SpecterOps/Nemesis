import { History } from 'lucide-react';
import { useState } from 'react';

import GrantHistory from './GrantHistory';
import GrantsPanel from './GrantsPanel';
import { HistoryHeading } from './shared';

// System roles (users:Manage): Nemesis-wide permissions, held only through grants to an account or a group, which add
// up. The System tab of Settings › Global access grants.

const SystemAccessTab = () => {
  // Each grant given, changed or revoked reloads the history
  const [version, setVersion] = useState(0);
  return (
    <div className="space-y-6">
      <div className="space-y-3">
        <p className="text-sm text-gray-600 dark:text-gray-400">
          Access granted here covers Nemesis itself, not project data.
        </p>
        <GrantsPanel project={null} kind="system" manage onChanged={() => setVersion((v) => v + 1)} />
      </div>
      <section aria-labelledby="system-access-history" className="space-y-3">
        <HistoryHeading id="system-access-history" icon={History} description="Every system role granted, changed or revoked, newest first." />
        <GrantHistory projectId={null} kind="system" version={version} />
      </section>
    </div>
  );
};

export default SystemAccessTab;
