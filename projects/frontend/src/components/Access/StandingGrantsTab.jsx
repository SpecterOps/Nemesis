import { History, Infinity as Everywhere } from 'lucide-react';

import GrantHistory from './GrantHistory';
import GrantsPanel from './GrantsPanel';
import { Panel } from './shared';

// Grants in every project (grants:ManageStanding): for those who support every project, such as administrators,
// operations support and analytic bots
const StandingGrantsTab = () => (
  <div className="space-y-6">
    <Panel
      title="Standing grants"
      icon={Everywhere}
      description="A standing grant gives its role in every project, including projects created later. Use them sparingly."
    >
      <GrantsPanel project={null} manage />
    </Panel>
    <Panel title="History" icon={History} description="Every standing grant given, changed or revoked, newest first">
      <GrantHistory project={null} />
    </Panel>
  </div>
);

export default StandingGrantsTab;
