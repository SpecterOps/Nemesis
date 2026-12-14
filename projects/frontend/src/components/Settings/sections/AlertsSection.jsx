import { useAuth } from '@/contexts/AuthContext';

import DeploymentAlertDestinations from './DeploymentAlertDestinations';

// Where the deployment's alerts go (seen with system:Read; changed with settings:Manage). Which findings are alerted on
// is each project's, on its Tools tab.
const AlertsSection = () => {
  const { canSystem } = useAuth();
  return (
    <div className="space-y-6">
      <DeploymentAlertDestinations manage={canSystem('settings:Manage')} />
    </div>
  );
};

export default AlertsSection;
