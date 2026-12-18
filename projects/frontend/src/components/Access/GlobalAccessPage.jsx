import { Globe } from 'lucide-react';
import { useNavigate, useParams } from 'react-router-dom';

import AccessDenied from '@/components/shared/AccessDenied';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useUser } from '@/contexts/UserContext';

import { globalAccessPath } from './access';
import GlobalAccessTab from './GlobalAccessTab';
import { Panel } from './shared';
import SystemAccessTab from './SystemAccessTab';

/** @type {Record<import('./access').GrantKind, string>} */
const TAB_LABELS = { project: 'Project', system: 'System' };

/** The permission that opens each tab. @type {Record<import('./access').GrantKind, string>} */
const TAB_PERMISSIONS = { project: 'projects:ManageGlobalAccess', system: 'users:Manage' };

/**
 * Access that isn't given in one project, in two tabs: Project, the project roles granted in every project
 * (projects:ManageGlobalAccess), and System, the system roles (users:Manage). Each tab shows to those who hold its
 * permission; the address names the tab (/settings/global-access/<project|system>).
 */
const GlobalAccessPage = () => {
  const { canSystem } = useUser();
  const { itemId } = useParams();
  const navigate = useNavigate();
  /** @type {import('./access').GrantKind[]} */
  const tabs = [];
  if (canSystem(TAB_PERMISSIONS.project)) tabs.push('project');
  if (canSystem(TAB_PERMISSIONS.system)) tabs.push('system');
  // A tab the address names that the user may not open: say so, and which permission opens it
  if ((itemId === 'project' || itemId === 'system') && !tabs.includes(itemId)) {
    return (
      <AccessDenied
        what={`the ${TAB_LABELS[itemId]} tab of Global access grants`}
        requirements={[{ permission: TAB_PERMISSIONS[itemId], scope: 'system' }]}
      />
    );
  }
  const current = tabs.find((t) => t === itemId) ?? tabs[0];
  if (!current) return null;
  return (
    <Panel
      title="Global access grants"
      icon={Globe}
      description="Grants that aren't in one project: project roles in every project, and system roles. Someone with several grants has all of their permissions."
    >
      <Tabs value={current} onValueChange={(value) => void navigate(globalAccessPath(value === 'system' ? 'system' : 'project'))}>
        <TabsList aria-label="Access types" className="dark:bg-gray-900 dark:text-gray-400">
          {tabs.map((tab) => (
            <TabsTrigger key={tab} value={tab} className="dark:data-[state=active]:bg-gray-700 dark:data-[state=active]:text-gray-100">
              {TAB_LABELS[tab]}
            </TabsTrigger>
          ))}
        </TabsList>
        <TabsContent value="project" className="mt-4">{tabs.includes('project') && <GlobalAccessTab />}</TabsContent>
        <TabsContent value="system" className="mt-4">{tabs.includes('system') && <SystemAccessTab />}</TabsContent>
      </Tabs>
    </Panel>
  );
};

export default GlobalAccessPage;
