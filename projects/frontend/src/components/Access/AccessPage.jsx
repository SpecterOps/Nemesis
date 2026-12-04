import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useAuth } from '@/contexts/AuthContext';

import ConnectorsTab from './ConnectorsTab';
import ProjectsTab from './ProjectsTab';
import RolesTab from './RolesTab';
import UsersTab from './UsersTab';

// Who may do what, and where: projects and their members, accounts, roles; and the other systems agents may reach
const AccessPage = () => {
  const { can } = useAuth();
  const tabs = [
    { id: 'projects', label: 'Projects', show: true, content: <ProjectsTab /> },
    { id: 'users', label: 'Accounts', show: can('users:Manage'), content: <UsersTab /> },
    { id: 'roles', label: 'Roles', show: true, content: <RolesTab /> },
    { id: 'connectors', label: 'Connectors', show: can('connectors:Manage'), content: <ConnectorsTab /> },
  ].filter((tab) => tab.show);

  return (
    <div className="max-w-6xl mx-auto px-4 py-6 space-y-4">
      <h1 className="text-2xl font-bold text-gray-800 dark:text-white">Access</h1>
      <Tabs defaultValue="projects">
        <TabsList>
          {tabs.map((tab) => <TabsTrigger key={tab.id} value={tab.id}>{tab.label}</TabsTrigger>)}
        </TabsList>
        {tabs.map((tab) => (
          <TabsContent key={tab.id} value={tab.id} className="mt-4">{tab.content}</TabsContent>
        ))}
      </Tabs>
    </div>
  );
};

export default AccessPage;
