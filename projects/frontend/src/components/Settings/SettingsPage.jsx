import { useFeatures } from '@/hooks/useFeatures';
import { Binary, ChevronLeft, ChevronRight, KeyRound, Plug, Search, Terminal } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Link, Navigate, useNavigate, useParams } from 'react-router-dom';

import CliLogins from '@/components/Access/CliLogins';
import Connections from '@/components/Access/Connections';
import ConnectorsTab from '@/components/Access/ConnectorsTab';
import ProjectsTab from '@/components/Access/ProjectsTab';
import RolesTab from '@/components/Access/RolesTab';
import { inputClass, Panel } from '@/components/Access/shared';
import TokenList from '@/components/Access/TokenList';
import UsersTab from '@/components/Access/UsersTab';
import GroupsTab from '@/components/Access/GroupsTab';
import GlobalAccessPage from '@/components/Access/GlobalAccessPage';
import ToolsTab from '@/components/Access/ToolsTab';
import AccessDenied from '@/components/shared/AccessDenied';
import { useCurrentUser } from '@/contexts/AuthContext';
import { useMediaQuery } from '@/hooks/useMediaQuery';
import { useUser } from '@/contexts/UserContext';
import { meetsAny } from '@/utils/pageAccess';

import AboutSection from './sections/AboutSection';
import AgentsSection from './sections/AgentsSection';
import AlertsSection from './sections/AlertsSection';
import DataSection from './sections/DataSection';
import PreferencesSection from './sections/PreferencesSection';
import { ActiveProjectSection, PasswordSection, ProfileSection } from './sections/ProfileSection';
import SymbolStoresEditor from './SymbolStoresEditor';

const ProfileAndPreferences = () => (
  <>
    <ProfileSection />
    <ActiveProjectSection />
    <PreferencesSection />
  </>
);

const TokensSection = () => (
  <>
    <Panel title="API tokens" icon={KeyRound} description="For scripts, the CLI and connectors: a token acts as you.">
      <TokenList path="/api/tokens" />
    </Panel>
    <Panel title="CLI sign-ins" icon={Terminal} description="Where nemesis login signed the command-line tool in as you.">
      <CliLogins />
    </Panel>
  </>
);

const ConnectionsSection = () => (
  <Panel
    title="Connections"
    icon={Plug}
    description="Other systems the chatbot can use as you. It gets a system's tools only while you are connected to it, and that system applies your own access there. What those tools return is read by the chatbot along with Nemesis data."
  >
    <Connections />
  </Panel>
);

const SymbolStoresSection = () => (
  <Panel icon={Binary} title="Symbol stores" description="Where the Decompile button looks up PDB symbols for PE files (SYMSRV-layout HTTP(S) stores).">
    <SymbolStoresEditor />
  </Panel>
);

/**
 * @typedef {{ group: string, id: string, title: string, keywords: string,
 *   requires?: import('@/utils/pageAccess').Requirement[],
 *   show?: (user: import('@/contexts/AuthContext').CurrentUser, features: import('@/utils/features').Features) => boolean,
 *   Component: import('react').ComponentType }} Section
 */

/** @param {string} permission @returns {import('@/utils/pageAccess').Requirement} */
const system = (permission) => ({ permission, scope: 'system' });
/** @param {string} permission @returns {import('@/utils/pageAccess').Requirement} */
const project = (permission) => ({ permission, scope: 'project' });
/** @param {string} permission @returns {import('@/utils/pageAccess').Requirement} */
const someProject = (permission) => ({ permission, scope: 'some-project' });

// Every section, grouped as listed (within a group: the most used first, related ones together, deletion last).
// `requires` names the permissions that open it, any one enough (system ones, `project` ones in the active project);
// without them, its address says access is denied and which permission it needs. `show` hides it for reasons that
// aren't permissions: the user (an SSO account has no password) or the deployment's features (the chatbot, its
// connectors and the agents need the LLM services: --llm). `keywords` help the search.
/** @type {Section[]} */
export const SECTIONS = [
  { group: 'Your Account', id: 'profile', title: 'Profile', keywords: 'user username role sign out active project theme dark light preferences', Component: ProfileAndPreferences },
  { group: 'Your Account', id: 'password', title: 'Password', keywords: 'change password', show: (user) => user.has_password, Component: PasswordSection },
  { group: 'Your Account', id: 'tokens', title: 'API tokens', keywords: 'cli scripts token key', requires: [system('tokens:Manage')], Component: TokensSection },
  { group: 'Your Account', id: 'connections', title: 'Connections', keywords: 'chatbot mcp connect oauth', requires: [system('connectors:Manage')], show: (_, features) => features.llm, Component: ConnectionsSection },
  { group: 'Projects & Access', id: 'accounts', title: 'Accounts', keywords: 'users service accounts disable', requires: [system('users:Manage')], Component: UsersTab },
  { group: 'Projects & Access', id: 'groups', title: 'Groups', keywords: 'groups members sso oidc identity provider', requires: [system('groups:Manage')], Component: GroupsTab },
  { group: 'Projects & Access', id: 'projects', title: 'Projects', keywords: 'members grants access tools retention project', Component: ProjectsTab },
  { group: 'Projects & Access', id: 'global-access', title: 'Global access grants', keywords: 'global access grants every project all projects system roles admin administrator permissions accounts groups', requires: [system('projects:ManageGlobalAccess'), system('users:Manage')], Component: GlobalAccessPage },
  // Read by those who manage roles, and by those who give them in a project
  { group: 'Projects & Access', id: 'roles', title: 'Roles', keywords: 'permissions operator lead viewer manager admin', requires: [system('roles:Manage'), someProject('project:ManageMembers')], Component: RolesTab },
  { group: 'System', id: 'tools', title: 'Tools', keywords: 'tools workspaces switch enable disable assistants', requires: [system('tools:ManageGlobal')], Component: ToolsTab },
  { group: 'System', id: 'alerts', title: 'Alerts', keywords: 'severity notifications destinations slack discord feedback', requires: [system('settings:Manage'), system('system:Read')], Component: AlertsSection },
  { group: 'System', id: 'agents', title: 'Agents', keywords: 'llm prompts ai spend cost definitions runs pause budget', requires: [project('assistants:RunAnalysis'), project('assistants:RunTriage'), system('settings:Manage'), system('system:Read')], show: (_, features) => features.llm, Component: AgentsSection },
  { group: 'System', id: 'connectors', title: 'Connectors', keywords: 'mcp servers oauth chatbot', requires: [system('settings:Manage')], show: (_, features) => features.llm, Component: ConnectorsTab },
  { group: 'System', id: 'symbol-stores', title: 'Symbol stores', keywords: 'pdb symbols decompile symsrv', requires: [system('settings:Manage')], Component: SymbolStoresSection },
  { group: 'System', id: 'data', title: 'Data deletion', keywords: 'delete cleanup wipe reset', requires: [system('system:Reset')], Component: DataSection },
  { group: 'About', id: 'version', title: 'Version', keywords: 'build commit about', Component: AboutSection },
];

/**
 * Whether SECTION exists for this user and deployment (its `show`), whatever their permissions.
 * @param {Section} section
 * @param {import('@/contexts/AuthContext').CurrentUser} user
 * @param {import('@/utils/features').Features} features
 */
export const sectionExists = (section, user, features) => section.show?.(user, features) ?? true;

/**
 * Whether the user sees SECTION: it exists for them, and they hold a permission that opens it.
 * @param {Section} section
 * @param {import('@/contexts/AuthContext').CurrentUser} user
 * @param {import('@/utils/pageAccess').Checks} checks
 * @param {import('@/utils/features').Features} features
 */
export const sectionShown = (section, user, checks, features) =>
  sectionExists(section, user, features) && meetsAny(section.requires ?? [], checks);

/** @param {Section} section @param {string} query */
export const matches = (section, query) => {
  const q = query.trim().toLowerCase();
  return !q || `${section.group} ${section.title} ${section.keywords}`.toLowerCase().includes(q);
};

// Wide enough for the category list beside a section (Tailwind's lg breakpoint)
export const WIDE_QUERY = '(min-width: 1024px)';

// One page for all settings. Wide screens: the category list on the left, the chosen section on the right.
// Narrow ones: /settings is the list alone, and a section fills the page with a link back to the list.
const SettingsPage = () => {
  const { section: current } = useParams();
  const navigate = useNavigate();
  const { can, canAny, canInSomeProject, canSystem } = useUser();
  const user = useCurrentUser();
  const [query, setQuery] = useState('');
  const wide = useMediaQuery(WIDE_QUERY);

  const [features, featuresLoaded] = useFeatures();
  const visible = useMemo(
    () => SECTIONS.filter((s) => sectionShown(s, user, { can, canAny, canInSomeProject, canSystem }, features)),
    [user, can, canAny, canInSomeProject, canSystem, features],
  );
  const listed = visible.filter((s) => matches(s, query));
  // The section the address names: one the user sees, or one that exists but needs a permission they lack (denied)
  const active = SECTIONS.find((s) => s.id === current && sectionExists(s, user, features));
  const denied = active && !visible.includes(active);

  // Wait for the features before redirecting: a link to an LLM section (a connector sign-in returning) must not be lost
  if (!featuresLoaded) return null;
  // No section named: the list on a narrow screen, the first section on a wide one. An unknown one: start again.
  if (current ? !active : wide) return <Navigate to={wide ? `/settings/${visible[0].id}` : '/settings'} replace />;

  const groups = [...new Set(listed.map((s) => s.group))];
  /** @param {string} id */
  const go = (id) => {
    void navigate(`/settings/${id}`);
    // On a narrow screen the section replaces the list: start it at its top, not where the list was scrolled to
    if (!wide) window.scrollTo(0, 0);
  };

  return (
    <div className="max-w-7xl mx-auto px-4 py-6 lg:flex lg:gap-6">
      {(wide || !active) && <nav aria-label="Settings" className="lg:w-56 shrink-0">
        {!wide && <h1 className="mb-3 text-xl font-semibold text-gray-900 dark:text-gray-100">Settings</h1>}
        <div className="relative mb-3">
          <Search className="w-4 h-4 absolute left-2.5 top-1/2 -translate-y-1/2 text-gray-400" aria-hidden="true" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && listed.length > 0) go(listed[0].id);
            }}
            placeholder="Search settings"
            aria-label="Search settings"
            className={`${inputClass} pl-8`}
          />
        </div>

        <div className="space-y-4">
          {groups.map((group) => (
            <div key={group}>
              <h2 className="px-3 mb-1 text-xs font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400">{group}</h2>
              <ul>
                {listed.filter((s) => s.group === group).map((s) => (
                  <li key={s.id}>
                    <button
                      type="button"
                      onClick={() => go(s.id)}
                      aria-current={s.id === active?.id ? 'page' : undefined}
                      className={`w-full flex items-center justify-between text-left px-3 rounded-md transition-colors ${wide ? 'py-1.5 text-sm' : 'py-2.5 text-base'} ${s.id === active?.id
                        ? 'bg-blue-100 dark:bg-blue-600/30 text-blue-700 dark:text-blue-300 font-medium'
                        : 'text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700'}`}
                    >
                      {s.title}
                      {!wide && <ChevronRight className="w-4 h-4 text-gray-400" aria-hidden="true" />}
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          ))}
          {listed.length === 0 && <p className="px-3 text-sm text-gray-500 dark:text-gray-400">No settings match.</p>}
        </div>
      </nav>}

      {active && (
        <div className="flex-1 min-w-0">
          {!wide && (
            <Link
              to="/settings"
              className="mb-4 inline-flex items-center gap-1 text-sm text-blue-600 dark:text-blue-400 hover:underline"
            >
              <ChevronLeft className="w-4 h-4" aria-hidden="true" />
              Settings
            </Link>
          )}
          <section aria-label={active.title} className="space-y-6">
            {denied ? <AccessDenied what={active.title} requirements={active.requires ?? []} /> : <active.Component />}
          </section>
        </div>
      )}
    </div>
  );
};

export default SettingsPage;
