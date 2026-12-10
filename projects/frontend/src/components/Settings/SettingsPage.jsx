import { useFeatures } from '@/hooks/useFeatures';
import { Binary, KeyRound, Plug, Search, Terminal } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Navigate, useNavigate, useParams } from 'react-router-dom';

import CliLogins from '@/components/Access/CliLogins';
import Connections from '@/components/Access/Connections';
import ConnectorsTab from '@/components/Access/ConnectorsTab';
import ProjectsTab from '@/components/Access/ProjectsTab';
import RolesTab from '@/components/Access/RolesTab';
import { inputClass, Panel } from '@/components/Access/shared';
import TokenList from '@/components/Access/TokenList';
import UsersTab from '@/components/Access/UsersTab';
import { useAuth, useCurrentUser } from '@/contexts/AuthContext';

import AboutSection from './sections/AboutSection';
import AgentsSection from './sections/AgentsSection';
import AlertsSection from './sections/AlertsSection';
import DataSection from './sections/DataSection';
import PreferencesSection from './sections/PreferencesSection';
import { PasswordSection, ProfileSection } from './sections/ProfileSection';
import SymbolStoresEditor from './SymbolStoresEditor';

const ProfileAndPreferences = () => (
  <>
    <ProfileSection />
    <PreferencesSection />
  </>
);

const TokensSection = () => (
  <>
    <Panel title="API tokens" icon={KeyRound} description="For scripts, the CLI and connectors: a token acts as you">
      <TokenList path="/api/tokens" />
    </Panel>
    <Panel title="CLI sign-ins" icon={Terminal} description="Where nemesis login signed the command-line tool in as you">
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
  <Panel icon={Binary} title="Symbol stores" description="Where the Decompile button looks up PDB symbols for PE files (SYMSRV-layout HTTP(S) stores)">
    <SymbolStoresEditor />
  </Panel>
);

/**
 * @typedef {{ group: string, id: string, title: string, keywords: string,
 *   show: (user: import('@/contexts/AuthContext').CurrentUser, can: (...names: string[]) => boolean,
 *     features: import('@/utils/features').Features) => boolean,
 *   Component: import('react').ComponentType }} Section
 */

// Every section, grouped as listed; `show` decides from the user, their permissions and the deployment's features
// (the chatbot, its connectors and the agents need the LLM services: --llm), `keywords` help the search
/** @type {Section[]} */
export const SECTIONS = [
  { group: 'Account', id: 'profile', title: 'Profile', keywords: 'user username role sign out active project theme dark light upload expiration days date preferences', show: () => true, Component: ProfileAndPreferences },
  { group: 'Account', id: 'password', title: 'Password', keywords: 'change password', show: (user) => user.has_password, Component: PasswordSection },
  { group: 'Account', id: 'tokens', title: 'API tokens', keywords: 'cli scripts token key', show: (_, can) => can('tokens:Manage'), Component: TokensSection },
  { group: 'Account', id: 'connections', title: 'Connections', keywords: 'chatbot mcp connect oauth', show: (_, can, features) => features.llm && can('chatbot:Use'), Component: ConnectionsSection },
  { group: 'Access', id: 'projects', title: 'Projects', keywords: 'members project', show: () => true, Component: ProjectsTab },
  { group: 'Access', id: 'accounts', title: 'Accounts', keywords: 'users service accounts disable', show: (_, can) => can('users:Manage'), Component: UsersTab },
  { group: 'Access', id: 'roles', title: 'Roles', keywords: 'permissions operator manager admin', show: () => true, Component: RolesTab },
  { group: 'System', id: 'data', title: 'Data deletion', keywords: 'delete cleanup wipe', show: (_, can) => can('system:Cleanup'), Component: DataSection },
  { group: 'System', id: 'alerts', title: 'Alerts', keywords: 'severity notifications apprise channels', show: (_, can) => can('settings:Manage') || can('system:Read'), Component: AlertsSection },
  { group: 'System', id: 'agents', title: 'Agents', keywords: 'llm prompts ai spend cost definitions runs pause budget', show: (_, can, features) => features.llm && can('agents:Run'), Component: AgentsSection },
  { group: 'System', id: 'symbol-stores', title: 'Symbol stores', keywords: 'pdb symbols decompile symsrv', show: (_, can) => can('settings:Manage'), Component: SymbolStoresSection },
  { group: 'System', id: 'connectors', title: 'Connectors', keywords: 'mcp servers oauth chatbot', show: (_, can, features) => features.llm && can('connectors:Manage'), Component: ConnectorsTab },
  { group: 'About', id: 'version', title: 'Version', keywords: 'build commit about', show: () => true, Component: AboutSection },
];

/** @param {Section} section @param {string} query */
export const matches = (section, query) => {
  const q = query.trim().toLowerCase();
  return !q || `${section.group} ${section.title} ${section.keywords}`.toLowerCase().includes(q);
};

// One page for all settings: a category list on the left, the chosen section on the right
const SettingsPage = () => {
  const { section: current } = useParams();
  const navigate = useNavigate();
  const { can } = useAuth();
  const user = useCurrentUser();
  const [query, setQuery] = useState('');

  const [features, featuresLoaded] = useFeatures();
  const visible = useMemo(() => SECTIONS.filter((s) => s.show(user, can, features)), [user, can, features]);
  const listed = visible.filter((s) => matches(s, query));
  const active = visible.find((s) => s.id === current);

  // Wait for the features before redirecting: a link to an LLM section (a connector sign-in returning) must not be lost
  if (!featuresLoaded) return null;
  if (!active) return <Navigate to={`/settings/${visible[0].id}`} replace />;

  const groups = [...new Set(listed.map((s) => s.group))];
  /** @param {string} id */
  const go = (id) => navigate(`/settings/${id}`);

  return (
    <div className="max-w-7xl mx-auto px-4 py-6 lg:flex lg:gap-6">
      <nav aria-label="Settings" className="lg:w-56 shrink-0 mb-4 lg:mb-0">
        <div className="relative mb-3">
          <Search className="w-4 h-4 absolute left-2.5 top-1/2 -translate-y-1/2 text-gray-400" aria-hidden="true" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && listed.length > 0) void go(listed[0].id);
            }}
            placeholder="Search settings"
            aria-label="Search settings"
            className={`${inputClass} pl-8`}
          />
        </div>

        {/* Narrow screens: a dropdown instead of the list */}
        <select
          aria-label="Settings section"
          value={active.id}
          onChange={(e) => void go(e.target.value)}
          className={`${inputClass} lg:hidden`}
        >
          {groups.map((group) => (
            <optgroup key={group} label={group}>
              {listed.filter((s) => s.group === group).map((s) => <option key={s.id} value={s.id}>{s.title}</option>)}
            </optgroup>
          ))}
          {!listed.includes(active) && <option value={active.id}>{active.title}</option>}
        </select>

        <div className="hidden lg:block space-y-4">
          {groups.map((group) => (
            <div key={group}>
              <h2 className="px-3 mb-1 text-xs font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400">{group}</h2>
              <ul>
                {listed.filter((s) => s.group === group).map((s) => (
                  <li key={s.id}>
                    <button
                      type="button"
                      onClick={() => void go(s.id)}
                      aria-current={s.id === active.id ? 'page' : undefined}
                      className={`w-full text-left px-3 py-1.5 rounded-md text-sm transition-colors ${s.id === active.id
                        ? 'bg-blue-100 dark:bg-blue-600/30 text-blue-700 dark:text-blue-300 font-medium'
                        : 'text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700'}`}
                    >
                      {s.title}
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          ))}
          {listed.length === 0 && <p className="px-3 text-sm text-gray-500 dark:text-gray-400">No settings match.</p>}
        </div>
      </nav>

      <section aria-label={active.title} className="flex-1 min-w-0 space-y-6">
        <active.Component />
      </section>
    </div>
  );
};

export default SettingsPage;
