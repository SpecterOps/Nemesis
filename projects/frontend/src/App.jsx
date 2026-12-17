// src/App.jsx
import { useFeatures } from '@/hooks/useFeatures';
import { ACTIVE_CONTAINERS_BADGE, activeContainersLabel, useActiveContainers } from '@/hooks/useActiveContainers';
import {
  BarChart2,
  Bot,
  ChevronLeft,
  ChevronRight,
  ClipboardCheck,
  FileSearch,
  FileText,
  FolderTree,
  Globe,
  HelpCircle,
  ListChecks,
  Menu,
  Search,
  Settings,
  Siren,
  Upload,
  X
} from 'lucide-react';
import { Fragment, lazy, Suspense, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { LoadingState } from '@/components/shared/LoadingSpinner';
import { hasuraQuery, subscribeToChangeSignal } from '@/utils/hasura';
import { getToken } from '@/utils/session';
import { Link, Navigate, Route, BrowserRouter as Router, Routes, useLocation, useNavigate, useParams } from 'react-router-dom';

// Providers
import { AuthProvider, useAuth, useCurrentUser } from '@/contexts/AuthContext';
import { importWithReload } from '@/utils/chunkReload';
import { hasAnyAccess, pageAllowed, refusalText } from '@/utils/pageAccess';
import { TriageModeProvider } from '@/contexts/TriageModeContext';
import { UserProvider, useUser } from '@/contexts/UserContext';
import { ThemeProvider } from './components/ThemeProvider';

// Components
import ProjectGate from '@/components/shared/ProjectGate';
import ExpungeProblemsBanner from '@/components/shared/ExpungeProblemsBanner';
import ProjectLifecycleBanner from '@/components/shared/ProjectLifecycleBanner';
import StorageWarningBanner from '@/components/shared/StorageWarningBanner';
import Tooltip from '@/components/shared/Tooltip2';
import ChoosePasswordPage from '@/components/Auth/ChoosePasswordPage';
import LoginPage from '@/components/Auth/LoginPage';
import { useWaitingActionCount } from '@/components/McpActions/useWaitingActionCount';

// Pages load on first visit (each is its own chunk; Monaco, sql.js, charts etc. only load where used)
const AgentPage = lazy(importWithReload(() => import('./components/Settings/AgentPage')));
const AgentBatchDetail = lazy(importWithReload(() => import('./components/AgentBatches/AgentBatchDetail')));
const AgentBatchesPage = lazy(importWithReload(() => import('./components/AgentBatches/AgentBatchesPage')));
const AgentRunDetail = lazy(importWithReload(() => import('./components/AgentRuns/AgentRunDetail')));
const AgentRunsPage = lazy(importWithReload(() => import('./components/AgentRuns/AgentRunsPage')));
const ChatbotPage = lazy(importWithReload(() => import('./components/Chatbot/ChatbotPage')));
const CliLoginPage = lazy(importWithReload(() => import('./components/CliLogin/CliLoginPage')));
const ChromiumDpapi = lazy(importWithReload(() => import('./components/ChromiumDpapi/ChromiumDpapi')));
const StatsOverview = lazy(importWithReload(() => import('./components/Dashboard/StatsOverview')));
const FileBrowser = lazy(importWithReload(() => import('./components/FileBrowser/FileBrowser')));
const FileList = lazy(importWithReload(() => import('./components/FileList/FileList')));
const UploadPage = lazy(importWithReload(() => import('./components/FileUpload/UploadPage')));
const FileViewer = lazy(importWithReload(() => import('./components/FileViewer/FileViewer')));
const FindingsListContainer = lazy(importWithReload(() => import('./components/Findings/FindingsList')));
const HelpPage = lazy(importWithReload(() => import('./components/Help/HelpPage')));
const McpActionsPage = lazy(importWithReload(() => import('./components/McpActions/McpActionsPage')));
const OperationsPage = lazy(importWithReload(() => import('./components/Help/OperationsPage')));
const ReportingPage = lazy(importWithReload(() => import('./components/Reporting/ReportingPage')));
const SourceReportPage = lazy(importWithReload(() => import('./components/Reporting/SourceReportPage')));
const SystemReportPage = lazy(importWithReload(() => import('./components/Reporting/SystemReportPage')));
const DocumentSearch = lazy(importWithReload(() => import('./components/Search/DocumentSearch')));
const SettingsPage = lazy(importWithReload(() => import('./components/Settings/SettingsPage')));
const YaraRulesManager = lazy(importWithReload(() => import('./components/Yara/YaraManager')));

// Assets
import logoDark from './img/nemesis_logo_dark.png';
import logoLight from './img/nemesis_logo_light.png';
import markDark from './img/nemesis_mark_dark.png';
import markLight from './img/nemesis_mark_light.png';

// Phones and narrow windows: the sidebar becomes a drawer over the page (Tailwind's md breakpoint)
const NARROW_QUERY = '(max-width: 767px)';
const useIsNarrow = () => {
  const [narrow, setNarrow] = useState(() => window.matchMedia(NARROW_QUERY).matches);
  useEffect(() => {
    const query = window.matchMedia(NARROW_QUERY);
    const onChange = () => setNarrow(query.matches);
    query.addEventListener('change', onChange);
    return () => query.removeEventListener('change', onChange);
  }, []);
  return narrow;
};

const Logo = () => (
  <>
    <img src={logoLight} alt="Nemesis Logo" className="h-full w-auto object-contain dark:hidden" />
    <img src={logoDark} alt="Nemesis Logo" className="h-full w-auto object-contain hidden dark:block" />
  </>
);

/** @typedef {{ id: string, label: string, icon: import('lucide-react').LucideIcon, path: string, count?: number, countLabel?: string, busy?: number, busyLabel?: string }} NavEntry */

// A sidebar link; ISCOLLAPSED shows only its icon, with the label as a tooltip
/** @param {{ item: NavEntry, isCollapsed: boolean, onClose?: () => void }} props */
const NavItem = ({ item, isCollapsed, onClose }) => {
  const location = useLocation();
  const navigate = useNavigate();

  const itemPath = item.path.split('?')[0];
  const isActive = location.pathname === itemPath
    || (['/settings', '/upload', '/agent-runs', '/chatbot'].includes(itemPath) && location.pathname.startsWith(`${itemPath}/`))
    // The batches belong to the Agent Runs entry
    || (itemPath === '/agent-runs' && (location.pathname === '/agent-batches' || location.pathname.startsWith('/agent-batches/')));
  const isFindingsItem = item.id === 'findings';
  const count = item.count ?? 0;
  const busy = item.busy ?? 0;

  const baseClasses = `w-full flex ${isCollapsed ? 'justify-center' : ''} items-center px-3 py-3 text-left transition-colors group relative`;
  const activeClasses = isActive
    ? 'bg-blue-100 dark:bg-blue-600/30 text-blue-600 dark:text-blue-300'
    : 'text-gray-700 dark:text-gray-300 hover:bg-gray-200 dark:hover:bg-gray-600';

  /** @param {import('react').MouseEvent} e */
  const handleClick = (e) => {
    e.preventDefault();
    void navigate(item.path);
    onClose?.();
  };

  const labelContent = isFindingsItem
    ? "Findings"
    : item.label;

  const tooltipContent = isFindingsItem
    ? `Findings - ${item.count} Untriaged`
    : busy > 0 && item.busyLabel ? `${item.label} - ${item.busyLabel}`
      : count > 0 && item.countLabel ? `${item.label} - ${count} ${item.countLabel}` : item.label;

  const button = (
    <button
      type="button"
      onClick={handleClick}
      className={`${baseClasses} ${activeClasses}`}
      data-active={isActive}
      aria-label={isFindingsItem || item.countLabel || busy > 0 ? tooltipContent : item.label}
      aria-current={isActive ? 'page' : undefined}
    >
      <item.icon className="w-5 h-5 flex-shrink-0" />

      {!isCollapsed && (
        <div className="flex items-center flex-1 ml-3">
          <span className="text-sm font-medium min-w-0 truncate">{labelContent}</span>
          {count > 0 && (
            <span className="ml-2 px-2 py-0.5 text-xs font-medium bg-red-100 dark:bg-red-900/30 text-red-600 dark:text-red-400 rounded-full">
              {count >= 1000 ? '999+' : count}
            </span>
          )}
          {busy > 0 && (
            <span className={`ml-2 px-2 py-0.5 text-xs font-medium rounded-full ${ACTIVE_CONTAINERS_BADGE}`}>
              {busy >= 1000 ? '999+' : busy}
            </span>
          )}
        </div>
      )}

      {isCollapsed && busy > 0 && (
        <span className={`absolute top-0.5 right-0.5 px-1.5 py-0.5 text-xs font-medium rounded-full min-w-[1.25rem] text-center ${ACTIVE_CONTAINERS_BADGE}`}>
          {busy >= 1000 ? '999+' : busy}
        </span>
      )}

      {isCollapsed && count > 0 && (
        <span className="absolute top-0.5 right-0.5 px-1.5 py-0.5 text-xs font-medium bg-red-100 dark:bg-red-900/30 text-red-600 dark:text-red-400 rounded-full min-w-[1.25rem] text-center">
          {count >= 1000 ? '999+' : count}
        </span>
      )}
    </button>
  );

  // Show tooltip if sidebar is collapsed, for the Findings item, or while the item shows a count or work in progress
  if (isCollapsed || isFindingsItem || (count > 0 && item.countLabel) || busy > 0) {
    return (
      <div className="w-full flex justify-center">
        <Tooltip
          content={tooltipContent}
          side="right"
          align="start"
          sideOffset={12}
        >
          {button}
        </Tooltip>
      </div>
    );
  }

  // Return button without tooltip for other items when sidebar is expanded
  return button;
};

// NARROW: shown as a drawer, always with labels; ONCLOSE closes it (after navigating, too)
/** @param {{ onCollapse?: (collapsed: boolean) => void, narrow?: boolean, onClose?: () => void }} props */
const Sidebar = ({ onCollapse, narrow = false, onClose = undefined }) => {
  const [storedCollapsed, setIsCollapsed] = useState(() => {
    const savedState = localStorage.getItem('sidebarCollapsed');
    return savedState ? JSON.parse(savedState) : false;
  });
  const isCollapsed = storedCollapsed && !narrow;
  const [findingsCount, setFindingsCount] = useState(0);
  const [features] = useFeatures();
  // The count is the active project's: counted again when it changes
  const { projectId, can, canAny, canInSomeProject, canSystem } = useUser();
  const canReadFindings = can('findings:List');
  // MCP writes waiting for a decision in the active project, for those who decide them there
  const canApproveActions = can('mcp:ApproveActions');
  const waitingActions = useWaitingActionCount(canApproveActions, projectId);

  useEffect(() => {
    document.documentElement.style.setProperty('--navbar-width', `${isCollapsed ? 64 : 256}px`);
  }, [isCollapsed]);

  useEffect(() => {
    if (!canReadFindings) return undefined;

    // Untriaged findings count for the nav badge.
    // This runs on every page, so instead of a live subscription on the (expensive) anti-join
    // count, subscribe to a tiny change signal (index-only max(id) lookups) and re-run the
    // count only when findings or triage history actually change (plus a slow safety refresh
    // to catch deletions).
    let cancelled = false;
    let inFlight = false;
    let rerun = false;
    const fetchFindingsCount = async () => {
      if (inFlight) {
        rerun = true;
        return;
      }
      inFlight = true;
      try {
        const data = await hasuraQuery(`
          query GetCountOfFindingsWithNoTriageHistories {
            findings_aggregate(where: { triage_id: { _is_null: true } }) {
              aggregate { count }
            }
          }
        `);
        if (!cancelled) setFindingsCount(data.findings_aggregate.aggregate.count);
      } catch (err) {
        console.error('Error fetching findings count:', err);
      } finally {
        inFlight = false;
        if (rerun && !cancelled) {
          rerun = false;
          void fetchFindingsCount();
        }
      }
    };

    const unsubscribe = subscribeToChangeSignal(
      [
        `subscription WatchFindingsChangeSignal {
          findings_aggregate { aggregate { max { finding_id } } }
        }`,
        `subscription WatchTriageChangeSignal {
          findings_triage_history_aggregate { aggregate { max { id } } }
        }`,
      ],
      () => void fetchFindingsCount(),
      {
        debounceMs: 1000,
        onError: (error) => {
          // Signing out closes the socket on purpose: nothing to report, and no session to count with
          if (cancelled || getToken() === null) return;
          console.error('Subscription error:', error);
          void fetchFindingsCount();
        },
      }
    );

    const refreshId = setInterval(() => {
      if (!document.hidden) void fetchFindingsCount();
    }, 60000);

    return () => {
      cancelled = true;
      clearInterval(refreshId);
      unsubscribe();
    };
  }, [canReadFindings, projectId]);

  const activeContainers = useActiveContainers();

  const toggleCollapse = () => {
    const newState = !storedCollapsed;
    setIsCollapsed(newState);
    localStorage.setItem('sidebarCollapsed', JSON.stringify(newState));
    onCollapse?.(newState);
  };

  // Pages are listed only for those who can use them in the active project (the server decides; this keeps dead ends
  // out of the menu). PAGE_ACCESS says what each needs.
  /** @type {NavEntry[]} */
  const navigationItems = [
    { id: 'files', label: 'Files', icon: FileText, path: '/files' },
    // The upload form, and the container uploads beside it
    { id: 'upload', label: 'File Upload', icon: Upload, path: '/upload', busy: activeContainers, busyLabel: activeContainersLabel(activeContainers) },
    { id: 'findings', label: `Findings - ${findingsCount} Untriaged`, icon: Siren, path: '/findings', count: findingsCount },
    { id: 'search', label: 'Document Search', icon: Search, path: '/search' },
    { id: 'file-browser', label: 'File Browser', icon: FolderTree, path: '/file-browser' },
    { id: 'chromium-dpapi', label: 'Chrome/DPAPI', icon: Globe, path: '/chrome-dpapi' },
    { id: 'yara', label: 'Yara Rules', icon: FileSearch, path: '/yara-rules' },
    { id: 'reporting', label: 'Reporting', icon: BarChart2, path: '/reporting' },
    // MCP writes waiting for a person's decision
    { id: 'mcp-actions', label: 'MCP Actions', icon: ClipboardCheck, path: '/mcp-actions', count: waitingActions, countLabel: 'waiting' },
    // The chatbot needs the LLM services (--llm)
    ...(features.llm ? [{ id: 'chatbot', label: 'Chatbot', icon: Bot, path: '/chatbot' }] : []),
    // The agents' runs: the LLM services (--llm)
    ...(features.llm ? [{ id: 'agent-runs', label: 'Agent Runs', icon: ListChecks, path: '/agent-runs' }] : []),
  ].filter((item) => pageAllowed(item.path, { can, canAny, canInSomeProject, canSystem }));

  const utilityItems = [
    { id: 'settings', label: 'Settings', icon: Settings, path: '/settings' },
    { id: 'help', label: 'Help', icon: HelpCircle, path: '/help' }
  ];

  return (
    // Scrolls as a whole on short windows so the lower items stay reachable
    <aside
      className={`${isCollapsed ? 'w-14' : 'w-48'} sidebar-scrollbar bg-white dark:bg-dark-secondary border-r dark:border-gray-700 h-full min-h-0 flex flex-col overflow-y-auto overflow-x-hidden overscroll-contain transition-all duration-300 ease-in-out z-[60] relative`}
    >
      {/* Logo Section */}
      <div className={`${isCollapsed ? 'px-2 py-4 flex-col gap-2' : 'p-4 justify-between'} shrink-0 border-b dark:border-gray-700 flex items-center`}>
        {/* The logo leads to the dashboard (collapsed: the Nemesis mark) */}
        {isCollapsed ? (
          <Link to="/" aria-label="Dashboard" className="p-1 rounded-lg hover:bg-gray-100 dark:hover:bg-gray-800">
            <img src={markLight} alt="" className="w-7 h-7 dark:hidden" />
            <img src={markDark} alt="" className="w-7 h-7 hidden dark:block" />
          </Link>
        ) : (
          <Link to="/" onClick={onClose} aria-label="Dashboard" className="h-8 flex items-center flex-1">
            <Logo />
          </Link>
        )}
        <button
          onClick={narrow ? onClose : toggleCollapse}
          className="p-2 hover:bg-gray-100 dark:hover:bg-gray-800 rounded-lg transition-colors"
          aria-label={narrow ? 'Close menu' : isCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {narrow ? (
            <X className="w-5 h-5 text-gray-600 dark:text-gray-400" />
          ) : isCollapsed ? (
            <ChevronRight className="w-5 h-5 text-gray-600 dark:text-gray-400" />
          ) : (
            <ChevronLeft className="w-5 h-5 text-gray-600 dark:text-gray-400" />
          )}
        </button>
      </div>

      {/* Main Navigation */}
      <nav aria-label="Main" className="shrink-0 py-4">
        <div className="space-y-1">
          {navigationItems.map(item => (
            <NavItem key={item.id} item={item} isCollapsed={isCollapsed} onClose={onClose} />
          ))}
        </div>
      </nav>

      {/* Utility Navigation */}
      <nav aria-label="Utility" className="mt-auto shrink-0 border-t dark:border-gray-700 py-4">
        <div className="space-y-1">
          {utilityItems.map(item => (
            <NavItem key={item.id} item={item} isCollapsed={isCollapsed} onClose={onClose} />
          ))}
        </div>
      </nav>
    </aside>
  );
};

// Remount the viewer when navigating between files (e.g. via linked files): its fetch guards,
// lazily loaded content and initial-tab selection are all per file and are never reset in place.
// A redirect that keeps the URL's query and #fragment (connector sign-in outcomes arrive in it)
/** @param {{ path: string }} props */
const MovedTo = ({ path }) => {
  const location = useLocation();
  return <Navigate to={`${path}${location.search}${location.hash}`} replace />;
};

// Pages that need the LLM services (--llm): the dashboard instead when the deployment has none
/** @param {{ children: import('react').ReactNode }} props */
const LlmOnly = ({ children }) => {
  const [features, loaded] = useFeatures();
  if (!loaded) return <LoadingState message="Loading..." />;
  return features.llm ? children : <Navigate to="/" replace />;
};

/** @param {{ children: import('react').ReactNode }} props */
const Refusal = ({ children }) => (
  <div className="max-w-2xl mx-auto">
    <p role="alert" className="m-2 rounded-md bg-amber-50 dark:bg-amber-900/30 p-3 text-sm text-amber-800 dark:text-amber-200">
      {children}
    </p>
  </div>
);

// A page reached by its URL without the permission its menu entry needs: say so instead of failing to load
/** @param {{ path: string, what: string, children: import('react').ReactNode }} props */
const Needs = ({ path, what, children }) => {
  const checks = useUser();
  if (pageAllowed(path, checks)) return children;
  return <Refusal>{refusalText(what, !projectFree(path) && !!checks.projectId)}</Refusal>;
};

const NotFound = () => (
  <div className="max-w-2xl mx-auto m-2 rounded-lg border border-gray-200 dark:border-gray-700 bg-white dark:bg-dark-secondary p-4 space-y-2">
    <h1 className="font-semibold text-gray-900 dark:text-white">Page not found</h1>
    <p className="text-sm text-gray-600 dark:text-gray-400">Nemesis has no page at this address.</p>
    <Link to="/" className="inline-block text-sm text-blue-600 dark:text-blue-400 hover:underline">Go to the dashboard</Link>
  </div>
);

const FileViewerRoute = () => {
  const { objectId } = useParams();
  return <FileViewer key={objectId} />;
};

// Pages that don't show project data: usable without an active project (a manager creates the first project in
// Settings, and anyone can change their account)
// The YARA rules are the deployment's, so they need no project either
const PROJECT_FREE = ['/settings', '/help', '/operations', '/account', '/access', '/cli-login', '/yara-rules'];
/** @param {string} path */
const projectFree = (path) => PROJECT_FREE.some((p) => path === p || path.startsWith(`${p}/`));

// The pages show the active project's data only: they wait until it is known, start afresh when it changes, and
// ask for one while there is none
/** @param {{ children: import('react').ReactNode }} props */
const ProjectScope = ({ children }) => {
  const { projectId } = useUser();
  const user = useCurrentUser();
  const { pathname } = useLocation();
  // Without a role or a project there is nothing to show anyway: the banner above says so
  if (!projectId && hasAnyAccess(user) && !projectFree(pathname)) return <ProjectGate />;
  return <Fragment key={projectId}>{children}</Fragment>;
};

// The signed-in application. Rendered only with a session, so no page ever asks the API as nobody.
const Shell = () => {
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => {
    const savedState = localStorage.getItem('sidebarCollapsed');
    return savedState ? JSON.parse(savedState) : false;
  });
  const { canSystem } = useAuth();
  const user = useCurrentUser();
  const narrow = useIsNarrow();
  const [drawerOpen, setDrawerOpen] = useState(false);
  const menuOpen = narrow && drawerOpen;
  const drawer = useRef(/** @type {HTMLDivElement | null} */ (null));
  const content = useRef(/** @type {HTMLDivElement | null} */ (null));
  const menuToggle = useRef(/** @type {HTMLButtonElement | null} */ (null));

  useLayoutEffect(() => {
    const panel = drawer.current;
    const background = content.current;
    const toggle = menuToggle.current;
    if (!panel || !background) return undefined;
    panel.inert = narrow && !menuOpen;
    if (!menuOpen) return undefined;

    const buttons = () => Array.from(panel.querySelectorAll('button')).filter((button) => !button.disabled);
    buttons()[0]?.focus();
    background.inert = true;
    /** @param {KeyboardEvent} e */
    const onKey = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setDrawerOpen(false);
      } else if (e.key === 'Tab') {
        const focusable = buttons();
        const first = focusable[0];
        const last = focusable.at(-1);
        if (!panel.contains(document.activeElement) || document.activeElement === (e.shiftKey ? first : last)) {
          e.preventDefault();
          (e.shiftKey ? last : first)?.focus();
        }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      background.inert = false;
      toggle?.focus();
    };
  }, [menuOpen, narrow]);

  return (
    <UserProvider>
      <TriageModeProvider>
        <Router>
          <div className="min-h-screen bg-gray-100 dark:bg-dark-primary transition-colors">
            <div className="flex">
              {menuOpen && (
                <div className="fixed inset-0 z-[55] bg-black/40" aria-hidden="true" onClick={() => setDrawerOpen(false)} />
              )}
              <div
                ref={drawer}
                className={`fixed inset-y-0 left-0 transition-all duration-300 ease-in-out z-[60] ${narrow ? `w-60 ${menuOpen ? 'translate-x-0 shadow-xl' : '-translate-x-full'}` : sidebarCollapsed ? 'w-14' : 'w-48'}`}
                role={menuOpen ? 'dialog' : undefined}
                aria-modal={menuOpen ? true : undefined}
                aria-label={menuOpen ? 'Navigation menu' : undefined}
              >
                <Sidebar onCollapse={setSidebarCollapsed} narrow={narrow} onClose={() => setDrawerOpen(false)} />
              </div>
              <div ref={content} className={`flex-1 min-w-0 transition-all duration-300 ease-in-out ${narrow ? 'ml-0' : sidebarCollapsed ? 'ml-14' : 'ml-48'
                }`}>
                {narrow && (
                  <header className="sticky top-0 z-50 flex items-center gap-2 h-12 px-2 bg-white dark:bg-dark-secondary border-b dark:border-gray-700">
                    <button
                      ref={menuToggle}
                      type="button"
                      onClick={() => setDrawerOpen(true)}
                      className="p-2 rounded-lg hover:bg-gray-100 dark:hover:bg-gray-800"
                      aria-label="Open menu"
                      aria-expanded={menuOpen}
                    >
                      <Menu className="w-5 h-5 text-gray-700 dark:text-gray-300" />
                    </button>
                    <div className="h-6 flex items-center"><Logo /></div>
                  </header>
                )}
                <main className="p-2">
                  {canSystem('system:Read') && <StorageWarningBanner />}
                  {canSystem('system:Read') && <ExpungeProblemsBanner />}
                  <ProjectLifecycleBanner />
                  {!hasAnyAccess(user) && (
                    <p role="status" className="m-2 rounded-md bg-amber-50 dark:bg-amber-900/30 p-3 text-sm text-amber-800 dark:text-amber-200">
                      Your account has no role and no project yet, so there is nothing to show. Ask an administrator.
                    </p>
                  )}
                  <ProjectScope>
                  <Suspense fallback={<LoadingState message="Loading page..." />}>
                  <Routes>
                    <Route path="/" element={<StatsOverview />} />
                    <Route path="/login" element={<Navigate to="/" replace />} />
                    <Route path="/files" element={<Needs path="/files" what="files"><FileList /></Needs>} />
                    <Route path="/files/:objectId" element={<Needs path="/files" what="files"><FileViewerRoute /></Needs>} />
                    <Route path="/file-browser" element={<Needs path="/file-browser" what="files"><FileBrowser /></Needs>} />
                    <Route path="/upload" element={<Needs path="/upload" what="uploads"><UploadPage tab="files" /></Needs>} />
                    <Route path="/upload/containers" element={<Needs path="/upload" what="uploads"><UploadPage tab="containers" /></Needs>} />
                    <Route path="/search" element={<Needs path="/search" what="document search"><DocumentSearch /></Needs>} />
                    <Route path="/findings" element={<Needs path="/findings" what="findings"><FindingsListContainer /></Needs>} />
                    <Route path="/chrome-dpapi" element={<Needs path="/chrome-dpapi" what="credentials"><ChromiumDpapi /></Needs>} />
                    <Route path="/yara-rules" element={<Needs path="/yara-rules" what="YARA rules"><YaraRulesManager /></Needs>} />
                    <Route path="/containers" element={<MovedTo path="/upload/containers" />} />
                    <Route path="/chatbot" element={<LlmOnly><Needs path="/chatbot" what="the chatbot"><ChatbotPage /></Needs></LlmOnly>} />
                    <Route path="/chatbot/:sessionId" element={<LlmOnly><Needs path="/chatbot" what="the chatbot"><ChatbotPage /></Needs></LlmOnly>} />
                    <Route path="/agent-runs" element={<LlmOnly><Needs path="/agent-runs" what="agent runs"><AgentRunsPage /></Needs></LlmOnly>} />
                    <Route path="/agent-runs/:runId" element={<LlmOnly><Needs path="/agent-runs" what="agent runs"><AgentRunDetail /></Needs></LlmOnly>} />
                    <Route path="/agent-batches" element={<LlmOnly><Needs path="/agent-runs" what="agent batches"><AgentBatchesPage /></Needs></LlmOnly>} />
                    <Route path="/agent-batches/:batchId" element={<LlmOnly><Needs path="/agent-runs" what="agent batches"><AgentBatchDetail /></Needs></LlmOnly>} />
                    <Route path="/reporting" element={<Needs path="/reporting" what="reports"><ReportingPage /></Needs>} />
                    <Route path="/reporting/source/:sourceName" element={<Needs path="/reporting" what="reports"><SourceReportPage /></Needs>} />
                    <Route path="/reporting/system" element={<Needs path="/reporting" what="reports"><SystemReportPage /></Needs>} />
                    <Route path="/mcp-actions" element={<Needs path="/mcp-actions" what="MCP actions"><McpActionsPage /></Needs>} />
                    {/* The former Access and Account pages are sections of Settings now */}
                    <Route path="/access" element={<Navigate to="/settings/projects" replace />} />
                    <Route path="/account" element={<MovedTo path="/settings/profile" />} />
                    <Route path="/settings" element={<SettingsPage />} />
                    {/* An agent's page (and a new one's) takes the whole width of the content, so it is no Settings section */}
                    <Route path="/settings/agents/new" element={<LlmOnly><AgentPage /></LlmOnly>} />
                    <Route path="/settings/agents/:name" element={<LlmOnly><AgentPage /></LlmOnly>} />
                    {/* A section, and for Projects a project's page and its tab: /settings/projects/<project id>/<tab> */}
                    <Route path="/settings/:section/:itemId?/:tab?" element={<SettingsPage />} />
                    <Route path="/help" element={<HelpPage />} />
                    <Route path="/operations" element={<OperationsPage />} />
                    <Route path="/cli-login" element={<CliLoginPage />} />
                    <Route path="*" element={<NotFound />} />
                  </Routes>
                  </Suspense>
                  </ProjectScope>
                </main>
              </div>
            </div>
          </div>
        </Router>
      </TriageModeProvider>
    </UserProvider>
  );
};

const Gate = () => {
  const { status, user } = useAuth();
  if (status === 'loading') return <LoadingState message="Loading..." />;
  if (status !== 'signedIn' || !user) return <LoginPage />;
  // An administrator generated their password: the server answers nothing else until they choose their own
  if (user.password_must_change) return <ChoosePasswordPage />;
  // Keyed by user: another account signing in (here or in another tab) starts from a clean page state
  return <Shell key={user.id} />;
};

const App = () => (
  <ThemeProvider>
    <AuthProvider>
      <Gate />
    </AuthProvider>
  </ThemeProvider>
);

export default App;
