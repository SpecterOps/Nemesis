// Which pages the signed-in user can use in the active project: the sidebar lists only those, and a page reached by
// its address without access says so instead of failing to load. No imports, so it runs in any test.

/**
 * The permission checks of UserContext: `can` and `canAny` against the active project, `canInSomeProject` against
 * each of the user's projects, `canSystem` against the system roles.
 * @typedef {{ can: (...names: string[]) => boolean, canAny: (...names: string[]) => boolean,
 *   canInSomeProject: (...names: string[]) => boolean, canSystem: (...names: string[]) => boolean }} Checks
 */

/**
 * A permission that opens a page, and where it must be held: in the active project, in at least one of the user's
 * projects, or through a system role.
 * @typedef {{ permission: string, scope: 'project' | 'some-project' | 'system' }} Requirement
 */

/**
 * What each page needs: one of the project permissions listed, in the active project. A page not listed needs nothing
 * beyond being signed in: the dashboard is one, the landing page of every user, which shows each of its parts only to
 * who may see it.
 * @type {Record<string, string[]>}
 */
export const PAGE_ACCESS = {
  '/files': ['files:List'],
  // The upload form, and the container uploads beside it
  '/upload': ['files:Upload'],
  '/findings': ['findings:List'],
  // Searches the files' text
  '/search': ['files:View'],
  '/file-browser': ['files:List'],
  // Each tab of the page needs its own (ChromiumDpapi)
  '/chrome-dpapi': ['credentials:ViewChromium', 'credentials:ViewDpapi', 'credentials:SubmitDpapi'],
  // The project's YARA rules
  '/yara-rules': ['yara:View'],
  '/reporting': ['reports:View'],
  '/chatbot': ['assistants:Chat'],
  // The agents' runs and batches in the project: for those who may start one
  '/agent-runs': ['assistants:RunAnalysis', 'assistants:RunTriage'],
  // The MCP writes waiting for a person's decision, and those decided
  '/mcp-actions': ['mcp:ApproveActions'],
};

/**
 * What the page at PATH needs (none for a page not in PAGE_ACCESS).
 * @param {string} path
 * @returns {Requirement[]}
 */
export const pageRequirements = (path) => (PAGE_ACCESS[path] ?? []).map((permission) => ({ permission, scope: 'project' }));

/**
 * Whether the user meets at least one of REQUIREMENTS (or there are none).
 * @param {Requirement[]} requirements
 * @param {Checks} checks
 */
export const meetsAny = (requirements, checks) =>
  requirements.length === 0 ||
  requirements.some(({ permission, scope }) => {
    if (scope === 'system') return checks.canSystem(permission);
    if (scope === 'some-project') return checks.canInSomeProject(permission);
    return checks.can(permission);
  });

/**
 * Whether the user can use the page at PATH (one of PAGE_ACCESS's keys, or another page).
 * @param {string} path
 * @param {Checks} checks
 */
export const pageAllowed = (path, checks) => meetsAny(pageRequirements(path), checks);

/** @type {Record<Requirement['scope'], string>} */
const SCOPE_TEXT = {
  project: 'in the active project',
  'some-project': 'in at least one project',
  system: 'through a system role',
};

/**
 * Where a requirement's permission must be held, in words for the access-denied page: "in the active project", naming
 * the project (PROJECTNAME) when it is known.
 * @param {Requirement['scope']} scope
 * @param {string | null} [projectName]
 */
export const scopeText = (scope, projectName) =>
  scope === 'project' && projectName ? `in the project ${projectName}` : SCOPE_TEXT[scope];

/**
 * Whom to ask for access to a page that needs REQUIREMENTS: a project's manager gives project permissions, an
 * administrator system roles (and project roles in every project).
 * @param {Requirement[]} requirements
 */
export const askText = (requirements) =>
  requirements.every((r) => r.scope === 'system')
    ? 'Ask an administrator for a system role that includes it.'
    : "Ask the project's manager, or an administrator, for a role that includes it.";

/**
 * Whether the account can do anything at all: a system role with permissions, or access to a project.
 * @param {{ permissions: string[], projects?: unknown[] }} user
 */
export const hasAnyAccess = (user) => user.permissions.length > 0 || (user.projects?.length ?? 0) > 0;
