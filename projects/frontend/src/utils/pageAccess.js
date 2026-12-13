// Which pages the signed-in user can use in the active project: the sidebar lists only those, and a page reached by
// its address without access says so instead of failing to load. No imports, so it runs in any test.

/**
 * The permission checks of UserContext: `can` and `canAny` against the active project, `canInSomeProject` against
 * each of the user's projects, `canSystem` against the system roles.
 * @typedef {{ can: (...names: string[]) => boolean, canAny: (...names: string[]) => boolean,
 *   canInSomeProject: (...names: string[]) => boolean, canSystem: (...names: string[]) => boolean }} Checks
 */

/**
 * What each page needs. A page not listed needs nothing beyond being signed in: the dashboard is one, the landing
 * page of every user, which shows each of its parts only to who may see it.
 * @type {Record<string, (checks: Checks) => boolean>}
 */
export const PAGE_ACCESS = {
  '/files': ({ can }) => can('files:List'),
  // The upload form, and the container uploads beside it
  '/upload': ({ can }) => can('files:Upload'),
  '/findings': ({ can }) => can('findings:List'),
  // Searches the files' text
  '/search': ({ can }) => can('files:View'),
  '/file-browser': ({ can }) => can('files:List'),
  // Each tab of the page needs its own (ChromiumDpapi)
  '/chrome-dpapi': ({ canAny }) => canAny('credentials:ViewChromium', 'credentials:ViewDpapi', 'credentials:SubmitDpapi'),
  // The rules are the deployment's, not a project's: read with files:View in some project, or by who manages them
  '/yara-rules': ({ canInSomeProject, canSystem }) => canSystem('yara:Manage') || canInSomeProject('files:View'),
  '/reporting': ({ can }) => can('reports:View'),
  '/chatbot': ({ can }) => can('assistants:Chat'),
  // The agents' runs and batches in the project: for those who may start one
  '/agent-runs': ({ canAny }) => canAny('assistants:RunAnalysis', 'assistants:RunTriage'),
  // The MCP writes waiting for a person's decision, and those decided
  '/mcp-actions': ({ can }) => can('mcp:ApproveActions'),
};

/**
 * Whether the user can use the page at PATH (one of PAGE_ACCESS's keys, or another page).
 * @param {string} path
 * @param {Checks} checks
 */
export const pageAllowed = (path, checks) => PAGE_ACCESS[path]?.(checks) ?? true;

/**
 * Whether the account can do anything at all: a system role with permissions, or access to a project.
 * @param {{ permissions: string[], projects?: unknown[] }} user
 */
export const hasAnyAccess = (user) => user.permissions.length > 0 || (user.projects?.length ?? 0) > 0;

/**
 * What a page says to a user without access to WHAT: of the active project when the page shows a project's data
 * (IN_PROJECT), else in general (the YARA rules are the deployment's, and there may be no active project).
 * @param {string} what
 * @param {boolean} inProject
 */
export const refusalText = (what, inProject) =>
  inProject
    ? `You don't have access to ${what} in this project. Ask its project manager.`
    : `You don't have access to ${what}.`;
