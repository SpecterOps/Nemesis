// What the signed-in user may do, as GET /api/auth/me says: system permissions come with their system roles, project
// and tool permissions with their grants in each project. The web interface shows a page, tab or control only when
// the user holds the permission behind it; the server refuses the same actions regardless. A tool switched off for
// the deployment or the project simply isn't among the permissions. No imports, so it runs in any test.

/**
 * A project the user has access to now, as GET /api/auth/me lists it (web_api's MyProjectResponse). Dates are ISO
 * 8601 strings.
 * @typedef {object} MyProject
 * @property {string} id
 * @property {string} name shown only: a project is known by its id, and can be renamed
 * @property {import('./projectLifecycle.js').ProjectPhase} phase
 * @property {string} ends_at
 * @property {string} raw_expunge_at
 * @property {string} access_ends_at when the user's access ends unless a grant changes
 * @property {string[]} permissions the project and tool permissions the user holds there now
 * @property {string[]} assistants_missing read permissions the AI assistants use that the user lacks there
 */

/**
 * The project and tool permissions the user holds in a project (none for a project they don't reach).
 * @param {{ id: string, permissions?: string[] }[]} projects
 * @param {string} projectId
 * @returns {Set<string>}
 */
export const projectPermissions = (projects, projectId) =>
  new Set(projects.find((p) => p.id === projectId)?.permissions ?? []);

/**
 * A check of permissions against those held: whether every one named is held.
 * @param {Iterable<string>} held
 * @returns {(...names: string[]) => boolean}
 */
export const holdsAll = (held) => {
  const set = new Set(held);
  return (...names) => names.every((name) => set.has(name));
};

/**
 * A check of permissions against those held: whether at least one of those named is held.
 * @param {Iterable<string>} held
 * @returns {(...names: string[]) => boolean}
 */
export const holdsAny = (held) => {
  const set = new Set(held);
  return (...names) => names.some((name) => set.has(name));
};

/**
 * Permissions in plain words, for lists people read (the assistants' warning). Unknown ones as they are.
 * @type {Record<string, string>}
 */
const PERMISSION_LABELS = {
  'files:List': 'list files',
  'files:View': 'view file content and analysis',
  'findings:List': 'list findings',
  'findings:View': 'view findings',
  'credentials:ViewDpapi': 'view DPAPI data',
  'credentials:ViewChromium': 'view browser data',
};

/**
 * A permission in plain words, followed by its name.
 * @param {string} permission
 */
export const permissionLabel = (permission) =>
  PERMISSION_LABELS[permission] ? `${PERMISSION_LABELS[permission]} (${permission})` : permission;

/**
 * Whether PERMISSIONS (held in a project) are only for running the project (project:View, ManageMembers, …), with
 * no tool to work with its data: the user manages the project in Settings › Projects and has no page of its data.
 * @param {string[]} permissions
 */
export const managesOnly = (permissions) => permissions.length > 0 && permissions.every((p) => p.startsWith('project:'));
