// The shapes of the access-management API (roles, grants, groups, tools) and the small rules the pages built on it
// share. No imports, so it runs in any test.

/**
 * A permission as GET /api/permissions lists it: system permissions go in system roles, project and tool permissions
 * in project roles. A tool permission names its tool and workspace; `read` marks the actions that only read;
 * `description` says what it allows.
 * @typedef {{ name: string, group: 'system' | 'project' | 'tool', tool: string | null, workspace: string | null,
 *   read: boolean, description?: string }} PermissionInfo
 */
/**
 * A role as GET /api/roles lists it. A system role holds system permissions, a project role project and tool ones;
 * both are held through grants (`grants`: those not revoked). Seeded (`builtin`) roles can be neither edited nor
 * deleted.
 * @typedef {{ id: string, name: string, kind: 'system' | 'project', description: string, builtin: boolean,
 *   editable: boolean, permissions: string[], grants: number, retention_access_default: boolean }} Role
 */
/** @typedef {{ kind: 'user' | 'group', id: string, name: string, display_name: string }} GrantSubject */
/** @typedef {'current' | 'scheduled' | 'ended' | 'revoked'} GrantStatus */
/** What a grant gives: a system role, or a project role (in a project or every project). @typedef {'system' | 'project'} GrantKind */
/**
 * A grant: an account or a group holds a project role in a project (`project_id`; `project_name` to show), or in every
 * project (a global access grant, both null), or a system role (`kind` 'system': no project, never in retention).
 * `ends_at` null: until the project ends, or for a system role no end.
 * @typedef {{ id: string, kind: GrantKind, project_id: string | null, project_name: string | null, is_global: boolean, subject: GrantSubject,
 *   role: { id: string, name: string }, starts_at: string, ends_at: string | null, retention_access: boolean,
 *   status: GrantStatus, created_at: string, changed_at: string, changed_by: string | null,
 *   revoked_at: string | null }} Grant
 */
/**
 * An entry of a project's (or the global access grants', or the system-role grants') access history, with the names as
 * they were then.
 * @typedef {{ id: number, grant_id: string, kind: GrantKind, project_id: string | null, project_name: string | null, event: 'granted' | 'changed' | 'revoked' | 'removed',
 *   at: string, actor: string | null, subject_kind: 'user' | 'group', subject_id: string, subject_name: string,
 *   role_id: string, role_name: string, starts_at: string, ends_at: string | null, retention_access: boolean }} GrantEvent
 */
/**
 * Someone a grant can be given to (GET /api/people). `roles`: the system roles they hold now, directly or through a
 * group, sorted.
 * @typedef {{ id: string, username: string, display_name: string, kind: 'user' | 'service', roles: string[],
 *   disabled: boolean }} Person
 */
/**
 * A group (GET /api/groups; GET /api/people/groups lists them without the counts, permissions and `manageable`). With
 * `oidc_group` its members follow that identity provider group at each single sign-on, and aren't edited by hand.
 * `permissions`: the system permissions its system-role grants give or will give; `manageable`: whether the user
 * holds them all, as changing its members, its SSO group or deleting it needs.
 * @typedef {{ id: string, name: string, description: string, oidc_group: string | null, members?: number,
 *   created_at?: string, permissions?: string[], manageable?: boolean }} Group
 */
/**
 * A tool as GET /api/workspaces lists it. `enabled`: switched on for the deployment.
 * @typedef {{ name: string, title: string, description: string, workspace: string, sends_data_out: boolean,
 *   default_in_project: boolean, enabled: boolean, permissions: string[], read_permissions: string[] }} ToolInfo
 */
/** @typedef {{ name: string, title: string, tools: ToolInfo[] }} WorkspaceInfo */
/**
 * A tool in a project (GET /api/projects/{project_id}/tools): usable only when on in the project and for the deployment.
 * @typedef {{ name: string, title: string, workspace: string, enabled: boolean, enabled_globally: boolean,
 *   sends_data_out: boolean }} ProjectTool
 */

/**
 * The API path of a project.
 * @param {string} projectId
 */
export const projectPath = (projectId) => `/api/projects/${encodeURIComponent(projectId)}`;

/** Where Settings lists the system-role grants */
/**
 * Settings › Global access grants, at its TAB: the project roles granted in every project, or the system roles.
 * @param {GrantKind} tab
 */
export const globalAccessPath = (tab) => `/settings/global-access/${tab}`;

export const SYSTEM_ACCESS_PATH = globalAccessPath('system');

export const GLOBAL_PROJECT_ACCESS_PATH = globalAccessPath('project');

/** The list of projects, in Settings */
export const PROJECTS_PATH = '/settings/projects';

/** Where Settings lists the groups, and each group's page: GROUPS_PATH/<group id>. */
export const GROUPS_PATH = '/settings/groups';

/** @param {string} groupId */
export const groupSettingsPath = (groupId) => `${GROUPS_PATH}/${encodeURIComponent(groupId)}`;

/**
 * The page of a project in Settings › Projects, at TAB when one is named: its history, or a part to scroll to
 * (settings, access, tools).
 * @param {string} projectId
 * @param {string} [tab]
 */
export const projectSettingsPath = (projectId, tab) =>
  `${PROJECTS_PATH}/${encodeURIComponent(projectId)}${tab ? `/${encodeURIComponent(tab)}` : ''}`;

/** @type {Record<GrantStatus, string>} */
export const GRANT_STATUS_LABELS = { current: 'Current', scheduled: 'Scheduled', ended: 'Ended', revoked: 'Revoked' };

/**
 * Who holds a grant, as a list shows it.
 * @param {GrantSubject} subject
 */
export const subjectLabel = (subject) => {
  if (subject.kind === 'group') return `${subject.name} (group)`;
  return subject.display_name && subject.display_name !== subject.name ? `${subject.display_name} (${subject.name})` : subject.name;
};

/**
 * The system roles the user could give: those whose permissions they all hold (CANSYSTEM), as the server allows. The
 * server still decides, and says why when it refuses.
 * @param {Role[]} roles
 * @param {(...names: string[]) => boolean} canSystem
 */
export const grantableSystemRoles = (roles, canSystem) =>
  roles.filter((r) => r.kind === 'system' && canSystem(...r.permissions));

/**
 * Whether the user may change their own access in a project where they hold PERMISSIONS (their project and tool
 * permissions there, from GET /api/auth/me): only with a tool permission, since managing a project's people (or
 * naming its first Lead) must not be a way to give oneself its data. The server refuses the rest.
 * @param {Iterable<string>} permissions
 */
export const mayChangeOwnAccess = (permissions) => [...permissions].some((p) => !p.startsWith('project:'));

/**
 * A person as a choice in a list.
 * @param {Person} person
 */
export const personLabel = (person) =>
  `${person.display_name || person.username} (${person.username}${person.kind === 'service' ? ', service account' : ''})`;

/**
 * A person as a choice in a picker, found by username, name, email or kind. ID: its id there (default: the person's).
 * @param {Person & { email?: string | null }} person
 * @param {string} [id]
 * @returns {import('./shared').PickItem}
 */
export const personItem = (person, id = person.id) => {
  const kind = person.kind === 'service' ? 'Service account' : 'User';
  return {
    id, name: person.username, aside: person.display_name, detail: [kind, person.email].filter(Boolean).join(' · '),
    label: personLabel(person), search: [person.username, person.display_name, person.email, kind],
  };
};

/**
 * A role as a choice in a picker, with its description, found by name or description.
 * @param {Role} role
 * @returns {import('./shared').PickItem}
 */
export const roleItem = (role) => ({
  id: role.id, name: role.name, detail: role.description, label: role.name, search: [role.name, role.description],
});

/**
 * A group as a choice in a picker, found by name, description or "group". ID: its id there (default: the group's).
 * @param {Group} group
 * @param {string} [id]
 * @returns {import('./shared').PickItem}
 */
export const groupItem = (group, id = group.id) => ({
  id, name: group.name, detail: ['Group', group.description].filter(Boolean).join(' · '),
  label: `${group.name} (group)`, search: [group.name, group.description, 'group'],
});

/**
 * The tool permissions of the catalogue grouped by workspace, then tool, in catalogue order, with the titles
 * GET /api/workspaces gives (the names when it hasn't loaded).
 * @param {PermissionInfo[]} catalog
 * @param {WorkspaceInfo[]} workspaces
 * @returns {{ name: string, title: string, tools: { name: string, title: string, permissions: PermissionInfo[] }[] }[]}
 */
export function toolMatrix(catalog, workspaces) {
  /** @type {Map<string, { name: string, title: string, tools: Map<string, { name: string, title: string, permissions: PermissionInfo[] }> }>} */
  const result = new Map();
  for (const permission of catalog) {
    if (permission.group !== 'tool' || !permission.tool) continue;
    const workspaceName = permission.workspace ?? '';
    const workspaceInfo = workspaces.find((w) => w.name === workspaceName);
    let workspace = result.get(workspaceName);
    if (!workspace) {
      workspace = { name: workspaceName, title: workspaceInfo?.title ?? (workspaceName || 'Other'), tools: new Map() };
      result.set(workspaceName, workspace);
    }
    let tool = workspace.tools.get(permission.tool);
    if (!tool) {
      const title = workspaceInfo?.tools.find((t) => t.name === permission.tool)?.title ?? permission.tool;
      tool = { name: permission.tool, title, permissions: [] };
      workspace.tools.set(permission.tool, tool);
    }
    tool.permissions.push(permission);
  }
  return [...result.values()].map((w) => ({ ...w, tools: [...w.tools.values()] }));
}

/**
 * The action of a permission, for a matrix that already shows its tool: `files:Upload` is `Upload`.
 * @param {string} permission
 */
export const actionOf = (permission) => permission.split(':')[1] ?? permission;

/**
 * Tick or untick a permission.
 * @param {string[]} selected
 * @param {string} name
 * @param {boolean} on
 * @returns {string[]}
 */
export const setPermission = (selected, name, on) =>
  on ? (selected.includes(name) ? selected : [...selected, name]) : selected.filter((p) => p !== name);

/**
 * Whether two permission lists hold the same permissions, whatever their order.
 * @param {string[]} a
 * @param {string[]} b
 */
export const samePermissions = (a, b) => a.length === b.length && a.every((p) => b.includes(p));

/**
 * The start of the day chosen in a date input, in this browser's time zone, as an ISO string. Null when nothing valid
 * is chosen.
 * @param {string} dateInput YYYY-MM-DD
 * @returns {string | null}
 */
export const startOfDay = (dateInput) => {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dateInput)) return null;
  const d = new Date(`${dateInput}T00:00:00`);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
};
