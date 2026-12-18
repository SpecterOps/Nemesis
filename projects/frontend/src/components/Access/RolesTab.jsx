import { Plus, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';

import ErrorNotice from '@/components/shared/ErrorNotice';
import Dialog from '@/components/ui/dialog';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';

import {
  GLOBAL_PROJECT_ACCESS_PATH, GRANT_STATUS_LABELS, projectSettingsPath, samePermissions, subjectLabel, SYSTEM_ACCESS_PATH,
} from './access';
import { grantDates, STATUS_TONES } from './GrantsPanel';
import PermissionEditor from './PermissionEditor';
import {
  Badge, Button, cellClass, headClass, inputClass, labelClass, linkClass, NoMatches, Panel, requiredLabelClass, SearchBox,
  useAction, useConfirm, useRows, useSearch,
} from './shared';

// What the Seeded badge means
const SEEDED_HELP = 'Seeded roles come with Nemesis: they can be neither changed nor deleted.';
/** @typedef {import('./access').Grant} Grant */
/** @typedef {import('./access').PermissionInfo} PermissionInfo */
/** @typedef {import('./access').Role} Role */
/** @typedef {import('./access').WorkspaceInfo} WorkspaceInfo */

const KIND_LABELS = { project: 'Project', system: 'System' };
const ROLE_KINDS = /** @type {const} */ (['project', 'system']);

/**
 * Whether the user may change or delete ROLE, holding MANAGE (roles:Manage): not a seeded one, and a system role only
 * when they hold every one of its permissions (CANSYSTEM), as the server requires.
 * @param {Role} role
 * @param {boolean} manage
 * @param {(...names: string[]) => boolean} canSystem
 */
export const mayEditRole = (role, manage, canSystem) =>
  manage && role.editable && (role.kind !== 'system' || canSystem(...role.permissions));

/** Who holds a role: its grants (not revoked), of either kind. @param {Role} role */
const usage = (role) => `${role.grants} ${role.grants === 1 ? 'grant' : 'grants'}`;

/**
 * A role's dialog: a new role (ROLE null), or one to edit (mayEditRole) or only read. Saving sends the description
 * and permissions; a role that isn't seeded can be deleted from here. A system role is given only system permissions
 * the user holds.
 * @param {{ role: Role | null, kind: Role['kind'], catalog: PermissionInfo[], workspaces: WorkspaceInfo[], manage: boolean,
 *   onSaved: () => Promise<void>, onClose: () => void }} props
 */
const RoleDialog = ({ role, kind, catalog, workspaces, manage, onSaved, onClose }) => {
  const [name, setName] = useState('');
  const [description, setDescription] = useState(role?.description ?? '');
  const [permissions, setPermissions] = useState(role?.permissions ?? []);
  const action = useAction();
  const confirm = useConfirm();
  const { canSystem } = useUser();
  const editable = role === null ? manage : mayEditRole(role, manage, canSystem);
  const changed = role === null || description !== role.description || !samePermissions(permissions, role.permissions);

  /** @param {import('react').FormEvent} e */
  const save = async (e) => {
    e.preventDefault();
    const ok = await action.run(role ? `Couldn't save the role ${role.name}` : "Couldn't create the role", async () => {
      if (role) {
        await apiJson(`/api/roles/${role.id}`, { method: 'PATCH', body: { description, permissions } });
      } else {
        await apiJson('/api/roles', { method: 'POST', body: { name: name.trim(), kind, description: description.trim(), permissions } });
      }
      await onSaved();
    });
    if (ok) onClose();
  };

  const remove = async () => {
    if (!role) return;
    const sure = await confirm.ask({
      title: `Delete the role ${role.name}?`,
      message: "A role that grants still give can't be deleted.",
      confirmLabel: 'Delete role',
    });
    if (!sure) return;
    const ok = await action.run(`Couldn't delete the role ${role.name}`, async () => {
      await apiJson(`/api/roles/${role.id}`, { method: 'DELETE' });
      await onSaved();
    });
    if (ok) onClose();
  };

  const title = role === null ? `New ${KIND_LABELS[kind].toLowerCase()} role` : `Role: ${role.name}`;

  return (
    <Dialog open onOpenChange={onClose} size="lg">
      {confirm.dialog}
      <form onSubmit={(e) => void save(e)} aria-label={title} className="space-y-4 max-h-[80vh] overflow-y-auto p-1">
        <div>
          <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">
            {title}
            {role?.builtin && <Badge title={SEEDED_HELP}>Seeded</Badge>}
          </h2>
          {role && (
            <p className="text-sm text-gray-500 dark:text-gray-400">
              {KIND_LABELS[role.kind]} role · {usage(role)}
              {!role.editable && ' · comes with Nemesis and can\'t be changed'}
            </p>
          )}
        </div>
        {role === null && (
          <div>
            <label htmlFor="role-name" className={requiredLabelClass}>Name</label>
            <input id="role-name" value={name} onChange={(e) => setName(e.target.value)} className={inputClass} required maxLength={64} />
          </div>
        )}
        {editable ? (
          <div>
            <label htmlFor="role-description" className={labelClass}>Description</label>
            <input id="role-description" value={description} onChange={(e) => setDescription(e.target.value)} className={inputClass} maxLength={1000} />
          </div>
        ) : (
          role?.description && <p className="text-sm text-gray-700 dark:text-gray-300">{role.description}</p>
        )}
        <fieldset>
          <legend className={labelClass}>Permissions</legend>
          <PermissionEditor
            kind={kind} catalog={catalog} workspaces={workspaces} selected={permissions} onChange={setPermissions}
            disabled={!editable} idPrefix={role ? `role-${role.id}` : 'new-role'}
            offered={kind === 'system' ? (name) => canSystem(name) : undefined}
          />
        </fieldset>
        {/* Always in view, with what went wrong beside the buttons: the permissions are longer than the window */}
        <div className="sticky -bottom-1 flex items-start gap-3 pt-3 pb-1 border-t border-gray-200 dark:border-gray-700 bg-white dark:bg-gray-800">
          <div className="flex-1 min-w-0">
            {action.error && <ErrorNotice message={action.error.message} details={action.error.details} />}
          </div>
          <div className="flex shrink-0 gap-2">
            {editable && role && !role.builtin && (
              <Button kind="danger" disabled={action.busy} onClick={() => void remove()}>Delete</Button>
            )}
            {editable && (
              <Button kind="primary" type="submit" disabled={action.busy || !changed || (role === null && !name.trim())}>
                {role ? 'Save' : 'Create'}
              </Button>
            )}
            <Button onClick={onClose}>{editable ? 'Cancel' : 'Close'}</Button>
          </div>
        </div>
      </form>
    </Dialog>
  );
};

/**
 * Who holds ROLE: its grants (revoked ones left out), each with its holder and, for a project role, where it is
 * given, a project (linked to its Access grants section) or every project (global project access). Only the grants the user
 * may see; the rest are counted. A system role's grants are all listed (only users:Manage opens them), managed in
 * Global access grants › System.
 * @param {{ role: Role, onClose: () => void }} props
 */
const RoleGrantsDialog = ({ role, onClose }) => {
  const { canSystem } = useUser();
  const system = role.kind === 'system';
  const grants = useRows(`/api/roles/${encodeURIComponent(role.id)}/grants`, `Couldn't load the grants of ${role.name}`);
  const rows = /** @type {Grant[]} */ (grants.rows);
  const search = useSearch(rows, (g) => [
    g.subject.name, g.subject.display_name, g.subject.kind === 'group' && 'group',
    !system && (g.is_global ? 'every project global access' : g.project_name),
  ]);
  const hidden = system || grants.loading || grants.error ? 0 : Math.max(0, role.grants - rows.length);
  return (
    <Dialog open onOpenChange={onClose} size="lg">
      <div className="space-y-4 max-h-[80vh] overflow-y-auto p-1">
        <div>
          <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">Who holds {role.name}</h2>
          <p className="text-sm text-gray-500 dark:text-gray-400">
            {system ? (
              <>Its grants, granted and changed in <Link to={SYSTEM_ACCESS_PATH} onClick={onClose} className={linkClass}>Global access grants › System</Link>.</>
            ) : 'Its grants, and the project each is granted in.'}
          </p>
        </div>
        {grants.error && <ErrorNotice message={grants.error.message} details={grants.error.details} />}
        {grants.loading && <p className="text-sm text-gray-500 dark:text-gray-400">Loading grants…</p>}
        {!grants.loading && !grants.error && rows.length === 0 && hidden === 0 && (
          <p className="text-sm text-gray-600 dark:text-gray-400">No one holds this role.</p>
        )}
        {rows.length > 0 && (
          <SearchBox
            label={`Search the holders of ${role.name}`} placeholder={system ? 'Search by person or group…' : 'Search by person, group or project…'}
            query={search.query} onChange={search.setQuery} shown={search.shown.length} total={rows.length}
          />
        )}
        {search.query.trim() && search.shown.length === 0 && <NoMatches query={search.query} />}
        {search.shown.length > 0 && (
          <div className="overflow-x-auto">
            <table className="min-w-full">
              <thead>
                <tr>
                  <th className={headClass}>Who</th>
                  {!system && <th className={headClass}>Where</th>}
                  <th className={headClass}>When</th>
                  <th className={headClass}>Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
                {search.shown.map((g) => (
                  <tr key={g.id} className={g.status === 'ended' ? 'opacity-60' : ''}>
                    <td className={cellClass}>{subjectLabel(g.subject)}</td>
                    {!system && (
                      <td className={cellClass}>
                        {g.is_global ? (
                          canSystem('projects:ManageGlobalAccess')
                            ? <Link to={GLOBAL_PROJECT_ACCESS_PATH} onClick={onClose} className={linkClass}>Every project (global access)</Link>
                            : 'Every project (global access)'
                        ) : g.project_id && (
                          <Link to={projectSettingsPath(g.project_id, 'access')} onClick={onClose} className={linkClass}>{g.project_name}</Link>
                        )}
                      </td>
                    )}
                    <td className={`${cellClass} whitespace-nowrap`}>{grantDates(g)}</td>
                    <td className={cellClass}><Badge tone={STATUS_TONES[g.status]}>{GRANT_STATUS_LABELS[g.status] ?? g.status}</Badge></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {hidden > 0 && (
          <p className="text-xs text-gray-500 dark:text-gray-400">
            {`${hidden} more ${hidden === 1 ? 'grant is' : 'grants are'} in projects you can't see.`}
          </p>
        )}
        <div className="flex justify-end pt-3 border-t border-gray-200 dark:border-gray-700">
          <Button onClick={onClose}>Close</Button>
        </div>
      </div>
    </Dialog>
  );
};

/**
 * The roles, of two kinds, both held through grants: a system role holds Nemesis-wide permissions; a project role
 * holds project and tool permissions. Listed for those who give them; added and edited with roles:Manage.
 */
const RolesTab = () => {
  const { canSystem } = useUser();
  const manage = canSystem('roles:Manage');
  const roles = useRows('/api/roles', "Couldn't load the roles");
  const catalog = useRows('/api/permissions', "Couldn't load the permissions");
  const workspaces = useRows('/api/workspaces', "Couldn't load the tools");
  const [activeKind, setActiveKind] = useState(/** @type {Role['kind']} */ ('project'));
  // The dialog open: 'new', a role's id, or none
  const [opened, setOpened] = useState(/** @type {string | null} */ (null));
  // The role whose grants are shown
  const [holders, setHolders] = useState(/** @type {Role | null} */ (null));

  const failure = roles.error ?? catalog.error ?? workspaces.error;
  const all = /** @type {Role[]} */ (roles.rows);
  // One search for both kinds: it stays as typed when switching between them
  const search = useSearch(all, (r) => [r.name, r.description]);
  const openRole = opened === 'new' ? null : all.find((r) => r.id === opened);

  return (
    <Panel
      title="Roles"
      icon={ShieldCheck}
      description="A project role is held through grants in a project (or in every project, under Global access grants). A system role, given in Global access grants › System, is for Nemesis-wide tasks and gives no project's data. Someone with several grants has all of their permissions."
    >
      {failure && <ErrorNotice message={failure.message} details={failure.details} />}
      {opened !== null && openRole !== undefined && (
        <RoleDialog
          key={opened}
          role={openRole}
          kind={openRole?.kind ?? activeKind}
          catalog={catalog.rows}
          workspaces={workspaces.rows}
          manage={manage}
          onSaved={roles.reload}
          onClose={() => setOpened(null)}
        />
      )}
      {holders && <RoleGrantsDialog key={holders.id} role={holders} onClose={() => setHolders(null)} />}
      <Tabs value={activeKind} onValueChange={(value) => setActiveKind(value === 'system' ? 'system' : 'project')}>
        <TabsList aria-label="Role types" className="dark:bg-gray-900 dark:text-gray-400">
          {ROLE_KINDS.map((kind) => (
            <TabsTrigger
              key={kind}
              value={kind}
              className="dark:data-[state=active]:bg-gray-700 dark:data-[state=active]:text-gray-100"
            >
              {KIND_LABELS[kind]}
            </TabsTrigger>
          ))}
        </TabsList>
        {ROLE_KINDS.map((kind) => {
          const ofKind = all.filter((role) => role.kind === kind);
          const listed = search.shown.filter((role) => role.kind === kind);
          return (
            <TabsContent key={kind} value={kind}>
              <SearchBox
                label={`Search ${KIND_LABELS[kind].toLowerCase()} roles`} placeholder="Search by name or description…" className="mt-3"
                query={search.query} onChange={search.setQuery} shown={listed.length} total={ofKind.length}
                action={manage && <Button kind="primary" icon={Plus} onClick={() => { setActiveKind(kind); setOpened('new'); }}>Add {KIND_LABELS[kind].toLowerCase()} role</Button>}
              />
              {roles.loading ? (
                <p className="py-3 text-sm text-gray-500 dark:text-gray-400">Loading roles…</p>
              ) : ofKind.length === 0 && !roles.error ? (
                <p className="py-3 text-sm text-gray-500 dark:text-gray-400">No {KIND_LABELS[kind].toLowerCase()} roles.</p>
              ) : listed.length === 0 && search.query.trim() ? (
                <NoMatches query={search.query} />
              ) : listed.length > 0 && (
                <div className="overflow-x-auto">
                  <table className="min-w-full">
                    <thead>
                      <tr>
                        <th className={headClass}>Role</th>
                        <th className={headClass}>Held by</th>
                        <th className={headClass}><span className="sr-only">Actions</span></th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
                      {listed.map((role) => (
                        <tr key={role.id}>
                          <td className={cellClass}>
                            <span className="font-medium">{role.name}</span>
                            {role.builtin && <Badge title={SEEDED_HELP}>Seeded</Badge>}
                            {role.description && <div className="text-xs text-gray-500 dark:text-gray-400">{role.description}</div>}
                          </td>
                          <td className={`${cellClass} whitespace-nowrap`}>
                            {/* A system role's holders are listed only to those who manage the accounts */}
                            {role.grants > 0 && (role.kind === 'project' || canSystem('users:Manage')) ? (
                              <button type="button" onClick={() => setHolders(role)} className={linkClass} aria-label={`Who holds ${role.name}: ${usage(role)}`}>
                                {usage(role)}
                              </button>
                            ) : usage(role)}
                          </td>
                          <td className={`${cellClass} text-right`}>
                            <Button size="sm" onClick={() => setOpened(role.id)} aria-label={`${mayEditRole(role, manage, canSystem) ? 'Edit' : 'View'} ${role.name}`}>
                              {mayEditRole(role, manage, canSystem) ? 'Edit' : 'View'}
                            </Button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </TabsContent>
          );
        })}
      </Tabs>
      <p className="mt-3 text-xs text-gray-500 dark:text-gray-400">{SEEDED_HELP}</p>
    </Panel>
  );
};

export default RolesTab;
