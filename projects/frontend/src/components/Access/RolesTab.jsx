import { Plus, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { createPortal } from 'react-dom';
import { Link } from 'react-router-dom';

import ErrorNotice from '@/components/shared/ErrorNotice';
import Dialog from '@/components/ui/dialog';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';

import { actionOf, GRANT_STATUS_LABELS, projectSettingsPath, samePermissions, setPermission, subjectLabel, toolMatrix } from './access';
import { grantDates, STATUS_TONES } from './GrantsPanel';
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

/** @typedef {{ text: string, rect: DOMRect } | null} Tip */

/**
 * What the permission under the pointer or keyboard focus allows, beside it. Drawn over the page (fixed) so the
 * dialog's scrolling area doesn't cut it off.
 * @param {{ tip: Tip }} props
 */
const PermissionTip = ({ tip }) => {
  if (!tip) return null;
  const width = 288;
  const left = Math.max(8, Math.min(tip.rect.left, window.innerWidth - width - 8));
  // Below the permission, or above it near the bottom of the window
  const below = tip.rect.bottom + 80 < window.innerHeight;
  const style = below ? { left, top: tip.rect.bottom + 6, width } : { left, bottom: window.innerHeight - tip.rect.top + 6, width };
  return createPortal(
    <div
      role="tooltip"
      style={style}
      className="fixed z-[110] pointer-events-none rounded-md bg-gray-900 dark:bg-gray-700 px-3 py-2 text-xs text-white shadow-lg"
    >
      {tip.text}
    </div>,
    document.body,
  );
};

/**
 * One permission's checkbox. Hovering over it, or focusing it, shows what it allows (ONTIP); assistive technology
 * reads that as the checkbox's description.
 * @param {{ permission: PermissionInfo, label: string, selected: string[], onChange: (selected: string[]) => void,
 *   disabled: boolean, idPrefix: string, onTip: (tip: Tip) => void }} props
 */
const Box = ({ permission, label, selected, onChange, disabled, idPrefix, onTip }) => {
  const { name, read, description } = permission;
  const id = `${idPrefix}-${name}`;
  /** @param {import('react').SyntheticEvent<HTMLElement>} e */
  const show = (e) => description && onTip({ text: description, rect: e.currentTarget.getBoundingClientRect() });
  return (
    <label
      htmlFor={id}
      className="flex items-center gap-2 text-sm text-gray-900 dark:text-gray-100 cursor-help"
      onMouseEnter={show} onMouseLeave={() => onTip(null)} onFocus={show} onBlur={() => onTip(null)}
    >
      <input
        id={id}
        type="checkbox"
        aria-label={name}
        aria-describedby={description ? `${id}-what` : undefined}
        checked={selected.includes(name)}
        disabled={disabled}
        onChange={(e) => onChange(setPermission(selected, name, e.target.checked))}
      />
      <span>{label}</span>
      {read && <span className="text-xs text-gray-500 dark:text-gray-400">read</span>}
      {description && <span id={`${id}-what`} className="sr-only">{description}</span>}
    </label>
  );
};

/**
 * The permissions a role of KIND can hold, ticked when it holds them: a system role's system permissions; a project
 * role's project permissions, then each workspace's tools with their actions (read actions marked). Each says what
 * it allows when pointed at or focused.
 * @param {{ kind: 'system' | 'project', catalog: PermissionInfo[], workspaces: WorkspaceInfo[], selected: string[],
 *   onChange: (selected: string[]) => void, disabled: boolean, idPrefix: string }} props
 */
export const PermissionEditor = ({ kind, catalog, workspaces, selected, onChange, disabled, idPrefix }) => {
  const [tip, setTip] = useState(/** @type {Tip} */ (null));
  const common = { selected, onChange, disabled, idPrefix, onTip: setTip };
  if (kind === 'system') {
    return (
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-4 gap-y-1">
        {catalog.filter((p) => p.group === 'system').map((p) => <Box key={p.name} permission={p} label={p.name} {...common} />)}
        <PermissionTip tip={tip} />
      </div>
    );
  }
  return (
    <div className="space-y-3">
      <div>
        <p className="text-xs font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400 mb-1">Project</p>
        <div className="flex flex-wrap gap-x-6 gap-y-1">
          {catalog.filter((p) => p.group === 'project').map((p) => <Box key={p.name} permission={p} label={actionOf(p.name)} {...common} />)}
        </div>
      </div>
      {toolMatrix(catalog, workspaces).map((w) => (
        <div key={w.name}>
          <p className="text-xs font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400 mb-1">{w.title}</p>
          <table className="text-sm">
            <tbody>
              {w.tools.map((t) => (
                <tr key={t.name}>
                  <th scope="row" className="pr-4 py-1 text-left font-medium text-gray-700 dark:text-gray-300 align-top whitespace-nowrap">{t.title}</th>
                  <td className="py-1">
                    <div className="flex flex-wrap gap-x-5 gap-y-1">
                      {t.permissions.map((p) => <Box key={p.name} permission={p} label={actionOf(p.name)} {...common} />)}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
      <PermissionTip tip={tip} />
    </div>
  );
};

const KIND_LABELS = { project: 'Project', system: 'System' };
const ROLE_KINDS = /** @type {const} */ (['project', 'system']);

/** Who holds a role: accounts for a system role, grants for a project role. @param {Role} role */
const usage = (role) =>
  role.kind === 'system'
    ? `${role.users} ${role.users === 1 ? 'account' : 'accounts'}`
    : `${role.grants} ${role.grants === 1 ? 'grant' : 'grants'}`;

/**
 * A role's dialog: a new role (ROLE null), or one to edit (MANAGE, and not Admin) or only read. Saving sends the
 * description and permissions; a role that isn't seeded can be deleted from here.
 * @param {{ role: Role | null, kind: Role['kind'], catalog: PermissionInfo[], workspaces: WorkspaceInfo[], manage: boolean,
 *   onSaved: () => Promise<void>, onClose: () => void }} props
 */
const RoleDialog = ({ role, kind, catalog, workspaces, manage, onSaved, onClose }) => {
  const [name, setName] = useState('');
  const [description, setDescription] = useState(role?.description ?? '');
  const [permissions, setPermissions] = useState(role?.permissions ?? []);
  const action = useAction();
  const confirm = useConfirm();
  const editable = role === null ? manage : manage && role.editable;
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
      message: role.kind === 'system'
        ? "A role that accounts still have can't be deleted."
        : "A role that grants still give can't be deleted.",
      confirmLabel: 'Delete role',
    });
    if (!sure) return;
    const ok = await action.run(`Couldn't delete the role ${role.name}`, async () => {
      await apiJson(`/api/roles/${role.id}`, { method: 'DELETE' });
      await onSaved();
    });
    if (ok) onClose();
  };

  const title = role === null ? `New ${KIND_LABELS[kind].toLowerCase()} role` : editable ? `Edit role ${role.name}` : `Role ${role.name}`;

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
 * Who holds project role ROLE: its grants (revoked ones left out), each with its holder and where it is given, a
 * project (linked to its Access section) or every project (global project access). Only the grants the user may
 * see; the rest are counted.
 * @param {{ role: Role, onClose: () => void }} props
 */
const RoleGrantsDialog = ({ role, onClose }) => {
  const { canSystem } = useUser();
  const grants = useRows(`/api/roles/${encodeURIComponent(role.id)}/grants`, `Couldn't load the grants of ${role.name}`);
  const rows = /** @type {Grant[]} */ (grants.rows);
  const search = useSearch(rows, (g) => [
    g.subject.name, g.subject.display_name, g.subject.kind === 'group' && 'group', g.is_global ? 'every project global access' : g.project_name,
  ]);
  const hidden = grants.loading || grants.error ? 0 : Math.max(0, role.grants - rows.length);
  return (
    <Dialog open onOpenChange={onClose} size="lg">
      <div className="space-y-4 max-h-[80vh] overflow-y-auto p-1">
        <div>
          <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">Who holds {role.name}</h2>
          <p className="text-sm text-gray-500 dark:text-gray-400">Its grants, and the project each is given in.</p>
        </div>
        {grants.error && <ErrorNotice message={grants.error.message} details={grants.error.details} />}
        {grants.loading && <p className="text-sm text-gray-500 dark:text-gray-400">Loading grants…</p>}
        {!grants.loading && !grants.error && rows.length === 0 && hidden === 0 && (
          <p className="text-sm text-gray-600 dark:text-gray-400">No one holds this role.</p>
        )}
        {rows.length > 0 && (
          <SearchBox
            label={`Search the holders of ${role.name}`} placeholder="Search by person, group or project…"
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
                  <th className={headClass}>Where</th>
                  <th className={headClass}>When</th>
                  <th className={headClass}>Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
                {search.shown.map((g) => (
                  <tr key={g.id} className={g.status === 'ended' ? 'opacity-60' : ''}>
                    <td className={cellClass}>{subjectLabel(g.subject)}</td>
                    <td className={cellClass}>
                      {g.is_global ? (
                        canSystem('projects:ManageGlobalAccess')
                          ? <Link to="/settings/global-project-access" onClick={onClose} className={linkClass}>Every project (global access)</Link>
                          : 'Every project (global access)'
                      ) : g.project_id && (
                        <Link to={projectSettingsPath(g.project_id, 'access')} onClick={onClose} className={linkClass}>{g.project_name}</Link>
                      )}
                    </td>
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
 * The roles, of two kinds: a system role (one per account) holds Nemesis-wide permissions; a project role, held
 * through grants, holds project and tool permissions. Listed for those who give them; added and edited with
 * roles:Manage.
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
  // The project role whose grants are shown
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
      description="A project role is held through grants in a project (or in every project, under Global project access); someone with several grants has all of their permissions. A system role, one per account, is for Nemesis-wide tasks and gives no project's data."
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
                            {role.kind === 'project' && role.grants > 0 ? (
                              <button type="button" onClick={() => setHolders(role)} className={linkClass} aria-label={`Who holds ${role.name}: ${usage(role)}`}>
                                {usage(role)}
                              </button>
                            ) : usage(role)}
                          </td>
                          <td className={`${cellClass} text-right`}>
                            <Button size="sm" onClick={() => setOpened(role.id)} aria-label={`${manage && role.editable ? 'Edit' : 'View'} ${role.name}`}>
                              {manage && role.editable ? 'Edit' : 'View'}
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
