import { PlusCircle, ShieldCheck } from 'lucide-react';
import { useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';

import { actionOf, samePermissions, setPermission, toolMatrix } from './access';
import { Badge, Button, inputClass, labelClass, Panel, useAction, useConfirm, useRows } from './shared';


// What the Seeded badge means
const SEEDED_HELP = 'Seeded roles come with Nemesis: they can be changed but not deleted.';
/** @typedef {import('./access').PermissionInfo} PermissionInfo */
/** @typedef {import('./access').Role} Role */
/** @typedef {import('./access').WorkspaceInfo} WorkspaceInfo */

/**
 * One permission's checkbox.
 * @param {{ name: string, label: string, read?: boolean, selected: string[], onChange: (selected: string[]) => void,
 *   disabled: boolean, idPrefix: string }} props
 */
const Box = ({ name, label, read = false, selected, onChange, disabled, idPrefix }) => (
  <label htmlFor={`${idPrefix}-${name}`} className="flex items-center gap-2 text-sm text-gray-900 dark:text-gray-100" title={name}>
    <input
      id={`${idPrefix}-${name}`}
      type="checkbox"
      aria-label={name}
      checked={selected.includes(name)}
      disabled={disabled}
      onChange={(e) => onChange(setPermission(selected, name, e.target.checked))}
    />
    <span>{label}</span>
    {read && <span className="text-xs text-gray-500 dark:text-gray-400">read</span>}
  </label>
);

/**
 * The permissions a role of KIND can hold, ticked when it holds them: a system role's system permissions; a project
 * role's project permissions, then each workspace's tools with their actions (read actions marked).
 * @param {{ kind: 'system' | 'project', catalog: PermissionInfo[], workspaces: WorkspaceInfo[], selected: string[],
 *   onChange: (selected: string[]) => void, disabled: boolean, idPrefix: string }} props
 */
export const PermissionEditor = ({ kind, catalog, workspaces, selected, onChange, disabled, idPrefix }) => {
  const common = { selected, onChange, disabled, idPrefix };
  if (kind === 'system') {
    return (
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-4 gap-y-1">
        {catalog.filter((p) => p.group === 'system').map((p) => <Box key={p.name} name={p.name} label={p.name} {...common} />)}
      </div>
    );
  }
  return (
    <div className="space-y-3">
      <div>
        <p className="text-xs font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400 mb-1">Project</p>
        <div className="flex flex-wrap gap-x-6 gap-y-1">
          {catalog.filter((p) => p.group === 'project').map((p) => <Box key={p.name} name={p.name} label={actionOf(p.name)} {...common} />)}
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
                      {t.permissions.map((p) => <Box key={p.name} name={p.name} label={actionOf(p.name)} read={p.read} {...common} />)}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
    </div>
  );
};

/**
 * A role: its description and permissions, edited with roles:Manage (MANAGE) unless it is Admin; deleted unless it
 * is one every deployment starts with.
 * @param {{ role: Role, catalog: PermissionInfo[], workspaces: WorkspaceInfo[], manage: boolean,
 *   onSaved: () => Promise<void> }} props
 */
const RoleEditor = ({ role, catalog, workspaces, manage, onSaved }) => {
  const [permissions, setPermissions] = useState(role.permissions);
  const [description, setDescription] = useState(role.description);
  const [open, setOpen] = useState(false);
  const action = useAction();
  const confirm = useConfirm();
  const editable = manage && role.editable;
  const changed = description !== role.description || !samePermissions(permissions, role.permissions);

  const save = () =>
    action.run(`Couldn't save the role ${role.name}`, async () => {
      await apiJson(`/api/roles/${role.id}`, { method: 'PATCH', body: { description, permissions } });
      await onSaved();
    });

  const remove = async () => {
    const sure = await confirm.ask({
      title: `Delete the role ${role.name}?`,
      message: role.kind === 'system'
        ? "A role that accounts still have can't be deleted."
        : "A role that grants still give can't be deleted.",
      confirmLabel: 'Delete role',
    });
    if (!sure) return;
    void action.run(`Couldn't delete the role ${role.name}`, async () => {
      await apiJson(`/api/roles/${role.id}`, { method: 'DELETE' });
      await onSaved();
    });
  };

  const count = role.kind === 'system'
    ? `${role.users} ${role.users === 1 ? 'account' : 'accounts'}`
    : `${role.grants} ${role.grants === 1 ? 'grant' : 'grants'}`;

  return (
    <li className="py-3 space-y-2">
      {confirm.dialog}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="font-medium text-gray-900 dark:text-gray-100">
          {role.name}
          {role.builtin && <Badge title={SEEDED_HELP}>Seeded</Badge>}
          {!role.editable && <Badge title="Admin comes with Nemesis and can't be changed or deleted.">Can&apos;t be changed</Badge>}
          <span className="ml-2 text-xs font-normal text-gray-500 dark:text-gray-400">{count}</span>
        </p>
        <div className="flex gap-2">
          <Button size="sm" onClick={() => setOpen(!open)} aria-expanded={open} aria-label={`Permissions of ${role.name}`}>Permissions</Button>
          {editable && <Button size="sm" kind="primary" disabled={!changed || action.busy} onClick={() => void save()}>Save</Button>}
          {manage && !role.builtin && <Button size="sm" kind="danger" disabled={action.busy} onClick={() => void remove()}>Delete</Button>}
        </div>
      </div>
      {action.error && <ErrorNotice message={action.error.message} details={action.error.details} />}
      {editable ? (
        <input aria-label={`Description of ${role.name}`} value={description} onChange={(e) => setDescription(e.target.value)} className={inputClass} maxLength={1000} placeholder="Description" />
      ) : (
        role.description && <p className="text-sm text-gray-600 dark:text-gray-400">{role.description}</p>
      )}
      {open && (
        <PermissionEditor
          kind={role.kind} catalog={catalog} workspaces={workspaces} selected={permissions} onChange={setPermissions}
          disabled={!editable} idPrefix={`role-${role.id}`}
        />
      )}
    </li>
  );
};

/**
 * The roles, of two kinds: a system role (one per account) holds Nemesis-wide permissions; a project role, held
 * through grants, holds project and tool permissions. Defined here with roles:Manage, read by those who give them.
 */
const RolesTab = () => {
  const { canSystem } = useUser();
  const manage = canSystem('roles:Manage');
  const roles = useRows('/api/roles', "Couldn't load the roles");
  const catalog = useRows('/api/permissions', "Couldn't load the permissions");
  const workspaces = useRows('/api/workspaces', "Couldn't load the tools");
  const [name, setName] = useState('');
  const [kind, setKind] = useState(/** @type {'system' | 'project'} */ ('project'));
  const [description, setDescription] = useState('');
  const [permissions, setPermissions] = useState(/** @type {string[]} */ ([]));
  const action = useAction();

  /** @param {import('react').FormEvent} e */
  const create = async (e) => {
    e.preventDefault();
    const ok = await action.run("Couldn't create the role", async () => {
      await apiJson('/api/roles', { method: 'POST', body: { name: name.trim(), kind, description: description.trim(), permissions } });
      await roles.reload();
    });
    if (ok) {
      setName('');
      setDescription('');
      setPermissions([]);
    }
  };

  const failure = roles.error ?? catalog.error ?? workspaces.error;
  const all = /** @type {Role[]} */ (roles.rows);

  /** @param {'system' | 'project'} which */
  const list = (which) => (
    <ul className="divide-y divide-gray-200 dark:divide-gray-700">
      {all.filter((r) => r.kind === which).map((role) => (
        <RoleEditor
          // Remount after a save, so the editor starts from what the server stored
          key={`${role.id}:${role.description}:${role.permissions.join()}`}
          role={role}
          catalog={catalog.rows}
          workspaces={workspaces.rows}
          manage={manage}
          onSaved={roles.reload}
        />
      ))}
    </ul>
  );

  return (
    <div className="space-y-6">
      {manage && (
        <Panel title="New role" icon={PlusCircle}>
          <form onSubmit={(e) => void create(e)} className="space-y-3">
            <div className="flex flex-wrap gap-3">
              <div className="flex-1 min-w-48">
                <label htmlFor="role-name" className={labelClass}>Name</label>
                <input id="role-name" value={name} onChange={(e) => setName(e.target.value)} className={inputClass} required maxLength={64} />
              </div>
              <div className="min-w-40">
                <label htmlFor="role-kind" className={labelClass}>Kind</label>
                <select
                  id="role-kind" value={kind} className={inputClass}
                  onChange={(e) => {
                    setKind(e.target.value === 'system' ? 'system' : 'project');
                    setPermissions([]);
                  }}
                >
                  <option value="project">Project role</option>
                  <option value="system">System role</option>
                </select>
              </div>
              <div className="flex-[2] min-w-48">
                <label htmlFor="role-description" className={labelClass}>Description</label>
                <input id="role-description" value={description} onChange={(e) => setDescription(e.target.value)} className={inputClass} maxLength={1000} />
              </div>
            </div>
            <PermissionEditor
              kind={kind} catalog={catalog.rows} workspaces={workspaces.rows} selected={permissions} onChange={setPermissions}
              disabled={false} idPrefix="new-role"
            />
            {action.error && <ErrorNotice message={action.error.message} details={action.error.details} />}
            <Button kind="primary" type="submit" disabled={action.busy || !name.trim()}>Create role</Button>
          </form>
        </Panel>
      )}

      {failure && <ErrorNotice message={failure.message} details={failure.details} />}
      <Panel
        title="Project roles"
        icon={ShieldCheck}
        description="Held through grants in a project, or in every project when given under Global project access. Someone holding several grants has all of their permissions."
      >
        {list('project')}
        <p className="text-xs text-gray-500 dark:text-gray-400">{SEEDED_HELP}</p>
      </Panel>
      <Panel title="System roles" icon={ShieldCheck} description="One per account, for Nemesis-wide tasks. A system role gives no project's data.">
        {list('system')}
        <p className="text-xs text-gray-500 dark:text-gray-400">{SEEDED_HELP} Admin can&apos;t be changed.</p>
      </Panel>
    </div>
  );
};

export default RolesTab;
