import { PlusCircle, ShieldCheck } from 'lucide-react';
import { useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import { useAuth } from '@/contexts/AuthContext';
import { apiJson } from '@/utils/api';

import { Button, inputClass, labelClass, Panel, useAction, useConfirm, useRows } from './shared';
import { togglePermission } from './togglePermission.js';

/** A permission as GET /api/permissions lists it @typedef {{ name: string, requires: string[] }} Permission */
/**
 * A role as GET /api/roles lists it
 * @typedef {{ id: string | number, name: string, description: string, permissions: string[], builtin: boolean, users: number }} Role
 */

/**
 * @param {{ catalog: Permission[], selected: string[], onChange: (selected: string[]) => void, disabled: boolean,
 *   idPrefix: string }} props
 */
const PermissionBoxes = ({ catalog, selected, onChange, disabled, idPrefix }) => (
  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-4 gap-y-1">
    {catalog.map((p) => (
      <label key={p.name} htmlFor={`${idPrefix}-${p.name}`} className="flex items-center gap-2 text-sm text-gray-900 dark:text-gray-100">
        <input
          id={`${idPrefix}-${p.name}`}
          type="checkbox"
          checked={selected.includes(p.name)}
          disabled={disabled}
          onChange={() => onChange(togglePermission(selected, p.name, catalog))}
        />
        <span className="font-mono text-xs">{p.name}</span>
        {p.requires.length > 0 && <span className="text-xs text-gray-500 dark:text-gray-400">(needs {p.requires.join(', ')})</span>}
      </label>
    ))}
  </div>
);

/** @param {{ role: Role, catalog: Permission[], editable: boolean, onSaved: () => Promise<void> }} props */
const RoleEditor = ({ role, catalog, editable, onSaved }) => {
  const [permissions, setPermissions] = useState(role.permissions);
  const [description, setDescription] = useState(role.description);
  const action = useAction();
  const confirm = useConfirm();
  const changed = description !== role.description || permissions.join() !== catalog.map((p) => p.name).filter((p) => role.permissions.includes(p)).join();

  const save = () =>
    action.run(`Couldn't save the role ${role.name}`, async () => {
      await apiJson(`/api/roles/${role.id}`, { method: 'PATCH', body: { description, permissions } });
      await onSaved();
    });

  const remove = async () => {
    const sure = await confirm.ask({
      title: `Delete the role ${role.name}?`,
      message: 'A role that accounts still have can\'t be deleted.',
      confirmLabel: 'Delete role',
    });
    if (!sure) return;
    void action.run(`Couldn't delete the role ${role.name}`, async () => {
      await apiJson(`/api/roles/${role.id}`, { method: 'DELETE' });
      await onSaved();
    });
  };

  return (
    <li className="py-3 space-y-2">
      {confirm.dialog}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="font-medium text-gray-900 dark:text-gray-100">
          {role.name}
          <span className="ml-2 text-xs font-normal text-gray-500 dark:text-gray-400">
            {role.builtin ? 'built in · ' : ''}{role.users} {role.users === 1 ? 'user' : 'users'}
          </span>
        </p>
        {editable && (
          <div className="flex gap-2">
            <Button size="sm" kind="primary" disabled={!changed || action.busy} onClick={() => void save()}>Save</Button>
            <Button size="sm" kind="danger" disabled={action.busy} onClick={() => void remove()}>Delete</Button>
          </div>
        )}
      </div>
      {action.error && <ErrorNotice variant="banner" message={action.error.message} details={action.error.details} />}
      {editable ? (
        <input aria-label={`Description of ${role.name}`} value={description} onChange={(e) => setDescription(e.target.value)} className={inputClass} maxLength={1000} placeholder="Description" />
      ) : (
        role.description && <p className="text-sm text-gray-600 dark:text-gray-400">{role.description}</p>
      )}
      <PermissionBoxes catalog={catalog} selected={permissions} onChange={setPermissions} disabled={!editable} idPrefix={`role-${role.id}`} />
    </li>
  );
};

const RolesTab = () => {
  const { can } = useAuth();
  const manage = can('roles:Manage');
  const roles = useRows('/api/roles', "Couldn't load the roles");
  const catalog = useRows('/api/permissions', "Couldn't load the permissions");
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [permissions, setPermissions] = useState(/** @type {string[]} */ ([]));
  const action = useAction();

  /** @param {import('react').FormEvent} e */
  const create = async (e) => {
    e.preventDefault();
    const ok = await action.run("Couldn't create the role", async () => {
      await apiJson('/api/roles', { method: 'POST', body: { name: name.trim(), description: description.trim(), permissions } });
      await roles.reload();
    });
    if (ok) {
      setName('');
      setDescription('');
      setPermissions([]);
    }
  };

  const failure = roles.error ?? catalog.error;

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
              <div className="flex-[2] min-w-48">
                <label htmlFor="role-description" className={labelClass}>Description</label>
                <input id="role-description" value={description} onChange={(e) => setDescription(e.target.value)} className={inputClass} maxLength={1000} />
              </div>
            </div>
            <PermissionBoxes catalog={catalog.rows} selected={permissions} onChange={setPermissions} disabled={false} idPrefix="new-role" />
            {action.error && <ErrorNotice variant="banner" message={action.error.message} details={action.error.details} />}
            <Button kind="primary" type="submit" disabled={action.busy || !name.trim()}>Create role</Button>
          </form>
        </Panel>
      )}

      <Panel
        title="Roles"
        icon={ShieldCheck}
        description={
          <>
          Each account has one role. Without <span className="font-mono text-xs">projects:AccessAll</span>, a role reaches only the
          projects its holder is a member of. Built-in roles can&apos;t be changed.
          </>
        }
      >
        {failure && <ErrorNotice variant="banner" message={failure.message} details={failure.details} />}
        <ul className="divide-y divide-gray-200 dark:divide-gray-700">
          {roles.rows.map((role) => (
            <RoleEditor
              // Remount after a save, so the editor starts from what the server stored
              key={`${role.id}:${role.description}:${role.permissions.join()}`}
              role={role}
              catalog={catalog.rows}
              editable={manage && !role.builtin}
              onSaved={roles.reload}
            />
          ))}
        </ul>
      </Panel>
    </div>
  );
};

export default RolesTab;
