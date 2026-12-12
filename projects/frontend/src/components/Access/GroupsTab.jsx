import { UserPlus, Users } from 'lucide-react';
import { useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';

import { personLabel } from './access';
import { Badge, Button, inputClass, labelClass, Panel, useAction, useConfirm, useRows } from './shared';

/** @typedef {import('./access').Group} Group */
/** @typedef {import('./access').Person} Person */

/** @param {string} id */
const groupPath = (id) => `/api/groups/${encodeURIComponent(id)}`;

/**
 * The accounts that can be added to a group: from the accounts (users:Manage) or the people grants can be given to
 * (project:ManageMembers somewhere). Null when the user can list neither.
 * @param {(...names: string[]) => boolean} canSystem
 * @param {import('@/utils/permissions').MyProject[]} projects
 */
const accountsPath = (canSystem, projects) =>
  canSystem('users:Manage') ? '/api/users'
    : projects.some((p) => p.permissions.includes('project:ManageMembers')) ? '/api/people' : null;

/**
 * A group's members. A group that follows the identity provider gets its members at each single sign-on: they
 * aren't added or removed here.
 * @param {{ group: Group, onChange: () => Promise<void> }} props
 */
const Members = ({ group, onChange }) => {
  const { canSystem, projects } = useUser();
  const members = useRows(`${groupPath(group.id)}/members`, `Couldn't load the members of ${group.name}`);
  const synced = group.oidc_group !== null;
  const accounts = useRows(synced ? null : accountsPath(canSystem, projects), "Couldn't load the accounts");
  const [adding, setAdding] = useState('');
  const action = useAction();

  const memberIds = new Set(members.rows.map((m) => m.id));
  const candidates = /** @type {Person[]} */ (accounts.rows).filter((p) => !memberIds.has(p.id) && !p.disabled);

  /** @param {'PUT' | 'DELETE'} method @param {string} userId */
  const change = (method, userId) =>
    action.run(method === 'PUT' ? "Couldn't add the member" : "Couldn't remove the member", async () => {
      await apiJson(`${groupPath(group.id)}/members/${encodeURIComponent(userId)}`, { method });
      setAdding('');
      await members.reload();
      await onChange();
    });

  const failure = action.error ?? members.error ?? accounts.error;
  return (
    <div className="space-y-3 border-t dark:border-gray-700 pt-3">
      {failure && <ErrorNotice message={failure.message} details={failure.details} />}
      {synced && (
        <p className="text-sm text-gray-600 dark:text-gray-400">
          Members follow the identity provider group <span className="font-mono">{group.oidc_group}</span> when they sign in.
        </p>
      )}
      {!members.loading && members.rows.length === 0 && <p className="text-sm text-gray-600 dark:text-gray-400">No members.</p>}
      <ul className="space-y-1">
        {/** @type {Person[]} */ (members.rows).map((m) => (
          <li key={m.id} className="flex items-center justify-between text-sm text-gray-900 dark:text-gray-100">
            <span>{personLabel(m)}</span>
            {!synced && (
              <Button size="sm" kind="subtleDanger" disabled={action.busy} onClick={() => void change('DELETE', m.id)} aria-label={`Remove ${m.username}`}>
                Remove
              </Button>
            )}
          </li>
        ))}
      </ul>
      {!synced && accounts.rows.length > 0 && (
        <div className="flex gap-2">
          <select aria-label={`Add a member to ${group.name}`} value={adding} onChange={(e) => setAdding(e.target.value)} className={inputClass}>
            <option value="">{candidates.length === 0 ? 'No one else to add' : 'Add a member...'}</option>
            {candidates.map((p) => <option key={p.id} value={p.id}>{personLabel(p)}</option>)}
          </select>
          <Button size="sm" kind="primary" disabled={!adding || action.busy} onClick={() => void change('PUT', adding)}>Add</Button>
        </div>
      )}
    </div>
  );
};

const EMPTY = { name: '', description: '', oidc_group: '' };

/**
 * A group's name, description and identity provider group, as fields. `ids` keeps two forms' labels apart.
 * @param {{ ids: string, value: typeof EMPTY, onChange: (value: typeof EMPTY) => void }} props
 */
const GroupFields = ({ ids, value, onChange }) => (
  <>
    <div className="flex-1 min-w-40">
      <label htmlFor={`${ids}-name`} className={labelClass}>Name</label>
      <input id={`${ids}-name`} value={value.name} onChange={(e) => onChange({ ...value, name: e.target.value })} className={inputClass} maxLength={255} required />
    </div>
    <div className="flex-[2] min-w-48">
      <label htmlFor={`${ids}-description`} className={labelClass}>Description</label>
      <input id={`${ids}-description`} value={value.description} onChange={(e) => onChange({ ...value, description: e.target.value })} className={inputClass} maxLength={1000} />
    </div>
    <div className="flex-1 min-w-40">
      <label htmlFor={`${ids}-oidc`} className={labelClass}>SSO group (optional)</label>
      <input id={`${ids}-oidc`} value={value.oidc_group} onChange={(e) => onChange({ ...value, oidc_group: e.target.value })} className={inputClass} maxLength={255} placeholder="Members follow it" />
    </div>
  </>
);

/** Groups (groups:Manage): grants can be given to a group, and reach each of its members. */
const GroupsTab = () => {
  const groups = useRows('/api/groups', "Couldn't load the groups");
  const [draft, setDraft] = useState(EMPTY);
  const [open, setOpen] = useState(/** @type {string | null} */ (null));
  const [editing, setEditing] = useState(/** @type {{ id: string, value: typeof EMPTY } | null} */ (null));
  const action = useAction();
  const confirm = useConfirm();

  /** @param {import('react').FormEvent} e */
  const create = async (e) => {
    e.preventDefault();
    const ok = await action.run("Couldn't create the group", async () => {
      await apiJson('/api/groups', {
        method: 'POST',
        body: { name: draft.name.trim(), description: draft.description.trim(), oidc_group: draft.oidc_group.trim() || null },
      });
      await groups.reload();
    });
    if (ok) setDraft(EMPTY);
  };

  /** @param {Group} group */
  const save = async (group) => {
    if (!editing) return;
    const { value } = editing;
    /** @type {Record<string, unknown>} */
    const body = {};
    if (value.name.trim() !== group.name) body.name = value.name.trim();
    if (value.description.trim() !== group.description) body.description = value.description.trim();
    // Emptied: the group stops following the identity provider, and its members are then edited here
    if ((value.oidc_group.trim() || null) !== group.oidc_group) body.oidc_group = value.oidc_group.trim() || null;
    const ok = Object.keys(body).length === 0 || await action.run(`Couldn't change ${group.name}`, async () => {
      await apiJson(groupPath(group.id), { method: 'PATCH', body });
      await groups.reload();
    });
    if (ok) setEditing(null);
  };

  /** @param {Group} group */
  const remove = async (group) => {
    const sure = await confirm.ask({
      title: `Delete the group ${group.name}?`,
      message: 'Its grants go with it: its members lose the access they had through it. The history is kept.',
      confirmLabel: 'Delete group',
    });
    if (!sure) return;
    void action.run(`Couldn't delete ${group.name}`, async () => {
      await apiJson(groupPath(group.id), { method: 'DELETE' });
      if (open === group.id) setOpen(null);
      await groups.reload();
    });
  };

  const failure = action.error ?? groups.error;
  return (
    <div className="space-y-6">
      {confirm.dialog}
      <Panel title="New group" icon={UserPlus} description="With an SSO group, its members follow that identity provider group at each sign-in.">
        <form onSubmit={(e) => void create(e)} className="flex flex-wrap items-end gap-3">
          <GroupFields ids="new-group" value={draft} onChange={setDraft} />
          <Button kind="primary" type="submit" disabled={action.busy || !draft.name.trim()}>Create</Button>
        </form>
      </Panel>

      <Panel title="Groups" icon={Users} description="A grant given to a group reaches each of its members.">
        {failure && <ErrorNotice message={failure.message} details={failure.details} />}
        {!groups.loading && groups.rows.length === 0 && <p className="text-sm text-gray-600 dark:text-gray-400">No groups yet.</p>}
        <ul className="divide-y divide-gray-200 dark:divide-gray-700">
          {/** @type {Group[]} */ (groups.rows).map((g) => (
            <li key={g.id} className="py-3 space-y-2">
              {editing?.id === g.id ? (
                <form onSubmit={(e) => { e.preventDefault(); void save(g); }} className="flex flex-wrap items-end gap-3">
                  <GroupFields ids={`group-${g.id}`} value={editing.value} onChange={(value) => setEditing({ id: g.id, value })} />
                  <Button kind="primary" type="submit" disabled={action.busy || !editing.value.name.trim()}>Save</Button>
                  <Button onClick={() => setEditing(null)}>Cancel</Button>
                </form>
              ) : (
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0">
                    <p className="font-medium text-gray-900 dark:text-gray-100">
                      {g.name}
                      {g.oidc_group !== null && <Badge tone="blue">SSO: {g.oidc_group}</Badge>}
                    </p>
                    <p className="text-sm text-gray-600 dark:text-gray-400">
                      {g.description || 'No description'} · {g.members ?? 0} {g.members === 1 ? 'member' : 'members'}
                    </p>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <Button size="sm" onClick={() => setOpen(open === g.id ? null : g.id)} aria-expanded={open === g.id} aria-label={`Members of ${g.name}`}>Members</Button>
                    <Button
                      size="sm" disabled={action.busy} aria-label={`Edit ${g.name}`}
                      onClick={() => setEditing({ id: g.id, value: { name: g.name, description: g.description, oidc_group: g.oidc_group ?? '' } })}
                    >
                      Edit
                    </Button>
                    <Button size="sm" kind="subtleDanger" disabled={action.busy} onClick={() => void remove(g)} aria-label={`Delete ${g.name}`}>Delete</Button>
                  </div>
                </div>
              )}
              {open === g.id && <Members group={g} onChange={groups.reload} />}
            </li>
          ))}
        </ul>
      </Panel>
    </div>
  );
};

export default GroupsTab;
