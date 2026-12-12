import { ArrowLeft, Info, Pencil, UserPlus, Users } from 'lucide-react';
import { useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';

import ErrorNotice from '@/components/shared/ErrorNotice';
import Tooltip from '@/components/shared/Tooltip';
import Dialog from '@/components/ui/dialog';
import { useAuth } from '@/contexts/AuthContext';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';

import { GROUPS_PATH, groupSettingsPath, personLabel } from './access';
import {
  Badge, Button, cellClass, headClass, inputClass, labelClass, NoMatches, Panel, requiredLabelClass, SearchBox, useAction,
  useConfirm, useRows, useSearch,
} from './shared';

/** @typedef {import('./access').Group} Group */
/** @typedef {import('./access').Person} Person */
/** A group's member (GET /api/groups/{id}/members). @typedef {Person & { email: string | null, added_at: string }} Member */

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

/** @param {number} n */
const membersText = (n) => `${n} ${n === 1 ? 'member' : 'members'}`;

const SSO_HELP = 'With an SSO group, the members follow that identity provider group at each sign-in.';

/** SSO_HELP, when single sign-on is set up (else nothing). */
const useSsoHelp = () => (useAuth().config?.sso ? ` ${SSO_HELP}` : '');

/**
 * A group's name, SSO group and description, as fields. IDS keeps two forms' labels apart. The SSO group can only be
 * set when single sign-on is set up (one already set can still be emptied).
 * @param {{ ids: string, value: { name: string, description: string, oidc_group: string },
 *   onChange: (value: { name: string, description: string, oidc_group: string }) => void, disabled?: boolean }} props
 */
const GroupFields = ({ ids, value, onChange, disabled = false }) => {
  const { config } = useAuth();
  const sso = Boolean(config?.sso);
  const ssoName = (sso && config?.sso_name) || 'your identity provider';
  return (
    <div className="grid gap-4 sm:grid-cols-2">
      <div>
        <label htmlFor={`${ids}-name`} className={requiredLabelClass}>Name</label>
        <input
          id={`${ids}-name`} value={value.name} onChange={(e) => onChange({ ...value, name: e.target.value })} className={inputClass}
          maxLength={255} required disabled={disabled} placeholder="e.g. Red team"
        />
      </div>
      <div>
        <div className="flex items-center gap-1 mb-1">
          <label htmlFor={`${ids}-oidc`} className="text-sm font-medium text-gray-700 dark:text-gray-300">SSO group (optional)</label>
          <Tooltip
            content={(
              <span className="block p-2 max-w-xs font-normal">
                {`Ties this group to a group in ${ssoName}. Its members are then whoever is in that group, updated each time they sign in. Leave it empty to choose the members by hand.`}
                {!sso && " Needs single sign-on, which isn't set up."}
              </span>
            )}
          >
            <button type="button" aria-label="About the SSO group" className="text-gray-400 hover:text-gray-600 dark:hover:text-gray-200">
              <Info className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </Tooltip>
        </div>
        <input
          id={`${ids}-oidc`} value={value.oidc_group} onChange={(e) => onChange({ ...value, oidc_group: e.target.value })}
          className={inputClass} maxLength={255} disabled={disabled || (!sso && !value.oidc_group)}
          placeholder={sso ? `Group name in ${ssoName}, e.g. nemesis-operators` : "Single sign-on isn't set up"}
        />
      </div>
      <div className="sm:col-span-2">
        <label htmlFor={`${ids}-description`} className={labelClass}>Description</label>
        <input
          id={`${ids}-description`} value={value.description} onChange={(e) => onChange({ ...value, description: e.target.value })}
          className={inputClass} maxLength={1000} disabled={disabled} placeholder="Who is in it, or what it is for"
        />
      </div>
    </div>
  );
};

/** @param {Group} group */
const fieldsOf = (group) => ({ name: group.name, description: group.description, oidc_group: group.oidc_group ?? '' });

/**
 * A new group's name, description and SSO group. Created, it opens on its own page, where members are added.
 * @param {{ onCreated: (group: Group) => Promise<void>, onClose: () => void }} props
 */
const NewGroup = ({ onCreated, onClose }) => {
  const [value, setValue] = useState({ name: '', description: '', oidc_group: '' });
  const action = useAction();
  const ssoHelp = useSsoHelp();
  /** @param {import('react').FormEvent} e */
  const create = async (e) => {
    e.preventDefault();
    await action.run("Couldn't create the group", async () => {
      const group = /** @type {Group} */ (await apiJson('/api/groups', {
        method: 'POST',
        body: { name: value.name.trim(), description: value.description.trim(), oidc_group: value.oidc_group.trim() || null },
      }));
      await onCreated(group);
    });
  };
  return (
    <Dialog open onOpenChange={onClose} size="lg">
      <form onSubmit={(e) => void create(e)} aria-label="New group" className="space-y-4">
        <div>
          <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">New group</h2>
          <p className="text-sm text-gray-500 dark:text-gray-400">Members are added on the group&apos;s page.{ssoHelp}</p>
        </div>
        <GroupFields ids="new-group" value={value} onChange={setValue} />
        {action.error && <ErrorNotice message={action.error.message} details={action.error.details} />}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button kind="primary" type="submit" disabled={action.busy || !value.name.trim()}>Create</Button>
        </div>
      </form>
    </Dialog>
  );
};

/**
 * A group's details, read-only until Edit; Save sends what changed. Emptying the SSO group stops the group following
 * the identity provider: its members are then kept by hand.
 * @param {{ group: Group, onSaved: () => Promise<void> }} props
 */
const GroupDetails = ({ group, onSaved }) => {
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState(fieldsOf(group));
  const action = useAction();
  /** @type {Record<string, unknown>} */
  const body = {};
  if (value.name.trim() !== group.name) body.name = value.name.trim();
  if (value.description.trim() !== group.description) body.description = value.description.trim();
  if ((value.oidc_group.trim() || null) !== group.oidc_group) body.oidc_group = value.oidc_group.trim() || null;
  const changed = Object.keys(body).length > 0;

  const cancel = () => {
    setValue(fieldsOf(group));
    setEditing(false);
    action.clear();
  };

  /** @param {import('react').FormEvent} e */
  const save = async (e) => {
    e.preventDefault();
    const ok = !changed || await action.run(`Couldn't save ${group.name}`, async () => {
      await apiJson(groupPath(group.id), { method: 'PATCH', body });
      await onSaved();
    });
    if (ok) setEditing(false);
  };

  return (
    <form onSubmit={(e) => void save(e)} aria-label="Group details" className="space-y-4">
      <GroupFields ids="group" value={value} onChange={setValue} disabled={!editing} />
      {action.error && <ErrorNotice message={action.error.message} details={action.error.details} />}
      <div className="flex justify-end gap-2">
        {editing ? (
          <>
            <Button disabled={action.busy} onClick={cancel}>Cancel</Button>
            <Button kind="primary" type="submit" disabled={!changed || action.busy || !value.name.trim()}>Save</Button>
          </>
        ) : (
          <Button icon={Pencil} onClick={() => setEditing(true)}>Edit</Button>
        )}
      </div>
    </form>
  );
};

/**
 * Pick people to add to GROUP: a searchable list of CANDIDATES (accounts not in it yet), any number ticked, then
 * added together.
 * @param {{ group: Group, candidates: (Person & { email?: string | null })[], onAdd: (ids: string[]) => Promise<boolean>,
 *   onClose: () => void, error: import('@/utils/failure').Failure | null }} props
 */
const MemberPicker = ({ group, candidates, onAdd, onClose, error }) => {
  const [picked, setPicked] = useState(/** @type {string[]} */ ([]));
  const [busy, setBusy] = useState(false);
  const search = useSearch(candidates, (p) => [p.username, p.display_name, p.email, p.kind === 'service' ? 'service account' : 'user']);
  /** @param {string} id @param {boolean} on */
  const toggle = (id, on) => setPicked(on ? [...picked, id] : picked.filter((x) => x !== id));
  const add = async () => {
    setBusy(true);
    const ok = await onAdd(picked);
    setBusy(false);
    if (ok) onClose();
  };
  return (
    <Dialog open onOpenChange={onClose} size="lg">
      <div className="space-y-4">
        <div>
          <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">Add members to {group.name}</h2>
          <p className="text-sm text-gray-500 dark:text-gray-400">Find people by username, name or email, and tick the ones to add.</p>
        </div>
        {candidates.length === 0 ? (
          <p className="text-sm text-gray-600 dark:text-gray-400">Everyone is already a member.</p>
        ) : (
          <>
            <SearchBox
              label="Search people" placeholder="Search by username, name or email…"
              query={search.query} onChange={search.setQuery} shown={search.shown.length} total={candidates.length}
            />
            {search.query.trim() && search.shown.length === 0 && <NoMatches query={search.query} />}
            <ul className="max-h-[50vh] overflow-y-auto divide-y divide-gray-200 dark:divide-gray-700 rounded-md border border-gray-200 dark:border-gray-700">
              {search.shown.map((p) => (
                <li key={p.id}>
                  <label className="flex items-center gap-3 px-3 py-2 cursor-pointer hover:bg-gray-50 dark:hover:bg-gray-700/50">
                    <input type="checkbox" checked={picked.includes(p.id)} onChange={(e) => toggle(p.id, e.target.checked)} aria-label={personLabel(p)} />
                    <span className="min-w-0 flex-1 text-sm text-gray-900 dark:text-gray-100">
                      <span className="font-medium">{p.username}</span>
                      {p.display_name && p.display_name !== p.username && <span className="text-gray-600 dark:text-gray-400"> · {p.display_name}</span>}
                      <span className="block text-xs text-gray-500 dark:text-gray-400">
                        {[p.kind === 'service' ? 'Service account' : 'User', p.email].filter(Boolean).join(' · ')}
                      </span>
                    </span>
                  </label>
                </li>
              ))}
            </ul>
          </>
        )}
        {error && <ErrorNotice message={error.message} details={error.details} />}
        <div className="flex items-center justify-end gap-2 pt-3 border-t border-gray-200 dark:border-gray-700">
          {picked.length > 0 && <span className="mr-auto text-sm text-gray-600 dark:text-gray-400">{picked.length} selected</span>}
          <Button onClick={onClose}>Cancel</Button>
          <Button kind="primary" disabled={picked.length === 0 || busy} onClick={() => void add()}>
            {picked.length > 1 ? `Add ${picked.length} members` : 'Add member'}
          </Button>
        </div>
      </div>
    </Dialog>
  );
};

/**
 * A group's members, added and removed at once. A group that follows an identity provider group gets its members at
 * each single sign-on: they aren't added or removed here.
 * @param {{ group: Group, onChange: () => Promise<void> }} props
 */
const GroupMembers = ({ group, onChange }) => {
  const { canSystem, projects } = useUser();
  const members = useRows(`${groupPath(group.id)}/members`, `Couldn't load the members of ${group.name}`);
  const synced = group.oidc_group !== null;
  const accounts = useRows(synced ? null : accountsPath(canSystem, projects), "Couldn't load the accounts");
  const [picking, setPicking] = useState(false);
  const action = useAction();
  const confirm = useConfirm();
  const rows = /** @type {Member[]} */ (members.rows);
  const search = useSearch(rows, (m) => [m.username, m.display_name, m.email, m.kind === 'service' ? 'service account' : 'user']);
  const memberIds = new Set(rows.map((m) => m.id));
  const candidates = /** @type {Person[]} */ (accounts.rows).filter((p) => !memberIds.has(p.id) && !p.disabled);

  /** @param {'PUT' | 'DELETE'} method @param {string[]} userIds */
  const change = (method, userIds) =>
    action.run(method === 'PUT' ? "Couldn't add the members" : "Couldn't remove the member", async () => {
      try {
        for (const userId of userIds) await apiJson(`${groupPath(group.id)}/members/${encodeURIComponent(userId)}`, { method });
      } finally {
        await members.reload();
        await onChange();
      }
    });

  /** @param {Person} member */
  const remove = async (member) => {
    const sure = await confirm.ask({
      title: `Remove ${personLabel(member)} from ${group.name}?`,
      message: 'They lose the access they had through the group at their next request.',
      confirmLabel: 'Remove',
    });
    if (sure) void change('DELETE', [member.id]);
  };

  const failure = action.error ?? members.error ?? accounts.error;
  return (
    <div className="space-y-3">
      {confirm.dialog}
      {picking && (
        <MemberPicker group={group} candidates={candidates} onAdd={(ids) => change('PUT', ids)} onClose={() => setPicking(false)} error={action.error} />
      )}
      {failure && <ErrorNotice message={failure.message} details={failure.details} />}
      {synced && (
        <p className="text-sm text-gray-600 dark:text-gray-400">
          Members follow the identity provider group <span className="font-mono">{group.oidc_group}</span> when they sign in.
        </p>
      )}
      <SearchBox
        label={`Search the members of ${group.name}`} placeholder="Search by username, name or email…"
        query={search.query} onChange={search.setQuery} shown={search.shown.length} total={rows.length}
        action={!synced && accounts.rows.length > 0 && (
          <Button kind="primary" icon={UserPlus} disabled={action.busy} onClick={() => setPicking(true)}>Add members</Button>
        )}
      />
      {!members.loading && rows.length === 0 && <p className="py-3 text-sm text-gray-500 dark:text-gray-400">No members.</p>}
      {search.query.trim() && search.shown.length === 0 && <NoMatches query={search.query} />}
      {search.shown.length > 0 && (
        <div className="overflow-x-auto">
          <table className="min-w-full">
            <thead>
              <tr>
                <th className={headClass}>Username</th>
                <th className={headClass}>Display name</th>
                <th className={headClass}>Kind</th>
                <th className={headClass}>Email</th>
                <th className={headClass}><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
              {search.shown.map((m) => (
                <tr key={m.id} className={m.disabled ? 'opacity-60' : ''}>
                  <td className={cellClass}>
                    <span className="font-medium">{m.username}</span>
                    {m.disabled && <Badge>Disabled</Badge>}
                  </td>
                  <td className={cellClass}>{m.display_name || '—'}</td>
                  <td className={cellClass}>{m.kind === 'service' ? 'Service account' : 'User'}</td>
                  <td className={cellClass}>{m.email || '—'}</td>
                  <td className={`${cellClass} text-right`}>
                    {!synced && (
                      <Button size="sm" kind="subtleDanger" disabled={action.busy} onClick={() => void remove(m)} aria-label={`Remove ${m.username}`}>
                        Remove
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

/**
 * A group's page: its details, its members, and deleting it.
 * @param {{ group: Group, onChanged: () => Promise<void>, onDeleted: () => void, back: import('react').ReactNode }} props
 */
const GroupPage = ({ group, onChanged, onDeleted, back }) => {
  const action = useAction();
  const ssoHelp = useSsoHelp();
  const confirm = useConfirm();
  const remove = async () => {
    const sure = await confirm.ask({
      title: `Delete the group ${group.name}?`,
      message: 'Its grants go with it: its members lose the access they had through it. The history is kept.',
      confirmLabel: 'Delete group',
    });
    if (!sure) return;
    const ok = await action.run(`Couldn't delete ${group.name}`, async () => {
      await apiJson(groupPath(group.id), { method: 'DELETE' });
      await onChanged();
    });
    if (ok) onDeleted();
  };
  return (
    <div className="space-y-6">
      {confirm.dialog}
      <Panel
        id="group-details" icon={Users} title={group.name}
        titleExtra={group.oidc_group !== null && <Badge tone="blue">SSO: {group.oidc_group}</Badge>}
        description={`${membersText(group.members ?? 0)}.${ssoHelp}`}
        actions={back}
      >
        <GroupDetails key={`${group.name}|${group.description}|${group.oidc_group}`} group={group} onSaved={onChanged} />
      </Panel>
      <Panel id="group-members" icon={UserPlus} title="Members" description="A grant given to the group reaches each of them.">
        <GroupMembers key={group.oidc_group ?? ''} group={group} onChange={onChanged} />
      </Panel>
      <section aria-label="Delete group" className="rounded-lg border border-red-300 dark:border-red-800 p-6 flex flex-wrap sm:flex-nowrap items-center justify-between gap-4">
        <div className="min-w-0 flex-1">
          <h3 className="text-lg font-semibold text-red-700 dark:text-red-400">Delete group</h3>
          <p className="text-sm text-gray-600 dark:text-gray-400">Its grants go with it. The access history is kept.</p>
          {action.error && <ErrorNotice message={action.error.message} details={action.error.details} />}
        </div>
        <Button kind="danger" className="ml-auto shrink-0" disabled={action.busy} onClick={() => void remove()}>Delete group</Button>
      </section>
    </div>
  );
};

/**
 * Groups (groups:Manage): grants can be given to a group, and reach each of its members. Listed here; each has a
 * page of its own (GROUPS_PATH/<id>) for its details and members.
 */
const GroupsTab = () => {
  const navigate = useNavigate();
  const { itemId: open = null } = useParams();
  const groups = useRows('/api/groups', "Couldn't load the groups");
  const [adding, setAdding] = useState(false);
  const all = /** @type {Group[]} */ (groups.rows);
  const search = useSearch(all, (g) => [g.name, g.description, g.oidc_group]);
  const ssoHelp = useSsoHelp();

  const shown = open === null ? undefined : all.find((g) => g.id === open);
  if (open !== null && (shown || groups.loading)) {
    return shown ? (
      <GroupPage
        group={shown} onChanged={groups.reload} onDeleted={() => void navigate(GROUPS_PATH)}
        back={<Button icon={ArrowLeft} onClick={() => void navigate(GROUPS_PATH)}>All groups</Button>}
      />
    ) : null;
  }

  return (
    <Panel title="Groups" icon={Users} description={`A grant given to a group reaches each of its members.${ssoHelp}`}>
      {adding && (
        <NewGroup
          onClose={() => setAdding(false)}
          onCreated={async (group) => {
            await groups.reload();
            setAdding(false);
            void navigate(groupSettingsPath(group.id));
          }}
        />
      )}
      {open !== null && <ErrorNotice message="That group doesn't exist." />}
      {groups.error && <ErrorNotice message={groups.error.message} details={groups.error.details} />}
      <SearchBox
        label="Search groups" placeholder="Search by name, description or SSO group…"
        query={search.query} onChange={search.setQuery} shown={search.shown.length} total={all.length}
        action={<Button kind="primary" icon={UserPlus} onClick={() => setAdding(true)}>Add group</Button>}
      />
      {!groups.loading && all.length === 0 && <p className="py-3 text-sm text-gray-500 dark:text-gray-400">No groups yet.</p>}
      {search.query.trim() && search.shown.length === 0 && <NoMatches query={search.query} />}
      {search.shown.length > 0 && (
        <div className="overflow-x-auto">
          <table className="min-w-full">
            <thead>
              <tr>
                <th className={headClass}>Group</th>
                <th className={headClass}>Description</th>
                <th className={headClass}>Members</th>
                <th className={headClass}><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
              {search.shown.map((g) => (
                <tr key={g.id}>
                  <td className={cellClass}>
                    <span className="font-medium">{g.name}</span>
                    {g.oidc_group !== null && <Badge tone="blue">SSO: {g.oidc_group}</Badge>}
                  </td>
                  <td className={`${cellClass} text-gray-600 dark:text-gray-400`}>{g.description || '—'}</td>
                  <td className={`${cellClass} whitespace-nowrap`}>{membersText(g.members ?? 0)}</td>
                  <td className={`${cellClass} text-right`}>
                    <Button size="sm" onClick={() => void navigate(groupSettingsPath(g.id))} aria-label={`Edit ${g.name}`}>Edit</Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
};

export default GroupsTab;
