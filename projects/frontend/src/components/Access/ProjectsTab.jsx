import { FolderOpen, FolderPlus } from 'lucide-react';
import { useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import { useAuth } from '@/contexts/AuthContext';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';

import { Button, inputClass, labelClass, Panel, useAction, useConfirm, useRows } from './shared';

/** @param {string} name */
const projectPath = (name) => `/api/projects/${encodeURIComponent(name)}`;

/** @param {{ project: string, onChange: () => Promise<void> }} props */
const Members = ({ project, onChange }) => {
  const members = useRows(`${projectPath(project)}/members`, `Couldn't load the members of ${project}`);
  const people = useRows('/api/people', "Couldn't load the people who can be added");
  const [adding, setAdding] = useState('');
  const action = useAction();

  const memberIds = new Set(members.rows.map((m) => m.id));
  // People whose role already reaches every project need no membership
  const candidates = people.rows.filter((p) => !memberIds.has(p.id) && !p.all_projects && !p.disabled);
  const everywhere = people.rows.filter((p) => p.all_projects && !p.disabled);

  /** @param {'PUT' | 'DELETE'} method @param {string} userId */
  const change = (method, userId) =>
    action.run(method === 'PUT' ? "Couldn't add the member" : "Couldn't remove the member", async () => {
      await apiJson(`${projectPath(project)}/members/${userId}`, { method });
      setAdding('');
      await members.reload();
      void onChange();
    });

  const failure = action.error ?? members.error ?? people.error;

  return (
    <div className="space-y-3 border-t dark:border-gray-700 pt-3">
      {failure && <ErrorNotice variant="banner" message={failure.message} details={failure.details} />}
      {members.rows.length === 0 && everywhere.length === 0 && !members.loading && (
        <p className="text-sm text-gray-600 dark:text-gray-400">No members yet.</p>
      )}
      <ul className="space-y-1">
        {/* Their role reaches every project, so they are never added or removed here */}
        {everywhere.filter((p) => !memberIds.has(p.id)).map((p) => (
          <li key={p.id} className="flex items-center justify-between text-sm text-gray-900 dark:text-gray-100">
            <span>
              {p.display_name || p.username} <span className="text-gray-500 dark:text-gray-400">({p.username}, {p.role ?? 'no role'})</span>
            </span>
            <span className="text-xs text-gray-500 dark:text-gray-400">Every project, through their role</span>
          </li>
        ))}
        {members.rows.map((m) => (
          <li key={m.id} className="flex items-center justify-between text-sm text-gray-900 dark:text-gray-100">
            <span>
              {m.display_name || m.username} <span className="text-gray-500 dark:text-gray-400">({m.username}, {m.role ?? 'no role'}{m.kind === 'service' ? ', service account' : ''})</span>
            </span>
            <Button size="sm" kind="danger" disabled={action.busy} onClick={() => void change('DELETE', m.id)}>Remove</Button>
          </li>
        ))}
      </ul>
      <div className="flex gap-2">
        <select aria-label={`Add a member to ${project}`} value={adding} onChange={(e) => setAdding(e.target.value)} className={inputClass} disabled={candidates.length === 0}>
          <option value="">{candidates.length === 0 && !people.loading ? 'No one else to add' : 'Add a member...'}</option>
          {candidates.map((p) => (
            <option key={p.id} value={p.id}>{p.display_name || p.username} ({p.username})</option>
          ))}
        </select>
        <Button size="sm" kind="primary" disabled={!adding || action.busy} onClick={() => void change('PUT', adding)}>Add</Button>
      </div>
    </div>
  );
};

const ProjectsTab = () => {
  const { can } = useAuth();
  const { reloadProjects } = useUser();
  const manage = can('projects:Manage');
  const projects = useRows('/api/projects', "Couldn't load the projects");
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [open, setOpen] = useState(/** @type {string | null} */ (null));
  const action = useAction();
  const confirm = useConfirm();

  // The project picker elsewhere in the app reads the same list
  const reload = async () => {
    await Promise.all([projects.reload(), reloadProjects()]);
  };

  /** @param {import('react').FormEvent} e */
  const create = async (e) => {
    e.preventDefault();
    const ok = await action.run("Couldn't create the project", async () => {
      await apiJson('/api/projects', { method: 'POST', body: { name: name.trim(), description: description.trim() } });
      await reload();
    });
    if (ok) {
      setName('');
      setDescription('');
    }
  };

  /** @param {string} project @param {{ archived: boolean }} body */
  const update = (project, body) =>
    action.run(`Couldn't ${body.archived ? 'archive' : 'reopen'} ${project}`, async () => {
      await apiJson(projectPath(project), { method: 'PATCH', body });
      await reload();
    });

  /** @param {string} project */
  const remove = async (project) => {
    const sure = await confirm.ask({
      title: `Delete ${project}?`,
      message: 'Only a project without data can be deleted.',
      confirmLabel: 'Delete project',
    });
    if (!sure) return;
    void action.run(`Couldn't delete ${project}`, async () => {
      await apiJson(projectPath(project), { method: 'DELETE' });
      if (open === project) setOpen(null);
      await reload();
    });
  };

  const failure = action.error ?? projects.error;

  return (
    <div className="space-y-6">
      {confirm.dialog}
      {manage && (
        <Panel title="New project" icon={FolderPlus}>
          <form onSubmit={(e) => void create(e)} className="flex flex-wrap items-end gap-3">
            <div className="flex-1 min-w-48">
              <label htmlFor="project-name" className={labelClass}>Name</label>
              <input id="project-name" value={name} onChange={(e) => setName(e.target.value)} className={inputClass} placeholder="ASSESS-123" required maxLength={255} />
            </div>
            <div className="flex-[2] min-w-48">
              <label htmlFor="project-description" className={labelClass}>Description</label>
              <input id="project-description" value={description} onChange={(e) => setDescription(e.target.value)} className={inputClass} maxLength={2000} />
            </div>
            <Button kind="primary" type="submit" disabled={action.busy || !name.trim()}>Create</Button>
          </form>
        </Panel>
      )}

      <Panel title="Projects" icon={FolderOpen}>
        {failure && <ErrorNotice variant="banner" message={failure.message} details={failure.details} />}
        {!projects.loading && projects.rows.length === 0 && (
          <p className="text-sm text-gray-600 dark:text-gray-400">
            {manage ? 'No projects yet. Data can only be uploaded to a project.' : 'You are not a member of any project.'}
          </p>
        )}
        <ul className="divide-y divide-gray-200 dark:divide-gray-700">
          {projects.rows.map((p) => (
            <li key={p.name} className="py-3 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <p className="font-medium text-gray-900 dark:text-gray-100">
                    {p.name}
                    {p.archived && <span className="ml-2 text-xs px-2 py-0.5 rounded-full bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-300">Archived</span>}
                  </p>
                  <p className="text-sm text-gray-600 dark:text-gray-400">
                    {p.description || 'No description'} · {p.members} {p.members === 1 ? 'member' : 'members'}
                  </p>
                </div>
                {manage && (
                  <div className="flex gap-2">
                    <Button size="sm" onClick={() => setOpen(open === p.name ? null : p.name)} aria-expanded={open === p.name}>Members</Button>
                    <Button size="sm" disabled={action.busy} onClick={() => void update(p.name, { archived: !p.archived })}>
                      {p.archived ? 'Reopen' : 'Archive'}
                    </Button>
                    <Button size="sm" kind="danger" disabled={action.busy} onClick={() => void remove(p.name)}>Delete</Button>
                  </div>
                )}
              </div>
              {manage && open === p.name && <Members project={p.name} onChange={projects.reload} />}
            </li>
          ))}
        </ul>
        <p className="text-xs text-gray-500 dark:text-gray-400">
          An archived project stays readable but takes no new data.
        </p>
      </Panel>
    </div>
  );
};

export default ProjectsTab;
