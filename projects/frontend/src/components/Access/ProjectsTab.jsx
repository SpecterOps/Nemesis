import { useState } from 'react';

import { useAuth } from '@/contexts/AuthContext';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';

import { Button, ErrorNote, Panel, inputClass, labelClass, useAction, useRows } from './shared';

const projectPath = (name) => `/api/projects/${encodeURIComponent(name)}`;

const Members = ({ project, onChange }) => {
  const members = useRows(`${projectPath(project)}/members`);
  const people = useRows('/api/people');
  const [adding, setAdding] = useState('');
  const action = useAction();

  const memberIds = new Set(members.rows.map((m) => m.id));
  // People whose role already reaches every project need no membership
  const candidates = people.rows.filter((p) => !memberIds.has(p.id) && !p.all_projects && !p.disabled);
  const everywhere = people.rows.filter((p) => p.all_projects && !p.disabled);

  const change = (method, userId) =>
    action.run(async () => {
      await apiJson(`${projectPath(project)}/members/${userId}`, { method });
      setAdding('');
      await members.reload();
      onChange();
    });

  return (
    <div className="space-y-3 border-t dark:border-gray-700 pt-3">
      <ErrorNote>{action.error || members.error || people.error}</ErrorNote>
      {members.rows.length === 0 && !members.loading && (
        <p className="text-sm text-gray-600 dark:text-gray-400">No members yet.</p>
      )}
      <ul className="space-y-1">
        {members.rows.map((m) => (
          <li key={m.id} className="flex items-center justify-between text-sm text-gray-900 dark:text-gray-100">
            <span>
              {m.display_name || m.username} <span className="text-gray-500 dark:text-gray-400">({m.username}, {m.role ?? 'no role'}{m.kind === 'service' ? ', service account' : ''})</span>
            </span>
            <Button kind="danger" disabled={action.busy} onClick={() => change('DELETE', m.id)}>Remove</Button>
          </li>
        ))}
      </ul>
      <div className="flex gap-2">
        <select aria-label={`Add a member to ${project}`} value={adding} onChange={(e) => setAdding(e.target.value)} className={inputClass}>
          <option value="">Add a member...</option>
          {candidates.map((p) => (
            <option key={p.id} value={p.id}>{p.display_name || p.username} ({p.username})</option>
          ))}
        </select>
        <Button kind="primary" disabled={!adding || action.busy} onClick={() => change('PUT', adding)}>Add</Button>
      </div>
      {everywhere.length > 0 && (
        <p className="text-xs text-gray-500 dark:text-gray-400">
          Reach every project through their role: {everywhere.map((p) => p.username).join(', ')}
        </p>
      )}
    </div>
  );
};

const ProjectsTab = () => {
  const { can } = useAuth();
  const { reloadProjects } = useUser();
  const manage = can('projects:Manage');
  const projects = useRows('/api/projects');
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [open, setOpen] = useState(/** @type {string | null} */ (null));
  const action = useAction();

  // The project picker elsewhere in the app reads the same list
  const reload = async () => {
    await Promise.all([projects.reload(), reloadProjects()]);
  };

  const create = async (e) => {
    e.preventDefault();
    const ok = await action.run(async () => {
      await apiJson('/api/projects', { method: 'POST', body: { name: name.trim(), description: description.trim() } });
      await reload();
    });
    if (ok) {
      setName('');
      setDescription('');
    }
  };

  const update = (project, body) =>
    action.run(async () => {
      await apiJson(projectPath(project), { method: 'PATCH', body });
      await reload();
    });

  const remove = (project) => {
    if (!window.confirm(`Delete project ${project}? Only a project without data can be deleted.`)) return;
    action.run(async () => {
      await apiJson(projectPath(project), { method: 'DELETE' });
      if (open === project) setOpen(null);
      await reload();
    });
  };

  return (
    <div className="space-y-4">
      {manage && (
        <Panel title="New project">
          <form onSubmit={create} className="flex flex-wrap items-end gap-3">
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

      <Panel title="Projects">
        <ErrorNote>{action.error || projects.error}</ErrorNote>
        {!projects.loading && projects.rows.length === 0 && (
          <p className="text-sm text-gray-600 dark:text-gray-400">
            {manage ? 'No projects yet. Data can only be uploaded to a project.' : 'You are not a member of any project.'}
          </p>
        )}
        <ul className="divide-y dark:divide-gray-700">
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
                    <Button onClick={() => setOpen(open === p.name ? null : p.name)} aria-expanded={open === p.name}>Members</Button>
                    <Button disabled={action.busy} onClick={() => update(p.name, { archived: !p.archived })}>
                      {p.archived ? 'Reopen' : 'Archive'}
                    </Button>
                    <Button kind="danger" disabled={action.busy} onClick={() => remove(p.name)}>Delete</Button>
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
