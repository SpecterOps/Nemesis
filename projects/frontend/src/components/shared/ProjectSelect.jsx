import { useUser } from '@/contexts/UserContext';

/**
 * Pick one of the signed-in user's projects: the open ones, and with `includeArchived` the archived ones too (they
 * can be looked at, but take no new data).
 * @param {{ id?: string, value: string, onChange: (project: string) => void, className?: string, required?: boolean, includeArchived?: boolean }} props
 */
const ProjectSelect = ({ id, value, onChange, className = '', required = false, includeArchived = false }) => {
  const { projects, projectsLoaded } = useUser();
  const shown = includeArchived ? projects : projects.filter((p) => !p.archived);
  if (projectsLoaded && shown.length === 0) {
    return (
      <p id={id} className="text-sm text-amber-700 dark:text-amber-400 py-2">
        You have no project to work in. Ask a manager to add you to one.
      </p>
    );
  }
  return (
    <select
      id={id}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      required={required}
      className={className}
    >
      {!shown.some((p) => p.name === value) && (
        <option value="">{projectsLoaded ? 'Select a project' : 'Loading projects...'}</option>
      )}
      {shown.map((p) => (
        <option key={p.name} value={p.name}>{p.archived ? `${p.name} (archived)` : p.name}</option>
      ))}
    </select>
  );
};

/**
 * The active project: what every page shows and where new data goes. Changing it reloads the pages.
 * @param {{ id?: string, className?: string }} props
 */
export const ActiveProjectSelect = ({ id = 'active-project', className = '' }) => {
  const { project, setProject } = useUser();
  return (
    <ProjectSelect
      id={id}
      value={project}
      onChange={(value) => value && setProject(value)}
      className={className}
      includeArchived
    />
  );
};

export default ProjectSelect;

/**
 * The active project, shown where new data is submitted: it goes there. Changing it (on the Dashboard) reloads the
 * pages, so it isn't changed in the middle of a form. An archived project takes no new data.
 * @param {{ id?: string }} props
 */
export const ActiveProjectField = ({ id }) => {
  const { project, projects, projectsLoaded } = useUser();
  const archived = projects.find((p) => p.name === project)?.archived ?? false;
  if (projectsLoaded && !project) {
    return (
      <p id={id} className="text-sm text-amber-700 dark:text-amber-400 py-2">
        You have no project to work in. Ask a manager to add you to one.
      </p>
    );
  }
  return (
    <div id={id} className="py-2 text-sm">
      <span className="font-medium text-gray-900 dark:text-gray-100">{project || 'Loading...'}</span>{' '}
      <a href="/" className="text-blue-600 dark:text-blue-400 hover:underline">change on the Dashboard</a>
      {archived && (
        <p className="mt-1 text-amber-700 dark:text-amber-400">This project is archived and takes no new data.</p>
      )}
    </div>
  );
};

/** Whether new data can go to the active project (it exists and isn't archived). */
export const useActiveProjectOpen = () => {
  const { project, projects } = useUser();
  return projects.some((p) => p.name === project && !p.archived);
};
