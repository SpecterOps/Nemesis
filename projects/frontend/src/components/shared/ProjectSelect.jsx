import { useUser } from '@/contexts/UserContext';
import { closedReason, projectLabel, takesData } from '@/utils/projectLifecycle';

/**
 * Pick one of the signed-in user's projects: those taking new data, and with `includeClosed` the others too (they can
 * be looked at).
 * @param {{ id?: string, value: string, onChange: (project: string) => void, className?: string, required?: boolean, includeClosed?: boolean }} props
 */
const ProjectSelect = ({ id, value, onChange, className = '', required = false, includeClosed = false }) => {
  const { projects, projectsLoaded } = useUser();
  const shown = includeClosed ? projects : projects.filter(takesData);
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
        <option key={p.name} value={p.name}>{projectLabel(p)}</option>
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
      includeClosed
    />
  );
};

export default ProjectSelect;

/**
 * The active project, shown where new data is submitted: it goes there. Changing it (on the Dashboard) reloads the
 * pages, so it isn't changed in the middle of a form. A project that has ended takes no new data.
 * @param {{ id?: string }} props
 */
export const ActiveProjectField = ({ id }) => {
  const { project, projects, projectsLoaded } = useUser();
  const active = projects.find((p) => p.name === project);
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
      {active && !takesData(active) && (
        <p className="mt-1 text-amber-700 dark:text-amber-400">{closedReason(active)}</p>
      )}
    </div>
  );
};

/** Whether new data can go to the active project (it exists and hasn't ended). */
export const useActiveProjectOpen = () => {
  const { project, projects } = useUser();
  return projects.some((p) => p.name === project && takesData(p));
};
