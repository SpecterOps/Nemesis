import { useUser } from '@/contexts/UserContext';

/**
 * Pick one of the signed-in user's open projects. New data (uploads, credentials) always goes to a project the
 * user can reach: the server refuses any other.
 * @param {{ id?: string, value: string, onChange: (project: string) => void, className?: string, required?: boolean }} props
 */
const ProjectSelect = ({ id, value, onChange, className = '', required = false }) => {
  const { projects, projectsLoaded } = useUser();
  const open = projects.filter((p) => !p.archived);
  if (projectsLoaded && open.length === 0) {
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
      <option value="">{projectsLoaded ? 'Select a project' : 'Loading projects...'}</option>
      {open.map((p) => (
        <option key={p.name} value={p.name}>{p.name}</option>
      ))}
    </select>
  );
};

export default ProjectSelect;
