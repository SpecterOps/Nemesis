import { Link } from 'react-router-dom';

import { useAuth } from '@/contexts/AuthContext';
import { useUser } from '@/contexts/UserContext';
import { projectPrompt } from '@/utils/activeProject';

const panel = 'max-w-xl mx-auto m-2 rounded-lg border border-gray-200 dark:border-gray-700 bg-white dark:bg-dark-secondary p-4 space-y-3';

/**
 * Shown in place of the pages while the user has no active project: none chosen yet, or the one they worked in was
 * deleted or they lost access to it. They choose one here (it is saved on their account), or learn they need to be
 * assigned to one.
 */
const ProjectGate = () => {
  const { can } = useAuth();
  const { storedProject, projects, setProject } = useUser();
  const { lost, choices } = projectPrompt(storedProject, projects);

  return (
    <section className={panel} aria-labelledby="project-gate-title">
      {lost && (
        <p role="alert" className="rounded-md bg-amber-50 dark:bg-amber-900/30 p-3 text-sm text-amber-800 dark:text-amber-200">
          The project <span className="font-medium">{lost}</span> was deleted, or you were removed from it.
        </p>
      )}
      {choices.length > 0 ? (
        <>
          <h1 id="project-gate-title" className="font-semibold text-gray-900 dark:text-white">Choose a project to work in</h1>
          <p className="text-sm text-gray-600 dark:text-gray-400">
            Nemesis shows the chosen project&apos;s data, and what you submit goes to it. You can change it on the
            Dashboard or in Settings.
          </p>
          <ul className="divide-y divide-gray-200 dark:divide-gray-700 rounded-md border border-gray-200 dark:border-gray-700">
            {choices.map((p) => (
              <li key={p.name}>
                <button
                  type="button"
                  onClick={() => setProject(p.name)}
                  className="w-full text-left px-3 py-2 hover:bg-gray-50 dark:hover:bg-gray-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                >
                  <span className="font-medium text-gray-900 dark:text-gray-100">{p.name}</span>
                  {p.archived && <span className="ml-2 text-xs text-gray-500 dark:text-gray-400">archived: read only</span>}
                  {p.description && <span className="block text-sm text-gray-600 dark:text-gray-400">{p.description}</span>}
                </button>
              </li>
            ))}
          </ul>
        </>
      ) : (
        <>
          <h1 id="project-gate-title" className="font-semibold text-gray-900 dark:text-white">No project to work in</h1>
          {can('projects:Manage') ? (
            <p className="text-sm text-gray-600 dark:text-gray-400">
              There are no projects yet.{' '}
              <Link to="/settings/projects" className="text-blue-600 dark:text-blue-400 hover:underline">Create one in Settings</Link>.
            </p>
          ) : (
            <p className="text-sm text-gray-600 dark:text-gray-400">
              You aren&apos;t assigned to any project yet. Ask a manager to add you to one.
            </p>
          )}
        </>
      )}
    </section>
  );
};

export default ProjectGate;
