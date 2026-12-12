import { Link, useNavigate } from 'react-router-dom';

import { projectSettingsPath } from '@/components/Access/access';
import { useUser } from '@/contexts/UserContext';
import { projectPrompt } from '@/utils/activeProject';
import { managesOnly } from '@/utils/permissions';
import { phaseLabel, takesData } from '@/utils/projectLifecycle';

const panel = 'max-w-xl mx-auto m-2 rounded-lg border border-gray-200 dark:border-gray-700 bg-white dark:bg-dark-secondary p-4 space-y-3';

/**
 * Shown in place of the pages while the user has no active project: none chosen yet, or the one they worked in was
 * deleted or their access to it ended. They choose one here (it is saved on their account), or learn they need to be
 * given access to one.
 */
const ProjectGate = () => {
  const { storedProjectId, lostProjectName, lostReason, projects, setProjectId, canSystem } = useUser();
  const { lost, choices } = projectPrompt(storedProjectId, projects);
  const navigate = useNavigate();

  // A project the user only runs has no pages of data for them: it opens in Settings › Projects
  /** @param {import('@/utils/permissions').MyProject} p */
  const choose = (p) => {
    setProjectId(p.id);
    if (managesOnly(p.permissions)) void navigate(projectSettingsPath(p.id));
  };

  return (
    <section className={panel} aria-labelledby="project-gate-title">
      {lost && (
        <p role="alert" className="rounded-md bg-amber-50 dark:bg-amber-900/30 p-3 text-sm text-amber-800 dark:text-amber-200">
          {lostProjectName
            ? <>Your access to the project <span className="font-medium">{lostProjectName}</span> has ended.</>
            : 'Your access to the project you worked in has ended.'}
          {lostReason && ` ${lostReason}`}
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
              <li key={p.id}>
                <button
                  type="button"
                  onClick={() => choose(p)}
                  className="w-full text-left px-3 py-2 hover:bg-gray-50 dark:hover:bg-gray-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                >
                  <span className="font-medium text-gray-900 dark:text-gray-100">{p.name}</span>
                  {!takesData(p) && <span className="ml-2 text-xs text-gray-500 dark:text-gray-400">{phaseLabel(p.phase)}: read only</span>}
                  {managesOnly(p.permissions) && <span className="ml-2 text-xs text-gray-500 dark:text-gray-400">Manage only</span>}
                </button>
              </li>
            ))}
          </ul>
        </>
      ) : (
        <>
          <h1 id="project-gate-title" className="font-semibold text-gray-900 dark:text-white">No project to work in</h1>
          {canSystem('projects:Create') ? (
            <p className="text-sm text-gray-600 dark:text-gray-400">
              You have access to no project.{' '}
              <Link to="/settings/projects" className="text-blue-600 dark:text-blue-400 hover:underline">Create one in Settings</Link>.
            </p>
          ) : (
            <p className="text-sm text-gray-600 dark:text-gray-400">
              You have access to no project yet. Ask a project manager to give you access to one.
            </p>
          )}
        </>
      )}
    </section>
  );
};

export default ProjectGate;
