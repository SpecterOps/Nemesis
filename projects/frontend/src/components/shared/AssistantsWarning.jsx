import { AlertTriangle } from 'lucide-react';

import { permissionLabel } from '@/utils/permissions';

/**
 * Before the AI assistants run for the user: they read only what the user may read in the project, so when the user
 * lacks some of what they would read, their results leave it out. Lists what is missing; nothing when nothing is.
 * @param {{ missing: string[], what: string, className?: string }} props WHAT names the assistants ("The chatbot")
 */
const AssistantsWarning = ({ missing, what, className = '' }) => {
  if (missing.length === 0) return null;
  return (
    <div
      role="note"
      aria-label="Limited results"
      className={`flex gap-2 rounded-md border border-yellow-200 bg-yellow-50 px-3 py-2 text-sm text-yellow-800 dark:border-yellow-800/70 dark:bg-yellow-900/20 dark:text-yellow-200 ${className}`}
    >
      <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0 text-yellow-500 dark:text-yellow-400" aria-hidden="true" />
      <div>
        <p>{what} can read only what you can, so results will be limited. In this project you can&apos;t:</p>
        <ul className="list-disc ml-5">
          {missing.map((permission) => <li key={permission}>{permissionLabel(permission)}</li>)}
        </ul>
      </div>
    </div>
  );
};

export default AssistantsWarning;
