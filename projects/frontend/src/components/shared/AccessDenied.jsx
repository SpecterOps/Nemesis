import { ShieldAlert } from 'lucide-react';
import { Link } from 'react-router-dom';

import { useUser } from '@/contexts/UserContext';
import { askText, scopeText } from '@/utils/pageAccess';

/**
 * What a page reached by its address shows to a user without the permission it needs: that access is denied, and in
 * the details which permission opens it (any one of REQUIREMENTS) and whom to ask.
 * @param {{ what: string, requirements: import('@/utils/pageAccess').Requirement[] }} props
 */
const AccessDenied = ({ what, requirements }) => {
  const { projectName } = useUser();
  const [only] = requirements;
  return (
    <div
      role="alert"
      className="max-w-2xl mx-auto m-2 rounded-lg border border-amber-200 dark:border-amber-800 bg-amber-50 dark:bg-amber-900/30 p-4 space-y-3 text-sm text-amber-900 dark:text-amber-100"
    >
      <h1 className="flex items-center gap-2 text-base font-semibold">
        <ShieldAlert className="w-5 h-5 shrink-0" aria-hidden="true" />
        Access denied
      </h1>
      <p>You don&apos;t have permission to view {what}.</p>
      {requirements.length > 0 && (
        <section aria-label="Details" className="space-y-1">
          <h2 className="text-xs font-semibold uppercase tracking-wide text-amber-800 dark:text-amber-300">Details</h2>
          {requirements.length === 1 ? (
            <p>
              Requires the permission <code className="font-mono">{only.permission}</code> {scopeText(only.scope, projectName)}.
            </p>
          ) : (
            <>
              <p>Requires one of these permissions:</p>
              <ul className="list-disc pl-5">
                {requirements.map((r) => (
                  <li key={`${r.scope} ${r.permission}`}>
                    <code className="font-mono">{r.permission}</code> {scopeText(r.scope, projectName)}
                  </li>
                ))}
              </ul>
            </>
          )}
          <p>{askText(requirements)}</p>
        </section>
      )}
      <Link to="/" className="inline-block text-blue-700 dark:text-blue-300 hover:underline">Go to the dashboard</Link>
    </div>
  );
};

export default AccessDenied;
