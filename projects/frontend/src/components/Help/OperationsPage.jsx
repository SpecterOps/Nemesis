import { useCallback, useEffect, useState } from 'react';
import { useLocation } from 'react-router-dom';

import { useAuth } from '@/contexts/AuthContext';
import { apiFetch, errorDetail } from '@/utils/api';
import { cameFromNemesis, toolName, toolPath } from '@/utils/operations';
import { LoadingState } from '@/components/shared/LoadingSpinner';

// Opens an operations tool (utils/operations.js): gets the cookie the proxy asks for, then goes to the tool.
// Reached from the Help page's links and from the proxy, which sends a browser without the cookie here. Only those
// open the tool at once; from anywhere else (another site's link) the user has to click to open it.
const OperationsPage = () => {
  const { can } = useAuth();
  const { search } = useLocation();
  const next = toolPath(new URLSearchParams(search).get('next'));
  const allowed = can('system:Operate');
  const [automatic] = useState(() => cameFromNemesis(document.referrer, window.location.origin));
  const [opening, setOpening] = useState(false);
  const [error, setError] = useState('');

  // Gets the cookie, then goes to the tool. ISCANCELLED: the page has gone meanwhile.
  const open = useCallback(async (/** @type {() => boolean} */ isCancelled) => {
    if (!next) return; // only called once next is known to be a tool path
    try {
      const response = await apiFetch('/api/auth/operations', { method: 'POST' });
      if (isCancelled()) return;
      if (!response.ok) {
        setError(await errorDetail(response));
        setOpening(false);
        return;
      }
      // replace: Back returns to where the user came from, not to this page (which would open the tool again)
      window.location.replace(next);
    } catch {
      if (!isCancelled()) {
        setError('Nemesis could not be reached. Try again.');
        setOpening(false);
      }
    }
  }, [next]);

  useEffect(() => {
    if (!next || !allowed || !automatic) return undefined;
    let cancelled = false;
    // eslint-disable-next-line react-hooks/set-state-in-effect -- state is set only once the request has answered
    void open(() => cancelled);
    return () => {
      cancelled = true;
    };
  }, [next, allowed, automatic, open]);

  let message = null;
  if (!next) message = 'This link does not lead to one of the operations tools.';
  else if (!allowed) message = 'Your role does not include the operations tools (system:Operate). Ask an administrator.';
  else if (error) message = error;

  if (message || !next) {
    return (
      <div className="max-w-2xl mx-auto">
        <p role="alert" className="m-2 rounded-md bg-amber-50 dark:bg-amber-900/30 p-3 text-sm text-amber-800 dark:text-amber-200">
          {message}
        </p>
      </div>
    );
  }
  if (automatic || opening) return <LoadingState message="Opening the tool..." />;

  const name = toolName(next);
  return (
    <div className="max-w-2xl mx-auto">
      <div className="m-2 rounded-lg border border-gray-200 dark:border-gray-700 bg-white dark:bg-dark-secondary p-4 space-y-3">
        <p className="text-sm text-gray-800 dark:text-gray-200">
          A link asks to open <span className="font-semibold">{name}</span> at:
        </p>
        <code className="block break-all rounded bg-gray-100 dark:bg-gray-800 px-2 py-1 text-sm text-gray-900 dark:text-gray-300">{next}</code>
        <p className="text-sm text-gray-600 dark:text-gray-400">Open it only if you expected to.</p>
        <button
          type="button"
          onClick={() => {
            setOpening(true);
            setError('');
            void open(() => false);
          }}
          className="px-3 py-1.5 text-sm rounded-md bg-blue-600 hover:bg-blue-700 dark:bg-blue-500 dark:hover:bg-blue-600 text-white"
        >
          Open {name}
        </button>
      </div>
    </div>
  );
};

export default OperationsPage;
