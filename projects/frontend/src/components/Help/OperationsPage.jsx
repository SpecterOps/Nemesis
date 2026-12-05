import { useEffect, useState } from 'react';
import { useLocation } from 'react-router-dom';

import { useAuth } from '@/contexts/AuthContext';
import { apiFetch, errorDetail } from '@/utils/api';
import { toolPath } from '@/utils/operations';
import { LoadingState } from '@/components/shared/LoadingSpinner';

// Opens an operations tool (utils/operations.js): gets the cookie the proxy asks for, then goes to the tool.
// Reached from the Help page's links and from the proxy, which sends a browser without the cookie here.
const OperationsPage = () => {
  const { can } = useAuth();
  const { search } = useLocation();
  const next = toolPath(new URLSearchParams(search).get('next'));
  const allowed = can('system:Operate');
  const [error, setError] = useState('');

  useEffect(() => {
    if (!next || !allowed) return undefined;
    let cancelled = false;
    (async () => {
      try {
        const response = await apiFetch('/api/auth/operations', { method: 'POST' });
        if (cancelled) return;
        if (!response.ok) {
          setError(await errorDetail(response));
          return;
        }
        // replace: Back returns to where the user came from, not to this page (which would open the tool again)
        window.location.replace(next);
      } catch {
        if (!cancelled) setError('Nemesis could not be reached. Try again.');
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [next, allowed]);

  let message = null;
  if (!next) message = 'This link does not lead to one of the operations tools.';
  else if (!allowed) message = 'Your role does not include the operations tools (system:Operate). Ask an administrator.';
  else if (error) message = error;

  if (!message) return <LoadingState message="Opening the tool..." />;
  return (
    <div className="max-w-2xl mx-auto">
      <p role="alert" className="m-2 rounded-md bg-amber-50 dark:bg-amber-900/30 p-3 text-sm text-amber-800 dark:text-amber-200">
        {message}
      </p>
    </div>
  );
};

export default OperationsPage;
