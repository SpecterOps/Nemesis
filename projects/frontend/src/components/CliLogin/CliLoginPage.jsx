import { Terminal } from 'lucide-react';
import { useState } from 'react';
import { useLocation } from 'react-router-dom';

import { Button } from '@/components/Access/shared';
import { useAuth } from '@/contexts/AuthContext';
import { apiJson } from '@/utils/api';

import { callbackUrl, parseCliRequest } from './cliLogin.js';

const panel = 'max-w-xl mx-auto m-2 rounded-lg border border-gray-200 dark:border-gray-700 bg-white dark:bg-dark-secondary p-5 space-y-4';

/**
 * `nemesis login` opens this page: the signed-in user allows the command-line tool to act as them. The one-time code
 * goes back to the CLI listening on this machine, or is shown to paste into the terminal (nemesis login
 * --no-browser, e.g. over SSH).
 */
const CliLoginPage = () => {
  const { search } = useLocation();
  const { user, can } = useAuth();
  const request = parseCliRequest(search);
  const [state, setState] = useState(/** @type {'ask' | 'busy' | 'sent' | 'denied'} */ ('ask'));
  const [code, setCode] = useState('');
  const [error, setError] = useState('');

  if ('error' in request) {
    return (
      <section className={panel}>
        <h1 className="font-semibold text-gray-900 dark:text-white">Sign in the Nemesis CLI</h1>
        <p role="alert" className="text-sm text-red-700 dark:text-red-300">{request.error}</p>
      </section>
    );
  }

  const allow = async () => {
    setState('busy');
    setError('');
    try {
      const { code: issued } = await apiJson('/api/auth/cli/authorize', {
        method: 'POST',
        body: { code_challenge: request.challenge, code_challenge_method: 'S256', redirect_uri: request.redirect, name: request.name },
      });
      if (request.redirect) {
        setState('sent');
        window.location.assign(callbackUrl(request.redirect, { code: issued }, request.state));
      } else {
        setCode(issued);
        setState('sent');
      }
    } catch (e) {
      setError(e.message);
      setState('ask');
    }
  };

  const deny = () => {
    setState('denied');
    // Tell a waiting CLI, so it stops at once instead of timing out
    if (request.redirect) window.location.assign(callbackUrl(request.redirect, { error: 'access_denied' }, request.state));
  };

  return (
    <section className={panel} aria-labelledby="cli-login-title">
      <div className="flex items-center gap-2">
        <Terminal className="w-5 h-5 text-gray-500 dark:text-gray-400" aria-hidden="true" />
        <h1 id="cli-login-title" className="font-semibold text-gray-900 dark:text-white">Sign in the Nemesis CLI</h1>
      </div>

      {!can('tokens:Manage') ? (
        <p role="alert" className="text-sm text-amber-800 dark:text-amber-200">
          Your role can&apos;t sign in the CLI (it needs tokens:Manage). Ask an administrator.
        </p>
      ) : state === 'denied' ? (
        <p className="text-sm text-gray-600 dark:text-gray-400">Not signed in. You can close this tab.</p>
      ) : state === 'sent' && code ? (
        <div className="space-y-2">
          <p className="text-sm text-gray-600 dark:text-gray-400">Paste this code into the terminal where nemesis login waits:</p>
          <div className="flex items-center gap-2">
            <code className="flex-1 break-all rounded bg-gray-100 dark:bg-gray-800 p-2 text-sm">{code}</code>
            <Button size="sm" onClick={() => navigator.clipboard?.writeText(code)}>Copy</Button>
          </div>
          <p className="text-xs text-gray-500 dark:text-gray-400">It works once, within 5 minutes.</p>
        </div>
      ) : state === 'sent' ? (
        <p className="text-sm text-gray-600 dark:text-gray-400">Signed in. Return to the terminal; you can close this tab.</p>
      ) : (
        <>
          <p className="text-sm text-gray-700 dark:text-gray-300">
            <span className="font-medium">{request.name}</span> asks to act as{' '}
            <span className="font-medium">{user.username}</span>: with your role and all of your projects, until it
            goes unused for 30 days or you sign it out (Settings &gt; API tokens, or nemesis logout).
          </p>
          <p className="text-xs text-gray-500 dark:text-gray-400">
            Allow it only if you just ran nemesis login yourself.
          </p>
          {error && <p role="alert" className="text-sm text-red-700 dark:text-red-300">{error}</p>}
          <div className="flex gap-2">
            <Button kind="primary" disabled={state === 'busy'} onClick={allow}>Allow</Button>
            <Button disabled={state === 'busy'} onClick={deny}>Cancel</Button>
          </div>
        </>
      )}
    </section>
  );
};

export default CliLoginPage;
