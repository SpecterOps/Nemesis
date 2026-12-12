import { Terminal } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useLocation } from 'react-router-dom';

import { Button, CopyButton } from '@/components/Access/shared';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { useAuth, useCurrentUser } from '@/contexts/AuthContext';
import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';

import { callbackUrl, parseCliRequest } from './cliLogin.js';

const panel = 'max-w-xl mx-auto m-2 rounded-lg border border-gray-200 dark:border-gray-700 bg-white dark:bg-dark-secondary p-5 space-y-4';

/**
 * `nemesis login` opens this page: the signed-in user allows the command-line tool to act as them. The one-time code
 * goes back to the CLI listening on this machine, or is shown to paste into the terminal (nemesis login
 * --no-browser, e.g. over SSH). A request is allowed once: reloaded, or opened again, the page says so instead.
 */
const CliLoginPage = () => {
  const { search } = useLocation();
  const { canSystem } = useAuth();
  const user = useCurrentUser();
  const request = parseCliRequest(search);
  const [state, setState] = useState(
    /** @type {'checking' | 'ask' | 'busy' | 'sent' | 'used' | 'denied'} */ ('checking'),
  );
  const [code, setCode] = useState('');
  const [error, setError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));
  const challenge = 'challenge' in request ? request.challenge : null;
  const mayAllow = canSystem('tokens:Manage');

  // Was this request allowed already (a reload, or the address opened again)? Unsure, offer it: web-api refuses a
  // second code for the same challenge anyway.
  useEffect(() => {
    if (!challenge || !mayAllow) return undefined;
    const controller = new AbortController();
    apiJson(`/api/auth/cli/authorize?code_challenge=${encodeURIComponent(challenge)}`, { signal: controller.signal })
      .then(({ allowed }) => setState((s) => (s === 'checking' ? (allowed ? 'used' : 'ask') : s)))
      .catch(() => {
        if (!controller.signal.aborted) setState((s) => (s === 'checking' ? 'ask' : s));
      });
    return () => controller.abort();
  }, [challenge, mayAllow]);

  if ('error' in request) {
    return (
      <section className={panel}>
        <h1 className="font-semibold text-gray-900 dark:text-white">Sign in the Nemesis CLI</h1>
        <ErrorNotice message={request.error} />
      </section>
    );
  }

  const allow = async () => {
    setState('busy');
    setError(null);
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
      // 409: allowed meanwhile, in another tab
      if (e instanceof Error && 'status' in e && e.status === 409) {
        setState('used');
        return;
      }
      setError(reportFailure(e, "Couldn't sign in the CLI"));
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

      {!mayAllow ? (
        <p role="alert" className="text-sm text-amber-800 dark:text-amber-200">
          Your role can&apos;t sign in the CLI (it needs tokens:Manage). Ask an administrator.
        </p>
      ) : state === 'checking' ? (
        <p className="text-sm text-gray-600 dark:text-gray-400">Checking the sign-in request…</p>
      ) : state === 'used' ? (
        <p role="alert" className="text-sm text-amber-800 dark:text-amber-200">
          This sign-in was already allowed or has run out. Run nemesis login again for a new one.
        </p>
      ) : state === 'denied' ? (
        <p className="text-sm text-gray-600 dark:text-gray-400">Not signed in. You can close this tab.</p>
      ) : state === 'sent' && code ? (
        <div className="space-y-2">
          <p className="text-sm text-gray-600 dark:text-gray-400">Paste this code into the terminal where nemesis login waits:</p>
          <div className="flex items-center gap-2">
            <code className="flex-1 break-all rounded bg-gray-100 dark:bg-gray-800 p-2 font-mono text-sm text-gray-900 dark:text-gray-100 select-all">{code}</code>
            <CopyButton text={code} />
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
          {error && <ErrorNotice message={error.message} details={error.details} />}
          <div className="flex gap-2">
            <Button kind="primary" disabled={state === 'busy'} onClick={() => void allow()}>Allow</Button>
            <Button disabled={state === 'busy'} onClick={deny}>Cancel</Button>
          </div>
        </>
      )}
    </section>
  );
};

export default CliLoginPage;
