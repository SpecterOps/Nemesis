import { useState } from 'react';

import { useAuth } from '@/contexts/AuthContext';
import logoDark from '@/img/nemesis_logo_dark.png';
import logoLight from '@/img/nemesis_logo_light.png';
import { rememberReturnPath } from '@/utils/returnPath';

const LoginPage = () => {
  const { config, error: authError, login } = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  /** @param {import('react').FormEvent} e */
  const handleSubmit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await login(username.trim(), password);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  };

  const message = error || authError;
  const inputClass =
    'w-full px-3 py-2 border rounded-md dark:bg-gray-800 dark:border-gray-600 dark:text-gray-200 focus:outline-none focus:ring-2 focus:ring-blue-500';

  return (
    <div className="min-h-screen flex items-center justify-center bg-gray-100 dark:bg-dark-primary p-4">
      <main className="bg-white dark:bg-dark-secondary rounded-lg p-6 w-96 max-w-full shadow-xl">
        <div className="h-10 flex justify-center mb-4">
          <img src={logoLight} alt="Nemesis" className="h-full w-auto object-contain dark:hidden" />
          <img src={logoDark} alt="Nemesis" className="h-full w-auto object-contain hidden dark:block" />
        </div>
        <h1 className="text-xl font-semibold text-center text-gray-900 dark:text-gray-100 mb-4">Sign in</h1>

        {message && (
          <p role="alert" className="mb-4 text-sm text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-900/30 rounded-md p-3">
            {message}
          </p>
        )}

        {config?.sso && (
          // A navigation, not a request: the server redirects the browser to the identity provider
          <a
            href="/api/auth/oidc/login"
            onClick={rememberReturnPath}
            className="block w-full text-center py-2 px-4 bg-blue-600 hover:bg-blue-700 dark:bg-blue-500 dark:hover:bg-blue-600 text-white rounded-md transition-colors"
          >
            Sign in with {config.sso_name || 'single sign-on'}
          </a>
        )}

        {config?.sso && config?.local_login && (
          <div className="flex items-center my-4 text-xs text-gray-500 dark:text-gray-400">
            <span className="flex-1 border-t dark:border-gray-700" />
            <span className="px-2">or with a Nemesis account</span>
            <span className="flex-1 border-t dark:border-gray-700" />
          </div>
        )}

        {config?.local_login && (
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            <div>
              <label htmlFor="login-username" className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                Username
              </label>
              <input
                id="login-username"
                type="text"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className={inputClass}
                required
              />
            </div>
            <div>
              <label htmlFor="login-password" className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                Password
              </label>
              <input
                id="login-password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className={inputClass}
                required
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className={`w-full py-2 px-4 rounded-md transition-colors ${
                config?.sso
                  ? 'bg-gray-200 hover:bg-gray-300 dark:bg-gray-700 dark:hover:bg-gray-600 text-gray-800 dark:text-gray-200'
                  : 'bg-blue-600 hover:bg-blue-700 dark:bg-blue-500 dark:hover:bg-blue-600 text-white'
              } disabled:opacity-50 disabled:cursor-not-allowed`}
            >
              {busy ? 'Signing in...' : 'Sign in'}
            </button>
          </form>
        )}

        {config && !config.sso && !config.local_login && (
          <p className="text-sm text-gray-600 dark:text-gray-400">
            No sign-in method is enabled. An administrator must enable password sign-in or single sign-on.
          </p>
        )}
      </main>
    </div>
  );
};

export default LoginPage;
