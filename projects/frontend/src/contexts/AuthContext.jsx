// Who is signed in. The app renders its pages only inside a signed-in AuthContext; otherwise the sign-in page.
//
// The server decides everything: `can()` only hides what the user couldn't use anyway.
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';

import { apiFetch, apiJson, errorDetail } from '@/utils/api';
import { clearSession, getSession, onSessionChange, setSession } from '@/utils/session';
import { takeReturnPath } from '@/utils/returnPath';
import { ssoOutcome } from '@/utils/ssoOutcome';

const AuthContext = createContext(null);

/** @typedef {{ id: string, username: string, display_name: string, role: string | null, permissions: string[], has_password: boolean, sso: boolean }} CurrentUser */

export const AuthProvider = ({ children }) => {
  // 'loading' until the first answer from the server; then 'signedIn' or 'signedOut'
  const [status, setStatus] = useState('loading');
  const [user, setUser] = useState(/** @type {CurrentUser | null} */ (null));
  const [config, setConfig] = useState(/** @type {{ local_login: boolean, sso: boolean, sso_name: string } | null} */ (null));
  const [error, setError] = useState('');

  const loadUser = useCallback(async () => {
    if (!getSession()) {
      setUser(null);
      setStatus('signedOut');
      return;
    }
    try {
      const response = await apiFetch('/api/auth/me');
      if (response.ok) {
        setUser(await response.json());
        setError('');
        setStatus('signedIn');
      } else if (response.status !== 401) {
        // 401 ends the session in apiFetch, which brings us back here through onSessionChange
        setError(await errorDetail(response));
        setStatus('signedOut');
      }
    } catch {
      setError('Nemesis could not be reached. Check the connection and reload.');
      setStatus('signedOut');
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const loaded = await apiJson('/api/auth/config');
        if (!cancelled) setConfig(loaded);
      } catch {
        // The sign-in page then offers the password form; a failed sign-in explains itself
        if (!cancelled) setConfig({ local_login: true, sso: false, sso_name: '' });
      }

      // Back from the identity provider: the outcome is in the fragment (the one-time code is in a cookie the
      // callback set). Remove it from the address bar first, so a reload doesn't try again.
      const outcome = ssoOutcome(window.location.hash);
      if (outcome) {
        // Back where single sign-on started (the provider always returns to /login), e.g. the CLI's sign-in page
        const back = takeReturnPath();
        window.history.replaceState(null, '', back ?? (window.location.pathname === '/login' ? '/' : window.location.pathname));
        if (outcome.error) {
          if (!cancelled) setError(outcome.error);
        } else {
          try {
            setSession(await apiJson('/api/auth/sso/token', { method: 'POST' }));
          } catch (e) {
            if (!cancelled) setError(e.message);
          }
        }
      }
      if (!cancelled) await loadUser();
    })();
    // A new session (here or in another tab), or its end
    const stop = onSessionChange(() => {
      if (!cancelled) void loadUser();
    });
    return () => {
      cancelled = true;
      stop();
    };
  }, [loadUser]);

  const login = useCallback(async (username, password) => {
    setError('');
    setSession(await apiJson('/api/auth/login', { method: 'POST', body: { username, password } }));
  }, []);

  const logout = useCallback(async () => {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // Unreachable server: the session still ends here, and expires there
    }
    clearSession();
  }, []);

  const value = useMemo(() => {
    const permissions = new Set(user?.permissions ?? []);
    return {
      status,
      user,
      config,
      error,
      login,
      logout,
      reload: loadUser,
      /** Whether the signed-in user holds every permission named. */
      can: (...names) => names.every((name) => permissions.has(name)),
    };
  }, [status, user, config, error, login, logout, loadUser]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) throw new Error('useAuth must be used within an AuthProvider');
  return context;
};
