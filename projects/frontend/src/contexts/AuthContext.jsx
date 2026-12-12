// Who is signed in. The app renders its pages only inside a signed-in AuthContext; otherwise the sign-in page.
//
// The server decides everything: `canSystem()` (and UserContext's `can()` for the active project) only hide what the
// user couldn't use anyway.
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';

import { apiFetch, apiJson, errorDetail } from '@/utils/api';
import { clearSession, getSession, onSessionChange, setSession } from '@/utils/session';
import { takeReturnPath } from '@/utils/returnPath';
import { ssoOutcome } from '@/utils/ssoOutcome';

/** @typedef {import('@/utils/permissions').MyProject} MyProject */
/**
 * The signed-in user, as GET /api/auth/me returns it: `roles` the system roles they hold now (directly or through a
 * group, sorted), `permissions` those roles' system permissions; what they may do in each project is in `projects`
 * @typedef {{ id: string, username: string, kind?: string, display_name: string, roles: string[],
 *   permissions: string[], has_password: boolean, sso: boolean, password_must_change?: boolean,
 *   active_project_id?: string | null, projects: MyProject[] }} CurrentUser
 */
/** @typedef {{ local_login: boolean, sso: boolean, sso_name: string }} AuthConfig */
/** @typedef {'loading' | 'signedIn' | 'signedOut'} AuthStatus */
/**
 * @typedef {object} AuthContextValue
 * @property {AuthStatus} status
 * @property {CurrentUser | null} user null unless signed in (useCurrentUser gives it non-null inside the signed-in app)
 * @property {AuthConfig | null} config null until loaded
 * @property {string} error '' for none
 * @property {(username: string, password: string) => Promise<void>} login
 * @property {() => Promise<void>} logout
 * @property {() => Promise<void>} reload
 * @property {() => Promise<void>} refresh load the signed-in user again (their projects and permissions), keeping
 *   the current answer when it fails
 * @property {(...names: string[]) => boolean} canSystem whether the signed-in user's system roles hold every system
 *   permission named (project and tool permissions: UserContext's `can`)
 */

const AuthContext = createContext(/** @type {AuthContextValue | null} */ (null));

/** @param {{ children: import('react').ReactNode }} props */
export const AuthProvider = ({ children }) => {
  // 'loading' until the first answer from the server; then 'signedIn' or 'signedOut'
  const [status, setStatus] = useState(/** @type {AuthStatus} */ ('loading'));
  const [user, setUser] = useState(/** @type {CurrentUser | null} */ (null));
  const [config, setConfig] = useState(/** @type {AuthConfig | null} */ (null));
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
        const me = await response.json();
        setUser({ ...me, projects: Array.isArray(me?.projects) ? me.projects : [] });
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
            if (!cancelled) setError(e instanceof Error ? e.message : String(e));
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

  const refresh = useCallback(async () => {
    if (!getSession()) return;
    try {
      const me = await apiJson('/api/auth/me');
      const next = { ...me, projects: Array.isArray(me?.projects) ? me.projects : [] };
      // Looked at again every minute: the pages re-render only when something changed
      setUser((current) => (current && JSON.stringify(current) === JSON.stringify(next) ? current : next));
    } catch (e) {
      // A 401 ends the session in apiFetch; anything else keeps what was loaded, and the next check tries again
      console.error('Could not reload the signed-in user:', e);
    }
  }, []);

  const login = useCallback(async (/** @type {string} */ username, /** @type {string} */ password) => {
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

  const value = useMemo(/** @returns {AuthContextValue} */ () => {
    const permissions = new Set(user?.permissions ?? []);
    return {
      status,
      user,
      config,
      error,
      login,
      logout,
      reload: loadUser,
      refresh,
      /** Whether the signed-in user's system roles hold every system permission named. */
      canSystem: (...names) => names.every((name) => permissions.has(name)),
    };
  }, [status, user, config, error, login, logout, loadUser, refresh]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

/** @returns {AuthContextValue} */
export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) throw new Error('useAuth must be used within an AuthProvider');
  return context;
};

/**
 * The signed-in user, for components rendered only inside the signed-in application (App.jsx's Shell), where there
 * always is one.
 * @returns {CurrentUser}
 */
export const useCurrentUser = () => {
  const { user } = useAuth();
  if (!user) throw new Error('useCurrentUser must be used while a user is signed in');
  return user;
};
