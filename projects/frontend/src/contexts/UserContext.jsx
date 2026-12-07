// src/contexts/UserContext.jsx
import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useState } from 'react';

import { useAuth } from '@/contexts/AuthContext';
import { currentProject, setActiveProject } from '@/utils/activeProject';
import { apiJson } from '@/utils/api';
import { msUntilDatePasses, normalizeExpiration } from '@/utils/dataExpiration';

/** @typedef {import('@/utils/activeProject').Project} Project */
/**
 * @typedef {object} UserContextValue
 * @property {string} username
 * @property {string} project the active project ('' for none, and while the projects load)
 * @property {string} storedProject the chosen project, even when out of reach (see projectPrompt)
 * @property {Project[]} projects the user's projects ([] while they load)
 * @property {boolean} projectsLoaded
 * @property {(name: string) => void} setProject
 * @property {() => Promise<void>} reloadProjects
 * @property {string} dataExpirationDays a valid day count, or '' when a date is set
 * @property {string} dataExpirationDate a future date, or '' when days are set
 * @property {(days: unknown, date?: unknown) => void} updateDataExpiration pass undefined days to set a date
 */

const UserContext = createContext(/** @type {UserContextValue | null} */ (null));

const PROJECTS_RECHECK_MS = 5 * 60 * 1000;

// localStorage can throw (blocked site data, some private modes); the app still works with in-memory values
/** @param {string} key @returns {string | null} */
const readStored = (key) => {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
};

// Rendered only for a signed-in user (see App.jsx)
/** @param {{ children: import('react').ReactNode }} props */
export const UserProvider = ({ children }) => {
  const { user } = useAuth();
  const username = user?.username ?? '';
  // The projects the user can reach (null until loaded) and the one new data goes to
  const [projects, setProjects] = useState(/** @type {Project[] | null} */ (null));
  // The project the user chose, kept on their account (GET /auth/me) so every browser and sign-in starts there. The
  // Shell is keyed by user, so this starts afresh for each account.
  const [storedProject, setStoredProject] = useState(() => user?.active_project ?? '');
  const project = currentProject(storedProject, projects);
  // Once the projects have loaded, and before any page's effects run, so their first requests already name it
  const loaded = projects !== null;
  useLayoutEffect(() => {
    if (loaded) setActiveProject(project);
  }, [loaded, project]);

  const reloadProjects = useCallback(async () => {
    try {
      setProjects(await apiJson('/api/projects'));
    } catch (e) {
      console.error('Could not load projects:', e);
      setProjects((current) => current ?? []);
    }
  }, []);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- data fetch for the signed-in user
    void reloadProjects();
  }, [reloadProjects, user?.id]);

  // A project can be deleted, or the user removed from it, while they work in it: look again when they come back
  // to the tab and every few minutes, so the pages stop showing it and ask them to choose another
  useEffect(() => {
    const onVisible = () => {
      if (document.visibilityState === 'visible') void reloadProjects();
    };
    document.addEventListener('visibilitychange', onVisible);
    window.addEventListener('focus', onVisible);
    const timer = setInterval(onVisible, PROJECTS_RECHECK_MS);
    return () => {
      document.removeEventListener('visibilitychange', onVisible);
      window.removeEventListener('focus', onVisible);
      clearInterval(timer);
    };
  }, [reloadProjects]);

  // { days, date }: exactly one is set and valid (see utils/dataExpiration), so consumers never see NaN, an empty
  // setting or a past date, including values left in localStorage by an older build or a date that has passed
  const [dataExpiration, setDataExpiration] = useState(() =>
    normalizeExpiration({ days: readStored('dataExpirationDays'), date: readStored('dataExpirationDate') })
  );
  const { days: dataExpirationDays, date: dataExpirationDate } = dataExpiration;

  useEffect(() => {
    try {
      localStorage.setItem('dataExpirationDays', dataExpirationDays);
      localStorage.setItem('dataExpirationDate', dataExpirationDate);
    } catch {
      // Not persisted; the in-memory values still apply
    }
  }, [dataExpirationDays, dataExpirationDate]);

  // A fixed date stops being valid once it passes: switch back to the default days then, so uploads made after
  // that never get an expiration in the past
  useEffect(() => {
    const delay = msUntilDatePasses(dataExpirationDate);
    if (delay === null) return undefined;
    const timer = setTimeout(() => {
      setDataExpiration((current) => normalizeExpiration(current));
    }, delay);
    return () => clearTimeout(timer);
  }, [dataExpiration, dataExpirationDate]);

  // Takes effect at once; saved on the account for the next sign-in (if that fails, it still applies here)
  const setProject = useCallback((/** @type {string} */ name) => {
    setStoredProject(name);
    apiJson('/api/auth/me/project', { method: 'PUT', body: { project: name || null } }).catch((e) => {
      console.error('Could not save the active project:', e);
    });
  }, []);

  // Sets either a number of days or a fixed date (they are mutually exclusive). An invalid value (cleared picker,
  // NaN, 0 or negative days, a past date) falls back to the default number of days.
  const updateDataExpiration = useCallback((/** @type {unknown} */ days, /** @type {unknown} */ date) => {
    if (days !== undefined) {
      setDataExpiration(normalizeExpiration({ days, date: '' }));
    } else if (date !== undefined) {
      setDataExpiration(normalizeExpiration({ days: '', date }));
    }
  }, []);

  const value = useMemo(/** @returns {UserContextValue} */ () => ({
    username,
    project,
    // The chosen project, even when out of reach (see projectPrompt)
    storedProject,
    projects: projects ?? [],
    projectsLoaded: projects !== null,
    setProject,
    reloadProjects,
    dataExpirationDays,
    dataExpirationDate,
    updateDataExpiration
  }), [
    username, project, storedProject, projects, setProject, reloadProjects, dataExpirationDays, dataExpirationDate,
    updateDataExpiration,
  ]);

  return (
    <UserContext.Provider value={value}>
      {children}
    </UserContext.Provider>
  );
};

/** @returns {UserContextValue} */
export const useUser = () => {
  const context = useContext(UserContext);
  if (!context) {
    throw new Error('useUser must be used within a UserProvider');
  }
  return context;
};

export default UserContext;
