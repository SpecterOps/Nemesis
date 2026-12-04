// src/contexts/UserContext.jsx
import { createContext, useCallback, useContext, useEffect, useState } from 'react';

import { useAuth } from '@/contexts/AuthContext';
import { apiJson } from '@/utils/api';
import { msUntilDatePasses, normalizeExpiration } from '@/utils/dataExpiration';

const UserContext = createContext(null);

// localStorage can throw (blocked site data, some private modes); the app still works with in-memory values
const readStored = (key) => {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
};

/**
 * The project to work in: the stored choice while it is still one of the user's open projects, else their only
 * project, else none (the user picks one).
 * @param {string} stored
 * @param {{ name: string, archived: boolean }[] | null} projects null while they are loading
 */
export const currentProject = (stored, projects) => {
  if (projects === null) return '';
  const open = projects.filter((p) => !p.archived).map((p) => p.name);
  if (open.includes(stored)) return stored;
  return open.length === 1 ? open[0] : '';
};

// Rendered only for a signed-in user (see App.jsx)
export const UserProvider = ({ children }) => {
  const { user } = useAuth();
  const username = user?.username ?? '';
  // The projects the user can reach (null until loaded) and the one new data goes to
  const [projects, setProjects] = useState(/** @type {any[] | null} */ (null));
  const [storedProject, setStoredProject] = useState(() => readStored('project') || '');
  const project = currentProject(storedProject, projects);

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
    reloadProjects();
  }, [reloadProjects, user?.id]);

  // { days, date }: exactly one is set and valid (see utils/dataExpiration), so consumers never see NaN, an empty
  // setting or a past date, including values left in localStorage by an older build or a date that has passed
  const [dataExpiration, setDataExpiration] = useState(() =>
    normalizeExpiration({ days: readStored('dataExpirationDays'), date: readStored('dataExpirationDate') })
  );
  const { days: dataExpirationDays, date: dataExpirationDate } = dataExpiration;

  useEffect(() => {
    try {
      if (project) localStorage.setItem('project', project);
      localStorage.setItem('dataExpirationDays', dataExpirationDays);
      localStorage.setItem('dataExpirationDate', dataExpirationDate);
    } catch {
      // Not persisted; the in-memory values still apply
    }
  }, [project, dataExpirationDays, dataExpirationDate]);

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

  const setProject = setStoredProject;

  // Sets either a number of days or a fixed date (they are mutually exclusive). An invalid value (cleared picker,
  // NaN, 0 or negative days, a past date) falls back to the default number of days.
  const updateDataExpiration = (days, date) => {
    if (days !== undefined) {
      setDataExpiration(normalizeExpiration({ days, date: '' }));
    } else if (date !== undefined) {
      setDataExpiration(normalizeExpiration({ days: '', date }));
    }
  };

  return (
    <UserContext.Provider
      value={{
        username,
        project,
        projects: projects ?? [],
        projectsLoaded: projects !== null,
        setProject,
        reloadProjects,
        dataExpirationDays,
        dataExpirationDate,
        updateDataExpiration
      }}
    >
      {children}
    </UserContext.Provider>
  );
};

export const useUser = () => {
  const context = useContext(UserContext);
  if (!context) {
    throw new Error('useUser must be used within a UserProvider');
  }
  return context;
};

export default UserContext;
