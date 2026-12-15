// src/contexts/UserContext.jsx
import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';

import { useAuth } from '@/contexts/AuthContext';
import { currentProject, setActiveProject } from '@/utils/activeProject';
import { apiJson, onProjectAccessEnded, onProjectDataRead } from '@/utils/api';
import { lostReason, rememberedProject, rememberProject } from '@/utils/lostProject';
import { holdsAll, holdsAny, projectPermissions } from '@/utils/permissions';

/** @typedef {import('@/utils/permissions').MyProject} MyProject */
/**
 * @typedef {object} UserContextValue
 * @property {string} username
 * @property {string} userId the account's id
 * @property {string} projectId the active project's id ('' for none)
 * @property {string} projectName the active project's name, to show ('' for none)
 * @property {string} storedProjectId the chosen project's id, even when out of reach (see projectPrompt)
 * @property {string} lostProjectName the name of the chosen project the user can no longer reach, as last known in this
 *   browser ('' when it is reached, or unknown)
 * @property {string} lostReason why the user can no longer reach the chosen project, where the dates last known tell
 *   ('' otherwise)
 * @property {MyProject[]} projects the projects the user has access to now
 * @property {MyProject | undefined} activeProject the active project's entry
 * @property {boolean} projectsLoaded
 * @property {(projectId: string) => void} setProjectId choose the active project ('' for none)
 * @property {() => Promise<void>} reloadProjects load the user's projects and permissions again
 * @property {(...names: string[]) => boolean} can whether the user holds every project or tool permission named in
 *   the active project (false without one)
 * @property {(...names: string[]) => boolean} canAny whether the user holds at least one of them there
 * @property {(...names: string[]) => boolean} canInSomeProject whether the user holds every one named in at least one
 *   of their projects (for what isn't kept per project)
 * @property {(...names: string[]) => boolean} canSystem whether the user's system roles hold every permission named
 */

const UserContext = createContext(/** @type {UserContextValue | null} */ (null));

// How often the user's projects are looked at again while the tab is open, and at most how often a GraphQL answer
// for the active project makes them be looked at again
const PROJECTS_RECHECK_MS = 60 * 1000;
const PROJECT_DATA_RECHECK_MS = 30 * 1000;
// The longest a timer can wait (setTimeout's limit, about 24.8 days)
const MAX_TIMER_MS = 2 ** 31 - 1;

// Rendered only for a signed-in user (see App.jsx)
/** @param {{ children: import('react').ReactNode }} props */
export const UserProvider = ({ children }) => {
  const { user, refresh, canSystem } = useAuth();
  const username = user?.username ?? '';
  // The projects the user has access to now, with what they may do in each: GET /api/auth/me, loaded at sign-in
  const projects = useMemo(() => user?.projects ?? [], [user]);
  // The project the user chose, kept on their account (GET /auth/me) so every browser and sign-in starts there. The
  // Shell is keyed by user, so this starts afresh for each account.
  // The server forgets a project the user can no longer reach: the one kept in this browser names it, so the picker
  // can say the access ended (and, where the dates tell, why)
  const userId = user?.id ?? '';
  const [storedProjectId, setStoredProjectId] = useState(() => {
    if (user?.active_project_id) return user.active_project_id;
    const remembered = userId ? rememberedProject(userId) : null;
    return remembered && !projects.some((p) => p.id === remembered.id) ? remembered.id : '';
  });
  const projectId = currentProject(storedProjectId, projects);
  const activeProject = projects.find((p) => p.id === projectId);
  // Before any page's effects run, so their first requests already name it
  useLayoutEffect(() => {
    setActiveProject(projectId);
  }, [projectId]);
  useEffect(() => {
    if (userId && activeProject) rememberProject(userId, activeProject);
  }, [userId, activeProject]);

  // Access can end or be revoked, a project can end, a role can change while the user works: look again when they
  // come back to the tab, every minute, after a GraphQL answer for the active project (at most every half minute:
  // Hasura answers a project the user lost with no rows, not a refusal), and at once when the server says the access
  // to the active project has ended. Without the active project the pages show the picker, which says so.
  const lastCheck = useRef(0);
  useEffect(() => {
    // The user was just loaded: that counts as a check
    lastCheck.current = Date.now();
    const check = () => {
      lastCheck.current = Date.now();
      void refresh();
    };
    const onVisible = () => {
      if (document.visibilityState === 'visible') check();
    };
    document.addEventListener('visibilitychange', onVisible);
    window.addEventListener('focus', onVisible);
    const timer = setInterval(onVisible, PROJECTS_RECHECK_MS);
    const stopEnded = onProjectAccessEnded(check);
    const stopRead = onProjectDataRead(() => {
      if (Date.now() - lastCheck.current >= PROJECT_DATA_RECHECK_MS) check();
    });
    return () => {
      document.removeEventListener('visibilitychange', onVisible);
      window.removeEventListener('focus', onVisible);
      clearInterval(timer);
      stopEnded();
      stopRead();
    };
  }, [refresh]);

  // And the moment the user's access to the active project is due to end
  const accessEndsAt = activeProject?.access_ends_at;
  useEffect(() => {
    const at = accessEndsAt ? new Date(accessEndsAt).getTime() : NaN;
    if (Number.isNaN(at)) return undefined;
    const wait = at - Date.now() + 1000;
    if (wait <= 0 || wait > MAX_TIMER_MS) return undefined;
    const timer = setTimeout(() => void refresh(), wait);
    return () => clearTimeout(timer);
  }, [accessEndsAt, refresh]);

  // Takes effect at once; saved on the account for the next sign-in (if that fails, it still applies here)
  const setProjectId = useCallback((/** @type {string} */ id) => {
    setStoredProjectId(id);
    apiJson('/api/auth/me/project', { method: 'PUT', body: { project_id: id || null } }).catch((e) => {
      console.error('Could not save the active project:', e);
    });
  }, []);

  const value = useMemo(/** @returns {UserContextValue} */ () => {
    const held = projectPermissions(projects, projectId);
    const remembered = userId && storedProjectId && !projectId ? rememberedProject(userId) : null;
    const lost = remembered?.id === storedProjectId ? remembered : null;
    return {
      username,
      userId,
      projectId,
      projectName: activeProject?.name ?? '',
      // The chosen project, even when out of reach (see projectPrompt)
      storedProjectId,
      lostProjectName: lost?.name ?? '',
      lostReason: lostReason(lost),
      projects,
      activeProject,
      projectsLoaded: true,
      setProjectId,
      reloadProjects: refresh,
      can: holdsAll(held),
      canAny: holdsAny(held),
      canInSomeProject: (/** @type {string[]} */ ...names) => projects.some((p) => holdsAll(p.permissions)(...names)),
      canSystem,
    };
  }, [username, userId, projectId, activeProject, storedProjectId, projects, setProjectId, refresh, canSystem]);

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
