// The project the user last worked in, kept in this browser so that, once they can no longer reach it, the project
// picker can say which project it was and, where it can tell, why (the server no longer lists a project the user
// lost: GET /auth/me drops it, and its active project with it).
import { formatDay } from './projectLifecycle.js';

/**
 * What is kept of the project: its id, its name (to show) and the dates that end the user's access.
 * @typedef {{ id: string, name: string, ends_at?: string | null, access_ends_at?: string | null }} WorkedIn
 */

/** @param {string} userId */
const key = (userId) => `nemesis.workedIn.${userId}`;

/** @returns {Storage | null} */
const storage = () => {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null;
  }
};

/**
 * Keep PROJECT as the one USER_ID works in.
 * @param {string} userId
 * @param {WorkedIn} project
 */
export const rememberProject = (userId, project) => {
  const entry = { id: project.id, name: project.name, ends_at: project.ends_at ?? null, access_ends_at: project.access_ends_at ?? null };
  try {
    storage()?.setItem(key(userId), JSON.stringify(entry));
  } catch {
    // Storage full or blocked: the picker then just doesn't name it
  }
};

/**
 * The project USER_ID last worked in, or null.
 * @param {string} userId
 * @returns {WorkedIn | null}
 */
export const rememberedProject = (userId) => {
  try {
    const raw = storage()?.getItem(key(userId));
    const parsed = raw ? /** @type {unknown} */ (JSON.parse(raw)) : null;
    const entry = /** @type {{ id?: unknown, name?: unknown }} */ (parsed);
    if (entry && typeof entry === 'object' && typeof entry.id === 'string' && typeof entry.name === 'string') {
      return /** @type {WorkedIn} */ (entry);
    }
  } catch {
    // Unreadable: nothing remembered
  }
  return null;
};

/**
 * Why the user lost the project, from the dates last known: it ended, or their access to it did. '' when the dates
 * don't tell (the access was revoked, or the dates were changed since).
 * @param {WorkedIn | null} project
 * @param {number} [now]
 */
export const lostReason = (project, now = Date.now()) => {
  if (!project) return '';
  const passed = (/** @type {string | null | undefined} */ at) => !!at && new Date(at).getTime() <= now;
  if (passed(project.ends_at)) return `The project ended on ${formatDay(project.ends_at)}.`;
  if (passed(project.access_ends_at)) return `Your access ended on ${formatDay(project.access_ends_at)}.`;
  return '';
};
