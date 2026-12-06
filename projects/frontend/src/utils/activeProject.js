// The project the web interface works in. Every request to Nemesis names it (apiFetch, and the GraphQL websocket
// when it connects), and the server then shows and accepts only that project's data. Without one, a request reaches
// all of the user's projects.

import { onSessionChange } from './session.js';

export const ACTIVE_PROJECT_HEADER = 'X-Nemesis-Project';

let active = '';
const listeners = new Set();
// Settled once the signed-in user's projects have loaded and the active project is known (it may be '': none)
let markKnown;
let known;
let isKnown = true;
// A promise someone may already be waiting on is kept: it settles with the next user's project
const unknown = () => {
  if (!isKnown) return;
  isKnown = false;
  known = new Promise((resolve) => {
    markKnown = () => {
      isKnown = true;
      resolve();
    };
  });
};
unknown();

export function getActiveProject() {
  return active;
}

/** The active project, once it is known: a connection that names it must not be opened before then. */
export function whenActiveProjectKnown() {
  return known.then(() => active);
}

/** @param {string} project '' for none */
export function setActiveProject(project) {
  markKnown();
  if (project === active) return;
  active = project;
  listeners.forEach((listener) => listener(project));
}

/**
 * Forget the active project: the next user's isn't known until their projects have loaded (UserContext sets it), and
 * until then no request or socket may name the previous user's.
 */
export function resetActiveProject() {
  unknown();
  if (active === '') return;
  active = '';
  listeners.forEach((listener) => listener(''));
}

// On sign-out (here, in another tab, or a 401). Registered before anything else listens to the session, so the
// GraphQL socket that reopens for the next user already waits for their project.
onSessionChange((session) => {
  if (session === null) resetActiveProject();
});

/** @param {(project: string) => void} listener @returns {() => void} unsubscribe */
export function onActiveProjectChange(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** The header value: URL-encoded, since a project name may hold any character and a header only ASCII. */
export const projectHeaderValue = (project) => encodeURIComponent(project);

/**
 * The active project, the one every page shows and new data goes to: the stored choice while the user can still
 * reach it (an archived project can be looked at), else their first open project, else their first project, else
 * none.
 * @param {string} stored
 * @param {{ name: string, archived: boolean }[] | null} projects null while they are loading
 */
export const currentProject = (stored, projects) => {
  if (projects === null) return '';
  if (projects.some((p) => p.name === stored)) return stored;
  return (projects.find((p) => !p.archived) ?? projects[0])?.name ?? '';
};
