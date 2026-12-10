// The project the web interface works in. Every request to Nemesis names it (apiFetch, and the GraphQL websocket
// when it connects), and the server then shows and accepts only that project's data. Without one, a request reaches
// all of the user's projects.

import { takesData } from './projectLifecycle.js';
import { onSessionChange } from './session.js';

export const ACTIVE_PROJECT_HEADER = 'X-Nemesis-Project';

let active = '';
/** @type {Set<(project: string) => void>} */
const listeners = new Set();
// Settled once the signed-in user's projects have loaded and the active project is known (it may be '': none)
/** @type {() => void} */
let markKnown;
/** @type {Promise<void>} */
let known;
let isKnown = true;
// A promise someone may already be waiting on is kept: it settles with the next user's project
const unknown = () => {
  if (!isKnown) return;
  isKnown = false;
  known = new Promise(/** @param {(value?: void) => void} resolve */ (resolve) => {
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
/** @returns {Promise<string>} */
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

/**
 * The header value: URL-encoded, since a project name may hold any character and a header only ASCII.
 * @param {string} project
 */
export const projectHeaderValue = (project) => encodeURIComponent(project);

/** @typedef {import('./projectLifecycle.js').Project} Project */

/**
 * The active project, the one every page shows and new data goes to: the user's choice while they can still reach it
 * (a project that has ended can be looked at), else none, and the web interface asks them to choose one. Never a project
 * picked for them: data must not land in a project nobody chose.
 * @param {string} stored
 * @param {{ name: string }[] | null} projects null while they are loading
 */
export const currentProject = (stored, projects) => {
  if (projects === null) return '';
  return projects.some((p) => p.name === stored) ? stored : '';
};

/**
 * What to tell a user who has no active project, once their projects have loaded:
 * - `lost`: the project they worked in, when it was deleted or they lost access to it ('' otherwise)
 * - `choices`: the projects to choose from (those taking data first; one that has ended can still be looked at)
 * @template {{ name: string, phase: string }} P
 * @param {string} stored
 * @param {P[]} projects
 */
export const projectPrompt = (stored, projects) => ({
  lost: stored && !projects.some((p) => p.name === stored) ? stored : '',
  choices: [...projects.filter(takesData), ...projects.filter((p) => !takesData(p))]
});
