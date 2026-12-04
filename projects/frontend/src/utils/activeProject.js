// The project the web interface works in. Every request to Nemesis names it (apiFetch, and the GraphQL websocket
// when it connects), and the server then shows and accepts only that project's data. Without one, a request reaches
// all of the user's projects.

export const ACTIVE_PROJECT_HEADER = 'X-Nemesis-Project';

let active = '';
const listeners = new Set();

export function getActiveProject() {
  return active;
}

/** @param {string} project '' for none */
export function setActiveProject(project) {
  if (project === active) return;
  active = project;
  listeners.forEach((listener) => listener(project));
}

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
