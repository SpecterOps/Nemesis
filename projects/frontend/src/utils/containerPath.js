// Paths of files extracted from containers (libs/common/common/container_paths.py): the container's path, "!/",
// then the member's path inside it, e.g. C:/collect.zip!/Users/bob/notes.txt (nested: outer.zip!/inner.7z!/f.txt).
// For showing paths only: a real folder name may end in "!", so where a file came from is its originating
// container/object, never its path. The file browser asks web-api which "<name>!" folders are a container's contents.

export const CONTAINER_SEPARATOR = '!/';
// What a container's path ends with as the folder of its members (C:/collect.zip!)
export const CONTAINER_MARKER = '!';

/**
 * PATH cut at each container boundary: the containers' own parts, then the part inside the innermost.
 * 'C:/outer.zip!/inner.7z!/f.txt' -> ['C:/outer.zip', 'inner.7z', 'f.txt']; a path without one -> [path].
 * @param {string} path
 * @returns {string[]}
 */
export const containerPathParts = (path) => path.split(CONTAINER_SEPARATOR);

/**
 * A container contents folder's name as the archive's name ('collect.zip!' -> 'collect.zip'); other names as they are.
 * @param {string} name
 */
export const containerName = (name) =>
  name.endsWith(CONTAINER_MARKER) && name.length > CONTAINER_MARKER.length ? name.slice(0, -CONTAINER_MARKER.length) : name;

/**
 * The file browser's folder of a container's extracted files: its path in the browser's form (no leading "/") with
 * CONTAINER_MARKER appended ('/C:/collect.zip' -> 'C:/collect.zip!').
 * @param {string} containerPath
 */
export const containerContentsFolder = (containerPath) => containerPath.replace(/^\/+/, '').replace(/\/+$/, '') + CONTAINER_MARKER;

/**
 * A link to the file browser opened at PATH (the browser's folder form) of a project's source; the values are
 * URL-encoded, so a path with "!", "#", "?" or "&" survives.
 * @param {{projectId: string, source: string, path?: string}} where
 */
export const fileBrowserUrl = ({ projectId, source, path = '' }) => {
  const params = new URLSearchParams({ project: projectId, source });
  if (path) params.set('path', path);
  return `/file-browser?${params}`;
};
