// After a rebuild, a tab opened before it asks for page code (chunks) that no longer exists: the page can't load
// ("Failed to fetch dynamically imported module"). Reloading the tab fetches the new build. Once only: a second
// failure soon after is a real outage, and reloading again would loop.

const RELOAD_KEY = 'nemesis.chunkReloadAt';
/** How long after a reload another failure doesn't reload again */
const GUARD_MS = 60 * 1000;

/**
 * Whether ERROR is a failure to load page code (the messages of Chromium, Firefox and Safari, and Vite's preload).
 * @param {unknown} error
 */
export const isChunkLoadError = (error) => {
  const message = error instanceof Error ? error.message : String(error);
  return /Failed to fetch dynamically imported module|error loading dynamically imported module|Importing a module script failed|Unable to preload CSS/i
    .test(message);
};

/** @returns {Storage | null} */
const session = () => {
  try {
    return globalThis.sessionStorage ?? null;
  } catch {
    return null;
  }
};

/**
 * Reload the tab, unless it was reloaded for this in the last minute. Whether it reloads.
 * @param {{ storage?: Storage | null, reload?: () => void, now?: number }} [options]
 */
export const reloadOnce = ({ storage = session(), reload = () => globalThis.location.reload(), now = Date.now() } = {}) => {
  const last = Number(storage?.getItem(RELOAD_KEY) ?? 0);
  if (now - last < GUARD_MS) return false;
  try {
    storage?.setItem(RELOAD_KEY, String(now));
  } catch {
    // Without storage there is no guard: don't reload rather than risk a loop
    return false;
  }
  if (!storage) return false;
  reload();
  return true;
};

/**
 * A lazy() factory that reloads the tab once when the page code is gone; the page then waits for the reload.
 * @template T
 * @param {() => Promise<T>} factory
 * @param {() => boolean} [reload]
 * @returns {() => Promise<T>}
 */
export const importWithReload = (factory, reload = reloadOnce) => () =>
  factory().catch((/** @type {unknown} */ error) => {
    if (isChunkLoadError(error) && reload()) return new Promise(() => {});
    throw error;
  });

/** Also for code Vite preloads (it says so with a `vite:preloadError` event). */
export const reloadOnPreloadError = () => {
  globalThis.addEventListener?.('vite:preloadError', (event) => {
    if (reloadOnce()) event.preventDefault();
  });
};
