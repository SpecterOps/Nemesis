import { useCallback, useState } from 'react';

const STORAGE_KEY = 'nemesis.dismissedFailures';

/** @returns {string[]} */
function readStored() {
  try {
    const stored = JSON.parse(sessionStorage.getItem(STORAGE_KEY) ?? '[]');
    return Array.isArray(stored) ? stored.filter((key) => typeof key === 'string') : [];
  } catch {
    return [];
  }
}

/**
 * Failures the user dismissed, by key, for this browser session: a failure recorded on a file (an AI job's or a
 * decompilation's) would otherwise come back on every reload. A new run has a new key, so its failure shows again.
 * @returns {{ isDismissed: (key: string | null | undefined) => boolean, dismiss: (key: string | null | undefined) => void }}
 */
export function useDismissed() {
  const [keys, setKeys] = useState(() => new Set(readStored()));
  const isDismissed = useCallback((/** @type {string | null | undefined} */ key) => !!key && keys.has(key), [keys]);
  const dismiss = useCallback((/** @type {string | null | undefined} */ key) => {
    if (!key) return;
    setKeys((current) => {
      const next = new Set(current).add(key);
      try {
        // The most recent few hundred are plenty
        sessionStorage.setItem(STORAGE_KEY, JSON.stringify([...next].slice(-200)));
      } catch {
        // Storage full or blocked: dismissed until the page is left
      }
      return next;
    });
  }, []);
  return { isDismissed, dismiss };
}
