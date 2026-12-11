import { useEffect, useRef } from 'react';

import { onChangesOf } from '@/utils/changes';

/**
 * Call `onChange` when one of the change markers named in `keys` moves (utils/changes.js: the newest file, finding,
 * triage entry or file view, or the containers being processed), so a list can refetch just its current page.
 * Calls are debounced (trailing) and spaced at least `minIntervalMs` apart. The first markers only set the baseline.
 * @param {import('@/utils/changes').ChangeKey[]} keys
 * @param {() => void} onChange
 * @param {{ debounceMs?: number, minIntervalMs?: number, enabled?: boolean }} [options]
 */
export const useChangeSignal = (keys, onChange, { debounceMs = 800, minIntervalMs = 2500, enabled = true } = {}) => {
  const onChangeRef = useRef(onChange);
  // eslint-disable-next-line react-hooks/refs -- latest-value ref so the listener never goes stale
  onChangeRef.current = onChange;
  const key = keys.join(',');

  useEffect(() => {
    if (!enabled) return undefined;
    /** @type {ReturnType<typeof setTimeout> | null} */
    let timer = null;
    let lastFired = 0;

    const stop = onChangesOf(/** @type {import('@/utils/changes').ChangeKey[]} */ (key.split(',')), () => {
      if (timer) clearTimeout(timer);
      const wait = Math.max(debounceMs, lastFired + minIntervalMs - Date.now());
      timer = setTimeout(() => {
        timer = null;
        lastFired = Date.now();
        onChangeRef.current?.();
      }, wait);
    });

    return () => {
      if (timer) clearTimeout(timer);
      stop();
    };
  }, [key, enabled, debounceMs, minIntervalMs]);
};
