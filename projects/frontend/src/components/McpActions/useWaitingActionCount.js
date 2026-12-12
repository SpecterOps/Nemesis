import { useEffect, useState } from 'react';

import { countWaiting, onDecision } from './mcpActionsApi.js';

export const REFRESH_MS = 30_000;

/**
 * How many MCP actions wait for a decision (the navigation badge), for the active project (its id, PROJECT_ID):
 * counted now, every REFRESH_MS while the tab is visible, and after each decision made here. 0 when it can't be
 * counted, without a word: a deployment whose database predates the approval queue answers 500, and then the badge
 * simply isn't shown and the polling stops (a decision made here still counts again).
 * @param {boolean} enabled
 * @param {string} projectId
 * @returns {number}
 */
export function useWaitingActionCount(enabled, projectId) {
  const [count, setCount] = useState(0);

  useEffect(() => {
    if (!enabled) return undefined;
    let cancelled = false;
    let inFlight = false;
    /** @type {ReturnType<typeof setInterval> | null} */
    let timer = null;
    const stop = () => {
      if (timer !== null) clearInterval(timer);
      timer = null;
    };

    const refresh = async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const total = await countWaiting();
        if (!cancelled) setCount(total);
      } catch (error) {
        if (cancelled) return;
        setCount(0);
        // Not there (an old database, a web-api without the routes): stop asking until something changes here
        const status = /** @type {{ status?: unknown }} */ (error ?? {}).status;
        if (typeof status === 'number' && (status >= 500 || status === 404)) stop();
      } finally {
        inFlight = false;
      }
    };

    void refresh();
    timer = setInterval(() => {
      if (!document.hidden) void refresh();
    }, REFRESH_MS);
    const unsubscribe = onDecision(() => void refresh());
    return () => {
      cancelled = true;
      stop();
      unsubscribe();
    };
  }, [enabled, projectId]);

  return enabled ? count : 0;
}
