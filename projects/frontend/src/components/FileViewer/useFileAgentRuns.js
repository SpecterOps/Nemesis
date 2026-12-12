import { useCallback, useEffect, useState } from 'react';

import { runsPath } from '@/components/AgentRuns/agentRunModel.js';
import { apiJson } from '@/utils/api';

import { POLL_MS, shouldPoll } from './agentRuns.js';

/**
 * The agent runs of a file (newest first), read when the page opens and again every few seconds while one is queued
 * or running; it stops when none is, and when the page unmounts. `refresh` reads them now and polls again (call it
 * after starting a run). Disabled (no LLM services, or no assistants:RunAnalysis in the active project): nothing is read.
 * @param {string} objectId
 * @param {boolean} enabled
 * @returns {{ runs: import('./agentRuns.js').FileRun[] | null, refresh: () => void }}
 */
export function useFileAgentRuns(objectId, enabled) {
  const [runs, setRuns] = useState(/** @type {import('./agentRuns.js').FileRun[] | null} */ (null));
  const [tick, setTick] = useState(0);
  const refresh = useCallback(() => setTick((n) => n + 1), []);

  useEffect(() => {
    if (!enabled) return undefined;
    let cancelled = false;
    let active = false;
    /** @type {ReturnType<typeof setTimeout> | undefined} */
    let timer;
    const load = async () => {
      try {
        const page = /** @type {{ runs: import('./agentRuns.js').FileRun[] }} */ (
          await apiJson(runsPath({ objectId, limit: 50 }))
        );
        if (cancelled) return;
        setRuns(page.runs);
        active = shouldPoll(page.runs);
      } catch (error) {
        // A failed read isn't shown (the page works without it); a poll in progress is tried again
        if (cancelled) return;
        console.error("Couldn't read the file's agent runs:", error);
      }
      if (active && !cancelled) timer = setTimeout(() => void load(), POLL_MS);
    };
    void load();
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [objectId, enabled, tick]);

  return { runs, refresh };
}
