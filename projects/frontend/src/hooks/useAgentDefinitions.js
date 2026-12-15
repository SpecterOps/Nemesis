import { useEffect, useState } from 'react';

import { apiJson } from '@/utils/api';

/** @typedef {import('@/components/Settings/agentSettings.js').DefinitionView} DefinitionView */

/** The request in flight, shared by every component that asks meanwhile (a page can show several agent buttons). */
/** @type {Promise<DefinitionView[]> | null} */
let pending = null;

/** @returns {Promise<DefinitionView[]>} */
function loadDefinitions() {
  if (!pending) {
    pending = Promise.resolve()
      .then(() => apiJson('/api/agents/definitions'))
      .then((answer) => {
        const definitions = /** @type {{ definitions?: unknown } | null | undefined} */ (answer)?.definitions;
        if (!Array.isArray(definitions)) throw new Error('The agents service answered without definitions');
        return /** @type {DefinitionView[]} */ (definitions);
      })
      .finally(() => {
        pending = null;
      });
  }
  return pending;
}

/**
 * The agent definitions (GET /api/agents/definitions), read when the component mounts, for deciding which agent
 * actions to offer (utils/agentAccess). ENABLED false reads nothing (no LLM services, or the user may run no agent:
 * the route would refuse). Until they are known, and when they can't be read, `views` is null: offer nothing.
 * @param {boolean} [enabled]
 * @returns {{ views: DefinitionView[] | null, error: unknown }}
 */
export function useAgentDefinitions(enabled = true) {
  const [state, setState] = useState(/** @type {{ views: DefinitionView[] | null, error: unknown }} */ ({ views: null, error: null }));

  useEffect(() => {
    if (!enabled) return undefined;
    let live = true;
    loadDefinitions().then(
      (views) => live && setState({ views, error: null }),
      (error) => live && setState({ views: null, error }),
    );
    return () => {
      live = false;
    };
  }, [enabled]);

  return enabled ? state : { views: null, error: null };
}
