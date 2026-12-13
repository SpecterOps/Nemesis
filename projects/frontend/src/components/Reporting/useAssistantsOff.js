// Whether the AI assistants are switched off for the active project, so the AI risk assessment can say so before it
// is asked for (the server refuses it with 409 assistants_off).
import { useEffect, useState } from 'react';

import { projectPath } from '@/components/Access/access';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';

/** The tool the AI assistants are, in a project's tools */
export const ASSISTANTS_TOOL = 'assistants';

/**
 * Why the AI assistants can't be used in the project, from GET /api/projects/{project_id}/tools; null when they can.
 * @param {import('@/components/Access/access').ProjectTool[]} tools
 * @returns {string | null}
 */
export const assistantsOffReason = (tools) => {
  const tool = tools.find((t) => t.name === ASSISTANTS_TOOL);
  if (!tool) return null;
  if (!tool.enabled_globally) return 'AI assistants are switched off for the whole deployment. They are switched on in Settings › Tools.';
  if (!tool.enabled) return "AI assistants are switched off for this project. They are switched on in the project's Tools tab (Settings › Projects).";
  return null;
};

/**
 * The reason the AI assistants are off in the active project, or null: when they are on, when CHECK is false, or
 * when the project's tools can't be read (the server then explains on the request itself).
 * @param {boolean} check
 */
export const useAssistantsOff = (check) => {
  const { projectId } = useUser();
  const [reason, setReason] = useState(/** @type {string | null} */ (null));
  useEffect(() => {
    if (!check || !projectId) return undefined;
    let current = true;
    apiJson(`${projectPath(projectId)}/tools`)
      .then((/** @type {import('@/components/Access/access').ProjectTool[]} */ tools) => {
        if (current) setReason(Array.isArray(tools) ? assistantsOffReason(tools) : null);
      })
      .catch(() => {
        // Not readable by this user: the request tells instead
      });
    return () => {
      current = false;
    };
  }, [check, projectId]);
  return check && projectId ? reason : null;
};
