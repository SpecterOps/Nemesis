// Whether the AI assistants are on for the active project, so the AI risk assessment is enabled only then (the server
// refuses it with 409 assistants_off), and why not when they are off.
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
 * Whether the AI assistants are known to be on in the active project (`on`), and if known to be off, why
 * (`offReason`). Both stay false/null while CHECK is false, until the project's tools are read, and when they can't
 * be read (GET /api/projects/{id}/tools takes project:View): the AI risk assessment shows, disabled with the reason,
 * while they are known to be off, and not at all while that is unknown.
 * @param {boolean} check
 * @returns {{ on: boolean, offReason: string | null }}
 */
export const useAssistantsOff = (check) => {
  const { projectId } = useUser();
  // What was read, and for which project (a switch of project reads again and forgets the last answer)
  const [read, setRead] = useState(/** @type {{ projectId: string, reason: string | null } | null} */ (null));
  useEffect(() => {
    if (!check || !projectId) return undefined;
    let current = true;
    apiJson(`${projectPath(projectId)}/tools`)
      .then((/** @type {import('@/components/Access/access').ProjectTool[]} */ tools) => {
        if (current && Array.isArray(tools)) setRead({ projectId, reason: assistantsOffReason(tools) });
      })
      .catch(() => {
        // Not readable by this user: unknown, so the assessment isn't offered
      });
    return () => {
      current = false;
    };
  }, [check, projectId]);
  if (!check || !projectId || read?.projectId !== projectId) return { on: false, offReason: null };
  return { on: read.reason === null, offReason: read.reason };
};
