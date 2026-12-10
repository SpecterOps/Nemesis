// What follows the username of a triage entry: "(Automated)" for the built-in triage agent, a "via MCP" badge for an AI
// client's triage through the MCP server (linking to the MCP action that wrote it for who can open the MCP Actions
// page: mcp:ApproveActions in the active project), nothing for a person's.
import { Plug } from 'lucide-react';
import { Link } from 'react-router-dom';

import { useUser } from '@/contexts/UserContext';

import { mcpActionHref, triageActionId, triageSource } from './triageSource';

/** @typedef {import('./triageSource').TriageEntry} TriageEntry */

export const MCP_BADGE_CLASS =
  'ml-2 inline-flex items-center gap-1 px-2 py-0.5 text-xs font-semibold rounded-full bg-purple-100 text-purple-800 dark:bg-purple-900 dark:text-purple-300';

/** @param {{ entry: TriageEntry }} props */
const TriageSourceLabel = ({ entry }) => {
  const { can } = useUser();
  const source = triageSource(entry);
  if (source === 'automated') {
    return <span className="ml-2 text-xs text-gray-500 dark:text-gray-400">(Automated)</span>;
  }
  const actionId = triageActionId(entry);
  if (source !== 'mcp' || actionId === null) return null;
  if (!can('mcp:ApproveActions')) {
    return (
      <span className={MCP_BADGE_CLASS} title="Triaged by an AI client through the MCP server">
        <Plug className="w-3 h-3" aria-hidden="true" />
        via MCP (action #{actionId})
      </span>
    );
  }
  return (
    <Link
      to={mcpActionHref(actionId)}
      className={`${MCP_BADGE_CLASS} no-underline hover:underline`}
      title={`Triaged by an AI client through the MCP server: open MCP action #${actionId}`}
    >
      <Plug className="w-3 h-3" aria-hidden="true" />
      via MCP (action #{actionId})
    </Link>
  );
};

export default TriageSourceLabel;
