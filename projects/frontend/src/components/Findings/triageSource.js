// Who wrote a triage entry (findings_triage_history): a person in the web interface, the built-in triage agent, or an
// AI client through the MCP tool `triage_finding`. An MCP entry carries the id of the MCP action that wrote it
// (`action_id`, which only the server sets); it is also `automated`, like the built-in agent's, which has no action_id.
// No imports, so it runs in any test.

/** The fields of a triage entry the findings page reads (the list rows, and the finding in the modal). */
export const TRIAGE_ENTRY_FIELDS = 'id automated username value explanation confidence true_positive_context timestamp action_id';

/**
 * @typedef {object} TriageEntry
 * @property {boolean | null} [automated]
 * @property {unknown} [action_id] a positive integer for an MCP entry, null otherwise
 */

/**
 * The MCP action that wrote ENTRY, or null when none did (or the id isn't a positive integer).
 * @param {TriageEntry | null | undefined} entry
 * @returns {number | null}
 */
export const triageActionId = (entry) => {
  const id = entry?.action_id;
  return typeof id === 'number' && Number.isSafeInteger(id) && id > 0 ? id : null;
};

/**
 * Where ENTRY came from: 'mcp' (an AI client through the MCP server), 'automated' (the built-in triage agent),
 * 'human' (a person in the web interface), or 'none' when there is no entry.
 * @param {TriageEntry | null | undefined} entry
 * @returns {'mcp' | 'automated' | 'human' | 'none'}
 */
export const triageSource = (entry) => {
  if (!entry) return 'none';
  if (triageActionId(entry) !== null) return 'mcp';
  return entry.automated ? 'automated' : 'human';
};

/**
 * The MCP Actions page showing only action ID (any status).
 * @param {number} id
 */
export const mcpActionHref = (id) => `/mcp-actions?id=${id}`;
