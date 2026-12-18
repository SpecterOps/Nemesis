// What an agent may do through the MCP tools its definition names, for the agent editor: a client-side copy of
// libs/common/common/agent_policy.py (the catalog, the content-returning tools, the handler tools and
// effective_write_policy). The agents service stays the authority (it checks every save and returns the effective
// policy of a saved definition); this copy shows what an UNSAVED draft would get. agentPolicy.test.js checks it
// against cases from libs/common/tests/test_agent_policy.py.

/** @typedef {'R' | 'W'} ToolKind */
/** @typedef {'auto' | 'approve' | 'deny'} WritePolicy */

export const NEMESIS_SERVER = 'nemesis';

// The tables below are kept in a plain literal format: libs/common/tests/test_frontend_agent_tables.py parses them
// and checks they equal libs/common/common/agent_policy.py (NEMESIS_TOOLS, CONTENT_TOOLS, HANDLER_TOOLS). Change the
// Python first, then these.

/** @type {Record<string, ToolKind>} The tools of the nemesis MCP server (agent_policy.NEMESIS_TOOLS). */
export const NEMESIS_TOOLS = {
  get_overview: 'R',
  get_reference: 'R',
  browse: 'R',
  search_files: 'R',
  search_content: 'R',
  get_file: 'R',
  read_file: 'R',
  get_enrichment: 'R',
  search_findings: 'R',
  get_finding: 'R',
  search_extracted_data: 'R',
  get_action: 'R',
  create_finding: 'W',
  triage_finding: 'W',
  tag_file: 'W',
  add_transform: 'W',
  run_enrichment: 'W',
  submit_dpapi_credential: 'W',
  start_decompile: 'W',
  run_agent: 'W',
};

/** @type {Record<string, Record<string, ToolKind>>} The MCP servers a definition may name and their tools. */
export const MCP_SERVERS = { [NEMESIS_SERVER]: NEMESIS_TOOLS };

/** @type {string[]} Tools that return file-derived content (agent_policy.CONTENT_TOOLS): an agent with any of them receives untrusted text. */
export const CONTENT_TOOL_NAMES = ['read_file', 'search_content', 'get_enrichment', 'get_finding', 'search_extracted_data', 'run_agent'];
export const CONTENT_TOOLS = new Set(CONTENT_TOOL_NAMES);

/** Additive writes that stay `auto` for an agent that receives file-derived content. */
export const UNTRUSTED_AUTO_TOOLS = new Set(['tag_file', 'add_transform']);

/** The input builder that hands the agent nothing. */
export const NO_INPUT_BUILDER = 'none';

/** @type {Record<string, string[]>} The tools each output handler writes with (agent_policy.HANDLER_TOOLS). */
export const HANDLER_TOOLS = {
  none: [],
  transform: ['add_transform'],
  findings: ['create_finding'],
  triage: ['triage_finding'],
  translation: ['add_transform'],
  credential_analysis: ['add_transform', 'create_finding'],
};

export const WRITE_POLICIES = /** @type {const} */ (['auto', 'approve', 'deny']);

/**
 * @param {unknown} server
 * @param {unknown} tool
 * @returns {ToolKind | null}
 */
export function toolKind(server, tool) {
  if (typeof server !== 'string' || typeof tool !== 'string') return null;
  return Object.hasOwn(MCP_SERVERS, server) && Object.hasOwn(MCP_SERVERS[server], tool) ? MCP_SERVERS[server][tool] : null;
}

/**
 * The tools an output handler writes with.
 * @param {unknown} outputHandler
 * @returns {string[]}
 */
export function handlerTools(outputHandler) {
  return typeof outputHandler === 'string' && Object.hasOwn(HANDLER_TOOLS, outputHandler) ? HANDLER_TOOLS[outputHandler] : [];
}

/**
 * The (server, tool) pairs of a toolsets value ("server\u0000tool" keys); anything not shaped like a toolset adds nothing.
 * @param {unknown} toolsets
 * @returns {[string, string][]}
 */
export function allowedTools(toolsets) {
  /** @type {Map<string, [string, string]>} */
  const pairs = new Map();
  if (!Array.isArray(toolsets)) return [];
  for (const entry of toolsets) {
    const { server, tools } = /** @type {{ server?: unknown, tools?: unknown }} */ (entry ?? {});
    if (typeof server !== 'string' || !Array.isArray(tools)) continue;
    for (const tool of tools) if (typeof tool === 'string') pairs.set(`${server}\u0000${tool}`, [server, tool]);
  }
  return [...pairs.values()];
}

/**
 * Whether an agent receives file-derived content: a content tool among the tools, or an input builder other than
 * `none` (a missing one counts as one that does).
 * @param {{ inputBuilder: string | null | undefined, tools: Iterable<[string, string]> }} args
 */
export function receivesUntrustedContent({ inputBuilder, tools }) {
  if (inputBuilder !== NO_INPUT_BUILDER) return true;
  for (const [, tool] of tools) if (CONTENT_TOOLS.has(tool)) return true;
  return false;
}

/**
 * The policy each write tool among TOOLS gets, by tool name (agent_policy.effective_write_policy): the requested
 * policy, `deny` when there is none or an unknown one, and `approve` instead of `auto` for any write but the
 * additive ones when the agent receives file-derived content, unless the override is set.
 * @param {{ tools: Iterable<[string, string]>, writePolicy: unknown, inputBuilder: string | null | undefined,
 *   allowAutoAfterUntrustedRead: boolean }} args
 * @returns {Record<string, WritePolicy>}
 */
export function effectiveWritePolicy({ tools, writePolicy, inputBuilder, allowAutoAfterUntrustedRead }) {
  const pairs = [...tools];
  const untrusted = receivesUntrustedContent({ inputBuilder, tools: pairs }) && !allowAutoAfterUntrustedRead;
  const requested = typeof writePolicy === 'object' && writePolicy !== null && !Array.isArray(writePolicy)
    ? /** @type {Record<string, unknown>} */ (writePolicy)
    : {};
  /** @type {Record<string, WritePolicy>} */
  const result = {};
  const sorted = [...pairs].sort(([s1, t1], [s2, t2]) => (s1 === s2 ? (t1 < t2 ? -1 : t1 > t2 ? 1 : 0) : s1 < s2 ? -1 : 1));
  for (const [server, tool] of sorted) {
    if (toolKind(server, tool) !== 'W') continue;
    const asked = Object.hasOwn(requested, tool) ? requested[tool] : undefined;
    /** @type {WritePolicy} */
    let policy = asked === 'auto' || asked === 'approve' || asked === 'deny' ? asked : 'deny';
    if (untrusted && policy === 'auto' && !UNTRUSTED_AUTO_TOOLS.has(tool)) policy = 'approve';
    result[tool] = policy;
  }
  return result;
}

/**
 * The effective write policy of a definition draft (definitions.effective_write_policy): its toolsets and its
 * output handler's tools. A left-out input_builder is the model's default, `none`.
 * @param {Record<string, unknown>} draft
 */
export function effectiveForDraft(draft) {
  const tools = [...allowedTools(draft.toolsets), ...handlerTools(draft.output_handler ?? 'none').map((t) => /** @type {[string, string]} */ ([NEMESIS_SERVER, t]))];
  return effectiveWritePolicy({
    tools,
    writePolicy: draft.write_policy,
    inputBuilder: typeof draft.input_builder === 'string' ? draft.input_builder : NO_INPUT_BUILDER,
    allowAutoAfterUntrustedRead: draft.allow_auto_after_untrusted_read === true,
  });
}

/**
 * Whether the draft's agent receives file-derived content (as the untrusted-read rule counts it).
 * @param {Record<string, unknown>} draft
 */
export function draftReceivesContent(draft) {
  return receivesUntrustedContent({
    inputBuilder: typeof draft.input_builder === 'string' ? draft.input_builder : NO_INPUT_BUILDER,
    tools: allowedTools(draft.toolsets),
  });
}

/**
 * The write tools a draft needs a policy for: the write tools of its toolsets and of its output handler's tools.
 * @param {Record<string, unknown>} draft
 * @returns {{ tool: string, viaHandler: boolean, viaToolset: boolean }[]}
 */
export function writeTools(draft) {
  const fromToolsets = new Set(allowedTools(draft.toolsets).filter(([s, t]) => toolKind(s, t) === 'W').map(([, t]) => t));
  const fromHandler = new Set(handlerTools(draft.output_handler ?? 'none').filter((t) => toolKind(NEMESIS_SERVER, t) === 'W'));
  return [...new Set([...fromToolsets, ...fromHandler])]
    .sort()
    .map((tool) => ({ tool, viaToolset: fromToolsets.has(tool), viaHandler: fromHandler.has(tool) }));
}

/**
 * One tool's policy in words next to the tool: "approve", or "auto → approve (reads file content)".
 * @param {unknown} requested the definition's write_policy entry (undefined when there is none)
 * @param {WritePolicy | undefined} effective
 */
export function effectiveLabel(requested, effective) {
  if (!effective) return '';
  if (requested === effective) return effective;
  if (requested === 'auto' && effective === 'approve') return 'auto → approve (reads file content)';
  return `${typeof requested === 'string' && requested ? requested : 'no policy'} → ${effective}`;
}
