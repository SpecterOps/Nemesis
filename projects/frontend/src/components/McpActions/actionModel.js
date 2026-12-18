// The MCP actions (GET /api/mcp-actions, docs/mcp.md "Write tools and approval") as the approval page shows them.
//
// Almost every text field of an action was written by an AI model, which may have been steered by text planted in a
// file it read: summary, arguments, result, error, client_label, and the note and username are typed by people. So:
// - everything is shown as plain text (React escapes it), never as HTML or markdown, and never auto-linked;
// - one-line fields lose their control and bidirectional-override characters (shown as a visible ⟨U+XXXX⟩), so a
//   summary can't reorder itself into something it doesn't say;
// - links are built only from ids that pass a strict check (a UUID for a file, a positive integer for a finding).
// No imports, so it runs in any test.

/**
 * @typedef {object} McpAction
 * @property {number} id
 * @property {string} created_at
 * @property {string} tool_name
 * @property {Record<string, unknown>} arguments secret ones masked by the server
 * @property {string} summary
 * @property {string} user_id
 * @property {string} username
 * @property {string} principal_kind 'user' or 'service'
 * @property {string} credential_kind session, api, delegated, cli, external
 * @property {string[] | null} token_project_ids the projects the caller's token is limited to (null: not limited)
 * @property {string[] | null} token_project_names their names, to show
 * @property {string | null} client_label
 * @property {string | null} agent_name
 * @property {string | null} agent_run_id
 * @property {string} project_id
 * @property {string} project_name
 * @property {string} policy auto, approve or deny
 * @property {string} status pending, awaiting_upload, executed, failed, rejected, expired, denied
 * @property {boolean} running approved (or auto) and not finished: status is still pending
 * @property {string | null} decided_by
 * @property {string | null} decided_at
 * @property {string | null} decision_note
 * @property {string | null} executed_at
 * @property {unknown} result
 * @property {string | null} error
 * @property {unknown} downstream_ref
 * @property {string | null} expires_at
 * @property {string | null} content_expired_at when housekeeping cleared its content (arguments, summary, note,
 *   result, error), long after it was decided; null while it still has it
 * @property {boolean} can_decide whether the action can be decided now by the signed-in user (the server's answer)
 * @property {boolean} can_approve whether they may also approve it (the server's answer: can_decide, and the server
 *   runs its tool now; with write tools off an outside client's action can only be rejected, an agent run's still
 *   runs)
 */

/** @typedef {{ actions: McpAction[], total: number, nextBefore: number | null }} McpActionPage */

/** Why a decidable action can't be approved (can_decide without can_approve): this server doesn't run its tool now */
export const APPROVE_WAITS =
  "This deployment doesn't run MCP write tools now (MCP_ENABLE_WRITE_TOOLS is off), so the action can only be rejected.";

/**
 * @typedef {object} BulkOutcome
 * @property {number} id
 * @property {boolean} ok
 * @property {number} statusCode
 * @property {string | null} detail
 * @property {McpAction | null} action
 */

/** The statuses the list can be filtered by, with their labels ('all' asks for every status). */
export const STATUS_FILTERS = /** @type {const} */ ([
  ['pending', 'Waiting for a decision (or running)'],
  ['awaiting_upload', 'Waiting for upload'],
  ['executed', 'Executed'],
  ['failed', 'Failed'],
  ['rejected', 'Rejected'],
  ['expired', 'Expired'],
  ['denied', 'Denied'],
  ['all', 'Any status'],
]);
export const DEFAULT_STATUS = 'pending';
/**
 * The status filter a URL value names: the default for none or an unknown one.
 * @param {string | null} value
 * @returns {string}
 */
export const statusFilter = (value) =>
  value !== null && STATUS_FILTERS.some(([status]) => status === value) ? value : DEFAULT_STATUS;

/** The write tools this release has, offered as suggestions in the tool filter (any name can be typed). */
export const KNOWN_TOOLS = ['triage_finding', 'tag_file', 'create_finding', 'add_transform'];

// --- narrowing what the API sent ------------------------------------------------------------------------------------

/** @param {unknown} value @returns {value is Record<string, unknown>} */
const isRecord = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);
/** @param {unknown} value */
const str = (value) => (typeof value === 'string' ? value : '');
/** @param {unknown} value */
const strOrNull = (value) => (typeof value === 'string' ? value : null);
/** @param {unknown} value @returns {string[] | null} */
const strList = (value) => (Array.isArray(value) ? value.filter((v) => typeof v === 'string') : null);

/**
 * One action from the API, or null if it isn't shaped like one (no usable id).
 * @param {unknown} raw
 * @returns {McpAction | null}
 */
export function parseAction(raw) {
  if (!isRecord(raw) || !Number.isSafeInteger(raw.id) || /** @type {number} */ (raw.id) < 1) return null;
  return {
    id: /** @type {number} */ (raw.id),
    created_at: str(raw.created_at),
    tool_name: str(raw.tool_name),
    arguments: isRecord(raw.arguments) ? raw.arguments : {},
    summary: str(raw.summary),
    user_id: str(raw.user_id),
    username: str(raw.username),
    principal_kind: str(raw.principal_kind),
    credential_kind: str(raw.credential_kind),
    token_project_ids: strList(raw.token_project_ids),
    token_project_names: strList(raw.token_project_names),
    client_label: strOrNull(raw.client_label),
    agent_name: strOrNull(raw.agent_name),
    agent_run_id: strOrNull(raw.agent_run_id),
    project_id: str(raw.project_id),
    project_name: str(raw.project_name),
    policy: str(raw.policy),
    status: str(raw.status),
    running: raw.running === true,
    decided_by: strOrNull(raw.decided_by),
    decided_at: strOrNull(raw.decided_at),
    decision_note: strOrNull(raw.decision_note),
    executed_at: strOrNull(raw.executed_at),
    result: raw.result ?? null,
    error: strOrNull(raw.error),
    downstream_ref: raw.downstream_ref ?? null,
    expires_at: strOrNull(raw.expires_at),
    content_expired_at: strOrNull(raw.content_expired_at),
    can_decide: raw.can_decide === true,
    can_approve: raw.can_approve === true,
  };
}

/**
 * A page of GET /api/mcp-actions.
 * @param {unknown} raw
 * @returns {McpActionPage}
 */
export function parseActionPage(raw) {
  const body = isRecord(raw) ? raw : {};
  const actions = Array.isArray(body.actions)
    ? body.actions.map(parseAction).filter((a) => a !== null)
    : [];
  const total = typeof body.total === 'number' && Number.isSafeInteger(body.total) && body.total >= 0 ? body.total : actions.length;
  const nextBefore = Number.isSafeInteger(body.next_before) && /** @type {number} */ (body.next_before) > 0
    ? /** @type {number} */ (body.next_before)
    : null;
  return { actions, total, nextBefore };
}

/**
 * The outcomes of a bulk decision (POST /api/mcp-actions/approve or /reject).
 * @param {unknown} raw
 * @returns {BulkOutcome[]}
 */
export function parseBulkOutcomes(raw) {
  const results = isRecord(raw) && Array.isArray(raw.results) ? raw.results : [];
  return results.flatMap((r) => {
    if (!isRecord(r) || !Number.isSafeInteger(r.id)) return [];
    return [{
      id: /** @type {number} */ (r.id),
      ok: r.ok === true,
      statusCode: typeof r.status_code === 'number' ? r.status_code : 0,
      detail: strOrNull(r.detail),
      action: parseAction(r.action),
    }];
  });
}

// --- showing untrusted text -----------------------------------------------------------------------------------------

// Control characters (C0 but tab and newline, DEL, C1), bidirectional marks, embeddings, overrides and isolates,
// zero-width and invisible formatting characters, and line/paragraph separators
// eslint-disable-next-line no-control-regex -- finding control characters is the point
const HIDDEN_ONE_LINE = /[\u0000-\u001F\u007F-\u009F\u00AD\u061C\u115F\u1160\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\u3164\uFEFF\uFFA0\uFFF9-\uFFFB]|\u17B4|\u17B5/g;
// eslint-disable-next-line no-control-regex -- finding control characters is the point
const HIDDEN_MULTILINE = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u00AD\u061C\u115F\u1160\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\u3164\uFEFF\uFFA0\uFFF9-\uFFFB]|\u17B4|\u17B5/g;

/** @param {string} ch */
const codePoint = (ch) => `⟨U+${(ch.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, '0')}⟩`;

/**
 * TEXT for one line of the page: every control, bidi-override and invisible character shown as ⟨U+XXXX⟩ (newlines
 * and tabs too), and cut to MAX characters with an ellipsis.
 * @param {string | null | undefined} text
 * @param {number} [max]
 */
export function oneLine(text, max = 300) {
  const shown = (text ?? '').replace(HIDDEN_ONE_LINE, codePoint);
  return shown.length > max ? `${shown.slice(0, max)}…` : shown;
}

/**
 * TEXT for a block (a note, an error, an argument): newlines and tabs kept, every other control, bidi-override and
 * invisible character shown as ⟨U+XXXX⟩.
 * @param {string | null | undefined} text
 */
export function blockText(text) {
  return (text ?? '').replace(HIDDEN_MULTILINE, codePoint);
}

/**
 * VALUE as text to show: a string as it is, anything else as indented JSON.
 * @param {unknown} value
 */
export function valueText(value) {
  if (typeof value === 'string') return blockText(value);
  try {
    return blockText(JSON.stringify(value, null, 2) ?? String(value));
  } catch {
    return blockText(String(value));
  }
}

// --- links ----------------------------------------------------------------------------------------------------------

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_LINKS = 50;

/** @param {unknown} value @returns {string | null} a file's object id, or null */
export const fileId = (value) => (typeof value === 'string' && UUID.test(value) ? value.toLowerCase() : null);

/** @param {unknown} value @returns {number | null} a finding id, or null */
export const findingId = (value) => {
  if (typeof value === 'number') return Number.isSafeInteger(value) && value > 0 ? value : null;
  if (typeof value === 'string' && /^[1-9][0-9]{0,15}$/.test(value)) {
    const n = Number(value);
    return Number.isSafeInteger(n) ? n : null;
  }
  return null;
};

/** @param {string} id */
export const fileHref = (id) => `/files/${id}`;
/** @param {number} id the finding page with every triage state, its details open */
export const findingHref = (id) => `/findings?triage_state=all&selected=${id}&modal=true`;

/**
 * @typedef {object} ActionLinks
 * @property {{ id: string, href: string }[]} files
 * @property {{ id: number, href: string }[]} findings
 * @property {number} more how many valid ids were left out (past the cap)
 */

/**
 * The files and findings an action's ARGUMENTS name, from the arguments' well-known names (`object_id`, `finding_id`,
 * `finding_ids`), only for ids that pass the check. Anything else gets no link.
 * @param {Record<string, unknown>} args
 * @returns {ActionLinks}
 */
export function actionLinks(args) {
  /** @type {ActionLinks} */
  const links = { files: [], findings: [], more: 0 };
  const file = fileId(args.object_id);
  if (file) links.files.push({ id: file, href: fileHref(file) });
  const findings = [args.finding_id, ...(Array.isArray(args.finding_ids) ? args.finding_ids : [])]
    .map(findingId)
    .filter((id) => id !== null);
  for (const id of new Set(findings)) {
    if (links.files.length + links.findings.length >= MAX_LINKS) links.more += 1;
    else links.findings.push({ id, href: findingHref(id) });
  }
  return links;
}

/**
 * How many findings an action names (finding_ids, or finding_id), for the confirmation: 0 when it names none.
 * @param {McpAction} action
 */
export function findingCount(action) {
  const ids = action.arguments.finding_ids;
  if (Array.isArray(ids)) return ids.length;
  return action.arguments.finding_id !== undefined ? 1 : 0;
}

/**
 * Whether approving ACTION hides findings from analysts (a triage as false positive).
 * @param {McpAction} action
 */
export const hidesFindings = (action) =>
  action.tool_name === 'triage_finding' && action.arguments.value === 'false_positive';

/**
 * Whether ACTION's details (arguments, summary, note, result, error) expired: housekeeping clears them
 * DEFAULT_EXPIRATION_DAYS after the decision and keeps who asked, the tool, the status and the times.
 * @param {McpAction} action
 */
export const detailsExpired = (action) => action.content_expired_at !== null;

/** What the page says of an action whose details expired. */
export const EXPIRED_DETAILS =
  'Details expired: the arguments, summary, note, result and error were removed after the retention period. Who asked, the tool, the status and the times are kept.';

// --- status and caller ----------------------------------------------------------------------------------------------

/** @type {Record<string, string>} */
const STATUS_LABELS = {
  pending: 'Waiting for a decision',
  awaiting_upload: 'Waiting for upload',
  executed: 'Executed',
  failed: 'Failed',
  rejected: 'Rejected',
  expired: 'Expired',
  denied: 'Denied',
};

/**
 * The status as the page names it: "Running" for one approved (or automatic) and not finished yet.
 * @param {McpAction} action
 * @returns {{ label: string, tone: 'waiting' | 'running' | 'good' | 'bad' | 'neutral' }}
 */
export function statusOf(action) {
  if (action.status === 'pending' && action.running) return { label: 'Running', tone: 'running' };
  const label = STATUS_LABELS[action.status] ?? oneLine(action.status || 'unknown', 40);
  if (action.status === 'pending' || action.status === 'awaiting_upload') return { label, tone: 'waiting' };
  if (action.status === 'executed') return { label, tone: 'good' };
  if (action.status === 'failed' || action.status === 'denied') return { label, tone: 'bad' };
  return { label, tone: 'neutral' };
}

/** @type {Record<string, string>} */
const CREDENTIALS = {
  session: 'browser sign-in',
  api: 'API token',
  delegated: 'delegated token',
  cli: 'CLI sign-in',
  external: 'identity provider token',
};

/**
 * Who asked, as one line: the user (or service account), then the client and agent when set, then the credential.
 * @param {McpAction} action
 */
export function callerText(action) {
  const who = `${action.principal_kind === 'service' ? 'service account ' : ''}${oneLine(action.username || action.user_id, 80)}`;
  const via = [
    action.client_label ? `client ${oneLine(action.client_label, 80)}` : '',
    action.agent_name ? `agent ${oneLine(action.agent_name, 80)}` : '',
    CREDENTIALS[action.credential_kind] ?? (action.credential_kind ? oneLine(action.credential_kind, 20) : ''),
  ].filter(Boolean);
  return via.length ? `${who} (${via.join(', ')})` : who;
}

/**
 * A timestamp in the browser's locale, or '' for none (or one that doesn't parse, shown as it came).
 * @param {string | null} value
 */
export function formatTime(value) {
  if (!value) return '';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? oneLine(value, 40) : date.toLocaleString();
}

/**
 * The plain message for a failed decision, by its HTTP status (the server's own explanation follows it when given).
 * @param {number | undefined} status
 */
export function decisionProblem(status) {
  switch (status) {
    case 403:
      return "You can't decide this action: deciding takes a browser sign-in and mcp:ApproveActions in its project.";
    case 404:
      return 'This action is not there any more, or not in a project you can see now.';
    case 409:
      return 'This action is not waiting for a decision any more: someone else may have decided it, it may be running or expired, or write tools are off (then it can only be rejected).';
    case 422:
      return 'The note was not accepted: it can be up to 2,000 characters.';
    default:
      return "The decision couldn't be made.";
  }
}

// --- the agent run behind an action ---------------------------------------------------------------------------------

/**
 * @typedef {object} RunCall one of the run's tool calls (what the agent, or its output handler, did)
 * @property {string} tool
 * @property {string} status
 * @property {number | null} attempt
 * @property {number | null} actionId the MCP action the call queued, if it queued one
 * @property {boolean} byHandler made by the agent's output handler, not the model
 * @property {string | null} error
 * @property {unknown} arguments the call's arguments (secret-looking values are masked by the agents service)
 */

/**
 * @typedef {object} AgentRun
 * @property {string} agentName
 * @property {string} status
 * @property {RunCall[]} calls in order; records with no tool (a handler's summary of itself) are left out
 * @property {number} skipped how many such records were left out
 */

/**
 * The parts of a run (GET /api/agent-runs/{id}) the approval page shows, or null if it isn't shaped like a run.
 * @param {unknown} raw
 * @returns {AgentRun | null}
 */
export function parseRun(raw) {
  if (!isRecord(raw)) return null;
  const records = Array.isArray(raw.tool_calls) ? raw.tool_calls : [];
  /** @type {RunCall[]} */
  const calls = [];
  let skipped = 0;
  for (const rec of records) {
    if (!isRecord(rec) || typeof rec.tool !== 'string' || rec.tool === '') {
      skipped += 1;
      continue;
    }
    calls.push({
      tool: rec.tool,
      status: str(rec.status),
      attempt: Number.isSafeInteger(rec.attempt) ? /** @type {number} */ (rec.attempt) : null,
      actionId: Number.isSafeInteger(rec.action_id) ? /** @type {number} */ (rec.action_id) : null,
      byHandler: rec.by === 'handler',
      error: strOrNull(rec.error),
      arguments: rec.arguments,
    });
  }
  return { agentName: str(raw.agent_name), status: str(raw.status), calls, skipped };
}
