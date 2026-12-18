// What the agents service's run routes answer (GET /api/agent-runs, GET /api/agent-runs/{id}) and the small pure
// functions the pages build on. No imports, so it runs in any test.

/** @typedef {'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled' | 'budget_exceeded' | 'skipped'} RunStatus */

/**
 * A run as the list shows it (the detail adds the fields below it). Values from files (an error's text, an input)
 * are untrusted: render them as text.
 * @typedef {object} AgentRunSummary
 * @property {string} id
 * @property {string} agent_name
 * @property {string} trigger_type manual, finding, file, action_decided, batch
 * @property {string | null} trigger_key
 * @property {string | null} parent_run_id
 * @property {number} depth
 * @property {string | null} batch_id
 * @property {string} started_by 'trigger', or the username of whoever started it
 * @property {string | null} project_id the id of the project it works in (null: none)
 * @property {string | null} object_id
 * @property {number | null} finding_id
 * @property {RunStatus} status
 * @property {number} attempt
 * @property {number} max_attempts
 * @property {string | null} error_kind transient, model, limit, tool or internal
 * @property {string | null} error
 * @property {string} created_at
 * @property {string | null} started_at
 * @property {string | null} finished_at
 */

/**
 * What a run used. `cost` is in US dollars; `notes` are the runtime's remarks (e.g. tools that were not connected).
 * @typedef {{ requests?: number, input_tokens?: number, output_tokens?: number, total_tokens?: number,
 *   tool_calls?: number, cost?: number | string, notes?: string[] }} RunUsage
 */

/**
 * A run in full, with what the caller may do with it now (the server's word): `can_cancel` (it is queued or running
 * and they hold its agent's run permission in its project) and `can_rerun` (a re-run would start: the agent's run
 * permission and its writes' permissions in the run's project, and the agent neither disabled nor paused), and
 * `rerun_waits`: why the agent's state stops a re-run they may otherwise start (disabled, paused), else null.
 * @typedef {AgentRunSummary & { input: unknown, output: unknown, usage: RunUsage | null, tool_calls: unknown[] | null,
 *   definition_snapshot: unknown, can_cancel: boolean, can_rerun: boolean, rerun_waits?: string | null }} AgentRunDetail
 */

/** @typedef {{ runs: AgentRunSummary[], limit: number, offset: number, has_more: boolean }} AgentRunPage */

/** The statuses a filter offers, in the order a run goes through them. @type {readonly RunStatus[]} */
export const RUN_STATUSES = ['queued', 'running', 'succeeded', 'failed', 'cancelled', 'budget_exceeded', 'skipped'];

/** A run in one of these is still going to change. @type {readonly RunStatus[]} */
export const ACTIVE_STATUSES = ['queued', 'running'];

/** Runs on a page of the list. */
export const PAGE_SIZE = 50;

/** @param {{ status: string }} run */
export const isActive = (run) => run.status === 'queued' || run.status === 'running';

/** What a status is called on screen. @param {string} status */
export const statusLabel = (status) => status.replace(/_/g, ' ');

/**
 * The path of a list request: the filters that are set, then the page. A blank filter is left out.
 * @param {{ agent?: string, status?: string, objectId?: string, batchId?: string, offset?: number, limit?: number }} query
 */
export function runsPath({ agent, status, objectId, batchId, offset = 0, limit = PAGE_SIZE }) {
  const params = new URLSearchParams();
  if (agent?.trim()) params.set('agent', agent.trim());
  if (status) params.set('status', status);
  if (objectId) params.set('object_id', objectId);
  if (batchId) params.set('batch_id', batchId);
  params.set('limit', String(limit));
  if (offset > 0) params.set('offset', String(offset));
  return `/api/agent-runs?${params}`;
}

/** The page of a run. @param {string} runId */
export const runPagePath = (runId) => `/agent-runs/${encodeURIComponent(runId)}`;

/**
 * A value as the text to show: strings as they are, anything else pretty-printed JSON. Never HTML: callers render
 * the result as a text node.
 * @param {unknown} value
 */
export function prettyValue(value) {
  if (typeof value === 'string') return value;
  try {
    return JSON.stringify(value, null, 2) ?? String(value);
  } catch {
    return String(value);
  }
}

/**
 * What a run cost, in dollars: 4 decimals under $0.10, else 2. Null when the run recorded no cost.
 * @param {RunUsage | null | undefined} usage
 */
export function formatCost(usage) {
  const cost = Number(usage?.cost);
  if (usage?.cost === undefined || usage.cost === null || !Number.isFinite(cost)) return null;
  return `$${cost < 0.1 ? cost.toFixed(4) : cost.toFixed(2)}`;
}

/**
 * How long a run took (started to finished), or how long it has been going (to NOW); null before it started.
 * @param {{ started_at: string | null, finished_at: string | null }} run
 * @param {number} [now]
 */
export function formatDuration(run, now = Date.now()) {
  if (!run.started_at) return null;
  const end = run.finished_at ? Date.parse(run.finished_at) : now;
  const seconds = Math.max(0, Math.round((end - Date.parse(run.started_at)) / 1000));
  if (seconds < 60) return `${seconds} s`;
  const minutes = Math.floor(seconds / 60);
  return minutes < 60 ? `${minutes} min ${seconds % 60} s` : `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

/**
 * Who started a run and how, in words: "alice (manual)", "the dispatcher (finding trigger)".
 * @param {{ started_by: string, trigger_type: string, batch_id?: string | null }} run
 */
export function startedBy(run) {
  const who = run.started_by === 'trigger' ? 'a trigger' : run.started_by;
  return `${who} (${run.trigger_type}${run.batch_id ? ', in a batch' : ''})`;
}

/**
 * The error of a failed run as one line: its kind, then its message.
 * @param {{ error_kind: string | null, error: string | null }} run
 */
export function errorText(run) {
  if (!run.error_kind && !run.error) return null;
  return [run.error_kind && `${run.error_kind} error`, run.error].filter(Boolean).join(': ');
}
