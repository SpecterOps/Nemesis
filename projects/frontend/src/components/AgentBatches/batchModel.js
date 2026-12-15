// What the agents service's batch routes answer (POST /api/agents/{name}/batches, GET /api/agent-batches,
// GET /api/agent-batches/{id}, POST /api/agent-batches/{id}/cancel) and the small pure functions the dialog and the
// pages build on. Docs: docs/agents.md, "Batches". Its only import is pure, so it runs in any test.
import { missingStartPermissions } from '@/utils/agentAccess.js';

/** @typedef {'running' | 'completed' | 'cancelled' | 'stopped'} BatchStatus */
/** @typedef {'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled' | 'budget_exceeded' | 'skipped'} RunStatus */
/** @typedef {'object_id' | 'finding_id'} BatchInputKind */

/** A batch's runs counted by status. @typedef {Record<RunStatus, number>} RunCounts */

/**
 * A batch as the list shows it. `selection` is what the request gave (the filter or the explicit ids) plus `rerun`;
 * its text comes from files and findings only through the operator's own filter, but render it as text anyway.
 * @typedef {object} AgentBatch
 * @property {string} id
 * @property {string} agent_name
 * @property {string} started_by
 * @property {string} project_id the id of the project it runs in
 * @property {Record<string, unknown>} selection
 * @property {number} total runs created
 * @property {BatchStatus} status computed on read
 * @property {string | null} stopped_reason why a `stopped` batch is stopped
 * @property {RunCounts} runs
 * @property {string} created_at
 */

/**
 * A failed run of a batch (the detail lists the first 20).
 * @typedef {object} BatchFailure
 * @property {string} run_id
 * @property {string} status failed or budget_exceeded
 * @property {string | null} error_kind
 * @property {string | null} error
 * @property {string | null} object_id
 * @property {number | null} finding_id
 * @property {string | null} finished_at
 */

/**
 * A batch in full: its first failed runs (only runs the caller may see), and whether the caller may cancel it now
 * (it is running or stopped, and they hold its agent's run permission in its project).
 * @typedef {AgentBatch & { failures: BatchFailure[], can_cancel: boolean }} AgentBatchDetail
 */
/** @typedef {{ batches: AgentBatch[], limit: number, offset: number, has_more: boolean }} AgentBatchPage */
/** What cancelling answered. @typedef {{ cancelled_runs: number, still_running: number }} CancelOutcome */

/**
 * The worst-case spend of a preview. `price` is null (with `price_unavailable` saying why) when LiteLLM's prices
 * can't be read.
 * @typedef {{ model: string, tokens_per_run: number, tokens: number, price_per_token: number | null,
 *   price: number | null, currency: string, price_unavailable: string | null }} WorstCase
 */

/**
 * What a dry run answers (200).
 * @typedef {object} BatchPreview
 * @property {string} agent
 * @property {string} project_id the id of the project it runs in
 * @property {number} matched
 * @property {number} skipped_done
 * @property {number} not_visible
 * @property {number} would_create
 * @property {number} max_batch_size
 * @property {boolean} over_limit
 * @property {WorstCase} worst_case
 */

/** What creating answered (201). @typedef {{ batch_id: string, agent: string, project_id: string, total: number, status: BatchStatus }} BatchCreated */

/** The batch statuses a filter offers. @type {readonly BatchStatus[]} */
export const BATCH_STATUSES = ['running', 'stopped', 'completed', 'cancelled'];

/** The run statuses of a batch's progress bar, in the order a run goes through them. @type {readonly RunStatus[]} */
export const PROGRESS_STATUSES = ['succeeded', 'running', 'queued', 'failed', 'budget_exceeded', 'cancelled', 'skipped'];

/** Batches on a page of the list. */
export const PAGE_SIZE = 50;

/** How often a batch that is still going is read again. */
export const POLL_MS = 3000;

/** A batch in one of these can still change (a stopped one when its agent is resumed). @param {string} status */
export const isBatchLive = (status) => status === 'running' || status === 'stopped';

/** The page of a batch. @param {string} batchId */
export const batchPagePath = (batchId) => `/agent-batches/${encodeURIComponent(batchId)}`;

/** The Agent Runs list of one batch's runs. @param {string} batchId */
export const batchRunsPath = (batchId) => `/agent-runs?batch_id=${encodeURIComponent(batchId)}`;

/**
 * The path of a list request: the filters that are set, then the page.
 * @param {{ agent?: string, status?: string, offset?: number, limit?: number }} query
 */
export function batchesPath({ agent, status, offset = 0, limit = PAGE_SIZE }) {
  const params = new URLSearchParams();
  if (agent?.trim()) params.set('agent', agent.trim());
  if (status) params.set('status', status);
  params.set('limit', String(limit));
  if (offset > 0) params.set('offset', String(offset));
  return `/api/agent-batches?${params}`;
}

/** What a status is called on screen. @param {string} status */
export const statusLabel = (status) => status.replace(/_/g, ' ');

/**
 * A batch's progress from its run counts: the runs that ended (any way but queued and running) of the total, and
 * each status's share for a bar.
 * @param {Partial<RunCounts> | undefined} runs
 */
export function progressOf(runs) {
  const counts = PROGRESS_STATUSES.map((status) => ({ status, count: runs?.[status] ?? 0 }));
  const total = counts.reduce((sum, c) => sum + c.count, 0);
  const finished = total - (runs?.queued ?? 0) - (runs?.running ?? 0);
  return {
    total,
    finished,
    segments: counts.map((c) => ({ ...c, percent: total > 0 ? (c.count / total) * 100 : 0 })),
  };
}

/** @param {unknown} value */
const listText = (value) => (Array.isArray(value) ? value.join(', ') : String(value));

/** What a selection field is called in the text. @type {Record<string, string>} */
const FIELD_LABELS = {
  source: 'source',
  path_prefix: 'path starts with',
  extensions: 'extensions',
  mime_types: 'MIME types',
  tags: 'tags',
  categories: 'categories',
  min_severity: 'severity at least',
  triage_values: 'triage',
};

/**
 * A batch's selection as text: "source: host1; extensions: txt, md; rerun", or "12 files chosen by id".
 * @param {Record<string, unknown> | null | undefined} selection
 */
export function selectionText(selection) {
  if (!selection) return 'everything in the project';
  const parts = [];
  if (Array.isArray(selection.object_ids)) parts.push(`${selection.object_ids.length.toLocaleString()} files chosen by id`);
  else if (Array.isArray(selection.finding_ids)) parts.push(`${selection.finding_ids.length.toLocaleString()} findings chosen by id`);
  else {
    for (const [key, label] of Object.entries(FIELD_LABELS)) {
      const value = selection[key];
      if (value !== undefined && value !== null && !(Array.isArray(value) && value.length === 0)) {
        parts.push(`${label}: ${listText(value)}`);
      }
    }
    if (typeof selection.has_findings === 'boolean') parts.push(selection.has_findings ? 'with findings' : 'without findings');
    if (selection.untriaged_only === true) parts.push('untriaged only');
    if (parts.length === 0) parts.push('everything in the project');
  }
  if (selection.rerun === true) parts.push('rerun');
  return parts.join('; ');
}

/**
 * The agent definitions the dialog offers for an input kind: only those that take it and that the user may start
 * (utils/agentAccess: the agent's run permission, the permissions its writes need, and the one that opens its items,
 * files:View or findings:View), each with the reason it can't be chosen now (null when it can). A reason is about
 * the agent's state only: the fleet is paused, disabled, paused, or can't run (a stored definition that no longer
 * passes). An agent the user lacks a permission for is left out: it is not theirs to run.
 * @param {import('../Settings/agentSettings.js').DefinitionView[]} views
 * @param {BatchInputKind} inputKind
 * @param {(...names: string[]) => boolean} can
 * @returns {{ name: string, label: string, reason: string | null }[]}
 */
export function agentChoices(views, inputKind, can) {
  return views
    .filter((view) => view.definition.input_kind === inputKind && missingStartPermissions(view, can).length === 0)
    .map((view) => {
      const { definition, status, effective } = view;
      const label = definition.display_name || definition.name;
      /** @type {string | null} */
      let reason = null;
      if (status.global_pause) reason = `all agents are paused (${status.global_pause})`;
      else if (definition.enabled === false || status.enabled === false) reason = 'disabled';
      else if (status.paused_reason ?? definition.paused_reason) reason = `paused: ${status.paused_reason ?? definition.paused_reason}`;
      else if (!effective || !status.runnable) reason = "can't run (its definition has problems)";
      return { name: definition.name, label, reason };
    });
}

/**
 * The fields of the dialog that refine a filter selection (everything as the user typed it).
 * @typedef {object} RefineFields
 * @property {string} pathPrefix
 * @property {string} extensions comma-separated
 * @property {string} mimeTypes comma-separated
 * @property {string} tags comma-separated
 * @property {'' | 'true' | 'false'} hasFindings
 * @property {string} categories comma-separated
 * @property {string} minSeverity 0 to 10, or ''
 * @property {boolean} untriagedOnly
 * @property {string[]} triageValues
 */

/** @type {RefineFields} */
export const NO_FIELDS = {
  pathPrefix: '', extensions: '', mimeTypes: '', tags: '', hasFindings: '', categories: '', minSeverity: '',
  untriagedOnly: false, triageValues: [],
};

/** The latest-triage values a finding filter offers. */
export const TRIAGE_VALUES = ['true_positive', 'false_positive', 'needs_review', 'not_triaged', 'error'];

/** @param {string} text @returns {string[]} */
export const splitList = (text) => text.split(',').map((s) => s.trim()).filter(Boolean);

/**
 * What the dialog starts from: explicit ids picked in a list, or a filter (the source).
 * @typedef {{ objectIds?: string[], findingIds?: number[], filter?: { source?: string } }} InitialSelection
 */

/**
 * The `selection` of a batch request. Explicit ids take no filter beside them, so the refining fields are ignored for
 * them; for a filter, blank fields are left out (an empty selection matches everything in the project).
 * @param {BatchInputKind} inputKind
 * @param {InitialSelection} initial
 * @param {RefineFields} fields
 * @returns {Record<string, unknown>}
 */
export function buildSelection(inputKind, initial, fields) {
  if (inputKind === 'object_id' && initial.objectIds?.length) return { object_ids: initial.objectIds };
  if (inputKind === 'finding_id' && initial.findingIds?.length) return { finding_ids: initial.findingIds };
  /** @type {Record<string, unknown>} */
  const selection = {};
  if (initial.filter?.source) selection.source = initial.filter.source;
  if (inputKind === 'object_id') {
    if (fields.pathPrefix.trim()) selection.path_prefix = fields.pathPrefix.trim();
    for (const [key, text] of /** @type {const} */ ([['extensions', fields.extensions], ['mime_types', fields.mimeTypes], ['tags', fields.tags]])) {
      const values = splitList(text);
      if (values.length) selection[key] = values;
    }
    if (fields.hasFindings) selection.has_findings = fields.hasFindings === 'true';
  } else {
    const categories = splitList(fields.categories);
    if (categories.length) selection.categories = categories;
    if (fields.minSeverity.trim() !== '') selection.min_severity = Number(fields.minSeverity);
    if (fields.untriagedOnly) selection.untriaged_only = true;
    if (fields.triageValues.length) selection.triage_values = fields.triageValues;
  }
  return selection;
}

/**
 * Whether the dialog starts from ids picked in a list (so it has no filter fields).
 * @param {BatchInputKind} inputKind
 * @param {InitialSelection} initial
 */
export const isExplicit = (inputKind, initial) =>
  inputKind === 'object_id' ? Boolean(initial.objectIds?.length) : Boolean(initial.findingIds?.length);

/**
 * The body of POST /api/agents/{name}/batches. `target_language` is the translator's input.
 * @param {{ selection: Record<string, unknown>, rerun: boolean, targetLanguage?: string, dryRun: boolean }} options
 */
export function batchRequest({ selection, rerun, targetLanguage, dryRun }) {
  /** @type {Record<string, unknown>} */
  const input = {};
  if (targetLanguage?.trim()) input.target_language = targetLanguage.trim();
  return { selection, input, rerun, dry_run: dryRun };
}

/** A dollar amount: 4 decimals under $0.10, else 2. @param {number} amount */
export const dollars = (amount) => `$${amount < 0.1 ? amount.toFixed(4) : amount.toFixed(2)}`;

/**
 * A preview's worst-case spend as text: the tokens, then the price or why there is none.
 * @param {WorstCase} worst
 */
export function worstCaseText(worst) {
  const tokens = `${worst.tokens.toLocaleString()} tokens`;
  if (worst.price !== null && worst.price !== undefined) return `${tokens}, at most ${dollars(worst.price)}`;
  return `${tokens}; the price is unavailable${worst.price_unavailable ? `: ${worst.price_unavailable}` : ''}`;
}
