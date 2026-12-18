// The approval queue's REST routes (/api/mcp-actions), through the app's API helper (session token, active project).
import { apiJson } from '@/utils/api';

import { parseAction, parseActionPage, parseBulkOutcomes, parseRun } from './actionModel.js';

export const PAGE_SIZE = 50;

/**
 * @typedef {object} ActionFilters
 * @property {string} status 'all' (or '') for any
 * @property {string} tool '' for any
 * @property {string} user '' for any: a username or user id
 */

/**
 * One page of the actions the signed-in user may see, newest first: those with an id below BEFORE (null: the first).
 * @param {ActionFilters} filters
 * @param {number | null} before
 * @param {{ limit?: number, signal?: AbortSignal }} [options]
 */
export async function listActions(filters, before, { limit = PAGE_SIZE, signal } = {}) {
  const params = new URLSearchParams();
  if (filters.status && filters.status !== 'all') params.set('status', filters.status);
  if (filters.tool.trim()) params.set('tool', filters.tool.trim());
  if (filters.user.trim()) params.set('user', filters.user.trim());
  params.set('limit', String(limit));
  if (before !== null) params.set('before', String(before));
  return parseActionPage(await apiJson(`/api/mcp-actions?${params}`, { signal }));
}

/**
 * One action the signed-in user may see (GET /api/mcp-actions/{id}); rejects with apiJson's Error (404 when there is
 * none, or it isn't visible to this user).
 * @param {number} id
 * @param {{ signal?: AbortSignal }} [options]
 * @returns {Promise<import('./actionModel.js').McpAction | null>}
 */
export async function getAction(id, { signal } = {}) {
  return parseAction(await apiJson(`/api/mcp-actions/${id}`, { signal }));
}

/**
 * The agent run that queued an action (GET /api/agent-runs/{id}); rejects with apiJson's Error (404 when there is none
 * or the user may not see it, 403 when they may not look at runs).
 * @param {string} runId
 * @param {{ signal?: AbortSignal }} [options]
 */
export async function getRun(runId, { signal } = {}) {
  return parseRun(await apiJson(`/api/agent-runs/${encodeURIComponent(runId)}`, { signal }));
}

/**
 * How many actions wait for a decision (status pending, which includes the few that are running), for the badge.
 * @param {{ signal?: AbortSignal }} [options]
 */
export async function countWaiting({ signal } = {}) {
  const data = await apiJson('/api/mcp-actions?status=pending&limit=1', { signal });
  return parseActionPage(data).total;
}

/**
 * @param {string | undefined} note
 * @returns {{ note: string } | undefined}
 */
const noteBody = (note) => (note && note.trim() ? { note: note.trim() } : undefined);

/**
 * Approve or reject one action, with an optional NOTE. Resolves to the action as it ended; rejects with apiJson's
 * Error (its `status`: 403, 404, 409, 422).
 * @param {number} id
 * @param {boolean} approve
 * @param {string} [note]
 */
export async function decide(id, approve, note) {
  return parseAction(
    await apiJson(`/api/mcp-actions/${id}/${approve ? 'approve' : 'reject'}`, { method: 'POST', body: noteBody(note) }),
  );
}

/**
 * Approve or reject several actions, each on its own; resolves to each one's outcome.
 * @param {number[]} ids
 * @param {boolean} approve
 * @param {string} [note]
 */
export async function decideMany(ids, approve, note) {
  const body = { ids, ...(noteBody(note) ?? {}) };
  return parseBulkOutcomes(
    await apiJson(`/api/mcp-actions/${approve ? 'approve' : 'reject'}`, { method: 'POST', body }),
  );
}

// The badge and the page hear of each decision made here, so the count doesn't wait for its next refresh
const CHANGED = 'nemesis:mcp-actions-changed';

export const announceDecision = () => window.dispatchEvent(new Event(CHANGED));

/**
 * Call LISTENER after each decision made in this tab; returns the unsubscribe.
 * @param {() => void} listener
 */
export function onDecision(listener) {
  window.addEventListener(CHANGED, listener);
  return () => window.removeEventListener(CHANGED, listener);
}
