// The chat API (docs/chatbot.md "Chat API"): a user's own chats in the active project, kept on the server.
import { apiFetch, readError } from '@/utils/api';

/** How often a chat whose turn is still being answered (started elsewhere or before a reload) is read again */
export const TURN_POLL_MS = 3000;

/**
 * A chat as the list shows it (GET /api/chat/sessions).
 * @typedef {object} ChatSummary
 * @property {string} id
 * @property {string} title
 * @property {{ kind: 'file' | 'finding', id: string | number } | null} context
 * @property {boolean} from_summary
 * @property {string} updated_at
 */

/**
 * Totals of a chat's usage; the cost is LiteLLM's figure, else estimated from the model's price, else incomplete.
 * @typedef {{ input_tokens: number, output_tokens: number, cost: number | null, cost_estimated: boolean,
 *   cost_incomplete: boolean }} ChatTotals
 */

/**
 * A turn as stored (GET /api/chat/sessions/{id}).
 * @typedef {object} StoredTurn
 * @property {number} sequence
 * @property {'succeeded' | 'failed'} status
 * @property {string} message what was asked
 * @property {string} reply all the text of the turn (kept for older readers)
 * @property {{ id?: string, tool: string, args?: string, ok: boolean | null }[]} tools
 * @property {({ kind: 'note', text: string } | { kind: 'tool', id?: string, tool: string, args?: string, ok: boolean | null })[]} [steps] the working notes and tool calls, in order
 * @property {string} [answer] the text after the last tool call
 * @property {string | null} error_code
 * @property {string | null} error
 */

/**
 * A chat with its turns.
 * @typedef {object} ChatSession
 * @property {string} id
 * @property {string} [project_id]
 * @property {string} title
 * @property {{ kind: 'file' | 'finding', id: string | number, label?: string } | null} context label: the file's or finding's name, as the service resolved it when the chat was made
 * @property {boolean} from_summary
 * @property {ChatTotals} totals
 * @property {number} last_context_tokens the size of the chat's last request
 * @property {number} max_context_tokens
 * @property {boolean} context_full
 * @property {{ at: string | null, reason: string | null } | null} connectors_withheld
 * @property {StoredTurn[]} [messages] only when the chat is read (not from the list or on creation)
 * @property {boolean} [turn_running] only when the chat is read: a message of it is still being answered
 */

/** A request the chat API refused: its HTTP status, its `code` (context_full, turn_in_progress, ...) and its explanation. */
export class ChatRefusal extends Error {
  /** @param {string} message @param {number} status @param {string | undefined} code @param {string | undefined} details */
  constructor(message, status, code, details) {
    super(message);
    this.name = 'ChatRefusal';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

/**
 * The refusal a non-OK RESPONSE is: JSON `{detail, code}`.
 * @param {Response} response
 */
export async function refusalOf(response) {
  const { message, details } = await readError(response);
  /** @type {string | undefined} */
  let code;
  try {
    const body = await response.clone().json();
    if (typeof body?.code === 'string') code = body.code;
    else if (typeof body?.detail?.code === 'string') code = body.detail.code;
  } catch {
    // Not JSON
  }
  return new ChatRefusal(message, response.status, code, details);
}

/**
 * Call the chat API; throws a ChatRefusal for an answer that isn't OK.
 * @param {string} path
 * @param {{ method?: string, body?: unknown, signal?: AbortSignal }} [options]
 */
async function chatFetch(path, { method = 'GET', body, signal } = {}) {
  const response = await apiFetch(path, {
    method,
    signal,
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) throw await refusalOf(response);
  return response;
}

/** @param {{ limit: number, offset: number, signal?: AbortSignal }} options @returns {Promise<ChatSummary[]>} */
export async function listChats({ limit, offset, signal }) {
  const response = await chatFetch(`/api/chat/sessions?limit=${limit}&offset=${offset}`, { signal });
  return (await response.json()).sessions;
}

/** @param {string} id @param {AbortSignal} [signal] @returns {Promise<ChatSession>} */
export async function getChat(id, signal) {
  return (await chatFetch(`/api/chat/sessions/${encodeURIComponent(id)}`, { signal })).json();
}

/**
 * A new chat in the active project, opened from a page (CONTEXT) or from a summary of another chat (FROM_SESSION).
 * @param {{ context?: { kind: 'file' | 'finding', id: string | number }, from_session?: string }} body
 * @returns {Promise<ChatSession>}
 */
export async function createChat(body) {
  return (await chatFetch('/api/chat/sessions', { method: 'POST', body })).json();
}

/** @param {string} id */
export async function deleteChat(id) {
  await chatFetch(`/api/chat/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

/**
 * Send MESSAGE in chat ID. Resolves with the response, whose body is the event stream; throws a ChatRefusal when the
 * turn was refused before it started.
 * @param {string} id @param {string} message @param {AbortSignal} signal
 */
export async function sendChatMessage(id, message, signal) {
  return chatFetch(`/api/chat/sessions/${encodeURIComponent(id)}/messages`, { method: 'POST', body: { message }, signal });
}
