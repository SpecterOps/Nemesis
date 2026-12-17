// What the agents settings section shows and sends (GET/PUT /api/agents/definitions, /api/agents/pause): the shapes
// the agents service answers and the pure functions that turn them into text. Docs: docs/agents.md, "Controlling
// the agents". The only import is the API wrapper used by saveDefinition.
import { apiFetch, readError } from '@/utils/api';

/**
 * A definition as an editor sends it (and the service returns it). Only the fields the section reads are typed;
 * the rest travels as it is.
 * @typedef {{ name: string, display_name: string, description?: string, builtin?: boolean, enabled?: boolean,
 *   paused_reason?: string | null, service_account?: string | null, [field: string]: unknown }} AgentDefinition
 */

/**
 * The chatbot's context limit in effect (only on its view): `tokens` from `source` ('definition': its own limit;
 * 'gateway': the model's input limit; 'setting': CHAT_DEFAULT_CONTEXT_TOKENS), the gateway's limit (null: it reports
 * none) and the setting.
 * @typedef {{ tokens: number, source: 'definition' | 'gateway' | 'setting', model_input_tokens: number | null,
 *   default_tokens: number }} ContextLimit
 */

/**
 * @typedef {object} DefinitionView
 * @property {AgentDefinition} definition
 * @property {{ write_policy: Record<string, string>, write_permissions: string[], limits?: unknown, budget?: unknown,
 *   receives_untrusted_content?: boolean, context_limit?: ContextLimit } | null} effective null for a stored definition that no longer passes
 * @property {{ enabled: boolean | null, paused_reason: string | null, global_pause: string | null, runnable: boolean,
 *   dispatch: { can_dispatch: boolean, reason: string | null, created: number, checked_at: string } | null }} status
 * @property {{ spent: number | string | null, max_budget: number | string | null, budget_duration: string | null,
 *   source: string, error: string | null } | null} spend
 * @property {{ queued: number, running: number, recent: { window_hours: number, ended: number, failed: number,
 *   failure_rate: number | null } } | null} runs
 * @property {string[] | null} problems why a stored definition no longer passes (else null)
 */

/**
 * The global pause: on while the AGENTS_PAUSED setting or the switch is.
 * @typedef {{ paused: boolean, reason: string | null, setting: boolean,
 *   switch: { paused: boolean, reason: string | null, updated_by: string | null, updated_at: string | null } }} GlobalPause
 */

// What the database and runtime keep: an editor leaves them out, and the service ignores them
const SERVER_KEPT = ['builtin', 'paused_reason', 'created_at', 'updated_at', 'updated_by'];

/**
 * A definition as the editor's text: JSON without the fields the server keeps.
 * @param {Record<string, unknown>} definition
 */
export function editorText(definition) {
  const editable = Object.fromEntries(Object.entries(definition).filter(([key]) => !SERVER_KEPT.includes(key)));
  return JSON.stringify(editable, null, 2);
}

/**
 * What the editor's text holds: a JSON object, or why it isn't one. The service checks the rest (every problem
 * listed), so this only catches what can't be sent.
 * @param {string} text
 * @returns {{ ok: true, value: Record<string, unknown> } | { ok: false, error: string }}
 */
export function parseEditorText(text) {
  let value;
  try {
    value = JSON.parse(text);
  } catch (error) {
    return { ok: false, error: `This is not valid JSON: ${error instanceof Error ? error.message : String(error)}` };
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return { ok: false, error: 'The definition must be a JSON object.' };
  }
  return { ok: true, value };
}

/** The editor's text for a new agent: the least a UI-defined one needs. */
export const NEW_AGENT_TEXT = JSON.stringify(
  {
    name: 'my-agent',
    display_name: 'My agent',
    description: 'What it does',
    enabled: false,
    input_kind: 'object_id',
    input_builder: 'file_text',
    system_prompt: 'You are an analyst. Answer from the file only.',
    prompt_template: 'Describe this file.\n\n{content}',
    output_handler: 'none',
  },
  null,
  2,
);

/**
 * What saving a definition answered: the saved definition's view, or why not. A 422 brings every `problem`; a 403
 * names the permission that is missing (changing the service account needs users:Manage) in its `message`.
 * @typedef {{ ok: true, view: DefinitionView } | { ok: false, status: number | undefined, message: string,
 *   details?: string, problems?: string[] }} SaveOutcome
 */

/**
 * Save a definition (PUT to change one, POST to create one). Never rejects.
 * @param {'PUT' | 'POST'} method
 * @param {string} path
 * @param {Record<string, unknown>} definition
 * @param {(input: string, init: RequestInit) => Promise<Response>} [request] apiFetch
 * @returns {Promise<SaveOutcome>}
 */
export async function saveDefinition(method, path, definition, request = apiFetch) {
  try {
    const response = await request(path, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(definition),
    });
    if (response.ok) return { ok: true, view: /** @type {DefinitionView} */ (await response.json()) };
    const { message, details } = await readError(response);
    /** @type {string[] | undefined} */
    let problems;
    try {
      const body = /** @type {{ problems?: unknown }} */ (await response.clone().json());
      if (Array.isArray(body?.problems)) problems = body.problems.filter((p) => typeof p === 'string');
    } catch {
      // Not JSON: the message says what there is to say
    }
    return { ok: false, status: response.status, message, ...(details ? { details } : {}), ...(problems?.length ? { problems } : {}) };
  } catch (error) {
    return { ok: false, status: undefined, message: `Nemesis couldn't be reached. ${error instanceof Error ? error.message : ''}`.trim() };
  }
}

/**
 * The banner for a paused fleet: who paused it and what that means, or null when the agents are running. Either
 * source pauses every agent; the switch can't lift the setting.
 * @param {GlobalPause | null} pause
 * @returns {{ title: string, lines: string[] } | null}
 */
export function pauseBanner(pause) {
  if (!pause?.paused) return null;
  const { setting, switch: sw } = pause;
  /** Who flipped the switch, and why. */
  const by = [sw.updated_by && `by ${sw.updated_by}`, sw.updated_at && `on ${new Date(sw.updated_at).toLocaleString()}`]
    .filter(Boolean)
    .join(' ');
  const why = sw.reason ? `: ${sw.reason}` : '';
  /** @type {string[]} */
  const lines = ['No agent run starts and no trigger queues one. Queued runs wait.'];
  if (setting && sw.paused) {
    return {
      title: 'All agents are paused by the AGENTS_PAUSED setting and by the pause switch',
      lines: [
        `The switch was turned on${by ? ` ${by}` : ''}${why}.`,
        "Turning the switch off doesn't lift the setting: the agents stay paused until AGENTS_PAUSED is cleared and the agents service restarted.",
        ...lines,
      ],
    };
  }
  if (setting) {
    return {
      title: 'All agents are paused by the AGENTS_PAUSED setting',
      lines: [
        "The pause switch can't lift it: clear AGENTS_PAUSED and restart the agents service.",
        ...lines,
      ],
    };
  }
  return {
    title: 'All agents are paused by the pause switch',
    lines: [`It was turned on${by ? ` ${by}` : ''}${why}. Turn it off to let the agents run again.`, ...lines],
  };
}

/**
 * The failure rate of an agent's recent runs, in words.
 * @param {NonNullable<DefinitionView['runs']>['recent'] | undefined} recent
 */
export function failureText(recent) {
  if (!recent) return 'unknown';
  if (recent.ended === 0) return `no run ended in the last ${recent.window_hours} h`;
  const percent = recent.failure_rate === null ? 0 : Math.round(recent.failure_rate * 100);
  return `${recent.failed} of ${recent.ended} failed in the last ${recent.window_hours} h (${percent}%)`;
}

/** @param {number | string | null | undefined} amount */
const dollars = (amount) => {
  const n = Number(amount);
  return amount === null || amount === undefined || !Number.isFinite(n) ? null : `$${n.toFixed(n < 0.1 ? 4 : 2)}`;
};

/**
 * What an agent spent against its budget, in words ("$0.1234 of $10.00 per 30d").
 * @param {DefinitionView['spend']} spend
 */
export function spendText(spend) {
  if (!spend) return 'unknown';
  const spent = dollars(spend.spent) ?? 'unknown';
  const budget = dollars(spend.max_budget);
  if (!budget) return `${spent} spent, no budget`;
  return `${spent} of ${budget}${spend.budget_duration ? ` per ${spend.budget_duration}` : ''}`;
}

/**
 * What an agent's triggers start it on, in a few words for a table cell: "finding", "file: .txt, text/plain",
 * "manual"; "none" when it has no trigger.
 * @param {Record<string, unknown>} definition
 */
export function triggerSummary(definition) {
  const triggers = Array.isArray(definition.triggers) ? definition.triggers : [];
  const parts = triggers.flatMap((trigger) => {
    if (typeof trigger !== 'object' || trigger === null) return [];
    const type = String(trigger.type);
    if (type !== 'file') return [type];
    const filters = ['extensions', 'mime_types', 'tags']
      .flatMap((key) => (Array.isArray(trigger[key]) ? trigger[key].filter((v) => typeof v === 'string') : []));
    const shown = filters.slice(0, 3).join(', ');
    return [filters.length > 0 ? `file: ${shown}${filters.length > 3 ? ', ...' : ''}` : 'file'];
  });
  return parts.length > 0 ? parts.join(' · ') : 'none';
}

/**
 * The state of an agent as one word and why: a stored definition that no longer passes is "broken", else "disabled"
 * when it is switched off, "paused" (with the reason) when something paused it, else "enabled".
 * @param {DefinitionView} view
 * @returns {{ state: 'broken' | 'disabled' | 'paused' | 'enabled', reason: string | null }}
 */
export function agentState(view) {
  if (view.problems) return { state: 'broken', reason: view.problems[0] ?? null };
  const reason = view.status.paused_reason ?? view.definition.paused_reason ?? null;
  if (view.status.enabled === false) return { state: 'disabled', reason: null };
  if (reason) return { state: 'paused', reason };
  return { state: 'enabled', reason: null };
}

/**
 * Failures of the recent runs for a table cell: "3 of 10", "none" when no run ended, "-" when unknown.
 * @param {NonNullable<DefinitionView['runs']>['recent'] | undefined} recent
 */
export function failuresShort(recent) {
  if (!recent) return '-';
  return recent.ended === 0 ? 'none' : `${recent.failed} of ${recent.ended}`;
}

/**
 * Spend against budget for a table cell ("$0.50 of $10.00"), without the period.
 * @param {DefinitionView['spend']} spend
 */
export function spendShort(spend) {
  if (!spend) return '-';
  return spendText({ ...spend, budget_duration: null });
}
