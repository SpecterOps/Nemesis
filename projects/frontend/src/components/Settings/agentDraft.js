// The pure parts of the agent editor's form: what a draft definition may hold (input kinds, placeholders, hooks),
// the checks the form makes before it saves, how the write policy follows the chosen tools, and which field a
// problem of the service's names. The service checks everything again at every save (agents/definitions.py).
import { toolKind, writeTools } from './agentPolicy.js';

/** A definition draft: the definition as the editor sends it. @typedef {Record<string, unknown>} Draft */

export const INPUT_KINDS = ['object_id', 'finding_id', 'source', 'text', 'report_data'];

// A plain literal: projects/agents/tests/test_frontend_placeholders.py checks it equals agents/definitions.py PLACEHOLDERS.
/** The placeholders a prompt template may use, per input kind (definitions.PLACEHOLDERS). */
export const PLACEHOLDERS = {
  object_id: ['object_id', 'file_name', 'file_path', 'mime_type', 'content', 'target_language', 'project'],
  finding_id: ['finding_id', 'finding_name', 'category', 'severity', 'object_id', 'file_path', 'summary', 'project'],
  source: ['source', 'project'],
  text: ['text', 'target_language'],
  report_data: ['report_data', 'report_type', 'source_name'],
};

// The hooks a UI-defined agent may pick (hooks.GENERIC_*), and the ones only built-in agents may
export const GENERIC_INPUT_BUILDERS = ['none', 'file_text', 'finding_summary'];
export const BUILTIN_INPUT_BUILDERS = ['finding_triage', 'report_data', 'translation_text'];
export const GENERIC_OUTPUT_HANDLERS = ['none', 'transform', 'findings'];
export const BUILTIN_OUTPUT_HANDLERS = ['triage', 'translation', 'credential_analysis'];

/**
 * The hooks to offer: the generic ones, every one for a built-in agent, and the one the draft has (so a value
 * the form doesn't know is kept, not lost).
 * @param {string[]} generic
 * @param {string[]} builtinOnly
 * @param {boolean} builtin
 * @param {unknown} current
 */
export function hookOptions(generic, builtinOnly, builtin, current) {
  const options = builtin ? [...generic, ...builtinOnly] : [...generic];
  if (typeof current === 'string' && current && !options.includes(current)) options.push(current);
  return options;
}

/**
 * The {name} placeholders a template uses.
 * @param {string} template
 */
export const templatePlaceholders = (template) => [...new Set([...template.matchAll(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g)].map((m) => m[1]))];

/**
 * The placeholders of TEMPLATE that INPUT_KIND doesn't fill.
 * @param {string} template
 * @param {unknown} inputKind
 */
export function unknownPlaceholders(template, inputKind) {
  const known = typeof inputKind === 'string' && Object.hasOwn(PLACEHOLDERS, inputKind)
    ? PLACEHOLDERS[/** @type {keyof typeof PLACEHOLDERS} */ (inputKind)]
    : [];
  return templatePlaceholders(template).filter((name) => !known.includes(name));
}

/** The trigger types the form offers (action_decided isn't built, so it isn't offered). */
export const TRIGGER_TYPES = ['manual', 'finding', 'file'];

/**
 * @param {Draft} draft
 * @returns {Record<string, unknown>[]}
 */
export const triggersOf = (draft) => (Array.isArray(draft.triggers) ? draft.triggers.filter((t) => typeof t === 'object' && t !== null) : []);

/**
 * The trigger of a type, as the form adds it.
 * @param {string} type
 */
export function newTrigger(type) {
  if (type === 'finding') return { type, categories: [], untriaged_only: true };
  if (type === 'file') return { type, mime_types: [], extensions: [], tags: [] };
  return { type };
}

// The server's limits on each list of a file trigger
export const MAX_FILTER_ITEMS = 100;
export const MAX_FILTER_LENGTH = 255;

/** @param {unknown} value */
const nonEmptyList = (value) => Array.isArray(value) && value.some((v) => typeof v === 'string' && v.trim() !== '');

/**
 * Whether a file trigger names something to match: mime types, extensions or tags.
 * @param {Record<string, unknown>} trigger
 */
export const fileTriggerHasFilter = (trigger) => ['mime_types', 'extensions', 'tags'].some((key) => nonEmptyList(trigger[key]));

/**
 * What a draft must fix before it can be saved: the guardrails of the triggers (the service checks the rest).
 * @param {Draft} draft
 * @returns {{ field: string, message: string }[]}
 */
export function draftProblems(draft) {
  /** @type {{ field: string, message: string }[]} */
  const problems = [];
  const triggers = triggersOf(draft);
  const hasAccount = typeof draft.service_account === 'string' && draft.service_account.trim() !== '';
  const needing = ['finding', 'file'].filter((type) => triggers.some((t) => t.type === type));
  if (needing.length > 0 && !hasAccount) {
    problems.push({ field: 'service_account', message: `A ${needing.join(' or ')} trigger starts runs with nobody behind them: it needs a service account to act as.` });
  }
  const file = triggers.find((t) => t.type === 'file');
  if (file) {
    if (!fileTriggerHasFilter(file)) {
      problems.push({ field: 'triggers', message: 'A file trigger needs at least one of mime types, extensions or tags, or it would match every file.' });
    }
    for (const [key, label] of /** @type {const} */ ([['mime_types', 'mime types'], ['extensions', 'extensions'], ['tags', 'tags']])) {
      const list = Array.isArray(file[key]) ? /** @type {unknown[]} */ (file[key]) : [];
      if (list.length > MAX_FILTER_ITEMS) {
        problems.push({ field: 'triggers', message: `A file trigger's ${label} may have at most ${MAX_FILTER_ITEMS} entries.` });
      }
      if (list.some((v) => typeof v !== 'string' || v.length < 1 || v.length > MAX_FILTER_LENGTH)) {
        problems.push({ field: 'triggers', message: `Each of a file trigger's ${label} must be 1 to ${MAX_FILTER_LENGTH} characters.` });
      }
    }
    if (draft.input_kind !== 'object_id') {
      problems.push({ field: 'triggers', message: "A file trigger starts runs on a file: the agent's input kind must be object_id." });
    }
  }
  return problems;
}

/**
 * Keep the write policy to the tools that need one: each write tool of the toolsets and of the output handler
 * has an entry (`approve` when it is new, the safe choice), and nothing else does.
 * @param {Draft} draft
 * @returns {Draft}
 */
export function reconcilePolicy(draft) {
  const old = typeof draft.write_policy === 'object' && draft.write_policy !== null ? /** @type {Record<string, unknown>} */ (draft.write_policy) : {};
  /** @type {Record<string, unknown>} */
  const policy = {};
  for (const { tool } of writeTools(draft)) policy[tool] = Object.hasOwn(old, tool) ? old[tool] : 'approve';
  return { ...draft, write_policy: policy };
}

/**
 * The toolsets with TOOL on or off for SERVER, in the order the definition had them (new tools at the end); a
 * server left with no tool is dropped.
 * @param {unknown} toolsets
 * @param {string} server
 * @param {string} tool
 * @param {boolean} on
 */
export function toggleTool(toolsets, server, tool, on) {
  const entries = Array.isArray(toolsets) ? /** @type {{ server: string, tools: string[] }[]} */ (toolsets) : [];
  const has = entries.some((e) => e.server === server);
  const next = (has ? entries : [...entries, { server, tools: [] }]).map((entry) => {
    if (entry.server !== server) return entry;
    const tools = entry.tools.filter((t) => t !== tool);
    return { ...entry, tools: on ? [...tools, tool] : tools };
  });
  return next.filter((e) => e.tools.length > 0);
}

/** The fields the form shows a problem under. */
export const FORM_FIELDS = [
  'name', 'display_name', 'description', 'model', 'input_kind', 'input_builder', 'output_handler', 'system_prompt',
  'prompt_template', 'toolsets', 'write_policy', 'allow_auto_after_untrusted_read', 'triggers', 'service_account',
  'limits', 'budget', 'output_schema', 'transform_type', 'transform_title',
];

/**
 * Sort the service's problems by the field each names: a message that starts with a field ("limits.max_requests:
 * ...", "prompt_template uses ...") or mentions one by name ("a file trigger needs a service_account") goes with
 * that field; the rest stay at the top. A `trigger` message goes with triggers, a `write tool` one with write_policy.
 * @param {string[]} problems
 * @returns {{ byField: Record<string, string[]>, general: string[] }}
 */
export function sortProblems(problems) {
  /** @type {Record<string, string[]>} */
  const byField = {};
  /** @type {string[]} */
  const general = [];
  for (const problem of problems) {
    const lead = /^([a-z_]+)/.exec(problem)?.[1];
    const mentioned = FORM_FIELDS.find((f) => new RegExp(`\\b${f}\\b`).test(problem));
    let field = lead && FORM_FIELDS.includes(lead) ? lead : mentioned;
    if (!field && /\btrigger\b/.test(problem)) field = 'triggers';
    if (!field && /\bwrite tool\b|\bwrite_policy\b/.test(problem)) field = 'write_policy';
    if (!field && /^(MCP server|'?\w+'? has no tool|a tool of)/.test(problem)) field = 'toolsets';
    if (field) (byField[field] ??= []).push(problem);
    else general.push(problem);
  }
  return { byField, general };
}

/**
 * Whether TOOL in toolsets is one the catalog doesn't know (kept in the picker so it can be unchecked).
 * @param {string} server
 * @param {string} tool
 */
export const isUnknownTool = (server, tool) => toolKind(server, tool) === null;
