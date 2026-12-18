// The tabs of the agent page and which tab each field of a definition belongs to, so a tab can show that it holds a
// problem (one the form found, or one the service's 422 named). No imports besides the draft checks.
import { draftProblems } from './agentDraft.js';

export const TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'basics', label: 'Basics' },
  { id: 'prompt', label: 'Prompt' },
  { id: 'tools', label: 'Tools & writes' },
  { id: 'triggers', label: 'Triggers' },
  { id: 'limits', label: 'Limits & budget' },
  { id: 'test', label: 'Test run' },
  { id: 'json', label: 'JSON' },
];

/** The tab a field is edited on. */
export const FIELD_TAB = {
  name: 'basics', display_name: 'basics', description: 'basics', model: 'basics', input_kind: 'basics',
  input_builder: 'basics', output_handler: 'basics', transform_type: 'basics', transform_title: 'basics',
  output_schema: 'basics', enabled: 'basics',
  system_prompt: 'prompt', prompt_template: 'prompt',
  toolsets: 'tools', write_policy: 'tools', allow_auto_after_untrusted_read: 'tools',
  triggers: 'triggers', service_account: 'triggers',
  limits: 'limits', budget: 'limits',
};

/**
 * The tabs that hold a problem: a form problem (the draft's own checks, and the blockers a field reports while its
 * text can't be used, such as invalid JSON in the output schema) or a field the service's 422 named.
 * @param {Record<string, unknown>} draft
 * @param {string[]} blockerKeys
 * @param {string[]} serverFields
 * @returns {Set<string>}
 */
export function tabsWithProblems(draft, blockerKeys, serverFields) {
  const fields = [...draftProblems(draft).map((p) => p.field), ...blockerKeys, ...serverFields];
  return new Set(fields.map((f) => FIELD_TAB[/** @type {keyof typeof FIELD_TAB} */ (f)]).filter(Boolean));
}
