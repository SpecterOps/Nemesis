// "Limits & budget" of the agent page: what one run may use, how many may run, and what the agent may spend.
import { labelClass } from '@/components/Access/shared';

import { BLOCK, BLOCK_TITLE, HELP, Problems, SMALL_INPUT, useDraftFields } from './agentFormParts.jsx';

/** @typedef {import('./agentFormParts.jsx').TabProps} TabProps */

const LIMITS = [
  ['max_attempts', 'Attempts'], ['max_requests', 'Model requests'], ['max_total_tokens', 'Total tokens'],
  ['max_tool_calls', 'Tool calls'], ['timeout_seconds', 'Timeout (seconds)'], ['max_concurrent_runs', 'Concurrent runs'],
  ['max_runs_per_hour', 'Runs per hour'],
];

// The chatbot's definition: the one a chat answers with, and the only one that may set max_context_tokens
export const CHATBOT = 'chatbot';

/** @param {number} n */
const grouped = (n) => n.toLocaleString('en-US');

/**
 * The context limit field's placeholder: the value in effect when the field is empty (the gateway's, else the setting's).
 * @param {import('./agentSettings.js').ContextLimit | null} limit
 */
const contextPlaceholder = (limit) => {
  if (!limit) return '';
  if (limit.model_input_tokens) return `${grouped(limit.model_input_tokens)} (the model's limit, from the gateway)`;
  return `${grouped(limit.default_tokens)} (CHAT_DEFAULT_CONTEXT_TOKENS)`;
};

/** @param {TabProps & { contextLimit?: import('./agentSettings.js').ContextLimit | null }} props */
const AgentLimitsTab = ({ draft, onChange, problems, idPrefix, contextLimit = null }) => {
  const { id, set, num } = useDraftFields(draft, onChange, idPrefix);
  const limits = typeof draft.limits === 'object' && draft.limits !== null ? /** @type {Record<string, unknown>} */ (draft.limits) : {};
  const budget = typeof draft.budget === 'object' && draft.budget !== null ? /** @type {Record<string, unknown>} */ (draft.budget) : {};

  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
      <section className={BLOCK} aria-label="Limits block">
        <h3 className={BLOCK_TITLE}>Limits</h3>
        <p className={HELP}>Empty: the deployment&apos;s default.</p>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {LIMITS.map(([key, label]) => (
            <div key={key}>
              <label htmlFor={id(key)} className={labelClass}>{label}</label>
              <input
                id={id(key)} type="number" min={1} value={num(key, limits)} className={SMALL_INPUT}
                onChange={(e) => {
                  const next = { ...limits };
                  if (e.target.value === '') delete next[key];
                  else next[key] = Number(e.target.value);
                  set('limits', next);
                }}
              />
            </div>
          ))}
        </div>
        {draft.name === CHATBOT && (
          <div className="mt-4 max-w-xs">
            <label htmlFor={id('max_context_tokens')} className={labelClass}>Context limit (tokens)</label>
            <input
              id={id('max_context_tokens')} type="number" min={1000} max={10_000_000} value={num('max_context_tokens', limits)} className={SMALL_INPUT}
              placeholder={contextPlaceholder(contextLimit)}
              onChange={(e) => {
                const next = { ...limits };
                if (e.target.value === '') delete next.max_context_tokens;
                else next.max_context_tokens = Number(e.target.value);
                set('limits', next);
              }}
            />
            <p className={HELP}>
              The size of one chat request: a chat that reaches it takes no more messages. Empty: the model&apos;s input
              limit if the gateway reports one, else {contextLimit ? grouped(contextLimit.default_tokens) : '250,000'} (CHAT_DEFAULT_CONTEXT_TOKENS).
            </p>
          </div>
        )}
        <Problems messages={problems.limits} />
      </section>
      <section className={`${BLOCK} self-start`} aria-label="Budget block">
        <h3 className={BLOCK_TITLE}>Budget</h3>
        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor={id('max_budget')} className={labelClass}>Budget (USD)</label>
            <input
              id={id('max_budget')} type="number" min={0} step="any" value={num('max_budget', budget)} className={SMALL_INPUT}
              onChange={(e) => {
                const next = { ...budget };
                if (e.target.value === '') delete next.max_budget;
                else next.max_budget = Number(e.target.value);
                set('budget', next);
              }}
            />
          </div>
          <div>
            <label htmlFor={id('budget_duration')} className={labelClass}>Budget period</label>
            <input
              id={id('budget_duration')} type="text" placeholder="30d" value={typeof budget.budget_duration === 'string' ? budget.budget_duration : ''} className={SMALL_INPUT}
              onChange={(e) => {
                const next = { ...budget };
                if (e.target.value === '') delete next.budget_duration;
                else next.budget_duration = e.target.value;
                set('budget', next);
              }}
            />
          </div>
        </div>
        <p className={HELP}>Empty: the deployment&apos;s default.</p>
        <Problems messages={problems.budget} />
      </section>
    </div>
  );
};

export default AgentLimitsTab;
