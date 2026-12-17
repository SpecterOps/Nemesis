import { contextState, formatCost, formatTokens } from './chatUsage.js';

/** @import { ChatTotals } from './chatApi.js' */

// Blue while there is room, amber from 60% of the limit, red from 85% (chatUsage.js)
const TONES = {
  ok: { bar: 'bg-blue-500', text: 'text-gray-700 dark:text-gray-300' },
  warn: { bar: 'bg-amber-500', text: 'text-amber-700 dark:text-amber-400' },
  danger: { bar: 'bg-red-500', text: 'text-red-700 dark:text-red-400' },
  full: { bar: 'bg-red-600', text: 'text-red-700 dark:text-red-400' },
};

const NOTES = {
  warn: 'Long chat: replies get slower and cost more. Consider starting a new chat.',
  danger: 'This chat is almost full: replies are slow and costly. Start a new chat soon.',
  full: 'This chat is full and takes no more messages.',
};

/**
 * The chat's token and cost bar: how much of the context limit the last request used, and the chat's totals.
 * @param {{ contextTokens: number, maxContextTokens: number, totals: ChatTotals }} props
 */
const ChatUsageBar = ({ contextTokens, maxContextTokens, totals }) => {
  const { level, percent } = contextState(contextTokens, maxContextTokens);
  const tone = TONES[level];
  const note = level === 'ok' ? null : NOTES[level];
  // A cost with no price known for some requests is a lower bound; one with no figure at all is unknown
  const cost = totals.cost_incomplete && !totals.cost ? 'unknown' : formatCost(totals.cost, { estimated: totals.cost_estimated });
  let costTitle;
  if (totals.cost_incomplete) costTitle = 'Some requests have no known price: the real cost is higher.';
  else if (totals.cost_estimated) costTitle = "Estimated from the model's price: the gateway reported no cost.";

  return (
    <div data-level={level} aria-label="Chat usage" role="group" className="px-1 pb-2 pt-3 border-t border-gray-200 dark:border-gray-700">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1 text-xs">
        <span className={tone.text} title={`${contextTokens.toLocaleString()} of ${maxContextTokens.toLocaleString()} tokens in the last request`}>
          Context <strong className="font-semibold">{formatTokens(contextTokens)} / {formatTokens(maxContextTokens)}</strong>
        </span>
        <span className="text-gray-600 dark:text-gray-400 flex flex-wrap gap-x-4">
          <span title={`${totals.input_tokens.toLocaleString()} input tokens in all this chat's requests`}>In {formatTokens(totals.input_tokens)}</span>
          <span title={`${totals.output_tokens.toLocaleString()} output tokens`}>Out {formatTokens(totals.output_tokens)}</span>
          <span title={costTitle} className={costTitle ? 'cursor-help' : undefined}>
            {cost}{totals.cost_incomplete && totals.cost ? '+' : ''}
            {totals.cost_incomplete && <span className="ml-1 text-amber-700 dark:text-amber-400">(some requests unpriced)</span>}
          </span>
        </span>
      </div>
      <div
        role="progressbar" aria-label="Context used" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(percent)}
        className="mt-1.5 h-1 w-full overflow-hidden rounded-full bg-gray-200 dark:bg-gray-700"
      >
        <div className={`h-full rounded-full transition-all duration-300 ${tone.bar}`} style={{ width: `${percent}%` }} />
      </div>
      {note && <p role="note" className={`mt-1.5 text-xs ${level === 'warn' ? 'text-gray-500 dark:text-gray-400' : tone.text}`}>{note}</p>}
    </div>
  );
};

export default ChatUsageBar;
