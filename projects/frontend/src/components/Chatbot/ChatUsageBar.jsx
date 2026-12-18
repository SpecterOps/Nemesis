import { Info } from 'lucide-react';
import { useId, useState } from 'react';

import { contextState, formatCost, formatTokens } from './chatUsage.js';

/** @import { ChatTotals } from './chatApi.js' */

// Blue while there is room, amber from 60% of the limit, red from 85% (chatUsage.js)
const TONES = {
  ok: { bar: 'bg-blue-500', text: 'text-gray-600 dark:text-gray-400' },
  warn: { bar: 'bg-amber-500', text: 'text-amber-700 dark:text-amber-400' },
  danger: { bar: 'bg-red-500', text: 'text-red-700 dark:text-red-400' },
  full: { bar: 'bg-red-600', text: 'text-red-700 dark:text-red-400' },
};

const NOTES = {
  warn: 'Long chat: replies get slower and cost more — consider a new chat',
  danger: 'Almost full: replies are slow and costly — start a new chat soon',
  full: 'This chat is full and takes no more messages',
};

/**
 * The thin bar along the top edge of the input box: how much of the context limit the last request used. The box
 * clips it to its rounded corners.
 * @param {{ contextTokens: number, maxContextTokens: number }} props
 */
export const ContextBar = ({ contextTokens, maxContextTokens }) => {
  const { level, percent } = contextState(contextTokens, maxContextTokens);
  return (
    <div
      role="progressbar" aria-label="Context used" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(percent)}
      data-level={level}
      className="absolute inset-x-0 top-0 h-[3px] bg-gray-200 dark:bg-gray-700"
    >
      <div className={`h-full transition-all duration-300 ${TONES[level].bar}`} style={{ width: `${percent}%` }} />
    </div>
  );
};

/**
 * The "Connectors off" pill: the explanation is its title, and a popover that opens on hover, focus or click (Escape
 * closes it), so keyboard and touch users can read it too.
 * @param {{ explanation: string }} props
 */
export const ConnectorsOffPill = ({ explanation }) => {
  const [open, setOpen] = useState(false);
  const id = useId();
  return (
    <span className="relative inline-flex" onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)}>
      <button
        type="button"
        title={explanation}
        aria-describedby={id}
        aria-expanded={open}
        onClick={() => setOpen(true)}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onKeyDown={(e) => { if (e.key === 'Escape') setOpen(false); }}
        className="inline-flex items-center gap-1 rounded-full border border-gray-300 bg-gray-100 px-2 py-0.5 text-xs text-gray-700 hover:bg-gray-200 focus:outline-none focus:ring-2 focus:ring-blue-500 dark:border-gray-600 dark:bg-gray-800 dark:text-gray-300 dark:hover:bg-gray-700"
      >
        <Info className="h-3 w-3" aria-hidden="true" />
        Connectors off
      </button>
      <span
        id={id} role="tooltip"
        className={open ? 'absolute bottom-full left-0 z-20 mb-1 w-72 rounded-md border border-gray-200 bg-white p-2 text-xs text-gray-700 shadow-lg dark:border-gray-600 dark:bg-gray-800 dark:text-gray-200' : 'sr-only'}
      >
        {explanation}
      </span>
    </span>
  );
};

/**
 * The status line under the input: on the left the Connectors off pill and the note when the context is long, on the
 * right the context size and the chat's totals.
 * @param {{ contextTokens: number, maxContextTokens: number, totals: ChatTotals, connectorsNote?: string | null, busyNote?: string | null }} props
 */
const ChatUsageBar = ({ contextTokens, maxContextTokens, totals, connectorsNote = null, busyNote = null }) => {
  const { level } = contextState(contextTokens, maxContextTokens);
  const tone = TONES[level];
  const note = level === 'ok' ? null : NOTES[level];
  // A cost with no price known for some requests is a lower bound; one with no figure at all is unknown
  const cost = totals.cost_incomplete && !totals.cost ? 'unknown' : formatCost(totals.cost, { estimated: totals.cost_estimated });
  let costTitle;
  if (totals.cost_incomplete) costTitle = 'Some requests have no known price: the real cost is higher.';
  else if (totals.cost_estimated) costTitle = "Estimated from the model's price: the gateway reported no cost.";
  const dot = <span aria-hidden="true" className="text-gray-400 dark:text-gray-600">&middot;</span>;

  return (
    <div data-level={level} aria-label="Chat usage" role="group" className="mt-1 flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-1 text-xs">
      <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
        {connectorsNote && <ConnectorsOffPill explanation={connectorsNote} />}
        {note && <p role="note" className={tone.text}>{note}</p>}
        {busyNote && <p className="text-gray-500 dark:text-gray-400">{busyNote}</p>}
      </div>
      <div className="flex flex-wrap items-center gap-x-1.5 text-gray-500 dark:text-gray-400">
        <span className={level === 'ok' ? undefined : tone.text} title={`${contextTokens.toLocaleString()} of ${maxContextTokens.toLocaleString()} tokens in the last request`}>
          Context <strong className="font-semibold">{formatTokens(contextTokens)} / {formatTokens(maxContextTokens)}</strong>
        </span>
        {dot}
        <span title={`${totals.input_tokens.toLocaleString()} input tokens in all this chat's requests`}>In {formatTokens(totals.input_tokens)}</span>
        {dot}
        <span title={`${totals.output_tokens.toLocaleString()} output tokens`}>Out {formatTokens(totals.output_tokens)}</span>
        {dot}
        <span title={costTitle} className={costTitle ? 'cursor-help' : undefined}>
          {cost}{totals.cost_incomplete && totals.cost ? '+' : ''}
          {totals.cost_incomplete && <span className="ml-1 text-amber-700 dark:text-amber-400">(some requests unpriced)</span>}
        </span>
      </div>
    </div>
  );
};

export default ChatUsageBar;
