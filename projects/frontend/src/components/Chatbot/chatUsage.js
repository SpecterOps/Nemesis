// The token and cost bar of a chat (plan D5.6): when the context warns, and how numbers are shown. No imports, so it
// runs in any test.

/** The share of the context limit from which the bar warns (amber) and from which it is urgent (red) */
export const WARN_PERCENT = 60;
export const DANGER_PERCENT = 85;

/**
 * How full a chat is: `ok` below 60% of the limit, `warn` from 60%, `danger` from 85%, `full` at the limit or over (the
 * chat takes no more messages). Whole-number comparisons, so the edges are exact. No limit known counts as `ok`.
 * @param {number} tokens the size of the chat's last request
 * @param {number} max the limit (max_context_tokens)
 * @returns {{ level: 'ok' | 'warn' | 'danger' | 'full', percent: number }} PERCENT is 0 to 100, for the bar's width
 */
export function contextState(tokens, max) {
  if (!(max > 0) || !(tokens > 0)) return { level: 'ok', percent: 0 };
  const percent = Math.min(100, (tokens / max) * 100);
  /** @type {'ok' | 'warn' | 'danger' | 'full'} */
  let level = 'ok';
  if (tokens >= max) level = 'full';
  else if (tokens * 100 >= max * DANGER_PERCENT) level = 'danger';
  else if (tokens * 100 >= max * WARN_PERCENT) level = 'warn';
  return { level, percent };
}

/** @param {number} value @param {number} digits */
const trimmed = (value, digits) => value.toFixed(digits).replace(/\.?0+$/, '');

/**
 * A token count short: 842, 1.2k, 18.2k, 142k, 1.24M.
 * @param {number} tokens
 */
export function formatTokens(tokens) {
  const n = Math.max(0, Math.round(Number.isFinite(tokens) ? tokens : 0));
  if (n < 1000) return String(n);
  if (n < 999_500) {
    const k = n / 1000;
    return `${k < 100 ? trimmed(k, 1) : String(Math.round(k))}k`;
  }
  return `${trimmed(n / 1_000_000, 2)}M`;
}

/**
 * A cost under a cent to two significant digits in plain decimals (0.0043, 0.000041).
 * @param {number} cost
 */
function smallCost(cost) {
  const digits = Math.min(12, 1 - Math.floor(Math.log10(cost)));
  const text = cost.toFixed(digits);
  // Rounding can carry up to a cent (0.00996): show it as one
  return Number(text) >= 0.01 ? '0.01' : text;
}

/**
 * A cost in dollars: $3.91, $0.00, under a cent with two significant digits ($0.0043); `~` before an estimate.
 * @param {number | null | undefined} cost
 * @param {{ estimated?: boolean }} [options]
 */
export function formatCost(cost, { estimated = false } = {}) {
  if (cost === null || cost === undefined || !Number.isFinite(cost)) return 'unknown';
  const shown = cost > 0 && cost < 0.01
    ? `$${smallCost(cost)}`
    : `$${cost.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  return estimated ? `~${shown}` : shown;
}
