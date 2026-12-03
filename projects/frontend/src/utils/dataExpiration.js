// Validation for the data expiration setting (UserContext): either a number of days from upload time, or a fixed
// date. Plain JS so it can be checked from node.
//
// The stored values always satisfy: exactly one of `days` / `date` is set; `days` is a whole number of days in
// [1, MAX_EXPIRATION_DAYS] (as a string); `date` is a parseable date in the future. Anything else (an empty or
// cleared picker, NaN, 0, negative or absurd day counts, an unparseable or past date) falls back to the default
// number of days, so computing the expiration of an upload can't produce an invalid Date or an expired file.

export const DEFAULT_EXPIRATION_DAYS = '100';
// Far enough for any real retention, small enough that `now + days` stays a valid Date
export const MAX_EXPIRATION_DAYS = 36500;

/**
 * A valid day count as a canonical string ("007" -> "7"), or null.
 * @param {unknown} value
 * @returns {string | null}
 */
export const parseExpirationDays = (value) => {
  if (typeof value !== 'string' && typeof value !== 'number') return null;
  const text = String(value).trim();
  if (!/^\d+$/.test(text)) return null;
  const days = Number(text);
  return days >= 1 && days <= MAX_EXPIRATION_DAYS ? String(days) : null;
};

/**
 * The date string unchanged if it parses to a time after `now`, otherwise null.
 * @param {unknown} value
 * @param {number} [now]
 * @returns {string | null}
 */
export const parseExpirationDate = (value, now = Date.now()) => {
  if (typeof value !== 'string' || !value.trim()) return null;
  const time = new Date(value).getTime();
  return Number.isFinite(time) && time > now ? value : null;
};

/**
 * Normalizes a stored or requested setting. A valid future date wins; otherwise valid days; otherwise the default.
 * @param {{ days?: unknown, date?: unknown }} setting
 * @param {number} [now]
 * @returns {{ days: string, date: string }} exactly one of the two is non-empty
 */
export const normalizeExpiration = ({ days, date }, now = Date.now()) => {
  const validDate = parseExpirationDate(date, now);
  if (validDate) return { days: '', date: validDate };
  return { days: parseExpirationDays(days) ?? DEFAULT_EXPIRATION_DAYS, date: '' };
};

/**
 * The expiration Date for an upload made at `now`. Always a valid Date in the future.
 * @param {{ days?: unknown, date?: unknown }} setting
 * @param {number} [now]
 * @returns {Date}
 */
export const expirationDate = (setting, now = Date.now()) => {
  const { days, date } = normalizeExpiration(setting, now);
  if (date) return new Date(date);
  const result = new Date(now);
  result.setDate(result.getDate() + Number(days));
  return result;
};

// setTimeout fires immediately for delays above 2^31-1 ms (~24.8 days), so long waits are done in steps
export const MAX_TIMER_DELAY_MS = 2 ** 31 - 1;

/**
 * Milliseconds until a fixed expiration date passes (capped to a safe setTimeout delay), or null when there is no
 * date to watch.
 * @param {string} date
 * @param {number} [now]
 * @returns {number | null}
 */
export const msUntilDatePasses = (date, now = Date.now()) => {
  if (!date) return null;
  const time = new Date(date).getTime();
  if (!Number.isFinite(time)) return 0;
  return Math.min(Math.max(0, time - now), MAX_TIMER_DELAY_MS);
};
