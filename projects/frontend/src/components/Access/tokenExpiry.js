/**
 * The default expiry of a new token: three months from `now`, as the date input's YYYY-MM-DD in this browser's time
 * zone. A day the target month doesn't have becomes its last day (30 November gives 28 or 29 February).
 * @param {Date} [now]
 */
export const defaultExpiry = (now = new Date()) => {
  const month = now.getMonth() + 3;
  const lastDay = new Date(now.getFullYear(), month + 1, 0).getDate();
  const d = new Date(now.getFullYear(), month, Math.min(now.getDate(), lastDay));
  const pad = (/** @type {number} */ n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
};
