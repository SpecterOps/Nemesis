// How a banner above every page is snoozed or dismissed, in this browser (BannerControls, useBannerDismissal).
//   snooze   for one of SNOOZE_PERIODS, in every tab (localStorage); never longer than MAX_SNOOZE_MS, so a stored
//            deadline far ahead (a changed clock, edited storage) is ignored
//   dismiss  until the tab is closed (sessionStorage), or for good (localStorage) where the banner offers it
// Either may cover only what the banner showed at the time (covers): something new brings the banner back early.

export const MAX_SNOOZE_MS = 24 * 60 * 60 * 1000;

export const SNOOZE_PERIODS = [
  { label: '1 hour', durationMs: 60 * 60 * 1000 },
  { label: '4 hours', durationMs: 4 * 60 * 60 * 1000 },
  { label: '24 hours', durationMs: MAX_SNOOZE_MS },
];

/**
 * covers: the keys of what was shown when it was snoozed or dismissed; null for anything the banner shows.
 * @typedef {{ snoozedUntil: number, snoozeCovers: string[] | null, dismissed: boolean, dismissCovers: string[] | null }}
 *   DismissalState
 */

/** @type {DismissalState} */
export const SHOWN = { snoozedUntil: 0, snoozeCovers: null, dismissed: false, dismissCovers: null };

/**
 * The keys a stored record covers: null for all, undefined when the record is malformed (and so ignored).
 * @param {unknown} record
 * @returns {string[] | null | undefined}
 */
const coversOf = (record) => {
  if (typeof record !== 'object' || record === null || !('covers' in record)) return undefined;
  const { covers } = record;
  if (covers === null) return null;
  return Array.isArray(covers) && covers.every((k) => typeof k === 'string') ? covers : undefined;
};

/**
 * @param {any} browser
 * @param {'localStorage' | 'sessionStorage'} storage
 * @param {string} key
 * @returns {unknown}
 */
const readRecord = (browser, storage, key) => {
  try {
    const raw = browser?.[storage]?.getItem(key);
    return raw == null ? null : JSON.parse(raw);
  } catch {
    // Restricted storage or a value that isn't ours: the banner shows
    return null;
  }
};

/**
 * @param {any} browser
 * @param {'localStorage' | 'sessionStorage'} storage
 * @param {string} key
 * @param {unknown} record
 */
const writeRecord = (browser, storage, key, record) => {
  try {
    browser?.[storage]?.setItem(key, JSON.stringify(record));
  } catch {
    // Persistence unavailable: the caller keeps the state in memory until the page reloads
  }
};

/**
 * Snoozing and dismissing one banner, stored under nemesis.<name>.*.
 * @param {string} name
 */
export const bannerDismissal = (name) => {
  const prefix = `nemesis.${name}.`;
  const snoozeKey = `${prefix}snoozed`;
  const dismissKey = `${prefix}dismissed`;
  return {
    prefix,

    /**
     * What is stored now: an expired or out-of-range snooze, or a malformed record, counts as none.
     * @param {any} [browser] window-like object with localStorage and sessionStorage (injectable for tests)
     * @param {number} [now]
     * @returns {DismissalState}
     */
    read(browser = globalThis.window, now = Date.now()) {
      const state = { ...SHOWN };
      const snooze = readRecord(browser, 'localStorage', snoozeKey);
      const snoozeCovers = coversOf(snooze);
      const until = Number(/** @type {{ until?: unknown }} */ (snooze)?.until);
      if (snoozeCovers !== undefined && Number.isSafeInteger(until) && until > now && until <= now + MAX_SNOOZE_MS) {
        state.snoozedUntil = until;
        state.snoozeCovers = snoozeCovers;
      }
      // The tab's own dismissal first: it was made later than one for good could have been
      for (const storage of /** @type {const} */ (['sessionStorage', 'localStorage'])) {
        const dismissCovers = coversOf(readRecord(browser, storage, dismissKey));
        if (dismissCovers !== undefined) {
          state.dismissed = true;
          state.dismissCovers = dismissCovers;
          break;
        }
      }
      return state;
    },

    /**
     * @param {number} durationMs between 1 ms and MAX_SNOOZE_MS
     * @param {string[] | null} [covers]
     * @param {any} [browser]
     * @param {number} [now]
     * @returns {{ snoozedUntil: number, snoozeCovers: string[] | null }}
     */
    snooze(durationMs, covers = null, browser = globalThis.window, now = Date.now()) {
      if (!Number.isSafeInteger(durationMs) || durationMs <= 0 || durationMs > MAX_SNOOZE_MS) {
        throw new RangeError('A snooze must be between 1 ms and 24 hours');
      }
      const until = now + durationMs;
      writeRecord(browser, 'localStorage', snoozeKey, { until, covers });
      return { snoozedUntil: until, snoozeCovers: covers };
    },

    /**
     * @param {boolean} permanent for good (in every tab) rather than until this tab is closed
     * @param {string[] | null} [covers]
     * @param {any} [browser]
     * @returns {{ dismissed: true, dismissCovers: string[] | null }}
     */
    dismiss(permanent, covers = null, browser = globalThis.window) {
      writeRecord(browser, permanent ? 'localStorage' : 'sessionStorage', dismissKey, { covers });
      return { dismissed: true, dismissCovers: covers };
    },
  };
};

/**
 * Whether the banner stays hidden while showing `keys` (null: the banner has no parts to tell apart). A snooze that
 * has run out must already be cleared from the state (read does, and useBannerDismissal re-reads when it ends).
 * @param {DismissalState} state
 * @param {string[] | null} keys
 */
export const isHidden = (state, keys) => {
  /** @param {string[] | null} covers */
  const covered = (covers) => covers === null || keys === null || keys.every((k) => covers.includes(k));
  return (state.dismissed && covered(state.dismissCovers)) || (state.snoozedUntil > 0 && covered(state.snoozeCovers));
};
