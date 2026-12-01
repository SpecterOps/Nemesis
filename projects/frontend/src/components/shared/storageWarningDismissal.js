const DISMISSAL_KEY = 'nemesis.storageWarning.dismissed';
const SNOOZE_KEY = 'nemesis.storageWarning.snoozedUntil';
const MAX_SNOOZE_MS = 24 * 60 * 60 * 1000;

export const STORAGE_WARNING_SNOOZE_PERIODS = [
  { label: '1 hour', durationMs: 60 * 60 * 1000 },
  { label: '4 hours', durationMs: 4 * 60 * 60 * 1000 },
  { label: '24 hours', durationMs: MAX_SNOOZE_MS },
];

/** @param {any} [browser] window-like object with localStorage (injectable for tests) @param {number} [now] */
export const getStorageWarningSnoozeUntil = (browser = globalThis.window, now = Date.now()) => {
  try {
    const until = Number(browser?.localStorage?.getItem(SNOOZE_KEY));
    if (Number.isSafeInteger(until) && until > now && until <= now + MAX_SNOOZE_MS) return until;
  } catch {
    // Restricted storage leaves the warning visible.
  }
  return 0;
};

/** @param {number} durationMs @param {any} [browser] @param {number} [now] */
export const snoozeStorageWarning = (durationMs, browser = globalThis.window, now = Date.now()) => {
  if (!Number.isSafeInteger(durationMs) || durationMs <= 0 || durationMs > MAX_SNOOZE_MS) {
    throw new RangeError('Storage warning snooze must be between 1ms and 24 hours');
  }
  const until = now + durationMs;
  try {
    browser?.localStorage?.setItem(SNOOZE_KEY, String(until));
  } catch {
    // Snoozing still works in memory when browser persistence is unavailable.
  }
  return until;
};

/** @param {any} [browser] */
export const isStorageWarningDismissed = (browser = globalThis.window) => {
  for (const storage of ['localStorage', 'sessionStorage']) {
    try {
      if (browser?.[storage]?.getItem(DISMISSAL_KEY) === 'true') return true;
    } catch {
      // Restricted browser storage must not prevent rendering the warning.
    }
  }
  return false;
};

/** @param {boolean} permanent @param {any} [browser] */
export const saveStorageWarningDismissal = (permanent, browser = globalThis.window) => {
  try {
    browser?.[permanent ? 'localStorage' : 'sessionStorage']?.setItem(DISMISSAL_KEY, 'true');
  } catch {
    // The component still dismisses immediately if persistence is unavailable.
  }
};
