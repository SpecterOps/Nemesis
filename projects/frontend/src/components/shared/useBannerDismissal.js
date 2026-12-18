import { useEffect, useState } from 'react';

import { isHidden } from './bannerDismissal';

/**
 * A banner's snooze and dismissal (bannerDismissal), kept in step with other tabs and cleared when a snooze runs out.
 * @param {ReturnType<typeof import('./bannerDismissal').bannerDismissal>} dismissal
 * @param {string[] | null} keys what the banner shows now (null: no parts to tell apart); a snooze or dismissal covers
 *   these, and a key outside them shows the banner again
 */
const useBannerDismissal = (dismissal, keys) => {
  const [state, setState] = useState(() => dismissal.read());

  useEffect(() => {
    /** @param {StorageEvent} event */
    const sync = (event) => {
      if (event.key === null || event.key.startsWith(dismissal.prefix)) setState(dismissal.read());
    };
    window.addEventListener('storage', sync);
    return () => window.removeEventListener('storage', sync);
  }, [dismissal]);

  useEffect(() => {
    if (!state.snoozedUntil) return undefined;
    // At the deadline the snooze is over, whatever storage holds (it may not have taken the snooze at all)
    const timeoutId = window.setTimeout(
      () => setState((s) => ({ ...s, snoozedUntil: 0, snoozeCovers: null })),
      Math.max(0, state.snoozedUntil - Date.now()),
    );
    return () => window.clearTimeout(timeoutId);
  }, [state.snoozedUntil]);

  return {
    hidden: isHidden(state, keys),
    /** @param {number} durationMs */
    snooze: (durationMs) => setState((s) => ({ ...s, ...dismissal.snooze(durationMs, keys) })),
    /** @param {boolean} permanent */
    dismiss: (permanent) => setState((s) => ({ ...s, ...dismissal.dismiss(permanent, keys) })),
  };
};

export default useBannerDismissal;
