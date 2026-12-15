import { MoreHorizontal, X } from 'lucide-react';

import { SNOOZE_PERIODS } from './bannerDismissal';

// Hover colours for the two buttons, matching the banner's own
const TONES = {
  amber: 'hover:bg-amber-200 dark:hover:bg-amber-900',
  red: 'hover:bg-red-200 dark:hover:bg-red-900',
};

const MENU_ITEM =
  'block w-full whitespace-nowrap px-3 py-2 text-left hover:bg-gray-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-[-2px] dark:hover:bg-gray-800';

/**
 * The top-right controls of a banner above every page: a "⋯" menu to snooze it (and, where offered, to stop showing
 * it), and × to dismiss it until the tab is closed. The banner leaves room for them (pr-20) and is `relative`.
 * @param {{
 *   label: string,
 *   tone: keyof typeof TONES,
 *   onSnooze: (durationMs: number) => void,
 *   onDismiss: (permanent: boolean) => void,
 *   allowPermanent?: boolean,
 * }} props label: what the banner is, in lower case ("storage warning")
 */
const BannerControls = ({ label, tone, onSnooze, onDismiss, allowPermanent = false }) => {
  const button = `rounded p-1 ${TONES[tone]} focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2`;
  const Label = label.charAt(0).toUpperCase() + label.slice(1);
  return (
    <div className="absolute right-3 top-3 flex items-start gap-1">
      {/* The <summary> is the interactive part; these handlers only close the menu on Esc or focus leaving it */}
      {/* eslint-disable-next-line jsx-a11y/no-noninteractive-element-interactions */}
      <details
        className="relative"
        onKeyDown={(event) => {
          event.stopPropagation();
          if (event.key === 'Escape' && event.currentTarget.open) {
            event.preventDefault();
            event.currentTarget.open = false;
            event.currentTarget.querySelector('summary')?.focus();
          }
        }}
        onBlur={(event) => {
          if (!event.currentTarget.contains(event.relatedTarget)) event.currentTarget.open = false;
        }}
      >
        <summary
          aria-label={`${Label} options`}
          title={`${Label} options`}
          className={`cursor-pointer list-none ${button} [&::-webkit-details-marker]:hidden`}
        >
          <MoreHorizontal size={16} aria-hidden="true" />
        </summary>
        <div
          role="group"
          aria-label={`${Label} snooze options`}
          className="absolute right-0 z-50 mt-2 min-w-48 rounded-md border border-gray-200 bg-white py-1 text-gray-900 shadow-lg dark:border-gray-700 dark:bg-gray-900 dark:text-gray-100"
        >
          <p className="px-3 py-1 text-xs text-gray-500 dark:text-gray-400">Snooze for</p>
          {SNOOZE_PERIODS.map(({ label: period, durationMs }) => (
            <button key={durationMs} type="button" onClick={() => onSnooze(durationMs)} className={MENU_ITEM}>
              {period}
            </button>
          ))}
          {allowPermanent && (
            <div className="mt-1 border-t border-gray-200 pt-1 dark:border-gray-700">
              <button
                type="button"
                aria-label={`Don't show the ${label} again in this browser`}
                onClick={() => onDismiss(true)}
                className={MENU_ITEM}
              >
                Don&apos;t show again
              </button>
            </div>
          )}
        </div>
      </details>
      <button
        type="button"
        aria-label={`Dismiss the ${label} for this tab`}
        title="Dismiss until this tab is closed"
        onClick={() => onDismiss(false)}
        className={button}
      >
        <X size={16} aria-hidden="true" />
      </button>
    </div>
  );
};

export default BannerControls;
