import { apiFetch } from '@/utils/api';
import { useEffect, useState } from 'react';
import { MoreHorizontal, X } from 'lucide-react';
import { getStorageWarningModel } from './storageWarning';
import {
  getStorageWarningSnoozeUntil, isStorageWarningDismissed, saveStorageWarningDismissal,
  snoozeStorageWarning, STORAGE_WARNING_SNOOZE_PERIODS,
} from './storageWarningDismissal';

const POLL_INTERVAL_MS = 60_000;

const StorageWarningBanner = () => {
  const [model, setModel] = useState(/** @type {import('./storageWarning').StorageWarningModel | null} */ (null));
  const [dismissed, setDismissed] = useState(isStorageWarningDismissed);
  const [snoozedUntil, setSnoozedUntil] = useState(getStorageWarningSnoozeUntil);

  /** @param {boolean} permanent */
  const dismiss = (permanent) => {
    saveStorageWarningDismissal(permanent);
    setDismissed(true);
  };

  /** @param {number} durationMs */
  const snooze = (durationMs) => {
    setModel(null);
    setSnoozedUntil(snoozeStorageWarning(durationMs));
  };

  useEffect(() => {
    if (!snoozedUntil) return undefined;
    const timeoutId = window.setTimeout(() => {
      setModel(null);
      setSnoozedUntil(0);
    }, Math.max(0, snoozedUntil - Date.now()));
    return () => window.clearTimeout(timeoutId);
  }, [snoozedUntil]);

  useEffect(() => {
    /** @param {StorageEvent} event */
    const syncPreferences = (event) => {
      if (event.key !== null && !event.key?.startsWith('nemesis.storageWarning.')) return;
      const nextDismissed = isStorageWarningDismissed();
      const nextSnoozedUntil = getStorageWarningSnoozeUntil();
      setDismissed(nextDismissed);
      setSnoozedUntil(nextSnoozedUntil);
      if (nextDismissed !== dismissed || nextSnoozedUntil !== snoozedUntil) setModel(null);
    };
    window.addEventListener('storage', syncPreferences);
    return () => window.removeEventListener('storage', syncPreferences);
  }, [dismissed, snoozedUntil]);

  useEffect(() => {
    if (dismissed || snoozedUntil > Date.now()) return undefined;
    let mounted = true;
    /** @type {number | undefined} */
    let timeoutId;
    /** @type {AbortController | undefined} */
    let activeController;

    const poll = async () => {
      const controller = new AbortController();
      activeController = controller;

      try {
        const response = await apiFetch('/api/system/storage-status', { signal: controller.signal });
        if (!response.ok) throw new Error(`Storage status request failed: ${response.status}`);
        const data = await response.json();
        if (mounted && !controller.signal.aborted) {
          setModel(getStorageWarningModel(data));
        }
      } catch {
        if (mounted && !controller.signal.aborted) {
          setModel({ kind: 'unavailable' });
        }
      } finally {
        if (mounted) timeoutId = window.setTimeout(() => void poll(), POLL_INTERVAL_MS);
      }
    };

    void poll();
    return () => {
      mounted = false;
      window.clearTimeout(timeoutId);
      activeController?.abort();
    };
  }, [dismissed, snoozedUntil]);

  // snoozedUntil is only ever a future time: the timer above resets it to 0 when the snooze ends
  if (dismissed || snoozedUntil > 0 || !model || model.kind === 'hidden') return null;

  return <StorageWarningNotice model={model} onDismiss={dismiss} onSnooze={snooze} />;
};

/**
 * @param {{
 *   model: Exclude<import('./storageWarning').StorageWarningModel, { kind: 'hidden' }>,
 *   onDismiss: (permanent: boolean) => void,
 *   onSnooze: (durationMs: number) => void,
 * }} props
 */
export const StorageWarningNotice = ({ model, onDismiss, onSnooze }) => {
  return (
    <aside
      role={model.kind === 'unavailable' ? 'status' : 'alert'}
      className="relative mb-3 rounded-md border border-amber-400 bg-amber-50 py-3 pl-4 pr-20 text-sm text-amber-950 dark:border-amber-700 dark:bg-amber-950/50 dark:text-amber-100"
    >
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
            aria-label="Storage warning options"
            title="Storage warning options"
            className="cursor-pointer list-none rounded p-1 hover:bg-amber-200 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 dark:hover:bg-amber-900 [&::-webkit-details-marker]:hidden"
          >
            <MoreHorizontal size={16} aria-hidden="true" />
          </summary>
          <div
            role="group"
            aria-label="Storage warning snooze options"
            className="absolute right-0 z-50 mt-2 min-w-48 rounded-md border border-gray-200 bg-white py-1 text-gray-900 shadow-lg dark:border-gray-700 dark:bg-gray-900 dark:text-gray-100"
          >
            <p className="px-3 py-1 text-xs text-gray-500 dark:text-gray-400">Snooze warning for</p>
            {STORAGE_WARNING_SNOOZE_PERIODS.map(({ label, durationMs }) => (
              <button
                key={durationMs}
                type="button"
                onClick={() => onSnooze(durationMs)}
                className="block w-full whitespace-nowrap px-3 py-2 text-left hover:bg-gray-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-[-2px] dark:hover:bg-gray-800"
              >
                {label}
              </button>
            ))}
            <div className="mt-1 border-t border-gray-200 pt-1 dark:border-gray-700">
              <button
                type="button"
                aria-label="Don't show storage warnings again in this browser"
                onClick={() => onDismiss(true)}
                className="block w-full whitespace-nowrap px-3 py-2 text-left hover:bg-gray-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-[-2px] dark:hover:bg-gray-800"
              >
                Don&apos;t show again
              </button>
            </div>
          </div>
        </details>
        <button
          type="button"
          aria-label="Dismiss storage warning for this tab"
          title="Dismiss until this tab is closed"
          onClick={() => onDismiss(false)}
          className="rounded p-1 hover:bg-amber-200 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 dark:hover:bg-amber-900"
        >
          <X size={16} aria-hidden="true" />
        </button>
      </div>
      {model.kind === 'unavailable' ? (
        <p>Storage capacity could not be checked.</p>
      ) : (
        <>
          <h2 className="font-semibold">Low storage space</h2>
          <p className="mt-1">
            Storage is below the configured warning threshold of {model.thresholdPercent}% free.
            Uploads and processing may fail until space is freed.
          </p>
          <ul className="mt-2 space-y-1">
            {model.disks.map((disk) => (
              <li key={disk.path} className="break-words">
                {disk.path}: {disk.freePercent.toFixed(1)}% free ({disk.available} available)
              </li>
            ))}
          </ul>
        </>
      )}
    </aside>
  );
};

export default StorageWarningBanner;
