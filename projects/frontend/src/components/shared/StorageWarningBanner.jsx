import { apiFetch } from '@/utils/api';
import { useEffect, useState } from 'react';
import BannerControls from './BannerControls';
import { bannerDismissal } from './bannerDismissal';
import { getStorageWarningModel } from './storageWarning';
import useBannerDismissal from './useBannerDismissal';

const POLL_INTERVAL_MS = 60_000;
const DISMISSAL = bannerDismissal('storageWarning');

const StorageWarningBanner = () => {
  const [model, setModel] = useState(/** @type {import('./storageWarning').StorageWarningModel | null} */ (null));
  const { hidden, snooze, dismiss } = useBannerDismissal(DISMISSAL, null);

  useEffect(() => {
    if (hidden) return undefined;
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
        // Storage that can't be checked is no reason to bother anyone: show nothing until a check succeeds
        if (mounted && !controller.signal.aborted) {
          setModel({ kind: 'hidden' });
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
  }, [hidden]);

  if (hidden || !model || model.kind === 'hidden') return null;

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
      role="alert"
      className="relative mb-3 rounded-md border border-amber-400 bg-amber-50 py-3 pl-4 pr-20 text-sm text-amber-950 dark:border-amber-700 dark:bg-amber-950/50 dark:text-amber-100"
    >
      <BannerControls label="storage warning" tone="amber" onSnooze={onSnooze} onDismiss={onDismiss} allowPermanent />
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
    </aside>
  );
};

export default StorageWarningBanner;
