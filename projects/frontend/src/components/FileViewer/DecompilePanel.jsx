import { apiFetch, downloadFile, fileSaveUrl, httpError } from '@/utils/api';
import { reportFailure } from '@/utils/failure';
import { useDismissed } from '@/hooks/useDismissed';
import ErrorNotice, { noticeActionClass } from '@/components/shared/ErrorNotice';
import { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import DecompileDialog from './DecompileDialog';
import {
  PREFERRED_DECOMPILER_KEY,
  binaryFormat,
  describeOptions,
  describeProgress,
  describeSymbols,
  initialDecompiler,
  isPending,
  progressFraction,
  runKey,
  runStatus,
  usableDecompilers,
} from './decompilation.js';

// How often a run in progress is re-checked for going stale (its updates re-render the panel anyway)
/** @typedef {import('./decompilation.js').Decompiler} Decompiler */
/** @typedef {import('@/utils/failure').Failure} Failure */

const STALE_CHECK_MS = 15 * 1000;

const readRemembered = () => {
  try {
    return window.localStorage.getItem(PREFERRED_DECOMPILER_KEY);
  } catch {
    return null;
  }
};

// "Decompile" for PE, ELF and Mach-O files: a dialog picks the decompiler and its options (and, for a PE, whether to
// resolve its PDB from the symbol stores); the run is then followed through the file's transforms: queued, running
// with its progress (seen by everyone with the file open, and after a reload), then its outcome (the zip, opened by
// its View button).
/**
 * @param {{ fileData: import('./FileViewer.jsx').FileRecord, noticeSlot?: HTMLElement | null,
 *   onShowTab?: (tabId: string) => void, canDownload?: boolean }} props
 *   noticeSlot: where the file page shows its actions' failures (else they show here); onShowTab opens a tab;
 *   canDownload: the user may save files (files:Download), so a failed run's log is offered as a download
 */
const DecompilePanel = ({ fileData, noticeSlot, onShowTab, canDownload = false }) => {
  const format = binaryFormat(fileData?.magic_type);
  const [decompilers, setDecompilers] = useState(/** @type {Decompiler[] | null} */ (null));
  // Why the decompilers couldn't be listed (the Decompile button can't be offered then)
  const [listError, setListError] = useState(/** @type {Failure | null} */ (null));
  // The decompiler whose run the panel follows: the last one used here, else the preferred one
  const [selected, setSelected] = useState(/** @type {string | null} */ (null));
  const [dialogOpen, setDialogOpen] = useState(false);
  const { isDismissed, dismiss } = useDismissed();
  // Downloading a failed run's log failed
  const [logError, setLogError] = useState(/** @type {Failure | null} */ (null));
  // undefined: nothing requested in this view; otherwise runKey() when the request was made
  const [requestedFrom, setRequestedFrom] = useState(/** @type {string | null | undefined} */ (undefined));
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    if (!format) return undefined;
    let cancelled = false;
    void (async () => {
      try {
        const response = await apiFetch('/api/decompilers');
        if (response.ok) {
          /** @type {{ decompilers?: Decompiler[] }} */
          const body = await response.json();
          if (cancelled) return;
          const usable = usableDecompilers(body.decompilers, format);
          setDecompilers(usable);
          setSelected(initialDecompiler(usable, readRemembered()));
          return;
        }
        throw await httpError(response);
      } catch (error) {
        const failure = reportFailure(error, "Decompiling isn't available right now");
        if (!cancelled) setListError(failure);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [format]);

  const transforms = fileData?.transforms;
  const status = selected ? runStatus(transforms, selected, now) : { state: 'none' };
  const inProgress = status.state === 'queued' || status.state === 'running';

  useEffect(() => {
    if (!inProgress) return undefined;
    const timer = setInterval(() => setNow(Date.now()), STALE_CHECK_MS);
    return () => clearInterval(timer);
  }, [inProgress]);

  /** @param {import('react').ReactNode} notice */
  const placed = (notice) => (noticeSlot ? createPortal(notice, noticeSlot) : notice);
  if (format && listError) return placed(<ErrorNotice message={listError.message} details={listError.details} />);
  if (!format || !decompilers || decompilers.length === 0) return null;

  const pending = selected !== null && isPending(requestedFrom, transforms, selected);
  // The failed run shown, by its record: dismissed for this session, until the next run fails
  const failedRun = status.state === 'failed' && selected ? runKey(transforms, selected) : null;
  // The failed run's log: a tab of its own, and a file to download
  const log = status.state === 'failed' ? transforms?.find((t) => t.transform_object_id === status.transformId) : undefined;
  const downloadLog = () => {
    if (!log) return;
    const name = log.metadata?.file_name;
    setLogError(null);
    downloadFile(fileSaveUrl(log.transform_object_id), name)
      .catch((error) => setLogError(reportFailure(error, "Couldn't download the decompilation's log")));
  };
  const busy = pending || inProgress;
  const selectedInfo = decompilers.find((d) => d.name === selected) || null;
  const anyAvailable = decompilers.some((d) => d.available);

  // POST /decompile; resolves to a failure for the dialog (also logged), or null once the run is queued
  /**
   * @param {{decompiler: string, options: Record<string, string>, resolveSymbols: boolean}} request
   * @returns {Promise<Failure | null>}
   */
  const startDecompilation = async ({ decompiler, options, resolveSymbols }) => {
    const before = runKey(transforms, decompiler);
    try {
      const response = await apiFetch('/api/decompile', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          object_id: fileData.object_id,
          decompiler,
          resolve_symbols: resolveSymbols,
          options,
        }),
      });
      if (!response.ok) throw await httpError(response);
    } catch (error) {
      return reportFailure(error, `The decompilation with ${decompiler} didn't start`);
    }
    setSelected(decompiler);
    setNow(Date.now());
    setRequestedFrom(before);
    return null;
  };

  const symbolsText = describeSymbols(status.symbols);
  const optionsText = describeOptions(status.options, selectedInfo);
  const progressText = describeProgress(status);
  const fraction = progressFraction(status);
  const buttonText = status.state === 'queued'
    ? 'Queued…'
    : busy
      ? 'Decompiling…'
      : status.state === 'none' ? 'Decompile…' : 'Decompile again…';
  const detail = [symbolsText, optionsText].filter(Boolean).join('; ');

  return (
    // Its button and status join the file page's row of actions
    <div className="contents">
      <button
        type="button"
        onClick={() => setDialogOpen(true)}
        disabled={!anyAvailable || busy}
        aria-busy={busy}
        aria-haspopup="dialog"
        title={selectedInfo ? `Decompile with ${selectedInfo.display_name} or another decompiler` : undefined}
        className="bg-blue-600 hover:bg-blue-700 disabled:bg-blue-400 disabled:cursor-not-allowed text-white px-4 py-1.5 rounded-lg transition-colors text-sm font-medium"
      >
        {buttonText}
      </button>
      {progressText && (
        <span role="status" className="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
          {fraction !== null && (
            <progress className="w-24 h-2" max={1} value={fraction} aria-label="Decompilation progress" />
          )}
          {progressText}…
        </span>
      )}
      {!pending && status.stale && (
        <span role="alert" className="text-sm text-amber-700 dark:text-amber-400">
          The last decompilation request stopped responding; decompile again to retry
        </span>
      )}
      {!pending && status.state === 'completed' && (
        <span role="status" className="text-sm text-green-700 dark:text-green-400">
          Decompiled{selectedInfo ? ` with ${selectedInfo.display_name}` : ''}{detail ? ` (${detail})` : ''}
        </span>
      )}
      {!pending && status.state === 'failed' && !isDismissed(failedRun) && placed(
        <ErrorNotice
          message={`Decompiling${selectedInfo ? ` with ${selectedInfo.display_name}` : ''} failed.`}
          details={status.error}
          onDismiss={() => dismiss(failedRun)}
        >
          {log && onShowTab && (
            <button type="button" className={noticeActionClass} onClick={() => onShowTab(log.transform_object_id)}>
              View log
            </button>
          )}
          {log && canDownload && (
            <button type="button" className={noticeActionClass} onClick={downloadLog}>
              Download log
            </button>
          )}
        </ErrorNotice>,
      )}
      {logError && placed(<ErrorNotice message={logError.message} details={logError.details} onDismiss={() => setLogError(null)} />)}
      {dialogOpen && (
        <DecompileDialog
          open
          onClose={() => setDialogOpen(false)}
          fileName={fileData?.file_name || ''}
          format={format}
          decompilers={decompilers}
          initialDecompiler={selected}
          onSubmit={startDecompilation}
        />
      )}
    </div>
  );
};

export default DecompilePanel;
