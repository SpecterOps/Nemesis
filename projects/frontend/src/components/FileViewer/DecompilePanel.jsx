import { useEffect, useState } from 'react';
import {
  PREFERRED_DECOMPILER_KEY,
  binaryFormat,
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
const STALE_CHECK_MS = 15 * 1000;

const readRemembered = () => {
  try {
    return window.localStorage.getItem(PREFERRED_DECOMPILER_KEY);
  } catch {
    return null;
  }
};

const remember = (name) => {
  try {
    window.localStorage.setItem(PREFERRED_DECOMPILER_KEY, name);
  } catch {
    // Storage unavailable: the choice just isn't remembered
  }
};

// "Decompile" for PE, ELF and Mach-O files: pick a decompiler, optionally resolve the PE's PDB from the symbol
// stores, and follow the run through the file's transforms: queued, running with its progress (seen by everyone with
// the file open, and after a reload), then its outcome (the outputs appear as tabs).
const DecompilePanel = ({ fileData }) => {
  const format = binaryFormat(fileData?.magic_type);
  const [decompilers, setDecompilers] = useState(null);
  const [selected, setSelected] = useState(null);
  const [resolveSymbols, setResolveSymbols] = useState(true);
  // undefined: nothing requested in this view; otherwise runKey() when the request was made
  const [requestedFrom, setRequestedFrom] = useState(undefined);
  const [now, setNow] = useState(() => Date.now());
  const [requestError, setRequestError] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!format) return undefined;
    let cancelled = false;
    fetch('/api/decompilers')
      .then((response) => (response.ok ? response.json() : Promise.reject(new Error(`HTTP ${response.status}`))))
      .then((body) => {
        if (cancelled) return;
        const usable = usableDecompilers(body.decompilers, format);
        setDecompilers(usable);
        setSelected(initialDecompiler(usable, readRemembered()));
      })
      .catch(() => {
        if (!cancelled) setDecompilers([]);
      });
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

  if (!format || !decompilers || decompilers.length === 0) return null;

  const pending = selected !== null && isPending(requestedFrom, transforms, selected);
  const busy = pending || submitting || inProgress;
  const selectedInfo = decompilers.find((d) => d.name === selected);

  const handleSelect = (event) => {
    setSelected(event.target.value);
    setRequestedFrom(undefined);
    setRequestError(null);
    remember(event.target.value);
  };

  const handleDecompile = async () => {
    if (!selected || busy) return;
    setSubmitting(true);
    setRequestError(null);
    const before = runKey(transforms, selected);
    try {
      const response = await fetch('/api/decompile', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          object_id: fileData.object_id,
          decompiler: selected,
          resolve_symbols: format === 'pe' && resolveSymbols,
        }),
      });
      if (!response.ok) {
        let detail = `HTTP ${response.status}`;
        try {
          const body = await response.json();
          if (typeof body?.detail === 'string') detail = body.detail;
        } catch {
          // Not JSON: keep the status
        }
        throw new Error(detail);
      }
      setNow(Date.now());
      setRequestedFrom(before);
    } catch (error) {
      setRequestError(error.message || 'Request failed');
    } finally {
      setSubmitting(false);
    }
  };

  const symbolsText = describeSymbols(status.symbols);
  const progressText = describeProgress(status);
  const fraction = progressFraction(status);
  const buttonText = status.state === 'queued'
    ? 'Queued…'
    : busy
      ? 'Decompiling…'
      : status.state === 'none' ? 'Decompile' : 'Decompile again';

  return (
    <div className="flex flex-wrap items-center gap-2">
      <div className="flex items-center rounded-lg overflow-hidden border border-blue-600">
        <button
          type="button"
          onClick={handleDecompile}
          disabled={!selectedInfo?.available || busy}
          aria-busy={busy}
          className="bg-blue-600 hover:bg-blue-700 disabled:bg-blue-400 disabled:cursor-not-allowed text-white px-4 py-1.5 transition-colors text-sm font-medium"
        >
          {buttonText}
        </button>
        <label className="sr-only" htmlFor="decompiler-select">Decompiler</label>
        <select
          id="decompiler-select"
          value={selected || ''}
          onChange={handleSelect}
          disabled={pending || submitting}
          className="text-sm py-1.5 px-2 bg-white dark:bg-dark-secondary text-gray-900 dark:text-gray-100 border-l border-blue-600"
        >
          {decompilers.map((d) => (
            <option key={d.name} value={d.name} disabled={!d.available}>
              {d.display_name}{d.available ? '' : ' (not installed)'}
            </option>
          ))}
        </select>
      </div>
      {format === 'pe' && (
        <label
          className="flex items-center gap-1 text-sm text-gray-700 dark:text-gray-300"
          title="Look up the PDB in the enabled symbol stores (Settings). The stores queried learn the PDB name and GUID of this file."
        >
          <input
            type="checkbox"
            checked={resolveSymbols}
            onChange={(event) => setResolveSymbols(event.target.checked)}
            disabled={busy}
          />
          Resolve symbols
        </label>
      )}
      {requestError && (
        <span role="alert" className="text-sm text-red-600 dark:text-red-400">Decompile failed: {requestError}</span>
      )}
      {progressText && (
        <span role="status" className="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
          {fraction !== null && (
            <progress className="w-24 h-2" max={1} value={fraction} aria-label="Decompilation progress" />
          )}
          {progressText}…
        </span>
      )}
      {!pending && !requestError && status.stale && (
        <span role="alert" className="text-sm text-amber-700 dark:text-amber-400">
          The last decompilation request stopped responding; decompile again to retry
        </span>
      )}
      {!pending && !requestError && status.state === 'completed' && (
        <span role="status" className="text-sm text-green-700 dark:text-green-400">
          Decompiled{symbolsText ? ` (${symbolsText})` : ''}
        </span>
      )}
      {!pending && !requestError && status.state === 'failed' && (
        <span role="alert" className="text-sm text-red-600 dark:text-red-400">
          Decompilation failed: {status.error || 'see the decompilation log'}
        </span>
      )}
    </div>
  );
};

export default DecompilePanel;
