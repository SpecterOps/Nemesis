import { useState } from 'react';
import Dialog from '../ui/dialog';
import { DECOMPILER_OPTIONS_KEY, PREFERRED_DECOMPILER_KEY, initialOptions } from './decompilation.js';
import ErrorNotice from '@/components/shared/ErrorNotice';

/**
 * @param {string} key
 * @returns {unknown}
 */
const readJson = (key) => {
  try {
    return JSON.parse(window.localStorage.getItem(key) || 'null');
  } catch {
    return null;
  }
};

/**
 * @param {string} key
 * @param {unknown} value
 */
const store = (key, value) => {
  try {
    window.localStorage.setItem(key, typeof value === 'string' ? value : JSON.stringify(value));
  } catch {
    // Storage unavailable: the choice just isn't remembered
  }
};

/**
 * Written by store() above as {option: value}; a hand-edited value that isn't an object just matches no option
 * @param {string} name
 */
const rememberedOptions = (name) =>
  /** @type {Record<string, string> | null} */ (readJson(`${DECOMPILER_OPTIONS_KEY}.${name}`));

const selectClass =
  'w-full text-sm py-1.5 px-2 rounded border border-gray-300 dark:border-gray-600 bg-white dark:bg-dark-secondary text-gray-900 dark:text-gray-100';

/** Why a request failed: in plain words, and the underlying error. @typedef {{ message: string, details?: string }} Failure */

/**
 * The Decompile dialog: pick a decompiler and its options (each backend lists its own: kuna's effort and output
 * language), and whether to resolve a PE's symbols. Submits through `onSubmit({decompiler, options,
 * resolveSymbols})`, which resolves to a failure ({message, details}) or null; the last choices are remembered per decompiler.
 * @param {{open: boolean, onClose: () => void, fileName: string, format: string,
 *   decompilers: Array<{name: string, display_name: string, available: boolean, version?: string | null,
 *     options?: Array<{name: string, label: string, description?: string | null, default: string,
 *       choices: Array<{value: string, label: string, description?: string | null}>}>}>,
 *   initialDecompiler: string | null,
 *   onSubmit: (request: {decompiler: string, options: Record<string, string>, resolveSymbols: boolean}) =>
 *     Promise<Failure | null>}} props
 */
const DecompileDialog = ({ open, onClose, fileName, format, decompilers, initialDecompiler, onSubmit }) => {
  const [selected, setSelected] = useState(initialDecompiler);
  const info = decompilers.find((d) => d.name === selected) || null;
  const [options, setOptions] = useState(() => initialOptions(info, selected ? rememberedOptions(selected) : null));
  const [resolveSymbols, setResolveSymbols] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(/** @type {Failure | null} */ (null));

  /** @param {string} name */
  const choose = (name) => {
    setSelected(name);
    setOptions(initialOptions(decompilers.find((d) => d.name === name), rememberedOptions(name)));
    setError(null);
  };

  /** @param {import('react').FormEvent<HTMLFormElement>} event */
  const submit = async (event) => {
    event.preventDefault();
    if (!info?.available || submitting) return;
    setSubmitting(true);
    setError(null);
    store(PREFERRED_DECOMPILER_KEY, info.name);
    store(`${DECOMPILER_OPTIONS_KEY}.${info.name}`, options);
    const failure = await onSubmit({ decompiler: info.name, options, resolveSymbols: format === 'pe' && resolveSymbols });
    setSubmitting(false);
    if (failure) setError(failure);
    else onClose();
  };

  return (
    <Dialog open={open} onOpenChange={(/** @type {boolean} */ next) => { if (!next && !submitting) onClose(); }}>
      <form onSubmit={(event) => void submit(event)} aria-labelledby="decompile-dialog-title" className="space-y-4 text-gray-900 dark:text-gray-100">
        <div>
          <h2 id="decompile-dialog-title" className="text-lg font-semibold">Decompile</h2>
          <p className="text-sm text-gray-600 dark:text-gray-400 break-all">{fileName}</p>
        </div>

        <fieldset className="space-y-1">
          <legend className="text-sm font-medium mb-1">Decompiler</legend>
          {decompilers.map((d) => (
            <label key={d.name} className={`flex items-center gap-2 text-sm ${d.available ? '' : 'opacity-60'}`}>
              <input
                type="radio"
                name="decompiler"
                value={d.name}
                checked={selected === d.name}
                disabled={!d.available || submitting}
                onChange={() => choose(d.name)}
              />
              <span>{d.display_name}</span>
              <span className="text-xs text-gray-500 dark:text-gray-400">
                {d.available ? d.version || '' : 'not installed'}
              </span>
            </label>
          ))}
        </fieldset>

        {(info?.options || []).map((option) => {
          const value = options[option.name] ?? option.default;
          const choice = option.choices.find((c) => c.value === value);
          const id = `decompile-option-${option.name}`;
          return (
            <div key={option.name} className="space-y-1">
              <label htmlFor={id} className="block text-sm font-medium" title={option.description || undefined}>
                {option.label}
              </label>
              <select
                id={id}
                value={value}
                disabled={submitting}
                onChange={(event) => setOptions((prev) => ({ ...prev, [option.name]: event.target.value }))}
                aria-describedby={choice?.description ? `${id}-help` : undefined}
                className={selectClass}
              >
                {option.choices.map((c) => (
                  <option key={c.value} value={c.value}>{c.label}</option>
                ))}
              </select>
              {choice?.description && (
                <p id={`${id}-help`} className="text-xs text-gray-500 dark:text-gray-400">{choice.description}</p>
              )}
            </div>
          );
        })}

        {format === 'pe' && (
          <label className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-0.5"
              checked={resolveSymbols}
              disabled={submitting}
              onChange={(event) => setResolveSymbols(event.target.checked)}
            />
            <span>
              Resolve symbols
              <span className="block text-xs text-gray-500 dark:text-gray-400">
                Look up the PDB in the enabled symbol stores (Settings). The stores queried learn the PDB name and
                GUID of this file.
              </span>
            </span>
          </label>
        )}

        {error && <ErrorNotice message={error.message} details={error.details} />}

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={onClose}
            disabled={submitting}
            className="px-4 py-1.5 text-sm rounded border border-gray-300 dark:border-gray-600 hover:bg-gray-100 dark:hover:bg-gray-700"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={!info?.available || submitting}
            className="px-4 py-1.5 text-sm rounded bg-blue-600 hover:bg-blue-700 disabled:bg-blue-400 disabled:cursor-not-allowed text-white font-medium"
          >
            {submitting ? 'Starting…' : 'Decompile'}
          </button>
        </div>
      </form>
    </Dialog>
  );
};

export default DecompileDialog;
