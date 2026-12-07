// Decompilation (the Decompile button): which files qualify, and a run's status from the file's transforms.
//
// A run's outcome is one transform of the file (module decompiler:<backend>), replaced by its next run: the
// `decompilation` zip (also a file of its own, opened in the ZIP Explorer by its View button) or the failure log, with
// metadata {decompiler, status: "completed"|"failed", symbols, error}.
//
// A run in progress is one more `decompilation` transform with status "queued" (added when it is requested) or
// "running" (refreshed every few seconds with its progress: phase, functions done/total); its result replaces it.
// One that stops being refreshed is stale: the service stopped or lost it, and it can be requested again.

// Same values as common.models DECOMPILATION_QUEUED_STALE_SECONDS / DECOMPILATION_RUNNING_STALE_SECONDS
export const QUEUED_STALE_MS = 6 * 3600 * 1000;
export const RUNNING_STALE_MS = 120 * 1000;

export const PREFERRED_DECOMPILER_KEY = 'nemesis.decompiler';
// The options last used with a decompiler: `${DECOMPILER_OPTIONS_KEY}.<name>` holds {option: value}
export const DECOMPILER_OPTIONS_KEY = 'nemesis.decompiler.options';

// Same rules as common.helpers.binary_format (libmagic's description of the file)
export function binaryFormat(magicType) {
  const magic = magicType || '';
  if (magic.startsWith('PE32') || magic.includes('PE32+') || magic.startsWith('MS-DOS executable PE')) return 'pe';
  if (magic.startsWith('ELF ')) return 'elf';
  if (magic.startsWith('Mach-O')) return 'macho';
  return null;
}

const ACTIVE = new Set(['queued', 'running']);

const ofBackend = (transforms, decompiler) =>
  (transforms || []).filter((t) => t.type === 'decompilation' && t.metadata?.decompiler === decompiler);

// The decompilation transform of one backend's latest finished run (null when it never finished one)
export function runTransform(transforms, decompiler) {
  return ofBackend(transforms, decompiler).find((t) => !ACTIVE.has(t.metadata?.status)) || null;
}

// The backend's run in progress (queued or running), stale or not (null when there is none)
export function activeTransform(transforms, decompiler) {
  return ofBackend(transforms, decompiler).find((t) => ACTIVE.has(t.metadata?.status)) || null;
}

const ageMs = (timestamp, now) => {
  const time = Date.parse(timestamp || '');
  return Number.isNaN(time) ? Infinity : now - time;
};

// Whether a run in progress stopped being refreshed (queued too long, or no word from the running service)
export function isStale(meta, now) {
  if (meta?.status === 'queued') return ageMs(meta.updated_at || meta.requested_at, now) > QUEUED_STALE_MS;
  if (meta?.status === 'running') return ageMs(meta.updated_at, now) > RUNNING_STALE_MS;
  return false;
}

// One backend's run: {state: 'none'|'queued'|'running'|'completed'|'failed', ...}. A run in progress wins over the
// last finished one (still shown until it is replaced); a stale one is reported as `stale` on the finished run's
// status, so it can be requested again.
export function runStatus(transforms, decompiler, now = Date.now()) {
  const active = activeTransform(transforms, decompiler);
  if (active && !isStale(active.metadata, now)) {
    const meta = active.metadata;
    return {
      state: meta.status,
      progress: meta.status === 'running' ? meta.progress || null : null,
      options: meta.options || null,
      requestedAt: meta.requested_at || null,
      transformId: active.transform_object_id,
    };
  }
  const stale = active !== null;
  const run = runTransform(transforms, decompiler);
  if (!run) return { state: 'none', stale };
  const meta = run.metadata || {};
  return {
    state: meta.status === 'failed' ? 'failed' : 'completed',
    error: meta.error || null,
    symbols: meta.symbols || null,
    options: meta.options || null,
    transformId: run.transform_object_id,
    stale,
  };
}

// What identifies the backend's run as shown now: a new request, the service taking it up, or its result change it
export function runKey(transforms, decompiler) {
  const t = activeTransform(transforms, decompiler) || runTransform(transforms, decompiler);
  return t ? `${t.transform_object_id}|${t.metadata?.status}|${t.metadata?.requested_at || ''}` : null;
}

// A request made in this view is pending until the backend's run changes (its placeholder shows, normally at once)
export function isPending(requestedFrom, transforms, decompiler) {
  if (requestedFrom === undefined) return false;
  return runKey(transforms, decompiler) === requestedFrom;
}

// A run in progress, in words: "Queued", "Resolving symbols", "Decompiling 62 / 310 functions (20%)", ...
export function describeProgress(status) {
  if (status.state === 'queued') return 'Queued';
  if (status.state !== 'running') return null;
  const progress = status.progress || {};
  if (progress.phase === 'symbols') return 'Resolving symbols';
  if (progress.phase === 'finalizing') return 'Saving the output';
  if (progress.phase === 'rendering') {
    // The second pass writing the code in another language (kuna: Rust)
    const as = status.options?.language === 'rust' ? 'Writing Rust' : 'Writing code';
    const { functions_done: rDone, functions_total: rTotal } = progress;
    if (!Number.isInteger(rDone) || !Number.isInteger(rTotal) || rTotal <= 0) return as;
    return `${as} ${rDone.toLocaleString()} / ${rTotal.toLocaleString()} functions (${Math.min(100, Math.floor((rDone / rTotal) * 100))}%)`;
  }
  const { functions_done: done, functions_total: total, functions_failed: failed } = progress;
  if (!Number.isInteger(done) || !Number.isInteger(total) || total <= 0) return 'Decompiling';
  const percent = Math.min(100, Math.floor((done / total) * 100));
  const failures = Number.isInteger(failed) && failed > 0 ? `, ${failed.toLocaleString()} failed` : '';
  return `Decompiling ${done.toLocaleString()} / ${total.toLocaleString()} functions (${percent}%${failures})`;
}

// Fraction done (0..1) when the backend reports function counts, else null
export function progressFraction(status) {
  if (status.state !== 'running') return null;
  const { functions_done: done, functions_total: total, phase } = status.progress || {};
  if (phase === 'finalizing') return 1;
  if (!Number.isInteger(done) || !Number.isInteger(total) || total <= 0) return null;
  return Math.min(1, done / total);
}

// What symbol resolution did, in words
export function describeSymbols(symbols) {
  if (!symbols) return null;
  if (!symbols.requested) return 'without symbols';
  if (!symbols.pdb_name) return 'no PDB reference in the file';
  if (!symbols.store) {
    const lookups = symbols.lookups;
    if (!lookups) return `${symbols.pdb_name} not found in the symbol stores`;
    if (lookups.length === 0) {
      return `${symbols.pdb_name} not looked up: no symbol store is enabled (Settings → Symbol Stores)`;
    }
    // Why each store had no PDB: missing, or a problem reaching it (blocked by the egress proxy, an error)
    const missing = lookups.filter((l) => l.status === 'missing').map((l) => l.store);
    const problems = lookups
      .filter((l) => l.status !== 'missing')
      .map((l) => `${l.store}: ${l.error || (l.status === 'blocked' ? 'blocked by the egress proxy' : 'error')}`);
    const parts = [...(missing.length ? [`not in ${missing.join(', ')}`] : []), ...problems];
    return `${symbols.pdb_name} not found (${parts.join('; ')})`;
  }
  return symbols.cached
    ? `symbols: ${symbols.pdb_name} (from ${symbols.store}, cached)`
    : `symbols: ${symbols.pdb_name} from ${symbols.store}`;
}

/**
 * A decompiler as GET /decompilers lists it.
 * @typedef {{name: string, display_name: string, available: boolean, formats: string[], version?: string | null,
 *   options?: Array<{name: string, label: string, description?: string | null, default: string,
 *     choices: Array<{value: string, label: string, description?: string | null}>}>}} Decompiler
 */

/**
 * The decompilers usable for a file format, available ones first.
 * @template {{formats: string[], available: boolean}} D
 * @param {D[] | null | undefined} decompilers
 * @param {string} format
 * @returns {D[]}
 */
export function usableDecompilers(decompilers, format) {
  return (decompilers || [])
    .filter((d) => d.formats.includes(format))
    .sort((a, b) => Number(b.available) - Number(a.available));
}

// The decompiler to preselect: the remembered one if still usable, else the first available
export function initialDecompiler(usable, remembered) {
  const available = usable.filter((d) => d.available);
  return (available.find((d) => d.name === remembered) || available[0] || null)?.name || null;
}

/**
 * The value of each of a decompiler's options to preselect: the remembered one when still offered, else the default.
 * @param {{name?: string, options?: Array<{name: string, default: string, choices: Array<{value: string}>}>} | null | undefined} decompiler
 * @param {Record<string, string> | null | undefined} remembered
 * @returns {Record<string, string>}
 */
export function initialOptions(decompiler, remembered) {
  /** @type {Record<string, string>} */
  const values = {};
  for (const option of decompiler?.options || []) {
    const wanted = remembered?.[option.name];
    values[option.name] = wanted !== undefined && option.choices.some((c) => c.value === wanted)
      ? wanted
      : option.default;
  }
  return values;
}

// The options a run used, in words: "Effort: Fast, Show code as: Rust" (labels from the decompiler's list)
export function describeOptions(options, decompiler) {
  if (!options) return null;
  const parts = Object.entries(options).map(([name, value]) => {
    const option = (decompiler?.options || []).find((o) => o.name === name);
    const choice = option?.choices.find((c) => c.value === value);
    return `${option?.label || name}: ${choice?.label || value}`;
  });
  return parts.length ? parts.join(', ') : null;
}
