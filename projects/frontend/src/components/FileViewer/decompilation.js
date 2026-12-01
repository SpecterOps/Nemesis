// Decompilation (the Decompile button): which files qualify, and a run's status from the file's transforms.
//
// A run's outcome is stored as transforms of the file (module decompiler:<backend>); every one carries
// metadata {decompiler, status: "completed"|"failed", symbols, error}. Each backend keeps one `decompilation`
// transform (the zip, or the failure log), replaced by its next run.

export const PREFERRED_DECOMPILER_KEY = 'nemesis.decompiler';

// Same rules as common.helpers.binary_format (libmagic's description of the file)
export function binaryFormat(magicType) {
  const magic = magicType || '';
  if (magic.startsWith('PE32') || magic.includes('PE32+') || magic.startsWith('MS-DOS executable PE')) return 'pe';
  if (magic.startsWith('ELF ')) return 'elf';
  if (magic.startsWith('Mach-O')) return 'macho';
  return null;
}

// The decompilation transform of one backend's latest run (null when it never ran)
export function runTransform(transforms, decompiler) {
  return (transforms || []).find(
    (t) => t.type === 'decompilation' && t.metadata?.decompiler === decompiler,
  ) || null;
}

// {state: 'none'|'completed'|'failed', error, symbols} of one backend's latest run
export function runStatus(transforms, decompiler) {
  const run = runTransform(transforms, decompiler);
  if (!run) return { state: 'none' };
  const meta = run.metadata || {};
  return {
    state: meta.status === 'failed' ? 'failed' : 'completed',
    error: meta.error || null,
    symbols: meta.symbols || null,
    transformId: run.transform_object_id,
  };
}

// A requested run is finished once the backend's decompilation transform is a different one than before the request
export function isPending(requestedFrom, transforms, decompiler) {
  if (requestedFrom === undefined) return false;
  const current = runTransform(transforms, decompiler);
  return (current?.transform_object_id || null) === requestedFrom;
}

// What symbol resolution did, in words
export function describeSymbols(symbols) {
  if (!symbols) return null;
  if (!symbols.requested) return 'without symbols';
  if (!symbols.pdb_name) return 'no PDB reference in the file';
  if (!symbols.store) return `${symbols.pdb_name} not found in the symbol stores`;
  return symbols.reused
    ? `symbols: ${symbols.pdb_name} (from ${symbols.store}, reused)`
    : `symbols: ${symbols.pdb_name} from ${symbols.store}`;
}

// The decompilers usable for a file format, available ones first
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
