import assert from 'node:assert/strict';
import { test } from 'vitest';
import {
  QUEUED_STALE_MS,
  RUNNING_STALE_MS,
  binaryFormat,
  describeOptions,
  describeProgress,
  describeSymbols,
  initialDecompiler,
  initialOptions,
  isPending,
  isStale,
  progressFraction,
  runKey,
  runStatus,
  usableDecompilers,
} from './decompilation.js';

/** @typedef {import('./decompilation.js').DecompilationMeta} DecompilationMeta */
/** @typedef {import('./decompilation.js').DecompileProgress} DecompileProgress */
/** @typedef {import('./decompilation.js').SymbolsInfo} SymbolsInfo */

/**
 * @param {string} id
 * @param {string} decompiler
 * @param {DecompilationMeta} [meta]
 */
const run = (id, decompiler, meta = {}) => ({
  type: 'decompilation',
  transform_object_id: id,
  metadata: { decompiler, status: 'completed', ...meta },
});

test('binaryFormat follows libmagic descriptions', () => {
  const cases = [
    ['PE32 executable (GUI) Intel 80386, for MS Windows', 'pe'],
    ['PE32+ executable (DLL) (console) x86-64 Mono/.Net assembly, for MS Windows', 'pe'],
    ['ELF 64-bit LSB pie executable, x86-64', 'elf'],
    ['Mach-O universal binary with 2 architectures', 'macho'],
    ['ASCII text', null],
    [null, null],
  ];
  for (const [magic, format] of cases) assert.equal(binaryFormat(magic), format, String(magic));
});

test('runStatus is none before the first run', () => {
  assert.equal(runStatus([], 'kuna').state, 'none');
  assert.equal(runStatus([run('a', 'ida')], 'kuna').state, 'none');
});

test("runStatus reads the outcome of the backend's run", () => {
  const symbols = { requested: true, store: 'Microsoft', pdb_name: 'a.pdb' };
  const done = runStatus([run('a', 'kuna', { symbols })], 'kuna');
  assert.equal(done.state, 'completed');
  assert.deepEqual(done.symbols, symbols);
  const failed = runStatus([run('b', 'kuna', { status: 'failed', error: 'boom' })], 'kuna');
  assert.equal(failed.state, 'failed');
  assert.equal(failed.error, 'boom');
});

test("runStatus ignores a run's other transforms", () => {
  const source = { type: 'decompiled_source', transform_object_id: 'c', metadata: { decompiler: 'kuna' } };
  assert.equal(runStatus([source], 'kuna').state, 'none');
});

const NOW = Date.parse('2026-12-01T10:00:00Z');
/** @param {number} ms */
const ago = (ms) => new Date(NOW - ms).toISOString();
/**
 * @param {string} decompiler
 * @param {DecompilationMeta} [meta]
 */
const queued = (decompiler, meta = {}) =>
  run(`p-${decompiler}`, decompiler, { status: 'queued', requested_at: ago(1000), updated_at: ago(1000), ...meta });
/**
 * @param {string} decompiler
 * @param {DecompileProgress | null} progress
 * @param {DecompilationMeta} [meta]
 */
const running = (decompiler, progress, meta = {}) =>
  queued(decompiler, { status: 'running', updated_at: ago(2000), progress, ...meta });

test("isPending until the backend's run changes", () => {
  assert.equal(isPending(undefined, [], 'kuna'), false);
  assert.equal(isPending(null, [], 'kuna'), true); // first run, nothing yet
  assert.equal(isPending(null, [queued('kuna')], 'kuna'), false); // its placeholder shows
  const done = [run('a', 'kuna')];
  const before = runKey(done, 'kuna');
  assert.equal(isPending(before, done, 'kuna'), true); // re-run, the old result is still shown
  assert.equal(isPending(before, [run('b', 'kuna')], 'kuna'), false);
  assert.equal(isPending(before, [...done, queued('kuna')], 'kuna'), false);
  assert.equal(isPending(before, [...done, run('x', 'ida')], 'kuna'), true);
});

test('a request replacing a stale placeholder is pending until the new one shows', () => {
  const stale = [queued('kuna', { requested_at: ago(QUEUED_STALE_MS + 1), updated_at: ago(QUEUED_STALE_MS + 1) })];
  const before = runKey(stale, 'kuna');
  assert.equal(isPending(before, stale, 'kuna'), true);
  assert.equal(isPending(before, [queued('kuna')], 'kuna'), false); // same transform, new requested_at
});

test('a queued or running run wins over the last finished one', () => {
  const done = run('a', 'kuna', { symbols: { requested: true } });
  const q = runStatus([done, queued('kuna')], 'kuna', NOW);
  assert.equal(q.state, 'queued');
  assert.equal(q.progress, null);
  const progress = { phase: 'decompiling', functions_done: 62, functions_total: 310 };
  const r = runStatus([running('kuna', progress), done], 'kuna', NOW);
  assert.equal(r.state, 'running');
  assert.deepEqual(r.progress, progress);
  // Another backend's run in progress does not count
  assert.equal(runStatus([done, queued('ida')], 'kuna', NOW).state, 'completed');
  assert.equal(runStatus([queued('ida')], 'kuna', NOW).state, 'none');
});

test('a run in progress that stopped being refreshed is stale', () => {
  assert.equal(isStale({ status: 'queued', updated_at: ago(QUEUED_STALE_MS - 1000) }, NOW), false);
  assert.equal(isStale({ status: 'queued', updated_at: ago(QUEUED_STALE_MS + 1000) }, NOW), true);
  assert.equal(isStale({ status: 'queued', requested_at: ago(1000) }, NOW), false);
  assert.equal(isStale({ status: 'running', updated_at: ago(RUNNING_STALE_MS - 1000) }, NOW), false);
  assert.equal(isStale({ status: 'running', updated_at: ago(RUNNING_STALE_MS + 1000) }, NOW), true);
  assert.equal(isStale({ status: 'running' }, NOW), true); // never refreshed
  assert.equal(isStale({ status: 'running', updated_at: 'garbage' }, NOW), true);
  assert.equal(isStale({ status: 'completed' }, NOW), false);

  const dead = running('kuna', null, { updated_at: ago(RUNNING_STALE_MS + 1000) });
  assert.deepEqual(runStatus([dead], 'kuna', NOW), { state: 'none', stale: true });
  const withResult = runStatus([dead, run('a', 'kuna', { status: 'failed', error: 'boom' })], 'kuna', NOW);
  assert.equal(withResult.state, 'failed');
  assert.equal(withResult.stale, true);
  assert.equal(runStatus([run('a', 'kuna')], 'kuna', NOW).stale, false);
});

test('describeProgress and progressFraction', () => {
  /** @param {DecompileProgress | null} progress */
  const at = (progress) => ({ state: 'running', progress });
  assert.equal(describeProgress({ state: 'queued' }), 'Queued');
  assert.equal(describeProgress({ state: 'completed' }), null);
  assert.equal(describeProgress(at(null)), 'Decompiling');
  assert.equal(describeProgress(at({ phase: 'symbols' })), 'Resolving symbols');
  assert.equal(describeProgress(at({ phase: 'decompiling', functions_done: 0, functions_total: 0 })), 'Decompiling');
  assert.equal(
    describeProgress(at({ phase: 'decompiling', functions_done: 1240, functions_total: 3100 })),
    'Decompiling 1,240 / 3,100 functions (40%)',
  );
  assert.equal(
    describeProgress(at({ phase: 'decompiling', functions_done: 5, functions_total: 9, functions_failed: 2 })),
    'Decompiling 5 / 9 functions (55%, 2 failed)',
  );
  assert.equal(describeProgress(at({ phase: 'finalizing' })), 'Saving the output');

  assert.equal(progressFraction({ state: 'queued' }), null);
  assert.equal(progressFraction(at({ phase: 'symbols' })), null);
  assert.equal(progressFraction(at({ phase: 'decompiling', functions_done: 62, functions_total: 310 })), 0.2);
  assert.equal(progressFraction(at({ phase: 'decompiling', functions_done: 400, functions_total: 310 })), 1);
  assert.equal(progressFraction(at({ phase: 'finalizing' })), 1);
});

test('describeSymbols', () => {
  /** @type {Array<[SymbolsInfo | null, string | null]>} */
  const cases = [
    [null, null],
    [{ requested: false }, 'without symbols'],
    [{ requested: true }, 'no PDB reference in the file'],
    [{ requested: true, pdb_name: 'a.pdb' }, 'a.pdb not found in the symbol stores'],
    [{ requested: true, pdb_name: 'a.pdb', store: 'Microsoft' }, 'symbols: a.pdb from Microsoft'],
    [{ requested: true, pdb_name: 'a.pdb', store: 'Corp', cached: true }, 'symbols: a.pdb (from Corp, cached)'],
  ];
  for (const [symbols, text] of cases) assert.equal(describeSymbols(symbols), text);
});

const decompilers = [
  { name: 'ida', formats: ['pe'], available: false },
  { name: 'kuna', formats: ['pe', 'elf', 'macho'], available: true },
  { name: 'binja', formats: ['pe', 'elf'], available: true },
];

test('usableDecompilers lists the ones for the format, available first', () => {
  assert.deepEqual(usableDecompilers(decompilers, 'pe').map((d) => d.name), ['kuna', 'binja', 'ida']);
  assert.deepEqual(usableDecompilers(decompilers, 'macho').map((d) => d.name), ['kuna']);
});

test('initialDecompiler preselects the remembered one only when it is available', () => {
  const usable = usableDecompilers(decompilers, 'pe');
  assert.equal(initialDecompiler(usable, 'binja'), 'binja');
  assert.equal(initialDecompiler(usable, 'ida'), 'kuna');
  assert.equal(initialDecompiler(usable, null), 'kuna');
  assert.equal(initialDecompiler([], 'kuna'), null);
});

const kuna = {
  name: 'kuna',
  options: [
    { name: 'mode', label: 'Effort', default: 'auto', choices: [
      { value: 'auto', label: 'Auto' }, { value: 'fast', label: 'Fast' }, { value: 'aggressive', label: 'Aggressive' }] },
    { name: 'language', label: 'Show code as', default: 'auto', choices: [
      { value: 'auto', label: 'Auto' }, { value: 'c', label: 'C' }, { value: 'rust', label: 'Rust' }] },
  ],
};

test('initialOptions preselects remembered choices that are still offered, else the defaults', () => {
  assert.deepEqual(initialOptions(kuna, null), { mode: 'auto', language: 'auto' });
  assert.deepEqual(initialOptions(kuna, { mode: 'fast', language: 'rust' }), { mode: 'fast', language: 'rust' });
  // A choice no longer offered, and an option the decompiler dropped
  assert.deepEqual(initialOptions(kuna, { mode: 'turbo', gone: 'x' }), { mode: 'auto', language: 'auto' });
  assert.deepEqual(initialOptions({ name: 'ida' }, { mode: 'fast' }), {});
  assert.deepEqual(initialOptions(null, null), {});
});

test('describeOptions names options and choices by their labels', () => {
  assert.equal(describeOptions({ mode: 'fast', language: 'rust' }, kuna), 'Effort: Fast, Show code as: Rust');
  assert.equal(describeOptions({ mode: 'fast', extra: 'x' }, kuna), 'Effort: Fast, extra: x'); // unknown: raw
  assert.equal(describeOptions({ mode: 'fast' }, null), 'mode: fast');
  assert.equal(describeOptions(null, kuna), null);
  assert.equal(describeOptions({}, kuna), null);
});

test('runStatus carries the options of the run shown', () => {
  const done = runStatus([run('a', 'kuna', { options: { mode: 'fast', language: 'c' } })], 'kuna', NOW);
  assert.deepEqual(done.options, { mode: 'fast', language: 'c' });
  const active = runStatus([running('kuna', { phase: 'decompiling' }, { options: { language: 'rust' } })], 'kuna', NOW);
  assert.deepEqual(active.options, { language: 'rust' });
  assert.equal(runStatus([run('a', 'kuna')], 'kuna', NOW).options, null);
});

test('the Rust pass shows as writing Rust', () => {
  /** @param {DecompileProgress} progress */
  const rust = (progress) => ({ state: 'running', progress, options: { language: 'rust' } });
  assert.equal(describeProgress(rust({ phase: 'rendering' })), 'Writing Rust');
  assert.equal(
    describeProgress(rust({ phase: 'rendering', functions_done: 150, functions_total: 300 })),
    'Writing Rust 150 / 300 functions (50%)',
  );
  // auto that kuna resolved to Rust
  assert.equal(describeProgress({ state: 'running', progress: { phase: 'rendering' }, options: { language: 'auto' } }), 'Writing code');
  assert.equal(progressFraction(rust({ phase: 'rendering', functions_done: 150, functions_total: 300 })), 0.5);
});

test('describeSymbols says why no PDB was found', () => {
  const pdb = { requested: true, pdb_name: 'ntdll.pdb' };
  assert.equal(
    describeSymbols({ ...pdb, lookups: [] }),
    'ntdll.pdb not looked up: no symbol store is enabled (Settings → Symbol Stores)',
  );
  assert.equal(
    describeSymbols({ ...pdb, lookups: [{ store: 'Corp', status: 'missing' }, { store: 'Mozilla', status: 'missing' }] }),
    'ntdll.pdb not found (not in Corp, Mozilla)',
  );
  assert.equal(
    describeSymbols({ ...pdb, lookups: [
      { store: 'Corp', status: 'missing' },
      { store: 'Microsoft', status: 'blocked', error: 'blocked by egress proxy: add msdl.microsoft.com to EGRESS_PROXY_SYMBOLS_ALLOW and restart Nemesis' },
      { store: 'Other', status: 'error' },
    ] }),
    'ntdll.pdb not found (not in Corp; Microsoft: blocked by egress proxy: add msdl.microsoft.com to EGRESS_PROXY_SYMBOLS_ALLOW and restart Nemesis; Other: error)',
  );
  assert.equal(describeSymbols({ ...pdb, lookups: [{ store: 'M', status: 'blocked' }] }), 'ntdll.pdb not found (M: blocked by the egress proxy)');
  // Runs from before lookups were recorded
  assert.equal(describeSymbols(pdb), 'ntdll.pdb not found in the symbol stores');
});
