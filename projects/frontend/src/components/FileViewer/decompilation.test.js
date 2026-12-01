import assert from 'node:assert/strict';
import test from 'node:test';
import {
  binaryFormat,
  describeSymbols,
  initialDecompiler,
  isPending,
  runStatus,
  usableDecompilers,
} from './decompilation.js';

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
  for (const [magic, format] of cases) assert.equal(binaryFormat(magic), format, magic);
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

test("isPending until the backend's run transform changes", () => {
  assert.equal(isPending(undefined, [], 'kuna'), false);
  assert.equal(isPending(null, [], 'kuna'), true); // first run, nothing yet
  assert.equal(isPending(null, [run('a', 'kuna')], 'kuna'), false);
  assert.equal(isPending('a', [run('a', 'kuna')], 'kuna'), true); // re-run, the old result is still shown
  assert.equal(isPending('a', [run('b', 'kuna')], 'kuna'), false);
  assert.equal(isPending('a', [run('a', 'kuna'), run('x', 'ida')], 'kuna'), true);
});

test('describeSymbols', () => {
  const cases = [
    [null, null],
    [{ requested: false }, 'without symbols'],
    [{ requested: true }, 'no PDB reference in the file'],
    [{ requested: true, pdb_name: 'a.pdb' }, 'a.pdb not found in the symbol stores'],
    [{ requested: true, pdb_name: 'a.pdb', store: 'Microsoft' }, 'symbols: a.pdb from Microsoft'],
    [{ requested: true, pdb_name: 'a.pdb', store: 'Corp', reused: true }, 'symbols: a.pdb (from Corp, reused)'],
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
