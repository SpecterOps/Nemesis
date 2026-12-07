import assert from 'node:assert/strict';
import { test } from 'vitest';
import { mergeTransformMetadata } from './transformUpdates.js';

/** @param {string} id @param {Record<string, unknown>} metadata @param {string} [type] */
const t = (id, metadata, type = 'decompilation') => ({ transform_object_id: id, type, metadata });

test('metadata changed in place is merged', () => {
  const current = [t('p', { status: 'queued' }), t('src', { file_name: 'a.c' }, 'decompiled_source')];
  const merged = mergeTransformMetadata(current, [t('p', { status: 'running', progress: { phase: 'decompiling' } }), current[1]]);
  assert.notEqual(merged, current);
  assert.ok(merged);
  assert.deepEqual(merged[0].metadata, { status: 'running', progress: { phase: 'decompiling' } });
  assert.equal(merged[1], current[1]); // unchanged transforms keep their identity
});

test('nothing changed returns the same array (no re-render)', () => {
  const current = [t('p', { status: 'running', progress: { functions_done: 1 } })];
  assert.equal(mergeTransformMetadata(current, [t('p', { status: 'running', progress: { functions_done: 1 } })]), current);
  assert.equal(mergeTransformMetadata(current, []), current);
});

test("transforms the update doesn't carry (a derived file's) are kept", () => {
  const derived = t('d', { file_name: 'plain.txt' }, 'extracted_text');
  const current = [t('p', { status: 'queued' }), derived];
  const merged = mergeTransformMetadata(current, [t('p', { status: 'running' })]);
  assert.ok(merged);
  assert.equal(merged[1], derived);
});

test('a different type under the same id is left to the full refetch', () => {
  const current = [t('p', { status: 'queued' })];
  assert.equal(mergeTransformMetadata(current, [t('p', { status: 'running' }, 'pdb')]), current);
});

test('missing lists are passed through', () => {
  assert.equal(mergeTransformMetadata(undefined, [t('p', {})]), undefined);
  const current = [t('p', {})];
  assert.equal(mergeTransformMetadata(current, undefined), current);
});
