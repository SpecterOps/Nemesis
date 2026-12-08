import assert from 'node:assert/strict';
import { test } from 'vitest';
import { initialFileTab } from './initialFileTab.js';

test('a download-only decompiled .zip cannot select a tab that does not exist', () => {
  const file = { transforms: [{ transform_object_id: 'archive', metadata: { file_name: 'x.dll.zip', offer_as_download: true } }] };
  assert.equal(initialFileTab([{ id: 'enrichment-1' }, { id: 'hex' }], file), 'hex');
});

test('rendered archives and preferred transforms keep their priority', () => {
  const file = { transforms: [
    { transform_object_id: 'pdf', type: 'converted_pdf' },
    { transform_object_id: 'archive', metadata: { file_name: 'sources.zip' } },
  ] };
  assert.equal(initialFileTab([{ id: 'zip-explorer' }, { id: 'archive' }], file), 'zip-explorer');
  assert.equal(initialFileTab([{ id: 'pdf' }, { id: 'archive' }], file), 'archive');
  assert.equal(initialFileTab([{ id: 'pdf' }, { id: 'hex' }], file), 'pdf');
});

test('default_display only counts when rendered; then preview, text, hex', () => {
  const file = { transforms: [{ transform_object_id: 'report', metadata: { default_display: true } }] };
  assert.equal(initialFileTab([{ id: 'report' }, { id: 'preview' }], file), 'report');
  assert.equal(initialFileTab([{ id: 'preview' }, { id: 'text' }, { id: 'hex' }], file), 'preview');
  assert.equal(initialFileTab([{ id: 'text' }, { id: 'hex' }], file), 'text');
  assert.equal(initialFileTab([{ id: 'sccm-log' }], { transforms: null }), 'sccm-log');
  assert.equal(initialFileTab([], null), null);
});
