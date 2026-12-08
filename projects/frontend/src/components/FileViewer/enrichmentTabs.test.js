import assert from 'node:assert/strict';
import { test } from 'vitest';
import { createEnrichmentTabs, enrichmentIdFromTab } from './enrichmentTabs.js';

test('each enrichment row gets its own tab id, even for a repeated module', () => {
  const tabs = createEnrichmentTabs([
    { enrichment_id: 9, module_name: 'filename', created_at: '2026-01-02T00:00:00Z' },
    { enrichment_id: 3, module_name: 'sqlite', created_at: '2026-01-01T00:00:00Z' },
    { enrichment_id: 4, module_name: 'filename', created_at: '2026-01-01T00:00:00Z' },
  ]);
  assert.deepEqual(tabs.map(t => [t.id, t.label]), [
    ['enrichment-3', 'Enrichment - sqlite'],
    ['enrichment-4', 'Enrichment - filename (run 1)'],
    ['enrichment-9', 'Enrichment - filename (run 2)'],
  ]);
  assert.equal(new Set(tabs.map(t => t.id)).size, tabs.length);
});

test('missing or malformed input yields no tabs', () => {
  assert.deepEqual(createEnrichmentTabs(null), []);
  assert.deepEqual(createEnrichmentTabs(/** @type {any} */ ([null, { module_name: 'x' }])), []);
});

test('enrichmentIdFromTab only accepts enrichment tabs with a numeric id', () => {
  assert.equal(enrichmentIdFromTab('enrichment-42'), '42');
  assert.equal(enrichmentIdFromTab('enrichment-filename'), null);
  assert.equal(enrichmentIdFromTab('hex'), null);
  assert.equal(enrichmentIdFromTab(undefined), null);
});
