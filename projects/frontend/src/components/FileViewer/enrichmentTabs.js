/**
 * One tab per enrichments row, keyed by enrichment_id. A module can have several rows for a file
 * (manual re-runs, re-submissions), so module_name is not unique; repeated modules get "(run N)".
 * @param {Array<{enrichment_id: number|string, module_name: string, created_at?: string}> | null | undefined} enrichments
 * @returns {Array<{id: string, type: 'enrichment', label: string, enrichmentId: string}>}
 */
export const createEnrichmentTabs = (enrichments) => {
  const rows = (enrichments || []).filter(row => row?.enrichment_id != null);
  const counts = new Map();
  for (const row of rows) counts.set(row.module_name, (counts.get(row.module_name) || 0) + 1);

  // Oldest run first so "run 1" stays stable when another run is added
  const ordered = [...rows].sort((a, b) =>
    String(a.created_at ?? '').localeCompare(String(b.created_at ?? '')) || Number(a.enrichment_id) - Number(b.enrichment_id));
  const seen = new Map();
  return ordered.map(row => {
    const enrichmentId = String(row.enrichment_id);
    let label = `Enrichment - ${row.module_name}`;
    if (counts.get(row.module_name) > 1) {
      const run = (seen.get(row.module_name) || 0) + 1;
      seen.set(row.module_name, run);
      label += ` (run ${run})`;
    }
    return { id: `enrichment-${enrichmentId}`, type: 'enrichment', label, enrichmentId };
  });
};

/** The enrichment_id in an enrichment tab id, or null for any other tab. */
/** @param {unknown} tabId */
export const enrichmentIdFromTab = (tabId) => {
  if (typeof tabId !== 'string' || !tabId.startsWith('enrichment-')) return null;
  const id = tabId.slice('enrichment-'.length);
  return /^\d+$/.test(id) ? id : null;
};
