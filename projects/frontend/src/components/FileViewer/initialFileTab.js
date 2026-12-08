/**
 * Picks the tab a file opens on. Only ids in `tabs` are eligible: a transform that is download-only
 * (e.g. the .NET decompiled-source .zip) has no tab, and selecting it would show an empty content area.
 * Order: ZIP explorer, rendered .zip transform, converted PDF, default_display transform, preview, text, hex.
 * @param {Array<{id: string}>} tabs
 * @param {{transforms?: Array<any> | null} | null | undefined} file
 * @returns {string | null}
 */
export function initialFileTab(tabs, file) {
  const available = new Set(tabs.map(tab => tab.id));
  if (available.has('zip-explorer')) return 'zip-explorer';
  const transforms = (file?.transforms || []).filter(transform => available.has(transform.transform_object_id));
  const preferred = transforms.find(transform => transform.metadata?.file_name?.endsWith('.zip'))
    || transforms.find(transform => transform.type === 'converted_pdf')
    || transforms.find(transform => transform.metadata?.default_display === true);
  if (preferred) return preferred.transform_object_id;
  return ['preview', 'text', 'hex'].find(id => available.has(id)) || tabs[0]?.id || null;
}
