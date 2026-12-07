// How a transform shows in its own tab. No imports, so node:test can run it.

/** The display types the file view can render in a transform's tab. */
const DISPLAY_TYPES = new Set(['monaco', 'pdf', 'markdown', 'image', 'csv']);

/**
 * The display type of TRANSFORM's tab: its metadata's display_type_in_dashboard, or 'csv' for a csv transform that
 * names none; null when it has no tab of its own.
 * @param {{ type?: string, metadata?: { display_type_in_dashboard?: string } | null }} transform
 * @returns {string | null}
 */
export function transformDisplayType(transform) {
  const declared = transform.metadata?.display_type_in_dashboard;
  if (declared !== undefined && DISPLAY_TYPES.has(declared)) return declared;
  return transform.type === 'csv' ? 'csv' : null;
}
