// Live transform updates on the file page.
//
// The transforms subscription refetches everything only when transforms are added or removed. A transform whose
// metadata changes in place (a decompilation's progress, refreshed every few seconds) is merged here instead.

/**
 * `current` with each transform's metadata taken from `updated` (matched by transform_object_id and type); `current`
 * itself when nothing changed, so React skips the re-render. Transforms not in `updated` (a derived file's) are kept.
 * @template {{transform_object_id: string, type: string, metadata?: any}} T
 * @param {T[] | undefined} current
 * @param {Array<{transform_object_id: string, type: string, metadata?: any}> | undefined} updated
 * @returns {T[] | undefined}
 */
export function mergeTransformMetadata(current, updated) {
  if (!current || !updated) return current;
  const byId = new Map(updated.map((t) => [t.transform_object_id, t]));
  let changed = false;
  const merged = current.map((t) => {
    const next = byId.get(t.transform_object_id);
    if (!next || next.type !== t.type || JSON.stringify(next.metadata) === JSON.stringify(t.metadata)) return t;
    changed = true;
    return { ...t, metadata: next.metadata };
  });
  return changed ? merged : current;
}
