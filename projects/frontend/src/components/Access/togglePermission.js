/**
 * Tick or untick a permission, keeping the set consistent with what permissions require of each other: ticking one
 * also ticks what it requires, unticking one also unticks what requires it.
 * @param {string[]} selected
 * @param {string} name
 * @param {{ name: string, requires: string[] }[]} catalog
 * @returns {string[]}
 */
export function togglePermission(selected, name, catalog) {
  const next = new Set(selected);
  if (next.has(name)) {
    const remove = [name];
    while (remove.length) {
      const gone = remove.pop();
      next.delete(gone);
      catalog.filter((p) => next.has(p.name) && p.requires.includes(gone)).forEach((p) => remove.push(p.name));
    }
  } else {
    const add = [name];
    while (add.length) {
      const wanted = add.pop();
      if (next.has(wanted)) continue;
      next.add(wanted);
      (catalog.find((p) => p.name === wanted)?.requires ?? []).forEach((r) => add.push(r));
    }
  }
  return catalog.map((p) => p.name).filter((p) => next.has(p));
}
