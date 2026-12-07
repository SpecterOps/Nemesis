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
    for (let gone = remove.pop(); gone !== undefined; gone = remove.pop()) {
      const removed = gone; // const so the callback below sees it as a string
      next.delete(removed);
      catalog.filter((p) => next.has(p.name) && p.requires.includes(removed)).forEach((p) => remove.push(p.name));
    }
  } else {
    const add = [name];
    for (let wanted = add.pop(); wanted !== undefined; wanted = add.pop()) {
      if (next.has(wanted)) continue;
      next.add(wanted);
      const added = wanted;
      (catalog.find((p) => p.name === added)?.requires ?? []).forEach((r) => add.push(r));
    }
  }
  return catalog.map((p) => p.name).filter((p) => next.has(p));
}
