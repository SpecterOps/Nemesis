// Who may start an agent, from its definition as GET /api/agents/definitions answers it: the same rule the agents
// service checks on a start (agents/control.py run_refusal, and the item check of agents/main.py), so the web
// interface offers an agent only to those it would start for. Docs: docs/agents.md, "Controlling the agents". No
// imports, so it runs in any test.

/** @typedef {import('@/components/Settings/agentSettings.js').DefinitionView} DefinitionView */

/**
 * The permission that opens a run's item, by the agent's input kind: a start (and a batch) needs it in the item's
 * project. Agents that take other input (text, a source, report data) need none.
 * @type {Readonly<Record<string, string>>}
 */
export const ITEM_PERMISSIONS = { object_id: 'files:View', finding_id: 'findings:View' };

/**
 * Every permission starting VIEW's agent needs in the project, by name: its run_permission, the permissions its
 * output handler's writes need, and the one that opens its item. For a stored definition that no longer passes
 * (effective is null) the writes are unknown; it starts nothing anyway (status.runnable is false).
 * @param {DefinitionView} view
 * @returns {string[]}
 */
export function startPermissions(view) {
  const { definition, effective } = view;
  /** @type {string[]} */
  const needed = [];
  if (typeof definition.run_permission === 'string' && definition.run_permission) needed.push(definition.run_permission);
  needed.push(...(effective?.write_permissions ?? []));
  const item = typeof definition.input_kind === 'string' ? ITEM_PERMISSIONS[definition.input_kind] : undefined;
  if (item) needed.push(item);
  return [...new Set(needed)];
}

/**
 * The permissions of startPermissions the user lacks (empty: they may start it, as far as permissions go).
 * @param {DefinitionView} view
 * @param {(...names: string[]) => boolean} can whether the user holds every permission named, in the active project
 */
export const missingStartPermissions = (view, can) => startPermissions(view).filter((permission) => !can(permission));

/**
 * Whether the user may start VIEW's agent, as far as permissions go: its definition is valid (else what its writes
 * need is unknown, and it starts nothing) and they hold every permission it needs. It may still wait (startWaits).
 * @param {DefinitionView | undefined} view
 * @param {(...names: string[]) => boolean} can
 */
export const mayStart = (view, can) =>
  view !== undefined && view.effective !== null && missingStartPermissions(view, can).length === 0;

/**
 * Why VIEW's agent takes no runs now (disabled, or paused), for a control shown disabled with the reason; null when
 * it takes them (the global pause only makes runs wait, so it doesn't count).
 * @param {DefinitionView | undefined} view
 * @returns {string | null}
 */
export const startWaits = (view) => {
  if (view === undefined) return null;
  const name = view.definition.display_name || view.definition.name;
  if (view.status.enabled === false || view.definition.enabled === false) return `${name} is disabled`;
  const paused = view.status.paused_reason ?? view.definition.paused_reason;
  return paused ? `${name} is paused: ${paused}` : null;
};

/**
 * Whether the user may start VIEW's agent now: mayStart, and it takes runs (startWaits).
 * @param {DefinitionView | undefined} view
 * @param {(...names: string[]) => boolean} can
 */
export const mayStartNow = (view, can) => mayStart(view, can) && startWaits(view) === null;

/**
 * The definition of the agent NAME, if loaded.
 * @param {DefinitionView[] | null} views
 * @param {string} name
 */
export const definitionOf = (views, name) => views?.find((view) => view.definition.name === name);
