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
 * Whether the user may start VIEW's agent now: they hold every permission it needs and it takes runs (enabled, not
 * paused, its definition valid; the global pause only makes runs wait, so it doesn't count).
 * @param {DefinitionView | undefined} view
 * @param {(...names: string[]) => boolean} can
 */
export const mayStartNow = (view, can) =>
  view !== undefined
  && view.effective !== null
  && view.status.enabled !== false
  && view.definition.enabled !== false
  && !(view.status.paused_reason ?? view.definition.paused_reason)
  && missingStartPermissions(view, can).length === 0;

/**
 * The definition of the agent NAME, if loaded.
 * @param {DefinitionView[] | null} views
 * @param {string} name
 */
export const definitionOf = (views, name) => views?.find((view) => view.definition.name === name);
