import { Badge } from './shared';

/** @typedef {import('./access').WorkspaceInfo} WorkspaceInfo */
/** @typedef {import('./access').ToolInfo} ToolInfo */

/**
 * A tool's title, badges and description; with STATE (read only), whether it is on.
 * @param {{ tool: ToolInfo, deployment: boolean, state?: boolean }} props
 */
const ToolText = ({ tool: t, deployment, state }) => (
  <span>
    <span className="font-medium">{t.title}</span>
    {state !== undefined && <Badge tone={state ? 'green' : 'gray'}>{state ? 'On' : 'Off'}</Badge>}
    {t.sends_data_out && <Badge tone="amber">Sends data outside Nemesis</Badge>}
    {!deployment && !t.enabled && <Badge tone="gray">Off for the deployment</Badge>}
    {deployment && !t.default_in_project && <Badge tone="gray">Starts off in new projects</Badge>}
    <span className="block text-xs text-gray-500 dark:text-gray-400">{t.description}.</span>
  </span>
);

/**
 * The tools as switches, a boxed section per workspace: the same on the Tools page, in a new project and in a
 * project's details. Each tool says what it does, whether it sends data out and (unless `deployment`, where the
 * switch is that) whether it is off for the deployment. `readOnly` (the user may not switch them): each says On or Off
 * instead of a switch.
 * @param {{
 *   workspaces: WorkspaceInfo[],
 *   checked: (tool: ToolInfo) => boolean,
 *   onToggle: (tool: ToolInfo, on: boolean) => void,
 *   disabled?: boolean,
 *   readOnly?: boolean,
 *   deployment?: boolean,
 * }} props
 */
const ToolSections = ({ workspaces, checked, onToggle, disabled = false, readOnly = false, deployment = false }) => (
  <div className="space-y-4">
    {workspaces.map((w) => (
      <section key={w.name} aria-label={w.title} className="rounded-lg border border-gray-300 dark:border-gray-600 overflow-hidden">
        <header className="flex items-baseline justify-between gap-3 px-3 py-2 bg-gray-100 dark:bg-gray-700 border-b border-gray-300 dark:border-gray-600">
          <h4 className="text-sm font-semibold text-gray-900 dark:text-gray-100">{w.title}</h4>
          <span className="text-xs text-gray-600 dark:text-gray-300">
            {w.tools.filter(checked).length} of {w.tools.length} on
          </span>
        </header>
        <ul className="divide-y divide-gray-200 dark:divide-gray-700">
          {w.tools.map((t) => (
            <li key={t.name} className="px-3 py-2">
              {readOnly ? (
                <div className="flex items-start gap-2 text-sm text-gray-900 dark:text-gray-100">
                  <ToolText tool={t} deployment={deployment} state={checked(t)} />
                </div>
              ) : (
                <label className="flex items-start gap-2 text-sm text-gray-900 dark:text-gray-100">
                  <input type="checkbox" className="mt-1" checked={checked(t)} disabled={disabled} onChange={(e) => onToggle(t, e.target.checked)} />
                  <ToolText tool={t} deployment={deployment} />
                </label>
              )}
            </li>
          ))}
        </ul>
      </section>
    ))}
  </div>
);

export default ToolSections;
