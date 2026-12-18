// "Tools & writes" of the agent page: the tool picker by server (R reads, W writes, "file content" marks the tools
// that return text taken from files), the write policy of each write tool with the policy that really applies, the
// tools the output handler writes with, and the override behind its warning.
import { useConfirm } from '@/components/Access/shared';

import { reconcilePolicy, toggleTool } from './agentDraft.js';
import { BLOCK, BLOCK_TITLE, HELP, Problems, SMALL_INPUT, useDraftFields } from './agentFormParts.jsx';
import {
  allowedTools, CONTENT_TOOLS, draftReceivesContent, effectiveForDraft, effectiveLabel, MCP_SERVERS, toolKind,
  WRITE_POLICIES, writeTools,
} from './agentPolicy.js';

/** @typedef {import('./agentFormParts.jsx').TabProps} TabProps */

/**
 * @param {TabProps & { savedEffective?: Record<string, string> | null }} props
 * savedEffective: the service's effective policy for these very values (the draft is as saved)
 */
const AgentToolsTab = ({ draft, onChange, problems, idPrefix, savedEffective = null }) => {
  const { id, set, text } = useDraftFields(draft, onChange, idPrefix);
  const { ask, dialog } = useConfirm();
  const handler = text('output_handler') || 'none';

  const toolsets = Array.isArray(draft.toolsets) ? /** @type {{ server: string, tools: string[] }[]} */ (draft.toolsets) : [];
  const selected = new Set(allowedTools(toolsets).map(([s, t]) => `${s}\u0000${t}`));
  const servers = [...new Set([...Object.keys(MCP_SERVERS), ...toolsets.map((e) => e.server)])];
  const rows = writeTools(draft);
  const effective = savedEffective ?? effectiveForDraft(draft);
  const policy = typeof draft.write_policy === 'object' && draft.write_policy !== null ? /** @type {Record<string, unknown>} */ (draft.write_policy) : {};
  const receives = draftReceivesContent(draft);

  /** @param {boolean} on */
  const changeOverride = async (on) => {
    if (!on) {
      set('allow_auto_after_untrusted_read', undefined);
      return;
    }
    const confirmed = await ask({
      title: 'Let this agent write without approval after reading file content?',
      message: 'This lets this agent write without approval after reading file content; prompt injection in a file could then make it write.',
      confirmLabel: 'Allow auto writes',
    });
    if (confirmed) set('allow_auto_after_untrusted_read', true);
  };

  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <section className={BLOCK} aria-label="Tools block">
        <h3 className={BLOCK_TITLE}>Tools</h3>
        <p className={HELP}>
          R reads, W writes. Tools marked &quot;file content&quot; return text taken from files, which an attacker may have written:
          an agent that receives it can not write without approval (except tag_file and add_transform) unless you allow it on the right.
        </p>
        {servers.map((server) => {
          const catalog = MCP_SERVERS[server] ?? {};
          const extra = toolsets.filter((e) => e.server === server).flatMap((e) => e.tools).filter((t) => !(t in catalog));
          return (
            <div key={server}>
              <h4 className="mb-1 text-sm font-medium text-gray-800 dark:text-gray-200">
                <code>{server}</code>{server in MCP_SERVERS ? '' : ' (not a known server)'}
              </h4>
              <ul className="grid gap-x-4 gap-y-1 md:grid-cols-2">
                {[...Object.keys(catalog), ...extra].map((tool) => {
                  const kind = toolKind(server, tool);
                  return (
                    <li key={tool}>
                      <label className="flex items-center gap-2 text-sm text-gray-800 dark:text-gray-200">
                        <input
                          type="checkbox"
                          aria-label={`${server} ${tool}`}
                          checked={selected.has(`${server}\u0000${tool}`)}
                          onChange={(e) => onChange(reconcilePolicy({ ...draft, toolsets: toggleTool(toolsets, server, tool, e.target.checked) }))}
                        />
                        <span className="font-mono">{tool}</span>
                        <span title={kind === 'W' ? 'Writes' : kind === 'R' ? 'Reads' : 'Not in the catalog'} className={`rounded px-1 text-xs font-semibold ${kind === 'W' ? 'bg-orange-100 text-orange-800 dark:bg-orange-900/40 dark:text-orange-200' : 'bg-gray-100 text-gray-700 dark:bg-gray-700 dark:text-gray-200'}`}>
                          {kind ?? '?'}
                        </span>
                        {CONTENT_TOOLS.has(tool) && (
                          <span className="rounded bg-yellow-100 px-1 text-xs text-yellow-800 dark:bg-yellow-900/40 dark:text-yellow-200">file content</span>
                        )}
                      </label>
                    </li>
                  );
                })}
              </ul>
            </div>
          );
        })}
        <Problems messages={problems.toolsets} />
      </section>

      <div className="space-y-4">
        <section className={BLOCK} aria-label="Write policy block">
          <h3 className={BLOCK_TITLE}>Write policy</h3>
          {rows.length === 0 ? (
            <p className={HELP}>No write tool: nothing to decide.</p>
          ) : (
            <ul className="space-y-2">
              {rows.map(({ tool, viaHandler, viaToolset }) => {
                const requested = policy[tool];
                return (
                  <li key={tool} className="flex flex-wrap items-center gap-2 text-sm">
                    <label htmlFor={id(`policy-${tool}`)} className="w-40 font-mono text-gray-800 dark:text-gray-200">{tool}</label>
                    <select
                      id={id(`policy-${tool}`)} value={typeof requested === 'string' ? requested : ''}
                      className={`${SMALL_INPUT} !w-auto`}
                      onChange={(e) => set('write_policy', { ...policy, [tool]: e.target.value })}
                    >
                      {!WRITE_POLICIES.includes(/** @type {never} */ (requested)) && <option value="">(choose)</option>}
                      {WRITE_POLICIES.map((p) => <option key={p} value={p}>{p}</option>)}
                    </select>
                    <span data-testid={`effective-${tool}`} className="text-gray-600 dark:text-gray-400">
                      Effective: {effectiveLabel(requested, /** @type {never} */ (effective[tool]))}
                    </span>
                    {viaHandler && !viaToolset && <span className="text-xs text-gray-500 dark:text-gray-400">(written by the {handler} output handler)</span>}
                  </li>
                );
              })}
            </ul>
          )}
          <Problems messages={problems.write_policy} />
        </section>

        {receives && rows.length > 0 && (
          <section className={BLOCK} aria-label="Override block">
            <h3 className={BLOCK_TITLE}>Writes after reading file content</h3>
            <label className="flex items-start gap-2 text-sm text-gray-800 dark:text-gray-200">
              <input
                type="checkbox" className="mt-0.5" checked={draft.allow_auto_after_untrusted_read === true}
                onChange={(e) => void changeOverride(e.target.checked)}
              />
              <span>Allow auto writes after reading file content</span>
            </label>
            <p className={HELP}>Off: an auto write becomes approve for this agent, except tag_file and add_transform.</p>
            {draft.allow_auto_after_untrusted_read === true && (
              <p role="alert" className="rounded-md border border-red-200 bg-red-50 p-2 text-sm text-red-800 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-200">
                This lets this agent write without approval after reading file content; prompt injection in a file could then make it write.
              </p>
            )}
            <Problems messages={problems.allow_auto_after_untrusted_read} />
          </section>
        )}
      </div>
      {dialog}
    </div>
  );
};

export default AgentToolsTab;
