// The form of the agent editor (settings > Agents): the fields of a definition, the tool picker with each tool's
// effective write policy, the triggers with the file trigger's guardrails and preview, the limits and the output
// schema. It edits the draft definition as a plain object, so a field the form doesn't show is kept as it is.
import { useEffect, useId, useState } from 'react';

import { inputClass, labelClass, requiredLabelClass, useConfirm } from '@/components/Access/shared';

import { previewFileTrigger } from './agentEditorApi.js';
import {
  BUILTIN_INPUT_BUILDERS, BUILTIN_OUTPUT_HANDLERS, draftProblems, fileTriggerHasFilter, GENERIC_INPUT_BUILDERS,
  GENERIC_OUTPUT_HANDLERS, hookOptions, INPUT_KINDS, newTrigger, PLACEHOLDERS, reconcilePolicy, toggleTool,
  triggersOf, TRIGGER_TYPES, unknownPlaceholders,
} from './agentDraft.js';
import {
  allowedTools, CONTENT_TOOLS, draftReceivesContent, effectiveForDraft, effectiveLabel, MCP_SERVERS, toolKind,
  WRITE_POLICIES, writeTools,
} from './agentPolicy.js';

/** @typedef {import('./agentDraft.js').Draft} Draft */

const HELP = 'mt-1 text-xs text-gray-500 dark:text-gray-400';
const SECTION = 'space-y-3 rounded-md border border-gray-200 dark:border-gray-700 p-3';
const LEGEND = 'px-1 text-sm font-semibold text-gray-900 dark:text-gray-100';
const SMALL_INPUT = `${inputClass} !py-1 text-sm`;

/**
 * The problems of the service (or the form) under a field.
 * @param {{ messages: string[] | undefined }} props
 */
const Problems = ({ messages }) =>
  messages && messages.length > 0 ? (
    <ul className="mt-1 list-disc pl-5 text-sm text-red-600 dark:text-red-400">
      {messages.map((message) => <li key={message}>{message}</li>)}
    </ul>
  ) : null;

/**
 * A comma-separated list of words as one text input.
 * @param {{ id: string, label: string, value: unknown, onChange: (value: string[]) => void, placeholder?: string }} props
 */
const ListInput = ({ id, label, value, onChange, placeholder }) => {
  const [text, setText] = useState(Array.isArray(value) ? value.join(', ') : '');
  return (
    <div>
      <label htmlFor={id} className={labelClass}>{label}</label>
      <input
        id={id}
        type="text"
        value={text}
        placeholder={placeholder}
        className={SMALL_INPUT}
        onChange={(e) => {
          setText(e.target.value);
          onChange(e.target.value.split(',').map((v) => v.trim()).filter(Boolean));
        }}
      />
    </div>
  );
};

/**
 * "Would have matched N files in the last 7 days (M in the last 24 h)", from the service; nothing while there is no
 * filter yet, and nothing at all when the call fails.
 * @param {{ trigger: Record<string, unknown>, agent?: string }} props
 */
const FilePreview = ({ trigger, agent }) => {
  const [counts, setCounts] = useState(/** @type {{ last7Days: number, last24Hours: number } | null} */ (null));
  const key = JSON.stringify([trigger.mime_types, trigger.extensions, trigger.tags, trigger.has_findings]);
  const filtered = fileTriggerHasFilter(trigger);
  useEffect(() => {
    if (!filtered) return undefined;
    let current = true;
    const timer = setTimeout(() => {
      void previewFileTrigger(trigger, agent).then((found) => {
        if (current) setCounts(found);
      });
    }, 400);
    return () => {
      current = false;
      clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- the trigger is read through its key
  }, [key, filtered, agent]);
  if (!filtered || !counts) return null;
  return (
    <p role="status" className="text-sm text-gray-700 dark:text-gray-300">
      Would have matched {counts.last7Days} files in the last 7 days ({counts.last24Hours} in the last 24 h), in this project
    </p>
  );
};

/**
 * The JSON of the output schema, validated as JSON as it is typed; the draft takes it once it parses.
 * @param {{ id: string, value: unknown, onChange: (value: unknown) => void, setBlocker: (key: string, message: string | null) => void }} props
 */
const SchemaField = ({ id, value, onChange, setBlocker }) => {
  const [text, setText] = useState(value === undefined || value === null ? '' : JSON.stringify(value, null, 2));
  const [error, setError] = useState(/** @type {string | null} */ (null));
  useEffect(() => () => setBlocker('output_schema', null), [setBlocker]);
  return (
    <div>
      <label htmlFor={id} className={labelClass}>Output schema (JSON)</label>
      <textarea
        id={id}
        value={text}
        spellCheck={false}
        className={`${inputClass} h-32 font-mono text-xs`}
        onChange={(e) => {
          const next = e.target.value;
          setText(next);
          if (!next.trim()) {
            setError(null);
            setBlocker('output_schema', null);
            onChange(undefined);
            return;
          }
          try {
            const parsed = JSON.parse(next);
            if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new Error('it must be a JSON object');
            setError(null);
            setBlocker('output_schema', null);
            onChange(parsed);
          } catch (e2) {
            const message = `The output schema is not valid JSON: ${e2 instanceof Error ? e2.message : String(e2)}`;
            setError(message);
            setBlocker('output_schema', message);
          }
        }}
      />
      <p className={HELP}>{'A JSON Schema for an object ("type": "object"). Empty: the agent answers in free text.'}</p>
      {error && <p role="alert" className="mt-1 text-sm text-red-600 dark:text-red-400">{error}</p>}
    </div>
  );
};

const LIMITS = [
  ['max_attempts', 'Attempts'], ['max_requests', 'Model requests'], ['max_total_tokens', 'Total tokens'],
  ['max_tool_calls', 'Tool calls'], ['timeout_seconds', 'Timeout (seconds)'], ['max_concurrent_runs', 'Concurrent runs'],
  ['max_runs_per_hour', 'Runs per hour'],
];

/**
 * The editor's form.
 * @param {{ draft: Draft, onChange: (draft: Draft) => void, builtin: boolean, idPrefix: string, isNew: boolean,
 *   problems: Record<string, string[]>, setBlocker: (key: string, message: string | null) => void,
 *   savedEffective?: Record<string, string> | null }} props
 * savedEffective: the service's effective policy for these very values (the draft is as saved)
 */
const AgentForm = ({ draft, onChange, builtin, idPrefix, isNew, problems, setBlocker, savedEffective = null }) => {
  const uid = useId();
  const id = (/** @type {string} */ name) => `${idPrefix}-${uid}-${name}`;
  const { ask, dialog } = useConfirm();

  /**
   * Set a field; an empty value leaves it out (the service fills its default).
   * @param {string} key @param {unknown} value
   */
  const set = (key, value) => {
    const next = { ...draft };
    if (value === undefined || value === '') delete next[key];
    else next[key] = value;
    onChange(next);
  };
  /** @param {string} key */
  const text = (key) => (typeof draft[key] === 'string' ? /** @type {string} */ (draft[key]) : '');
  /** @param {string} key @param {Record<string, unknown>} [from] */
  const num = (key, from = draft) => (typeof from[key] === 'number' ? String(from[key]) : '');

  const inputKind = text('input_kind');
  const handler = text('output_handler') || 'none';
  const builder = text('input_builder') || 'none';
  const placeholders = PLACEHOLDERS[/** @type {keyof typeof PLACEHOLDERS} */ (inputKind)] ?? [];
  const unknownTemplate = unknownPlaceholders(text('prompt_template'), inputKind);
  const unknownSystem = unknownPlaceholders(text('system_prompt'), inputKind);

  const toolsets = Array.isArray(draft.toolsets) ? /** @type {{ server: string, tools: string[] }[]} */ (draft.toolsets) : [];
  const selected = new Set(allowedTools(toolsets).map(([s, t]) => `${s}\u0000${t}`));
  const servers = [...new Set([...Object.keys(MCP_SERVERS), ...toolsets.map((e) => e.server)])];
  const rows = writeTools(draft);
  const effective = savedEffective ?? effectiveForDraft(draft);
  const policy = typeof draft.write_policy === 'object' && draft.write_policy !== null ? /** @type {Record<string, unknown>} */ (draft.write_policy) : {};
  const receives = draftReceivesContent(draft);

  const triggers = triggersOf(draft);
  const hasTrigger = (/** @type {string} */ type) => triggers.some((t) => t.type === type);
  const setTriggers = (/** @type {Record<string, unknown>[]} */ next) => set('triggers', next);
  const setTrigger = (/** @type {Record<string, unknown>} */ trigger, /** @type {string} */ key, /** @type {unknown} */ value) =>
    setTriggers(triggers.map((t) => {
      if (t !== trigger) return t;
      const copy = { ...t };
      if (value === undefined || value === '') delete copy[key];
      else copy[key] = value;
      return copy;
    }));
  const formProblems = draftProblems(draft);
  const problemsFor = (/** @type {string} */ field) => [...(formProblems.filter((p) => p.field === field).map((p) => p.message)), ...(problems[field] ?? [])];
  const addable = TRIGGER_TYPES.filter((type) => !hasTrigger(type));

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
    <div className="space-y-4">
      <fieldset className={SECTION}>
        <legend className={LEGEND}>Agent</legend>
        <div className="grid gap-3 md:grid-cols-2">
          <div>
            <label htmlFor={id('name')} className={requiredLabelClass}>Name</label>
            <input
              id={id('name')} type="text" value={text('name')} disabled={!isNew} required
              className={`${inputClass} font-mono`} onChange={(e) => set('name', e.target.value)}
            />
            <p className={HELP}>{isNew ? 'Lowercase letters, digits, - and _. It can not be changed later.' : 'The name of a saved agent can not be changed.'}</p>
            <Problems messages={problems.name} />
          </div>
          <div>
            <label htmlFor={id('display_name')} className={requiredLabelClass}>Display name</label>
            <input id={id('display_name')} type="text" value={text('display_name')} required className={inputClass} onChange={(e) => set('display_name', e.target.value)} />
            <Problems messages={problems.display_name} />
          </div>
        </div>
        <div>
          <label htmlFor={id('description')} className={labelClass}>Description</label>
          <input id={id('description')} type="text" value={text('description')} className={inputClass} onChange={(e) => set('description', e.target.value)} />
          <Problems messages={problems.description} />
        </div>
        <div className="grid gap-3 md:grid-cols-2">
          <div>
            <label htmlFor={id('model')} className={labelClass}>Model</label>
            <input
              id={id('model')} type="text" value={text('model')} placeholder="deployment default"
              className={`${inputClass} font-mono`} onChange={(e) => set('model', e.target.value)}
            />
            <p className={HELP}>A model name of the LLM gateway. Empty: the deployment&apos;s default.</p>
            <Problems messages={problems.model} />
          </div>
          <div className="flex items-end pb-2">
            <label className="flex items-center gap-2 text-sm text-gray-800 dark:text-gray-200">
              <input type="checkbox" checked={draft.enabled !== false} onChange={(e) => set('enabled', e.target.checked ? undefined : false)} />
              Enabled
            </label>
          </div>
        </div>
      </fieldset>

      <fieldset className={SECTION}>
        <legend className={LEGEND}>Input and output</legend>
        <div className="grid gap-3 md:grid-cols-3">
          <div>
            <label htmlFor={id('input_kind')} className={labelClass}>Input kind</label>
            <select id={id('input_kind')} value={inputKind} className={inputClass} onChange={(e) => set('input_kind', e.target.value)}>
              {!INPUT_KINDS.includes(inputKind) && <option value={inputKind}>{inputKind || '(choose)'}</option>}
              {INPUT_KINDS.map((kind) => <option key={kind} value={kind}>{kind}</option>)}
            </select>
            <Problems messages={problems.input_kind} />
          </div>
          <div>
            <label htmlFor={id('input_builder')} className={labelClass}>Input builder</label>
            <select
              id={id('input_builder')} value={builder} className={inputClass}
              onChange={(e) => onChange(reconcilePolicy({ ...draft, input_builder: e.target.value }))}
            >
              {hookOptions(GENERIC_INPUT_BUILDERS, BUILTIN_INPUT_BUILDERS, builtin, builder).map((name) => <option key={name} value={name}>{name}</option>)}
            </select>
            <Problems messages={problems.input_builder} />
          </div>
          <div>
            <label htmlFor={id('output_handler')} className={labelClass}>Output handler</label>
            <select
              id={id('output_handler')} value={handler} className={inputClass}
              onChange={(e) => onChange(reconcilePolicy({ ...draft, output_handler: e.target.value }))}
            >
              {hookOptions(GENERIC_OUTPUT_HANDLERS, BUILTIN_OUTPUT_HANDLERS, builtin, handler).map((name) => <option key={name} value={name}>{name}</option>)}
            </select>
            <Problems messages={problems.output_handler} />
          </div>
        </div>
        {!builtin && <p className={HELP}>Other hooks are for built-in agents only: a definition can not carry code.</p>}
        {handler === 'transform' && (
          <div className="grid gap-3 md:grid-cols-2">
            <div>
              <label htmlFor={id('transform_type')} className={labelClass}>Transform type</label>
              <input id={id('transform_type')} type="text" value={text('transform_type')} placeholder="the agent's name, with underscores" className={`${inputClass} font-mono`} onChange={(e) => set('transform_type', e.target.value)} />
              <Problems messages={problems.transform_type} />
            </div>
            <div>
              <label htmlFor={id('transform_title')} className={labelClass}>Transform title</label>
              <input id={id('transform_title')} type="text" value={text('transform_title')} placeholder="the display name" className={inputClass} onChange={(e) => set('transform_title', e.target.value)} />
              <Problems messages={problems.transform_title} />
            </div>
          </div>
        )}
      </fieldset>

      <fieldset className={SECTION}>
        <legend className={LEGEND}>Prompts</legend>
        <div>
          <label htmlFor={id('system_prompt')} className={labelClass}>System prompt</label>
          <textarea id={id('system_prompt')} value={text('system_prompt')} className={`${inputClass} h-24 text-sm`} onChange={(e) => set('system_prompt', e.target.value)} />
          <Problems messages={problems.system_prompt} />
        </div>
        <div>
          <label htmlFor={id('prompt_template')} className={labelClass}>Prompt template</label>
          <textarea id={id('prompt_template')} value={text('prompt_template')} className={`${inputClass} h-32 font-mono text-sm`} onChange={(e) => set('prompt_template', e.target.value)} />
          <p className={HELP}>
            Placeholders for input kind {inputKind || '(none chosen)'}:{' '}
            {placeholders.map((name, i) => <span key={name}>{i > 0 && ', '}<code>{`{${name}}`}</code></span>)}
          </p>
          {unknownTemplate.length > 0 && (
            <p role="status" className="mt-1 text-sm text-yellow-700 dark:text-yellow-300">
              The prompt template uses {unknownTemplate.map((n) => `{${n}}`).join(', ')}, which input kind {inputKind} doesn&apos;t fill.
            </p>
          )}
          {unknownSystem.length > 0 && (
            <p role="status" className="mt-1 text-sm text-yellow-700 dark:text-yellow-300">
              The system prompt has {unknownSystem.map((n) => `{${n}}`).join(', ')}: only the prompt template is filled in.
            </p>
          )}
          <Problems messages={problems.prompt_template} />
        </div>
      </fieldset>

      <fieldset className={SECTION}>
        <legend className={LEGEND}>Tools</legend>
        <p className={HELP}>
          R reads, W writes. Tools marked &quot;file content&quot; return text taken from files, which an attacker may have written:
          an agent that receives it can not write without approval (except tag_file and add_transform) unless you allow it below.
        </p>
        {servers.map((server) => {
          const catalog = MCP_SERVERS[server] ?? {};
          const extra = toolsets.filter((e) => e.server === server).flatMap((e) => e.tools).filter((t) => !(t in catalog));
          return (
            <div key={server}>
              <h5 className="text-sm font-medium text-gray-800 dark:text-gray-200">
                <code>{server}</code>{server in MCP_SERVERS ? '' : ' (not a known server)'}
              </h5>
              <ul className="mt-1 grid gap-x-4 gap-y-1 md:grid-cols-2">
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

        <div>
          <h5 className="text-sm font-medium text-gray-800 dark:text-gray-200">Write policy</h5>
          {rows.length === 0 ? (
            <p className={HELP}>No write tool: nothing to decide.</p>
          ) : (
            <ul className="mt-1 space-y-1">
              {rows.map(({ tool, viaHandler, viaToolset }) => {
                const requested = policy[tool];
                return (
                  <li key={tool} className="flex flex-wrap items-center gap-2 text-sm">
                    <label htmlFor={id(`policy-${tool}`)} className="font-mono text-gray-800 dark:text-gray-200">{tool}</label>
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
        </div>

        {receives && rows.length > 0 && (
          <div>
            <label className="flex items-start gap-2 text-sm text-gray-800 dark:text-gray-200">
              <input
                type="checkbox" checked={draft.allow_auto_after_untrusted_read === true}
                onChange={(e) => void changeOverride(e.target.checked)}
              />
              <span>Allow auto writes after reading file content</span>
            </label>
            <p className={HELP}>Off: an auto write becomes approve for this agent, except tag_file and add_transform.</p>
            {draft.allow_auto_after_untrusted_read === true && (
              <p role="alert" className="mt-1 rounded-md border border-red-200 bg-red-50 p-2 text-sm text-red-800 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-200">
                This lets this agent write without approval after reading file content; prompt injection in a file could then make it write.
              </p>
            )}
            <Problems messages={problems.allow_auto_after_untrusted_read} />
          </div>
        )}
      </fieldset>

      <fieldset className={SECTION}>
        <legend className={LEGEND}>Triggers</legend>
        {triggers.length === 0 && <p className={HELP}>No trigger: the agent runs only when someone starts it elsewhere.</p>}
        {triggers.map((trigger) => {
          const type = String(trigger.type);
          return (
            <div key={type} className="space-y-2 rounded-md bg-gray-50 p-2 dark:bg-gray-900/40">
              <div className="flex items-center justify-between">
                <h5 className="text-sm font-medium text-gray-800 dark:text-gray-200">{type} trigger</h5>
                <button type="button" aria-label={`Remove the ${type} trigger`} className="text-sm text-red-600 hover:underline dark:text-red-400" onClick={() => setTriggers(triggers.filter((t) => t !== trigger))}>
                  Remove
                </button>
              </div>
              {type === 'manual' && <p className={HELP}>Someone starts a run from the page of a file or finding.</p>}
              {type === 'action_decided' && <p className="text-sm text-yellow-700 dark:text-yellow-300">This trigger isn&apos;t built yet and never starts a run. Remove it.</p>}
              {type === 'finding' && (
                <div className="grid gap-3 md:grid-cols-3">
                  <ListInput id={id('finding-categories')} label="Finding categories" value={trigger.categories} onChange={(v) => setTrigger(trigger, 'categories', v)} placeholder="any" />
                  <div>
                    <label htmlFor={id('finding-severity')} className={labelClass}>Minimum severity (0-10)</label>
                    <input id={id('finding-severity')} type="number" min={0} max={10} value={num('min_severity', trigger)} className={SMALL_INPUT} onChange={(e) => setTrigger(trigger, 'min_severity', e.target.value === '' ? undefined : Number(e.target.value))} />
                  </div>
                  <label className="flex items-end gap-2 pb-1 text-sm text-gray-800 dark:text-gray-200">
                    <input type="checkbox" checked={trigger.untriaged_only !== false} onChange={(e) => setTrigger(trigger, 'untriaged_only', e.target.checked)} />
                    Untriaged findings only
                  </label>
                </div>
              )}
              {type === 'file' && (
                <div className="space-y-2">
                  <div className="grid gap-3 md:grid-cols-3">
                    <ListInput id={id('file-mime')} label="Mime types" value={trigger.mime_types} onChange={(v) => setTrigger(trigger, 'mime_types', v)} placeholder="text/plain, application/json" />
                    <ListInput id={id('file-ext')} label="Extensions" value={trigger.extensions} onChange={(v) => setTrigger(trigger, 'extensions', v)} placeholder=".ps1, .bat" />
                    <ListInput id={id('file-tags')} label="Tags" value={trigger.tags} onChange={(v) => setTrigger(trigger, 'tags', v)} />
                  </div>
                  <div>
                    <label htmlFor={id('file-findings')} className={labelClass}>Has findings</label>
                    <select
                      id={id('file-findings')} className={`${SMALL_INPUT} !w-auto`}
                      value={trigger.has_findings === true ? 'yes' : trigger.has_findings === false ? 'no' : ''}
                      onChange={(e) => setTrigger(trigger, 'has_findings', e.target.value === 'yes' ? true : e.target.value === 'no' ? false : undefined)}
                    >
                      <option value="">either</option>
                      <option value="yes">yes</option>
                      <option value="no">no</option>
                    </select>
                  </div>
                  <p className={HELP}>At least one of mime types, extensions or tags is needed. A file trigger acts as the service account, on a file: input kind object_id. Each list holds at most 100 entries of 1 to 255 characters.</p>
                  <FilePreview trigger={trigger} agent={isNew ? undefined : text('name') || undefined} />
                </div>
              )}
            </div>
          );
        })}
        <Problems messages={problemsFor('triggers')} />
        {addable.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {addable.map((type) => (
              <button
                key={type} type="button"
                className="rounded-md bg-gray-200 px-3 py-1 text-sm text-gray-800 hover:bg-gray-300 dark:bg-gray-700 dark:text-gray-200 dark:hover:bg-gray-600"
                onClick={() => setTriggers([...triggers, newTrigger(type)])}
              >
                Add {type} trigger
              </button>
            ))}
          </div>
        )}
        <div>
          <label htmlFor={id('service_account')} className={hasTrigger('finding') || hasTrigger('file') ? requiredLabelClass : labelClass}>Service account</label>
          <input id={id('service_account')} type="text" value={text('service_account')} className={`${inputClass} font-mono`} onChange={(e) => set('service_account', e.target.value)} />
          <p className={HELP}>
            The account triggered runs act as. Required with a finding or file trigger. Naming or changing it also needs users:Manage.
          </p>
          <Problems messages={problemsFor('service_account')} />
        </div>
      </fieldset>

      <fieldset className={SECTION}>
        <legend className={LEGEND}>Limits and budget</legend>
        <p className={HELP}>Empty: the deployment&apos;s default.</p>
        <div className="grid gap-3 md:grid-cols-4">
          {LIMITS.map(([key, label]) => {
            const limits = typeof draft.limits === 'object' && draft.limits !== null ? /** @type {Record<string, unknown>} */ (draft.limits) : {};
            return (
              <div key={key}>
                <label htmlFor={id(key)} className={labelClass}>{label}</label>
                <input
                  id={id(key)} type="number" min={1} value={num(key, limits)} className={SMALL_INPUT}
                  onChange={(e) => {
                    const next = { ...limits };
                    if (e.target.value === '') delete next[key];
                    else next[key] = Number(e.target.value);
                    set('limits', next);
                  }}
                />
              </div>
            );
          })}
          {(() => {
            const budget = typeof draft.budget === 'object' && draft.budget !== null ? /** @type {Record<string, unknown>} */ (draft.budget) : {};
            return (
              <>
                <div>
                  <label htmlFor={id('max_budget')} className={labelClass}>Budget (USD)</label>
                  <input
                    id={id('max_budget')} type="number" min={0} step="any" value={num('max_budget', budget)} className={SMALL_INPUT}
                    onChange={(e) => {
                      const next = { ...budget };
                      if (e.target.value === '') delete next.max_budget;
                      else next.max_budget = Number(e.target.value);
                      set('budget', next);
                    }}
                  />
                </div>
                <div>
                  <label htmlFor={id('budget_duration')} className={labelClass}>Budget period</label>
                  <input
                    id={id('budget_duration')} type="text" placeholder="30d" value={typeof budget.budget_duration === 'string' ? budget.budget_duration : ''} className={SMALL_INPUT}
                    onChange={(e) => {
                      const next = { ...budget };
                      if (e.target.value === '') delete next.budget_duration;
                      else next.budget_duration = e.target.value;
                      set('budget', next);
                    }}
                  />
                </div>
              </>
            );
          })()}
        </div>
        <Problems messages={[...(problems.limits ?? []), ...(problems.budget ?? [])]} />
      </fieldset>

      <fieldset className={SECTION}>
        <legend className={LEGEND}>Output schema</legend>
        <SchemaField id={id('output_schema')} value={draft.output_schema} onChange={(v) => set('output_schema', v)} setBlocker={setBlocker} />
        <Problems messages={problems.output_schema} />
      </fieldset>
      {dialog}
    </div>
  );
};

export default AgentForm;
