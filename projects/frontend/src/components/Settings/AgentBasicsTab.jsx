// "Basics" of the agent page: what the agent is called, its model, what it takes as input and what happens to its
// answer (output handler, transform, output schema).
import { useEffect, useState } from 'react';

import { inputClass, labelClass, requiredLabelClass } from '@/components/Access/shared';

import {
  BUILTIN_INPUT_BUILDERS, BUILTIN_OUTPUT_HANDLERS, GENERIC_INPUT_BUILDERS, GENERIC_OUTPUT_HANDLERS, hookOptions,
  INPUT_KINDS, reconcilePolicy,
} from './agentDraft.js';
import { BLOCK, BLOCK_TITLE, HELP, Problems, useDraftFields } from './agentFormParts.jsx';

/** @typedef {import('./agentFormParts.jsx').TabProps} TabProps */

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
        className={`${inputClass} h-48 font-mono text-xs`}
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

/** @param {TabProps} props */
const AgentBasicsTab = ({ draft, onChange, problems, setBlocker, builtin, isNew, idPrefix }) => {
  const { id, set, text } = useDraftFields(draft, onChange, idPrefix);
  const inputKind = text('input_kind');
  const handler = text('output_handler') || 'none';
  const builder = text('input_builder') || 'none';

  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <section className={BLOCK} aria-label="Agent block">
        <h3 className={BLOCK_TITLE}>Agent</h3>
        <div className="grid gap-4 md:grid-cols-2">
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
          <textarea id={id('description')} value={text('description')} rows={3} className={inputClass} onChange={(e) => set('description', e.target.value)} />
          <Problems messages={problems.description} />
        </div>
        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label htmlFor={id('model')} className={labelClass}>Model</label>
            <input
              id={id('model')} type="text" value={text('model')} placeholder="deployment default"
              className={`${inputClass} font-mono`} onChange={(e) => set('model', e.target.value)}
            />
            <p className={HELP}>A model name of the LLM gateway. Empty: the deployment&apos;s default.</p>
            <Problems messages={problems.model} />
          </div>
          <div className="flex items-start pt-7">
            <label className="flex items-start gap-2 text-sm text-gray-800 dark:text-gray-200">
              <input type="checkbox" className="mt-0.5" checked={draft.enabled !== false} onChange={(e) => set('enabled', e.target.checked ? undefined : false)} />
              <span>
                Enabled
                <span className={`${HELP} block`}>Saved with the agent. The Enable and Disable button above acts at once.</span>
              </span>
            </label>
          </div>
        </div>
      </section>

      <section className={BLOCK} aria-label="Input and output block">
        <h3 className={BLOCK_TITLE}>Input and output</h3>
        <div className="grid gap-4 md:grid-cols-3">
          <div>
            <label htmlFor={id('input_kind')} className={labelClass}>Input kind</label>
            <select id={id('input_kind')} value={inputKind} className={inputClass} onChange={(e) => set('input_kind', e.target.value)}>
              {!INPUT_KINDS.includes(inputKind) && <option value={inputKind}>{inputKind || '(choose)'}</option>}
              {INPUT_KINDS.map((kind) => <option key={kind} value={kind}>{kind}</option>)}
            </select>
            <p className={HELP}>What a run is about. It decides the placeholders of the prompt.</p>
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
          <div className="grid gap-4 md:grid-cols-2">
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
        <SchemaField id={id('output_schema')} value={draft.output_schema} onChange={(v) => set('output_schema', v)} setBlocker={setBlocker} />
        <Problems messages={problems.output_schema} />
      </section>
    </div>
  );
};

export default AgentBasicsTab;
