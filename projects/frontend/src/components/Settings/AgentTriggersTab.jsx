// "Triggers" of the agent page: what starts a run by itself (a finding, a file), the service account those runs act
// as, and for a file trigger the guardrails and a preview of how many files it would have matched.
import { useEffect, useState } from 'react';

import { inputClass, labelClass, requiredLabelClass } from '@/components/Access/shared';

import { previewFileTrigger } from './agentEditorApi.js';
import { draftProblems, fileTriggerHasFilter, newTrigger, triggersOf, TRIGGER_TYPES } from './agentDraft.js';
import { BLOCK, BLOCK_TITLE, HELP, Problems, SMALL_INPUT, useDraftFields } from './agentFormParts.jsx';

/** @typedef {import('./agentFormParts.jsx').TabProps} TabProps */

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

/** @param {TabProps} props */
const AgentTriggersTab = ({ draft, onChange, problems, isNew, idPrefix }) => {
  const { id, set, text, num } = useDraftFields(draft, onChange, idPrefix);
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
  const problemsFor = (/** @type {string} */ field) => [...formProblems.filter((p) => p.field === field).map((p) => p.message), ...(problems[field] ?? [])];
  const addable = TRIGGER_TYPES.filter((type) => !hasTrigger(type));

  if (draft.name === 'chatbot') {
    return (
      <section className={BLOCK} aria-label="Triggers block">
        <h3 className={BLOCK_TITLE}>Triggers</h3>
        <p className={HELP}>The chatbot runs only from a chat, one run per message: it takes no triggers and no service account.</p>
      </section>
    );
  }

  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
      <section className={BLOCK} aria-label="Triggers block">
        <h3 className={BLOCK_TITLE}>Triggers</h3>
        {triggers.length === 0 && <p className={HELP}>No trigger: the agent runs only when someone starts it elsewhere.</p>}
        {triggers.map((trigger) => {
          const type = String(trigger.type);
          return (
            <div key={type} className="space-y-3 rounded-md bg-gray-50 p-3 dark:bg-gray-900/40">
              <div className="flex items-center justify-between">
                <h4 className="text-sm font-medium text-gray-800 dark:text-gray-200">{type} trigger</h4>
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
                <div className="space-y-3">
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
                className="rounded-md bg-gray-200 px-3 py-1.5 text-sm text-gray-800 hover:bg-gray-300 dark:bg-gray-700 dark:text-gray-200 dark:hover:bg-gray-600"
                onClick={() => setTriggers([...triggers, newTrigger(type)])}
              >
                Add {type} trigger
              </button>
            ))}
          </div>
        )}
      </section>

      <section className={`${BLOCK} self-start`} aria-label="Service account block">
        <h3 className={BLOCK_TITLE}>Service account</h3>
        <div>
          <label htmlFor={id('service_account')} className={hasTrigger('finding') || hasTrigger('file') ? requiredLabelClass : labelClass}>Service account</label>
          <input id={id('service_account')} type="text" value={text('service_account')} className={`${inputClass} font-mono`} onChange={(e) => set('service_account', e.target.value)} />
          <p className={HELP}>
            The account triggered runs act as. Required with a finding or file trigger. Naming or changing it also needs users:Manage.
          </p>
          <Problems messages={problemsFor('service_account')} />
        </div>
      </section>
    </div>
  );
};

export default AgentTriggersTab;
