// "Prompt" of the agent page: the system prompt and the prompt template in large editors, with the placeholders the
// input kind fills beside them (click one to put it at the cursor of the template).
import { useRef } from 'react';

import { labelClass } from '@/components/Access/shared';

import { PLACEHOLDERS, unknownPlaceholders } from './agentDraft.js';
import { BLOCK, BLOCK_TITLE, HELP, Problems, useDraftFields } from './agentFormParts.jsx';

/** @typedef {import('./agentFormParts.jsx').TabProps} TabProps */

const EDITOR = 'w-full rounded-md border border-gray-300 bg-white p-3 text-sm leading-relaxed text-gray-900 focus:outline-none focus:ring-2 focus:ring-blue-500 dark:border-gray-600 dark:bg-gray-800 dark:text-gray-100';

/** @param {TabProps} props */
const AgentPromptTab = ({ draft, onChange, problems, idPrefix }) => {
  const { id, set, text } = useDraftFields(draft, onChange, idPrefix);
  const template = useRef(/** @type {HTMLTextAreaElement | null} */ (null));
  const inputKind = text('input_kind');
  const placeholders = PLACEHOLDERS[/** @type {keyof typeof PLACEHOLDERS} */ (inputKind)] ?? [];
  const unknownTemplate = unknownPlaceholders(text('prompt_template'), inputKind);
  const unknownSystem = unknownPlaceholders(text('system_prompt'), inputKind);

  /** Put {NAME} where the template's cursor (or selection) is, and keep the cursor after it. @param {string} name */
  const insert = (name) => {
    const el = template.current;
    const value = text('prompt_template');
    const start = el?.selectionStart ?? value.length;
    const end = el?.selectionEnd ?? value.length;
    const token = `{${name}}`;
    set('prompt_template', `${value.slice(0, start)}${token}${value.slice(end)}`);
    const caret = start + token.length;
    requestAnimationFrame(() => {
      el?.focus();
      el?.setSelectionRange(caret, caret);
    });
  };

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_18rem]">
      <div className="space-y-4">
        <section className={BLOCK} aria-label="System prompt block">
          <h3 className={BLOCK_TITLE}>System prompt</h3>
          <div>
            <label htmlFor={id('system_prompt')} className={labelClass}>System prompt</label>
            <textarea id={id('system_prompt')} value={text('system_prompt')} className={`${EDITOR} h-56`} onChange={(e) => set('system_prompt', e.target.value)} />
            <p className={HELP}>Who the agent is and how it answers. It is sent as it is: placeholders are not filled here.</p>
            {unknownSystem.length > 0 && (
              <p role="status" className="mt-1 text-sm text-yellow-700 dark:text-yellow-300">
                The system prompt has {unknownSystem.map((n) => `{${n}}`).join(', ')}: only the prompt template is filled in.
              </p>
            )}
            <Problems messages={problems.system_prompt} />
          </div>
        </section>
        <section className={BLOCK} aria-label="Prompt template block">
          <h3 className={BLOCK_TITLE}>Prompt template</h3>
          <div>
            <label htmlFor={id('prompt_template')} className={labelClass}>Prompt template</label>
            <textarea
              id={id('prompt_template')} ref={template} value={text('prompt_template')} spellCheck={false}
              className={`${EDITOR} h-[28rem] font-mono`} onChange={(e) => set('prompt_template', e.target.value)}
            />
            {unknownTemplate.length > 0 && (
              <p role="status" className="mt-1 text-sm text-yellow-700 dark:text-yellow-300">
                The prompt template uses {unknownTemplate.map((n) => `{${n}}`).join(', ')}, which input kind {inputKind} doesn&apos;t fill.
              </p>
            )}
            <Problems messages={problems.prompt_template} />
          </div>
        </section>
      </div>

      <aside className={`${BLOCK} self-start lg:sticky lg:top-40`} aria-label="Placeholders">
        <h3 className={BLOCK_TITLE}>Placeholders</h3>
        <p className={HELP}>
          For input kind {inputKind || '(none chosen)'}. Click one to put it at the cursor of the prompt template.
        </p>
        <ul className="flex flex-wrap gap-2">
          {placeholders.map((name) => (
            <li key={name}>
              <button
                type="button"
                aria-label={`Insert {${name}}`}
                className="rounded bg-gray-100 px-2 py-1 font-mono text-xs text-gray-800 hover:bg-gray-200 dark:bg-gray-700 dark:text-gray-100 dark:hover:bg-gray-600"
                onClick={() => insert(name)}
              >
                {`{${name}}`}
              </button>
            </li>
          ))}
        </ul>
        {placeholders.length === 0 && <p className={HELP}>Choose an input kind on the Basics tab.</p>}
      </aside>
    </div>
  );
};

export default AgentPromptTab;
