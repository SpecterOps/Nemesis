// The small pieces the tabs of the agent page share (settings > Agents > an agent): the look of a block, the
// problems under a field and helpers that read and set the fields of the draft. The draft is a plain object, so a
// field the form doesn't show is kept as it is.
import { useId } from 'react';

import { inputClass } from '@/components/Access/shared';

/** @typedef {import('./agentDraft.js').Draft} Draft */

export const HELP = 'mt-1 text-xs text-gray-500 dark:text-gray-400';
export const BLOCK = 'space-y-4 rounded-lg border border-gray-200 bg-white p-5 dark:border-gray-700 dark:bg-dark-secondary';
export const BLOCK_TITLE = 'text-base font-semibold text-gray-900 dark:text-gray-100';
export const SMALL_INPUT = `${inputClass} !py-1.5 text-sm`;

/**
 * The problems of the service (or the form) under a field.
 * @param {{ messages: string[] | undefined }} props
 */
export const Problems = ({ messages }) =>
  messages && messages.length > 0 ? (
    <ul className="mt-1 list-disc pl-5 text-sm text-red-600 dark:text-red-400">
      {messages.map((message) => <li key={message}>{message}</li>)}
    </ul>
  ) : null;

/**
 * What every tab of the form gets.
 * @typedef {object} TabProps
 * @property {Draft} draft
 * @property {(draft: Draft) => void} onChange
 * @property {Record<string, string[]>} problems the service's problems by the field they name
 * @property {(key: string, message: string | null) => void} setBlocker
 * @property {boolean} builtin
 * @property {boolean} isNew
 * @property {string} idPrefix
 */

/**
 * Readers and a setter for the draft's fields, and ids for the fields of one tab.
 * @param {Draft} draft
 * @param {(draft: Draft) => void} onChange
 * @param {string} idPrefix
 */
export function useDraftFields(draft, onChange, idPrefix) {
  const uid = useId();
  /** @param {string} name */
  const id = (name) => `${idPrefix}-${uid}-${name}`;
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
  return { id, set, text, num };
}
