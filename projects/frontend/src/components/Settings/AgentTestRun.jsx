// "Test run" in the agent editor: run the draft once, as the signed-in user, on one input, and open the run. The
// draft is sent as it is in the editor (unsaved edits included); every write the run tries is held for approval.
import { useState } from 'react';
import { Link } from 'react-router-dom';

import { Button, inputClass, labelClass } from '@/components/Access/shared';
import ErrorNotice from '@/components/shared/ErrorNotice';

import { runPagePath } from '../AgentRuns/agentRunModel.js';
import { startTestRun } from './agentEditorApi.js';

/** @typedef {import('./agentEditorApi.js').TestRunOutcome} TestRunOutcome */

/**
 * @param {string} text
 * @returns {Record<string, unknown>}
 */
function parseObject(text) {
  const value = /** @type {unknown} */ (JSON.parse(text));
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error('not an object');
  return /** @type {Record<string, unknown>} */ (value);
}

/** Whether TEXT is a JSON object. @param {string} text */
const isObjectText = (text) => {
  try {
    parseObject(text);
    return true;
  } catch {
    return false;
  }
};

/** What each input kind is asked for: the label of its input, and how the value becomes the run's input. */
const INPUTS = {
  object_id: { label: 'File object id', build: (/** @type {string} */ v) => ({ object_id: v }) },
  finding_id: { label: 'Finding id', build: (/** @type {string} */ v) => ({ finding_id: Number(v) }) },
  source: { label: 'Source', build: (/** @type {string} */ v) => ({ source: v }) },
  text: { label: 'Text', build: (/** @type {string} */ v) => ({ text: v }) },
  // The data is a JSON object; build() throws on text that is not one
  report_data: { label: 'Report data (a JSON object)', build: (/** @type {string} */ v) => ({ report_data: parseObject(v) }) },
};

/** @param {Record<string, string>} policy */
const heldTools = (policy) => Object.keys(policy).filter((t) => policy[t] !== 'deny').sort();
/** @param {Record<string, string>} policy */
const deniedTools = (policy) => Object.keys(policy).filter((t) => policy[t] === 'deny').sort();

/**
 * @param {{ idPrefix: string, definition: Record<string, unknown> | null }} props
 * definition: the draft as the editor holds it now, or null when it can't be read (invalid JSON)
 */
const AgentTestRun = ({ idPrefix, definition }) => {
  const [value, setValue] = useState('');
  const [running, setRunning] = useState(false);
  const [outcome, setOutcome] = useState(/** @type {TestRunOutcome | null} */ (null));
  const kind = typeof definition?.input_kind === 'string' && Object.hasOwn(INPUTS, definition.input_kind)
    ? /** @type {keyof typeof INPUTS} */ (definition.input_kind)
    : null;
  const spec = kind ? INPUTS[kind] : null;
  const inputId = `${idPrefix}-test-input`;
  const ready = definition !== null && spec !== null && value.trim() !== '' && !(kind === 'finding_id' && !Number.isInteger(Number(value))) && !(kind === 'report_data' && !isObjectText(value));

  const run = async () => {
    if (!definition || !spec) return;
    setRunning(true);
    setOutcome(null);
    setOutcome(await startTestRun(definition, spec.build(value.trim())));
    setRunning(false);
  };

  return (
    <div className="space-y-2 rounded-md border border-gray-200 p-3 dark:border-gray-700">
      <h5 className="text-sm font-semibold text-gray-900 dark:text-gray-100">Test run</h5>
      <p className="text-xs text-gray-500 dark:text-gray-400">Runs this draft once as you. Every write it tries is held for approval.</p>
      <div className="flex flex-wrap items-end gap-2">
        <div className="min-w-64 flex-1">
          <label htmlFor={inputId} className={labelClass}>{spec?.label ?? 'Input'}</label>
          {kind === 'text' || kind === 'report_data' ? (
            <textarea id={inputId} value={value} className={`${inputClass} h-16 text-sm`} onChange={(e) => setValue(e.target.value)} />
          ) : (
            <input id={inputId} type="text" value={value} className={`${inputClass} font-mono text-sm`} onChange={(e) => setValue(e.target.value)} />
          )}
        </div>
        <Button size="sm" disabled={!ready || running} onClick={() => void run()}>{running ? 'Starting...' : 'Test run'}</Button>
      </div>
      {outcome?.ok && (
        <p role="status" className="text-sm text-gray-800 dark:text-gray-200">
          Test run started: <Link to={runPagePath(outcome.runId)} className="text-blue-600 hover:underline dark:text-blue-400">open the run</Link>{' '}
          (status: {outcome.status}).
          {heldTools(outcome.writePolicy).length > 0 && <> Held for approval: {heldTools(outcome.writePolicy).join(', ')}.</>}
          {deniedTools(outcome.writePolicy).length > 0 && <> Denied: {deniedTools(outcome.writePolicy).join(', ')}.</>}
        </p>
      )}
      {outcome && !outcome.ok && (
        <ErrorNotice message={outcome.message}>
          {outcome.problems && (
            <ul className="list-disc pl-5 space-y-0.5 basis-full">
              {outcome.problems.map((problem) => <li key={problem}>{problem}</li>)}
            </ul>
          )}
        </ErrorNotice>
      )}
    </div>
  );
};

export default AgentTestRun;
