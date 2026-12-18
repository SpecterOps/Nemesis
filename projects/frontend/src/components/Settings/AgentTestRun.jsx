// "Test run" of the agent page: run the draft once, as the signed-in user, on one input. The draft is sent as it is
// in the editor (unsaved edits included); every write the run tries is held for approval. The run is read again
// every few seconds until it ends, and its output, tool calls and error are shown here, so the prompt can be edited
// on its tab and tried again without leaving the page. What a model wrote is shown as text.
import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';

import { Button, inputClass, labelClass } from '@/components/Access/shared';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';

import { TextBlock } from '../AgentRuns/AgentRunDetail';
import { errorText, formatCost, isActive, runPagePath } from '../AgentRuns/agentRunModel.js';
import StatusBadge from '../AgentRuns/StatusBadge';
import { startTestRun } from './agentEditorApi.js';
import { BLOCK, BLOCK_TITLE, HELP } from './agentFormParts.jsx';

/** @typedef {import('./agentEditorApi.js').TestRunOutcome} TestRunOutcome */
/** @typedef {import('../AgentRuns/agentRunModel.js').AgentRunDetail} AgentRunDetail */
/** @typedef {import('@/utils/failure').Failure} Failure */

/** How often a test run that is queued or running is read again. */
const POLL_MS = 3000;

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
 * The run, read again while it is queued or running.
 * @param {{ runId: string, pollMs: number }} props
 */
const TestRunResult = ({ runId, pollMs }) => {
  const [run, setRun] = useState(/** @type {AgentRunDetail | null} */ (null));
  const [error, setError] = useState(/** @type {Failure | null} */ (null));

  useEffect(() => {
    let cancelled = false;
    /** @type {ReturnType<typeof setTimeout> | undefined} */
    let timer;
    let failures = 0;
    const load = async () => {
      let again = false;
      try {
        const loaded = /** @type {AgentRunDetail} */ (await apiJson(`/api/agent-runs/${encodeURIComponent(runId)}`));
        if (cancelled) return;
        setRun(loaded);
        setError(null);
        failures = 0;
        again = isActive(loaded);
      } catch (e) {
        if (!cancelled) setError(reportFailure(e, "Couldn't read the test run"));
        // Try again a few times: a run that was just started may not be readable yet
        failures += 1;
        again = failures < 5;
      }
      if (again && !cancelled) timer = setTimeout(() => void load(), pollMs);
    };
    void load();
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [runId, pollMs]);

  const failure = run ? errorText(run) : null;
  const cost = run ? formatCost(run.usage) : null;
  const toolCalls = run?.tool_calls ?? [];
  return (
    <div className="space-y-3" aria-label="Test run result" role="region">
      {error && <ErrorNotice variant="warning" message={error.message} details={error.details} />}
      {run && (
        <>
          <p className="flex flex-wrap items-center gap-2 text-sm text-gray-800 dark:text-gray-200">
            Run status: <StatusBadge status={run.status} />
            {isActive(run) && <span className="text-gray-500 dark:text-gray-400">reading it again every few seconds</span>}
            {cost && <span>Cost {cost}</span>}
          </p>
          {failure && <ErrorNotice message={failure} />}
          {run.output !== null && run.output !== undefined && <TextBlock label="Output" value={run.output} />}
          {toolCalls.length > 0 && <TextBlock label="Tool calls" value={toolCalls} />}
        </>
      )}
    </div>
  );
};

/**
 * @param {{ idPrefix: string, definition: Record<string, unknown> | null, pollMs?: number }} props
 * definition: the draft as the editor holds it now, or null when it can't be read (invalid JSON)
 */
const AgentTestRun = ({ idPrefix, definition, pollMs = POLL_MS }) => {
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
    <div className="space-y-4">
      <section className={BLOCK} aria-label="Test run block">
        <h3 className={BLOCK_TITLE}>Test run</h3>
        <p className={HELP}>Runs this draft once as you. Every write it tries is held for approval.</p>
        <div className="flex flex-wrap items-end gap-3">
          <div className="min-w-64 flex-1">
            <label htmlFor={inputId} className={labelClass}>{spec?.label ?? 'Input'}</label>
            {kind === 'text' || kind === 'report_data' ? (
              <textarea id={inputId} value={value} className={`${inputClass} h-24 text-sm`} onChange={(e) => setValue(e.target.value)} />
            ) : (
              <input id={inputId} type="text" value={value} className={`${inputClass} font-mono text-sm`} onChange={(e) => setValue(e.target.value)} />
            )}
          </div>
          <Button kind="primary" disabled={!ready || running} onClick={() => void run()}>{running ? 'Starting...' : 'Test run'}</Button>
        </div>
        {outcome?.ok && (
          <p role="status" className="text-sm text-gray-800 dark:text-gray-200">
            Test run started: <Link to={runPagePath(outcome.runId)} target="_blank" rel="noopener noreferrer" className="text-blue-600 hover:underline dark:text-blue-400">open the run</Link>{' '}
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
      </section>
      {outcome?.ok && <TestRunResult key={outcome.runId} runId={outcome.runId} pollMs={pollMs} />}
    </div>
  );
};

export default AgentTestRun;
