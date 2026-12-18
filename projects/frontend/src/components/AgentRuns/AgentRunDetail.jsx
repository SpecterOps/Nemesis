// One agent run in full (GET /api/agent-runs/{id}). Its input, output, error and tool calls can carry text from files
// or from a model that read them: they are shown as text, never as HTML or Markdown.
import { ArrowLeft, Ban, RotateCcw } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';

import { Button, formatDate, Panel } from '@/components/Access/shared';
import { batchPagePath } from '@/components/AgentBatches/batchModel.js';
import { findingHref } from '@/components/McpActions/actionModel.js';
import ErrorNotice, { noticeActionClass } from '@/components/shared/ErrorNotice';
import { LoadingState } from '@/components/shared/LoadingSpinner';
import ProjectName from '@/components/shared/ProjectName';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';

import {
  errorText, formatCost, formatDuration, isActive, prettyValue, runPagePath, startedBy,
} from './agentRunModel.js';
import StatusBadge from './StatusBadge';

/** @typedef {import('./agentRunModel.js').AgentRunDetail} AgentRunDetail */
/** @typedef {import('@/utils/failure').Failure} Failure */

/** How often a run that is queued or running is read again. */
const POLL_MS = 3000;

/** @param {{ label: string, children: import('react').ReactNode }} props */
const Field = ({ label, children }) => (
  <div className="sm:grid sm:grid-cols-4 sm:gap-4">
    <dt className="text-sm font-medium text-gray-500 dark:text-gray-400">{label}</dt>
    <dd className="mt-1 sm:mt-0 sm:col-span-3 text-sm text-gray-900 dark:text-gray-100 break-words">{children}</dd>
  </div>
);

/** A block of text (a value, pretty-printed): a text node in a <pre>, so markup in it is shown, not run. @param {{ label: string, value: unknown }} props */
export const TextBlock = ({ label, value }) => (
  <section aria-label={label}>
    <h4 className="text-sm font-medium text-gray-500 dark:text-gray-400 mb-1">{label}</h4>
    <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-words rounded-md border border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-900 p-3 text-xs text-gray-800 dark:text-gray-200">
      {prettyValue(value)}
    </pre>
  </section>
);

/** @param {{ runId: string }} props */
const RunView = ({ runId }) => {
  const navigate = useNavigate();
  const { can } = useUser();
  // The Files and Findings pages the run's file and finding link to open with these
  const canListFiles = can('files:List');
  const canListFindings = can('findings:List');
  const [run, setRun] = useState(/** @type {AgentRunDetail | null} */ (null));
  const [loadError, setLoadError] = useState(/** @type {Failure | null} */ (null));
  const [actionError, setActionError] = useState(/** @type {Failure | null} */ (null));
  const [busy, setBusy] = useState(false);
  const [reloadTick, setReloadTick] = useState(0);

  // Read the run, and again every few seconds while it is queued or running
  useEffect(() => {
    let cancelled = false;
    /** @type {ReturnType<typeof setTimeout> | undefined} */
    let timer;
    const load = async () => {
      let again = false;
      try {
        const loaded = /** @type {AgentRunDetail} */ (await apiJson(`/api/agent-runs/${encodeURIComponent(runId)}`));
        if (cancelled) return;
        setRun(loaded);
        setLoadError(null);
        again = isActive(loaded);
      } catch (e) {
        if (!cancelled) setLoadError(reportFailure(e, "Couldn't load the run"));
        return;
      }
      if (again && !cancelled) timer = setTimeout(() => void load(), POLL_MS);
    };
    void load();
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [runId, reloadTick]);

  const cancel = async () => {
    setBusy(true);
    setActionError(null);
    try {
      await apiJson(`/api/agent-runs/${encodeURIComponent(runId)}/cancel`, { method: 'POST' });
      setReloadTick((n) => n + 1);
    } catch (e) {
      setActionError(reportFailure(e, "Couldn't cancel the run"));
    } finally {
      setBusy(false);
    }
  };

  const rerun = async () => {
    setBusy(true);
    setActionError(null);
    try {
      const started = /** @type {{ run_id: string }} */ (
        await apiJson(`/api/agent-runs/${encodeURIComponent(runId)}/rerun`, { method: 'POST' })
      );
      void navigate(runPagePath(started.run_id));
    } catch (e) {
      setActionError(reportFailure(e, "Couldn't run it again"));
    } finally {
      setBusy(false);
    }
  };

  const back = (
    <Link to="/agent-runs" className="inline-flex items-center gap-1 text-sm text-blue-600 dark:text-blue-400 hover:underline">
      <ArrowLeft className="w-4 h-4" aria-hidden="true" />
      All agent runs
    </Link>
  );

  if (loadError && !run) {
    return (
      <div className="max-w-4xl mx-auto p-2 space-y-3">
        {back}
        <ErrorNotice message={loadError.message} details={loadError.details}>
          <button type="button" className={noticeActionClass} onClick={() => setReloadTick((n) => n + 1)}>Retry</button>
        </ErrorNotice>
      </div>
    );
  }
  if (!run) return <LoadingState message="Loading the run..." />;

  const failure = errorText(run);
  const cost = formatCost(run.usage);
  const usage = run.usage ?? {};
  const toolCalls = run.tool_calls ?? [];
  return (
    <div className="max-w-4xl mx-auto p-2 space-y-4">
      {back}
      <Panel
        title={`${run.agent_name} run`}
        description={<span className="font-mono text-xs break-all">{run.id}</span>}
        actions={
          <span className="flex gap-2">
            {isActive(run) && run.can_cancel && (
              <Button size="sm" kind="danger" icon={Ban} disabled={busy} onClick={() => void cancel()}>Cancel run</Button>
            )}
            {/* Offered to who may start it; while the agent is disabled or paused, shown disabled with the reason */}
            {(run.can_rerun || run.rerun_waits) && (
              <Button
                size="sm"
                icon={RotateCcw}
                disabled={busy || !run.can_rerun}
                title={run.can_rerun ? undefined : run.rerun_waits ?? undefined}
                onClick={() => void rerun()}
              >
                Run again
              </Button>
            )}
          </span>
        }
      >
        {actionError && <ErrorNotice message={actionError.message} details={actionError.details} onDismiss={() => setActionError(null)} />}
        {loadError && <ErrorNotice variant="warning" message={loadError.message} details={loadError.details} />}

        <dl className="space-y-2">
          <Field label="Status"><StatusBadge status={run.status} /></Field>
          <Field label="Agent">{run.agent_name}</Field>
          <Field label="Started by">{startedBy(run)}</Field>
          <Field label="Project"><ProjectName id={run.project_id} /></Field>
          {run.object_id && (
            <Field label="File">
              {canListFiles
                ? <Link to={`/files/${run.object_id}`} className="text-blue-600 dark:text-blue-400 hover:underline">{run.object_id}</Link>
                : run.object_id}
            </Field>
          )}
          {run.finding_id !== null && (
            <Field label="Finding">
              {canListFindings
                ? <Link to={findingHref(run.finding_id)} className="text-blue-600 dark:text-blue-400 hover:underline">#{run.finding_id}</Link>
                : `#${run.finding_id}`}
            </Field>
          )}
          {run.parent_run_id && (
            <Field label="Launched by run"><Link to={runPagePath(run.parent_run_id)} className="text-blue-600 dark:text-blue-400 hover:underline">{run.parent_run_id}</Link></Field>
          )}
          {run.batch_id && <Field label="Batch"><Link to={batchPagePath(run.batch_id)} className="text-blue-600 dark:text-blue-400 hover:underline">{run.batch_id}</Link></Field>}
          <Field label="Created">{formatDate(run.created_at)}</Field>
          <Field label="Run began">{run.started_at ? formatDate(run.started_at) : 'not yet'}</Field>
          <Field label="Finished">{run.finished_at ? formatDate(run.finished_at) : 'not yet'}</Field>
          <Field label="Took">{formatDuration(run) ?? '-'}</Field>
          <Field label="Attempts">{run.attempt} of {run.max_attempts}</Field>
          {failure && <Field label="Error">{failure}</Field>}
          <Field label="Usage">
            {usage.requests ?? 0} requests, {(usage.input_tokens ?? 0).toLocaleString()} input and{' '}
            {(usage.output_tokens ?? 0).toLocaleString()} output tokens
            {typeof usage.tool_calls === 'number' && usage.tool_calls > 0 ? `, ${usage.tool_calls} tool calls` : ''}
          </Field>
          <Field label="Cost">{cost ?? 'not recorded'}</Field>
          {usage.notes && usage.notes.length > 0 && <Field label="Notes">{usage.notes.join(' ')}</Field>}
        </dl>

        <TextBlock label="Input" value={run.input} />
        {run.output !== null && run.output !== undefined && <TextBlock label="Output" value={run.output} />}
        {toolCalls.length > 0 && <TextBlock label="Tool calls" value={toolCalls} />}
      </Panel>
    </div>
  );
};

// Keyed by the run, so that running it again (which opens the new run) starts from a clean page
const AgentRunDetail = () => {
  // The route is /agent-runs/:runId, so the parameter is always there
  const runId = /** @type {string} */ (useParams().runId);
  return <RunView key={runId} runId={runId} />;
};

export default AgentRunDetail;
