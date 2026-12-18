// One agent batch (GET /api/agent-batches/{id}): its status and progress, what it selected, the first failed runs,
// and cancel. Read again every few seconds while the batch can still change. Error text comes from files and models:
// it is shown as text, never as HTML.
import { ArrowLeft, Ban, ListChecks } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';

import { Button, formatDate, Panel } from '@/components/Access/shared';
import { runPagePath } from '@/components/AgentRuns/agentRunModel.js';
import { findingHref } from '@/components/McpActions/actionModel.js';
import ErrorNotice, { noticeActionClass } from '@/components/shared/ErrorNotice';
import { LoadingState } from '@/components/shared/LoadingSpinner';
import ProjectName from '@/components/shared/ProjectName';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';

import BatchProgress from './BatchProgress';
import BatchStatusBadge from './BatchStatusBadge';
import { batchRunsPath, isBatchLive, POLL_MS, selectionText } from './batchModel.js';

/** @typedef {import('./batchModel.js').AgentBatchDetail} AgentBatchDetail */
/** @typedef {import('./batchModel.js').CancelOutcome} CancelOutcome */
/** @typedef {import('@/utils/failure').Failure} Failure */

/** @param {{ label: string, children: import('react').ReactNode }} props */
const Field = ({ label, children }) => (
  <div className="sm:grid sm:grid-cols-4 sm:gap-4">
    <dt className="text-sm font-medium text-gray-500 dark:text-gray-400">{label}</dt>
    <dd className="mt-1 sm:mt-0 sm:col-span-3 text-sm text-gray-900 dark:text-gray-100 break-words">{children}</dd>
  </div>
);

const linkClass = 'text-blue-600 dark:text-blue-400 hover:underline';

/** @param {{ batchId: string }} props */
const BatchView = ({ batchId }) => {
  const { can } = useUser();
  // The Files and Findings pages a failed run's item links to open with these
  const canListFiles = can('files:List');
  const canListFindings = can('findings:List');
  const [batch, setBatch] = useState(/** @type {AgentBatchDetail | null} */ (null));
  const [loadError, setLoadError] = useState(/** @type {Failure | null} */ (null));
  const [actionError, setActionError] = useState(/** @type {Failure | null} */ (null));
  const [outcome, setOutcome] = useState(/** @type {CancelOutcome | null} */ (null));
  const [busy, setBusy] = useState(false);
  const [reloadTick, setReloadTick] = useState(0);

  // Read the batch, and again every few seconds until it is completed or cancelled
  useEffect(() => {
    let cancelled = false;
    /** @type {ReturnType<typeof setTimeout> | undefined} */
    let timer;
    const load = async () => {
      let again = false;
      try {
        const loaded = /** @type {AgentBatchDetail} */ (await apiJson(`/api/agent-batches/${encodeURIComponent(batchId)}`));
        if (cancelled) return;
        setBatch(loaded);
        setLoadError(null);
        again = isBatchLive(loaded.status);
      } catch (e) {
        if (!cancelled) setLoadError(reportFailure(e, "Couldn't load the batch"));
        return;
      }
      if (again && !cancelled) timer = setTimeout(() => void load(), POLL_MS);
    };
    void load();
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [batchId, reloadTick]);

  const cancel = async () => {
    setBusy(true);
    setActionError(null);
    try {
      setOutcome(/** @type {CancelOutcome} */ (await apiJson(`/api/agent-batches/${encodeURIComponent(batchId)}/cancel`, { method: 'POST' })));
      setReloadTick((n) => n + 1);
    } catch (e) {
      setActionError(reportFailure(e, "Couldn't cancel the batch"));
    } finally {
      setBusy(false);
    }
  };

  const back = (
    <Link to="/agent-batches" className={`inline-flex items-center gap-1 text-sm ${linkClass}`}>
      <ArrowLeft className="w-4 h-4" aria-hidden="true" />
      All agent batches
    </Link>
  );

  if (loadError && !batch) {
    return (
      <div className="max-w-4xl mx-auto p-2 space-y-3">
        {back}
        <ErrorNotice message={loadError.message} details={loadError.details}>
          <button type="button" className={noticeActionClass} onClick={() => setReloadTick((n) => n + 1)}>Retry</button>
        </ErrorNotice>
      </div>
    );
  }
  if (!batch) return <LoadingState message="Loading the batch..." />;

  const failedCount = (batch.runs.failed ?? 0) + (batch.runs.budget_exceeded ?? 0);
  return (
    <div className="max-w-4xl mx-auto p-2 space-y-4">
      {back}
      <Panel
        title={`${batch.agent_name} batch`}
        description={<span className="font-mono text-xs break-all">{batch.id}</span>}
        actions={
          isBatchLive(batch.status) && batch.can_cancel ? (
            <Button size="sm" kind="danger" icon={Ban} disabled={busy} onClick={() => void cancel()}>Cancel batch</Button>
          ) : null
        }
      >
        {actionError && <ErrorNotice message={actionError.message} details={actionError.details} onDismiss={() => setActionError(null)} />}
        {loadError && <ErrorNotice variant="warning" message={loadError.message} details={loadError.details} />}
        {outcome && (
          <p role="status" className="rounded-md bg-green-50 dark:bg-green-900/20 p-3 text-sm text-green-800 dark:text-green-200">
            Cancelled: {outcome.cancelled_runs.toLocaleString()} queued {outcome.cancelled_runs === 1 ? 'run was' : 'runs were'} cancelled;{' '}
            {outcome.still_running.toLocaleString()} {outcome.still_running === 1 ? 'is' : 'are'} still running and will finish.
          </p>
        )}

        <dl className="space-y-2">
          <Field label="Status">
            <BatchStatusBadge status={batch.status} />
            {batch.status === 'stopped' && (
              <p className="mt-1 text-amber-800 dark:text-amber-200">
                {batch.stopped_reason ?? 'The agent cannot run its queued runs.'} The queued runs wait: resuming the agent continues the batch, or cancel it.
              </p>
            )}
          </Field>
          <Field label="Progress"><BatchProgress runs={batch.runs} /></Field>
          <Field label="Agent">{batch.agent_name}</Field>
          <Field label="Started by">{batch.started_by}</Field>
          <Field label="Project"><ProjectName id={batch.project_id} /></Field>
          <Field label="Started">{formatDate(batch.created_at)}</Field>
          <Field label="Selection">{selectionText(batch.selection)}</Field>
          <Field label="Runs">
            <Link to={batchRunsPath(batch.id)} className={`inline-flex items-center gap-1 ${linkClass}`}>
              <ListChecks className="w-4 h-4" aria-hidden="true" />
              Show the {batch.total.toLocaleString()} runs
            </Link>
          </Field>
        </dl>

        {failedCount > 0 && (
          <section aria-label="Failed runs">
            <h4 className="text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
              Failed runs{batch.failures.length < failedCount ? ` (the first ${batch.failures.length} of ${failedCount.toLocaleString()})` : ` (${failedCount.toLocaleString()})`}
            </h4>
            <ul className="divide-y divide-gray-100 dark:divide-gray-800 rounded-md border border-gray-200 dark:border-gray-700">
              {batch.failures.map((failure) => (
                <li key={failure.run_id} className="p-2 text-sm">
                  <div className="flex flex-wrap items-center gap-x-3">
                    {/* The server lists only the failed runs the caller may see, so each run's page opens for them */}
                    <Link to={runPagePath(failure.run_id)} className={linkClass}>run {failure.run_id.slice(0, 8)}</Link>
                    {failure.object_id && canListFiles && <Link to={`/files/${failure.object_id}`} className={linkClass}>file</Link>}
                    {failure.finding_id !== null && (canListFindings
                      ? <Link to={findingHref(failure.finding_id)} className={linkClass}>finding #{failure.finding_id}</Link>
                      : <span>finding #{failure.finding_id}</span>)}
                    <span className="text-gray-500 dark:text-gray-400">{failure.status.replace(/_/g, ' ')}</span>
                  </div>
                  {(failure.error_kind || failure.error) && (
                    <p className="mt-1 whitespace-pre-wrap break-words text-xs text-gray-700 dark:text-gray-300">
                      {[failure.error_kind && `${failure.error_kind} error`, failure.error].filter(Boolean).join(': ')}
                    </p>
                  )}
                </li>
              ))}
            </ul>
          </section>
        )}
      </Panel>
    </div>
  );
};

// Keyed by the batch, so that a link to another batch starts from a clean page
const AgentBatchDetail = () => {
  // The route is /agent-batches/:batchId, so the parameter is always there
  const batchId = /** @type {string} */ (useParams().batchId);
  return <BatchView key={batchId} batchId={batchId} />;
};

export default AgentBatchDetail;
