// The agent runs: every run the caller may see (the active project's), newest first, with filters and paging. A row
// opens the run (AgentRunDetail). The page needs the LLM services and a permission to run agents in the active project (pageAccess.js); the server filters.
import { Layers, ListChecks, RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';

import { Button, cellClass, formatDate, headClass, inputClass, labelClass, Panel } from '@/components/Access/shared';
import { findingHref } from '@/components/McpActions/actionModel.js';
import ErrorNotice, { noticeActionClass } from '@/components/shared/ErrorNotice';
import { LoadingState } from '@/components/shared/LoadingSpinner';
import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';

import { formatDuration, PAGE_SIZE, RUN_STATUSES, runPagePath, runsPath, startedBy, statusLabel } from './agentRunModel.js';
import { batchPagePath } from '@/components/AgentBatches/batchModel.js';
import StatusBadge from './StatusBadge';

/** @typedef {import('./agentRunModel.js').AgentRunPage} AgentRunPage */
/** @typedef {import('@/utils/failure').Failure} Failure */

/** The offset in the address, as a whole number from 0. @param {string | null} value */
const offsetOf = (value) => {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : 0;
};

const AgentRunsPage = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const agent = searchParams.get('agent') ?? '';
  const status = searchParams.get('status') ?? '';
  const objectId = searchParams.get('object_id') ?? '';
  const batchId = searchParams.get('batch_id') ?? '';
  const offset = offsetOf(searchParams.get('offset'));
  // The agent field, applied on submit
  const [agentInput, setAgentInput] = useState(agent);

  const [page, setPage] = useState(/** @type {AgentRunPage | null} */ (null));
  const [error, setError] = useState(/** @type {Failure | null} */ (null));
  const [loading, setLoading] = useState(true);
  const [reloadTick, setReloadTick] = useState(0);

  useEffect(() => {
    let cancelled = false;
    // eslint-disable-next-line react-hooks/set-state-in-effect -- a list read again when its filters change
    setLoading(true);
    void (async () => {
      try {
        const answer = /** @type {AgentRunPage} */ (await apiJson(runsPath({ agent, status, objectId, batchId, offset })));
        if (cancelled) return;
        setPage(answer);
        setError(null);
      } catch (e) {
        if (!cancelled) setError(reportFailure(e, "Couldn't load the agent runs"));
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [agent, status, objectId, batchId, offset, reloadTick]);

  // Change the filters (and so go back to the first page)
  const setFilters = useCallback(
    (/** @type {Record<string, string>} */ changes) => {
      const next = new URLSearchParams(searchParams);
      for (const [key, value] of Object.entries(changes)) {
        if (value) next.set(key, value);
        else next.delete(key);
      }
      next.delete('offset');
      setSearchParams(next);
    },
    [searchParams, setSearchParams],
  );

  /** @param {number} to */
  const goTo = (to) => {
    const next = new URLSearchParams(searchParams);
    if (to > 0) next.set('offset', String(to));
    else next.delete('offset');
    setSearchParams(next);
  };

  const runs = page?.runs ?? [];
  return (
    <div className="max-w-7xl mx-auto p-2 space-y-4">
      <Panel
        title="Agent runs"
        icon={ListChecks}
        description="Each run of an agent: who started it, what it was about, how it went and what it cost. A run with no project is shown only to whoever started it."
        actions={
          <span className="flex gap-2">
            <Link to="/agent-batches" className="inline-flex items-center gap-2 px-3 py-1 rounded text-sm bg-gray-200 hover:bg-gray-300 dark:bg-gray-700 dark:hover:bg-gray-600 text-gray-800 dark:text-gray-200">
              <Layers className="w-4 h-4" aria-hidden="true" />
              Batches
            </Link>
            <Button size="sm" icon={RefreshCw} onClick={() => setReloadTick((n) => n + 1)} disabled={loading}>
              Refresh
            </Button>
          </span>
        }
      >
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            setFilters({ agent: agentInput.trim() });
          }}
        >
          <div className="w-56">
            <label htmlFor="runs-agent" className={labelClass}>Agent</label>
            <input
              id="runs-agent"
              value={agentInput}
              maxLength={64}
              onChange={(e) => setAgentInput(e.target.value)}
              className={inputClass}
              placeholder="e.g. text-summarizer"
            />
          </div>
          <div className="w-48">
            <label htmlFor="runs-status" className={labelClass}>Status</label>
            <select id="runs-status" value={status} onChange={(e) => setFilters({ status: e.target.value })} className={inputClass}>
              <option value="">Any status</option>
              {RUN_STATUSES.map((s) => <option key={s} value={s}>{statusLabel(s)}</option>)}
            </select>
          </div>
          <Button type="submit" kind="primary">Apply</Button>
        </form>
        {objectId && (
          <p role="status" className="flex flex-wrap items-center gap-2 rounded-md bg-blue-50 dark:bg-blue-900/20 p-3 text-sm text-blue-800 dark:text-blue-200">
            Showing only the runs about one file.
            <button type="button" className="underline" onClick={() => setFilters({ object_id: '' })}>Show all runs</button>
          </p>
        )}

        {batchId && (
          <p role="status" className="flex flex-wrap items-center gap-2 rounded-md bg-blue-50 dark:bg-blue-900/20 p-3 text-sm text-blue-800 dark:text-blue-200">
            Showing only the runs of one batch.
            <Link to={batchPagePath(batchId)} className="underline">Open the batch</Link>
            <button type="button" className="underline" onClick={() => setFilters({ batch_id: '' })}>Show all runs</button>
          </p>
        )}

        {error ? (
          <ErrorNotice message={error.message} details={error.details}>
            <button type="button" className={noticeActionClass} onClick={() => setReloadTick((n) => n + 1)}>Retry</button>
          </ErrorNotice>
        ) : !page ? (
          <LoadingState message="Loading agent runs..." />
        ) : runs.length === 0 ? (
          <p className="py-6 text-center text-sm text-gray-500 dark:text-gray-400">
            {offset > 0 ? 'No more runs.' : 'No agent runs match.'}
          </p>
        ) : (
          <div className="overflow-x-auto" aria-busy={loading}>
            <table className="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
              <thead>
                <tr>
                  <th scope="col" className={headClass}>Started</th>
                  <th scope="col" className={headClass}>Agent</th>
                  <th scope="col" className={headClass}>Status</th>
                  <th scope="col" className={headClass}>By</th>
                  <th scope="col" className={headClass}>About</th>
                  <th scope="col" className={headClass}>Attempts</th>
                  <th scope="col" className={headClass}>Took</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-100 dark:divide-gray-800">
                {runs.map((run) => (
                  <tr key={run.id}>
                    <td className={cellClass}>{formatDate(run.created_at)}</td>
                    <td className={cellClass}>
                      <Link to={runPagePath(run.id)} className="text-blue-600 dark:text-blue-400 hover:underline">{run.agent_name}</Link>
                    </td>
                    <td className={cellClass}><StatusBadge status={run.status} /></td>
                    <td className={cellClass}>{startedBy(run)}</td>
                    <td className={cellClass}>
                      {run.object_id && <Link to={`/files/${run.object_id}`} className="text-blue-600 dark:text-blue-400 hover:underline">file</Link>}
                      {run.finding_id !== null && (
                        <Link to={findingHref(run.finding_id)} className="text-blue-600 dark:text-blue-400 hover:underline">finding #{run.finding_id}</Link>
                      )}
                      {!run.object_id && run.finding_id === null && <span className="text-gray-500 dark:text-gray-400">-</span>}
                    </td>
                    <td className={cellClass}>{run.attempt} of {run.max_attempts}</td>
                    <td className={cellClass}>{formatDuration(run) ?? '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {page && (offset > 0 || page.has_more) && (
          <nav aria-label="Pagination" className="flex items-center justify-between gap-2 pt-2 text-sm">
            <span className="text-gray-700 dark:text-gray-300">
              {runs.length > 0 ? `Runs ${(offset + 1).toLocaleString()} to ${(offset + runs.length).toLocaleString()}` : 'No runs on this page'}
            </span>
            <span className="flex gap-2">
              <Button size="sm" disabled={offset === 0 || loading} onClick={() => goTo(Math.max(0, offset - PAGE_SIZE))}>Previous</Button>
              <Button size="sm" disabled={!page.has_more || loading} onClick={() => goTo(offset + PAGE_SIZE)}>Next</Button>
            </span>
          </nav>
        )}
      </Panel>
    </div>
  );
};

export default AgentRunsPage;
