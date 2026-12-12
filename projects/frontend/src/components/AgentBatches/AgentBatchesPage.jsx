// The agent batches: every batch the caller may see (the active project's), newest first, with filters and paging. A
// row opens the batch (AgentBatchDetail). Reached from the Agent Runs page; needs the LLM services and a permission to run agents in the active project
// (App.jsx); the server filters.
import { Layers, RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';

import { Button, cellClass, formatDate, headClass, inputClass, labelClass, Panel } from '@/components/Access/shared';
import ErrorNotice, { noticeActionClass } from '@/components/shared/ErrorNotice';
import { LoadingState } from '@/components/shared/LoadingSpinner';
import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';

import BatchProgress from './BatchProgress';
import BatchStatusBadge from './BatchStatusBadge';
import { BATCH_STATUSES, batchesPath, batchPagePath, PAGE_SIZE, selectionText, statusLabel } from './batchModel.js';

/** @typedef {import('./batchModel.js').AgentBatchPage} AgentBatchPage */
/** @typedef {import('@/utils/failure').Failure} Failure */

/** The offset in the address, as a whole number from 0. @param {string | null} value */
const offsetOf = (value) => {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : 0;
};

const AgentBatchesPage = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const agent = searchParams.get('agent') ?? '';
  const status = searchParams.get('status') ?? '';
  const offset = offsetOf(searchParams.get('offset'));
  // The agent field, applied on submit
  const [agentInput, setAgentInput] = useState(agent);

  const [page, setPage] = useState(/** @type {AgentBatchPage | null} */ (null));
  const [error, setError] = useState(/** @type {Failure | null} */ (null));
  const [loading, setLoading] = useState(true);
  const [reloadTick, setReloadTick] = useState(0);

  useEffect(() => {
    let cancelled = false;
    // eslint-disable-next-line react-hooks/set-state-in-effect -- a list read again when its filters change
    setLoading(true);
    void (async () => {
      try {
        const answer = /** @type {AgentBatchPage} */ (await apiJson(batchesPath({ agent, status, offset })));
        if (cancelled) return;
        setPage(answer);
        setError(null);
      } catch (e) {
        if (!cancelled) setError(reportFailure(e, "Couldn't load the agent batches"));
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [agent, status, offset, reloadTick]);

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

  const batches = page?.batches ?? [];
  return (
    <div className="max-w-7xl mx-auto p-2 space-y-4">
      <Panel
        title="Agent batches"
        icon={Layers}
        description="One agent run over many files or findings at once. Start one from a file or finding list, or from a source's report."
        actions={
          <span className="flex gap-2">
            <Link to="/agent-runs" className="inline-flex items-center px-3 py-1 rounded text-sm bg-gray-200 hover:bg-gray-300 dark:bg-gray-700 dark:hover:bg-gray-600 text-gray-800 dark:text-gray-200">
              All agent runs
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
            <label htmlFor="batches-agent" className={labelClass}>Agent</label>
            <input
              id="batches-agent"
              value={agentInput}
              maxLength={64}
              onChange={(e) => setAgentInput(e.target.value)}
              className={inputClass}
              placeholder="e.g. text-summarizer"
            />
          </div>
          <div className="w-48">
            <label htmlFor="batches-status" className={labelClass}>Status</label>
            <select id="batches-status" value={status} onChange={(e) => setFilters({ status: e.target.value })} className={inputClass}>
              <option value="">Any status</option>
              {BATCH_STATUSES.map((s) => <option key={s} value={s}>{statusLabel(s)}</option>)}
            </select>
          </div>
          <Button type="submit" kind="primary">Apply</Button>
        </form>

        {error ? (
          <ErrorNotice message={error.message} details={error.details}>
            <button type="button" className={noticeActionClass} onClick={() => setReloadTick((n) => n + 1)}>Retry</button>
          </ErrorNotice>
        ) : !page ? (
          <LoadingState message="Loading agent batches..." />
        ) : batches.length === 0 ? (
          <p className="py-6 text-center text-sm text-gray-500 dark:text-gray-400">
            {offset > 0 ? 'No more batches.' : 'No agent batches match.'}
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
                  <th scope="col" className={headClass}>Selection</th>
                  <th scope="col" className={`${headClass} w-56`}>Progress</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-100 dark:divide-gray-800">
                {batches.map((batch) => (
                  <tr key={batch.id}>
                    <td className={cellClass}>{formatDate(batch.created_at)}</td>
                    <td className={cellClass}>
                      <Link to={batchPagePath(batch.id)} className="text-blue-600 dark:text-blue-400 hover:underline">{batch.agent_name}</Link>
                    </td>
                    <td className={cellClass}><BatchStatusBadge status={batch.status} /></td>
                    <td className={cellClass}>{batch.started_by}</td>
                    <td className={`${cellClass} break-words max-w-xs`}>{selectionText(batch.selection)}</td>
                    <td className={cellClass}><BatchProgress runs={batch.runs} compact /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {page && (offset > 0 || page.has_more) && (
          <nav aria-label="Pagination" className="flex items-center justify-between gap-2 pt-2 text-sm">
            <span className="text-gray-700 dark:text-gray-300">
              {batches.length > 0 ? `Batches ${(offset + 1).toLocaleString()} to ${(offset + batches.length).toLocaleString()}` : 'No batches on this page'}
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

export default AgentBatchesPage;
