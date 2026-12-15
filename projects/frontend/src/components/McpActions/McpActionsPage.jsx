// The approval page: the writes MCP clients asked for in the active project (docs/mcp.md, "Write tools and approval").
// Listed in the menu, and reachable, only for a holder of mcp:ApproveActions there (App.jsx, PAGE_ACCESS). The Approve
// and Reject controls follow the same permission, and show only where the server also says the action can be decided
// now (`can_decide`: still waiting, and its tool allowed); Approve is enabled only where it can also be approved
// (`can_approve`: the server runs its tool, which it doesn't while write tools are off), else disabled with the
// reason. The requests go through apiJson, which names the active project and reports a project the user no longer
// reaches.
import { ClipboardCheck, RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';

import { Button, inputClass, labelClass } from '@/components/Access/shared';
import ErrorNotice, { noticeActionClass } from '@/components/shared/ErrorNotice';
import { LoadingState } from '@/components/shared/LoadingSpinner';
import { useUser } from '@/contexts/UserContext';
import { reportFailure } from '@/utils/failure';

import ActionRow from './ActionRow';
import { APPROVE_WAITS, decisionProblem, findingId, KNOWN_TOOLS, oneLine, STATUS_FILTERS, statusFilter } from './actionModel.js';
import DecisionDialog from './DecisionDialog';
import { announceDecision, decide, decideMany, getAction, listActions, PAGE_SIZE } from './mcpActionsApi.js';

/** @typedef {import('./actionModel.js').McpAction} McpAction */
/** @typedef {import('./actionModel.js').BulkOutcome} BulkOutcome */
/** @typedef {import('@/utils/failure').Failure} Failure */

/** @param {unknown} error @returns {number | undefined} */
const statusOfError = (error) => {
  const status = /** @type {{ status?: unknown }} */ (typeof error === 'object' && error !== null ? error : {}).status;
  return typeof status === 'number' ? status : undefined;
};

/** @param {unknown} error */
const serverDetail = (error) => (error instanceof Error && !/^Request failed \(\d+\)$/.test(error.message) ? error.message : undefined);

/**
 * What a decision failed with, in plain words: what was tried, why (by status), and the server's own explanation as
 * the details.
 * @param {unknown} error
 * @param {string} what e.g. "Couldn't approve action 12"
 * @returns {Failure}
 */
const decisionFailure = (error, what) => {
  const status = statusOfError(error);
  if (status === undefined) return reportFailure(error, what);
  console.error(what, error);
  const details = serverDetail(error);
  return { message: `${what}. ${decisionProblem(status)}`, ...(details ? { details } : {}) };
};

/** The outcome of one item of a bulk decision, as a line. @param {BulkOutcome} outcome @param {boolean} approve */
const outcomeText = (outcome, approve) => {
  if (outcome.ok) {
    const ended = outcome.action?.status ?? (approve ? 'approved' : 'rejected');
    return `#${outcome.id}: ${approve ? 'approved' : 'rejected'} (${oneLine(ended, 40)})`;
  }
  const detail = outcome.detail ? ` ${oneLine(outcome.detail, 200)}` : '';
  return `#${outcome.id}: not ${approve ? 'approved' : 'rejected'}. ${decisionProblem(outcome.statusCode)}${detail}`;
};

const McpActionsPage = () => {
  const { can } = useUser();
  const canApprove = can('mcp:ApproveActions');
  // Whether the signed-in user can approve or reject an action from here
  const mayDecide = useCallback((/** @type {McpAction} */ action) => canApprove && action.can_decide, [canApprove]);
  const [searchParams, setSearchParams] = useSearchParams();
  const status = statusFilter(searchParams.get('status'));
  const tool = searchParams.get('tool') ?? '';
  const user = searchParams.get('user') ?? '';
  // `id`: show only that action, whatever the filters (a finding's "via MCP" links here). A positive integer, the
  // same check as a finding id; anything else is ignored.
  const onlyId = findingId(searchParams.get('id'));
  const filterKey = JSON.stringify([status, tool, user, onlyId]);

  // The form's text fields, applied on submit
  const [toolInput, setToolInput] = useState(tool);
  const [userInput, setUserInput] = useState(user);

  // Paging by id: the `before` of each page shown so far (the first page has none)
  const [cursors, setCursors] = useState(/** @type {(number | null)[]} */ ([null]));
  const before = cursors[cursors.length - 1];

  const [page, setPage] = useState(/** @type {import('./actionModel.js').McpActionPage | null} */ (null));
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState(/** @type {{ failure: Failure, unavailable: boolean } | null} */ (null));
  const [reloadTick, setReloadTick] = useState(0);

  const [selected, setSelected] = useState(/** @type {Set<number>} */ (new Set()));
  const [asking, setAsking] = useState(/** @type {{ actions: McpAction[], approve: boolean } | null} */ (null));
  const [busy, setBusy] = useState(false);
  const [decisionError, setDecisionError] = useState(/** @type {Failure | null} */ (null));
  const [notice, setNotice] = useState('');
  const [bulkOutcomes, setBulkOutcomes] = useState(/** @type {{ approve: boolean, outcomes: BulkOutcome[] } | null} */ (null));

  // New filters start again from the first page
  const [shownFilters, setShownFilters] = useState(filterKey);
  if (shownFilters !== filterKey) {
    setShownFilters(filterKey);
    setCursors([null]);
    setSelected(new Set());
  }

  useEffect(() => {
    const controller = new AbortController();
    // eslint-disable-next-line react-hooks/set-state-in-effect -- data fetch for the filters and page shown
    setLoading(true);
    const request = onlyId !== null
      ? getAction(onlyId, { signal: controller.signal }).then((one) => ({
        actions: one ? [one] : [], total: one ? 1 : 0, nextBefore: null,
      }))
      : listActions({ status, tool, user }, before, { signal: controller.signal });
    request
      .then((loaded) => {
        setPage(loaded);
        setLoadError(null);
        // Keep only the selected actions still on the page and still decidable
        setSelected((prev) => new Set(loaded.actions.filter((a) => mayDecide(a) && prev.has(a.id)).map((a) => a.id)));
      })
      .catch((error) => {
        if (controller.signal.aborted) return;
        const code = statusOfError(error);
        if (onlyId !== null && code === 404) {
          setLoadError({ failure: { message: `MCP action #${onlyId} was not found, or you may not see it.` }, unavailable: false });
          return;
        }
        // An old database has no queue (500), an old web-api no routes (404): not an error to act on
        const unavailable = code !== undefined && (code >= 500 || code === 404);
        const what = onlyId !== null ? `Couldn't load MCP action #${onlyId}` : "Couldn't load the MCP actions";
        setLoadError({ failure: reportFailure(error, what), unavailable });
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [status, tool, user, onlyId, before, reloadTick, mayDecide]);

  const reload = useCallback(() => setReloadTick((t) => t + 1), []);

  /** @param {Record<string, string>} changes */
  const setFilters = (changes) => {
    const next = new URLSearchParams(searchParams);
    // Choosing filters leaves the single-action view
    next.delete('id');
    for (const [key, value] of Object.entries(changes)) {
      if (value && !(key === 'status' && value === 'pending')) next.set(key, value);
      else next.delete(key);
    }
    setSearchParams(next, { replace: true });
  };

  const actions = useMemo(() => page?.actions ?? [], [page]);
  const decidable = actions.filter(mayDecide);
  const allSelected = decidable.length > 0 && decidable.every((a) => selected.has(a.id));
  // Of the selected ones, those that can be approved too (the others can only be rejected)
  const approvable = decidable.filter((a) => selected.has(a.id) && a.can_approve);

  /** @param {number} id @param {boolean} on */
  const select = (id, on) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (on) next.add(id);
      else next.delete(id);
      return next;
    });

  /** @param {McpAction[]} chosen @param {boolean} approve */
  const ask = (chosen, approve) => {
    setDecisionError(null);
    setNotice('');
    setBulkOutcomes(null);
    setAsking({ actions: chosen, approve });
  };

  /** @param {string} note */
  const confirm = async (note) => {
    if (!asking) return;
    const { actions: chosen, approve } = asking;
    setAsking(null);
    setBusy(true);
    try {
      if (chosen.length === 1) {
        const [action] = chosen;
        try {
          const ended = await decide(action.id, approve, note);
          setNotice(`Action #${action.id} ${approve ? 'approved' : 'rejected'}${ended ? ` (${oneLine(ended.status, 40)})` : ''}.`);
        } catch (error) {
          setDecisionError(decisionFailure(error, `Couldn't ${approve ? 'approve' : 'reject'} action #${action.id}`));
        }
      } else {
        try {
          setBulkOutcomes({ approve, outcomes: await decideMany(chosen.map((a) => a.id), approve, note) });
        } catch (error) {
          setDecisionError(decisionFailure(error, `Couldn't ${approve ? 'approve' : 'reject'} the selected actions`));
        }
      }
    } finally {
      setBusy(false);
      setSelected(new Set());
      announceDecision();
      reload();
    }
  };

  const pageIndex = cursors.length - 1;
  const first = pageIndex * PAGE_SIZE + 1;

  return (
    <div className="max-w-6xl mx-auto space-y-3 p-2">
      <header className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ClipboardCheck className="w-6 h-6 text-gray-500 dark:text-gray-400" aria-hidden="true" />
          <h1 className="text-xl font-semibold text-gray-900 dark:text-white">MCP actions</h1>
        </div>
        <Button size="sm" icon={RefreshCw} onClick={reload} disabled={loading}>Refresh</Button>
      </header>
      <p className="text-sm text-gray-600 dark:text-gray-400">
        Review changes AI assistants requested in Nemesis. Approve or reject pending requests, and verify
        AI-generated descriptions before approving.
      </p>

      <form
        className="flex flex-wrap items-end gap-3 bg-white dark:bg-dark-secondary rounded-lg border border-gray-200 dark:border-gray-700 p-3"
        onSubmit={(e) => {
          e.preventDefault();
          setFilters({ tool: toolInput.trim(), user: userInput.trim() });
        }}
      >
        <div>
          <label htmlFor="mcp-status" className={labelClass}>Status</label>
          <select id="mcp-status" value={status} onChange={(e) => setFilters({ status: e.target.value })} className={inputClass}>
            {STATUS_FILTERS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor="mcp-tool" className={labelClass}>Tool</label>
          <input id="mcp-tool" list="mcp-tools" value={toolInput} maxLength={64} onChange={(e) => setToolInput(e.target.value)} className={inputClass} placeholder="Any" />
          <datalist id="mcp-tools">{KNOWN_TOOLS.map((t) => <option key={t} value={t} />)}</datalist>
        </div>
        <div>
          <label htmlFor="mcp-user" className={labelClass}>User</label>
          <input id="mcp-user" value={userInput} maxLength={255} onChange={(e) => setUserInput(e.target.value)} className={inputClass} placeholder="Username or id" />
        </div>
        <Button type="submit" kind="primary">Apply</Button>
      </form>

      {onlyId !== null && (
        <p role="status" className="flex flex-wrap items-center gap-2 rounded-md bg-blue-50 dark:bg-blue-900/20 p-3 text-sm text-blue-800 dark:text-blue-200">
          Showing only MCP action #{onlyId}.
          <button type="button" className="underline" onClick={() => setFilters({})}>Show all actions</button>
        </p>
      )}
      {decisionError && (
        <ErrorNotice message={decisionError.message} details={decisionError.details} onDismiss={() => setDecisionError(null)} />
      )}
      {notice && (
        <p role="status" className="rounded-md bg-green-50 dark:bg-green-900/20 p-3 text-sm text-green-700 dark:text-green-300">{notice}</p>
      )}
      {bulkOutcomes && (
        <section role="status" aria-label="Outcomes" className="rounded-md border border-gray-200 dark:border-gray-700 bg-white dark:bg-dark-secondary p-3 text-sm">
          <div className="flex justify-between gap-2">
            <p className="font-medium text-gray-900 dark:text-gray-100">
              {bulkOutcomes.outcomes.filter((o) => o.ok).length} of {bulkOutcomes.outcomes.length}{' '}
              {bulkOutcomes.approve ? 'approved' : 'rejected'}
            </p>
            <button type="button" className="text-xs underline text-gray-600 dark:text-gray-400" onClick={() => setBulkOutcomes(null)}>Dismiss</button>
          </div>
          <ul className="mt-2 space-y-1">
            {bulkOutcomes.outcomes.map((o) => (
              <li key={o.id} className={o.ok ? 'text-green-700 dark:text-green-300' : 'text-red-700 dark:text-red-300'}>
                {outcomeText(o, bulkOutcomes.approve)}
              </li>
            ))}
          </ul>
        </section>
      )}

      {loadError?.unavailable ? (
        <div className="rounded-lg border border-gray-200 dark:border-gray-700 bg-white dark:bg-dark-secondary p-4 text-sm text-gray-700 dark:text-gray-300" role="status">
          MCP actions are not available on this deployment yet: its database has no approval queue. They appear here once
          Nemesis runs with a current database.
        </div>
      ) : loadError ? (
        <ErrorNotice message={loadError.failure.message} details={loadError.failure.details}>
          <button type="button" className={noticeActionClass} onClick={reload}>Retry</button>
        </ErrorNotice>
      ) : !page ? (
        <LoadingState message="Loading MCP actions..." />
      ) : (
        <section className="bg-white dark:bg-dark-secondary rounded-lg border border-gray-200 dark:border-gray-700">
          {decidable.length > 0 && (
            <div className="flex flex-wrap items-center gap-3 px-3 py-2 border-b border-gray-200 dark:border-gray-700 text-sm">
              <label className="flex items-center gap-2 text-gray-700 dark:text-gray-300">
                <input
                  type="checkbox"
                  className="h-4 w-4"
                  checked={allSelected}
                  onChange={(e) => setSelected(e.target.checked ? new Set(decidable.map((a) => a.id)) : new Set())}
                />
                Select all you can decide on this page
              </label>
              {selected.size > 0 && (
                <span className="flex items-center gap-2 ml-auto">
                  <span className="text-gray-600 dark:text-gray-400">{selected.size} selected</span>
                  <Button
                    size="sm"
                    kind="primary"
                    disabled={busy || approvable.length === 0}
                    title={approvable.length === 0 ? APPROVE_WAITS : undefined}
                    onClick={() => ask(approvable, true)}
                  >
                    Approve selected
                  </Button>
                  <Button size="sm" kind="danger" disabled={busy} onClick={() => ask(decidable.filter((a) => selected.has(a.id)), false)}>
                    Reject selected
                  </Button>
                </span>
              )}
            </div>
          )}

          {actions.length === 0 ? (
            <p className="p-6 text-center text-sm text-gray-500 dark:text-gray-400">
              {status === 'pending' && !tool && !user ? 'Nothing is waiting for a decision.' : 'No MCP actions match these filters.'}
            </p>
          ) : (
            <ul aria-label="MCP actions" aria-busy={loading}>
              {actions.map((a) => (
                <ActionRow key={a.id} action={a} canDecide={mayDecide(a)} selected={selected.has(a.id)} onSelect={select} onDecide={(action, approve) => ask([action], approve)} busy={busy} />
              ))}
            </ul>
          )}

          {page.total > 0 && (
            <nav aria-label="Pagination" className="flex items-center justify-between gap-2 px-3 py-2 border-t border-gray-200 dark:border-gray-700 text-sm">
              <span className="text-gray-700 dark:text-gray-300">
                Showing {first.toLocaleString()} to {(first + actions.length - 1).toLocaleString()} of {page.total.toLocaleString()}
              </span>
              <span className="flex gap-2">
                <Button size="sm" disabled={pageIndex === 0 || loading} onClick={() => setCursors((c) => c.slice(0, -1))}>Previous</Button>
                <Button
                  size="sm"
                  disabled={page.nextBefore === null || loading}
                  onClick={() => {
                    const next = page.nextBefore;
                    if (next !== null) setCursors((c) => [...c, next]);
                  }}
                >
                  Next
                </Button>
              </span>
            </nav>
          )}
        </section>
      )}

      {asking && (
        <DecisionDialog
          actions={asking.actions}
          approve={asking.approve}
          onConfirm={(note) => void confirm(note)}
          onCancel={() => setAsking(null)}
        />
      )}
    </div>
  );
};

export default McpActionsPage;
