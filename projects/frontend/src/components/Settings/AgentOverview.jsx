// "Overview" of the agent page: the agent as the service stores it, read-only. Its status, runs, failures, spend,
// write policy and why its triggers start nothing, and its recent runs. The texts (names, prompts, descriptions,
// errors) are shown as text.
import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';

import { cellClass, formatDate, headClass, linkClass } from '@/components/Access/shared';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';

import { formatDuration, runPagePath, runsPath, startedBy } from '../AgentRuns/agentRunModel.js';
import StatusBadge from '../AgentRuns/StatusBadge';
import { BLOCK, BLOCK_TITLE } from './agentFormParts.jsx';
import { agentState, failureText, spendText, triggerSummary } from './agentSettings.js';

/** @typedef {import('./agentSettings.js').DefinitionView} DefinitionView */
/** @typedef {import('../AgentRuns/agentRunModel.js').AgentRunPage} AgentRunPage */
/** @typedef {import('@/utils/failure').Failure} Failure */

/** @param {{ label: string, children: import('react').ReactNode }} props */
const Row = ({ label, children }) => (
  <>
    <dt className="text-gray-500 dark:text-gray-400">{label}</dt>
    <dd className="min-w-0 break-words text-gray-900 dark:text-gray-100">{children}</dd>
  </>
);

/**
 * The agent's latest runs, with a link to all of them on the runs page.
 * @param {{ name: string }} props
 */
const RecentRuns = ({ name }) => {
  const [page, setPage] = useState(/** @type {AgentRunPage | null} */ (null));
  const [error, setError] = useState(/** @type {Failure | null} */ (null));
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const answer = /** @type {AgentRunPage} */ (await apiJson(runsPath({ agent: name, limit: 8 })));
        if (!cancelled) setPage(answer);
      } catch (e) {
        if (!cancelled) setError(reportFailure(e, "Couldn't load the runs of this agent"));
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [name]);
  const runs = page?.runs ?? [];
  return (
    <section className={BLOCK} aria-label="Recent runs">
      <div className="flex items-center justify-between gap-2">
        <h3 className={BLOCK_TITLE}>Recent runs</h3>
        <Link to={`/agent-runs?agent=${encodeURIComponent(name)}`} className={`text-sm ${linkClass}`}>All runs of this agent</Link>
      </div>
      {error && <ErrorNotice variant="warning" message={error.message} details={error.details} />}
      {page && runs.length === 0 && <p className="text-sm text-gray-500 dark:text-gray-400">This agent has no runs yet.</p>}
      {runs.length > 0 && (
        <div className="overflow-x-auto">
          <table className="min-w-full">
            <thead>
              <tr>
                <th scope="col" className={headClass}>Started</th>
                <th scope="col" className={headClass}>Status</th>
                <th scope="col" className={headClass}>By</th>
                <th scope="col" className={headClass}>Trigger</th>
                <th scope="col" className={headClass}>Took</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100 dark:divide-gray-800">
              {runs.map((run) => (
                <tr key={run.id}>
                  <td className={cellClass}><Link to={runPagePath(run.id)} className={linkClass}>{formatDate(run.created_at)}</Link></td>
                  <td className={cellClass}><StatusBadge status={run.status} /></td>
                  <td className={cellClass}>{startedBy(run)}</td>
                  <td className={cellClass}>{run.trigger_type}</td>
                  <td className={cellClass}>{formatDuration(run) ?? '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
};

/**
 * @param {{ view: DefinitionView, showRuns: boolean }} props
 * showRuns: whether the user may read runs (the list is not asked for otherwise)
 */
const AgentOverview = ({ view, showRuns }) => {
  const { definition, effective, status, spend, runs, problems } = view;
  const { state, reason } = agentState(view);
  const dispatchReason = status.dispatch?.reason;
  const policy = Object.entries(effective?.write_policy ?? {});
  const toolsets = Array.isArray(definition.toolsets) ? /** @type {{ server: string, tools: string[] }[]} */ (definition.toolsets) : [];
  const tools = toolsets.flatMap((e) => e.tools.map((t) => `${e.server} ${t}`));

  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <div className="space-y-4">
        <section className={BLOCK} aria-label="About">
          <h3 className={BLOCK_TITLE}>About</h3>
          {definition.description ? (
            <p className="text-sm text-gray-700 dark:text-gray-300">{definition.description}</p>
          ) : (
            <p className="text-sm text-gray-500 dark:text-gray-400">No description.</p>
          )}
          {state === 'paused' && (
            <p role="status" className="rounded-md bg-yellow-50 p-2 text-sm text-yellow-800 dark:bg-yellow-900/20 dark:text-yellow-200">
              Paused: {reason}
            </p>
          )}
          {problems && (
            <div role="alert" className="rounded-md border border-red-200 bg-red-50 p-2 text-sm text-red-800 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-200">
              This stored definition no longer passes, so the agent starts no runs. Fix it or delete it:
              <ul className="mt-1 list-disc pl-5">{problems.map((problem) => <li key={problem}>{problem}</li>)}</ul>
            </div>
          )}
          <dl className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-1.5 text-sm">
            <Row label="Model">{typeof definition.model === 'string' && definition.model ? definition.model : 'deployment default'}</Row>
            <Row label="Input kind">{typeof definition.input_kind === 'string' ? definition.input_kind : '-'}</Row>
            <Row label="Trigger types">{triggerSummary(definition)}</Row>
            <Row label="Service account">{definition.service_account ?? 'none'}</Row>
            <Row label="Tools">{tools.length > 0 ? tools.join(', ') : 'none'}</Row>
          </dl>
        </section>

        <section className={BLOCK} aria-label="Status">
          <h3 className={BLOCK_TITLE}>Status</h3>
          <dl className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-1.5 text-sm">
            {dispatchReason && <Row label="Triggers">{dispatchReason}</Row>}
            {runs && (
              <>
                <Row label="Runs">{runs.queued} queued, {runs.running} running</Row>
                <Row label="Failures">{failureText(runs.recent)}</Row>
              </>
            )}
            {spend && (
              <Row label="Spend">
                {spendText(spend)}
                {spend.error && <span className="block text-yellow-700 dark:text-yellow-300">{spend.error}</span>}
              </Row>
            )}
            {effective && (
              <>
                <Row label="Write policy">{policy.length > 0 ? policy.map(([tool, value]) => `${tool}: ${value}`).join(', ') : 'no write tools'}</Row>
                <Row label="Writes need">{effective.write_permissions.length > 0 ? effective.write_permissions.join(', ') : 'no permission'}</Row>
              </>
            )}
          </dl>
          <p className="text-xs text-gray-500 dark:text-gray-400">As saved: edits you have not saved are not shown here.</p>
        </section>
      </div>
      {showRuns && <RecentRuns name={definition.name} />}
    </div>
  );
};

export default AgentOverview;
