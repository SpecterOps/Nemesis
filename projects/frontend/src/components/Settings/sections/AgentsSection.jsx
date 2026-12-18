import { Bot, ListChecks, Pause, Play, Plus } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';

import { Button, cellClass, headClass, inputClass, labelClass, linkClass, NoMatches, Panel, SearchBox, useSearch } from '@/components/Access/shared';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';
import { operationsLink } from '@/utils/operations';

import { agentState, failuresShort, pauseBanner, spendShort, triggerSummary } from '../agentSettings.js';

/** @typedef {import('../agentSettings.js').DefinitionView} DefinitionView */
/** @typedef {import('../agentSettings.js').GlobalPause} GlobalPause */
/** @typedef {import('@/utils/failure').Failure} Failure */
/**
 * LLM spend totals (from /api/agents/spend-data)
 * @typedef {{ sum: { spend?: number, total_tokens?: number, prompt_tokens?: number, completion_tokens?: number }, count?: number }} SpendData
 */

/**
 * The global pause: a banner while it is on, saying which source paused the agents, and for holders of
 * settings:Manage the switch. The switch can't lift a pause the AGENTS_PAUSED setting causes.
 * @param {{ pause: GlobalPause, canManage: boolean, onChanged: (pause: GlobalPause) => void }} props
 */
export const GlobalPauseControl = ({ pause, canManage, onChanged }) => {
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(/** @type {Failure | null} */ (null));
  const banner = pauseBanner(pause);

  /** @param {boolean} paused */
  const flip = async (paused) => {
    setBusy(true);
    setError(null);
    try {
      const body = paused && reason.trim() ? { paused, reason: reason.trim() } : { paused };
      onChanged(/** @type {GlobalPause} */ (await apiJson('/api/agents/pause', { method: 'PUT', body })));
      setReason('');
    } catch (e) {
      setError(reportFailure(e, "Couldn't change the pause switch"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-3">
      {banner && (
        <div role="status" aria-label="Agents are paused" className="rounded-md border border-yellow-300 bg-yellow-50 dark:border-yellow-700 dark:bg-yellow-900/20 p-3 text-sm text-yellow-900 dark:text-yellow-100">
          <p className="font-semibold">{banner.title}</p>
          {banner.lines.map((line) => <p key={line}>{line}</p>)}
        </div>
      )}
      {error && <ErrorNotice message={error.message} details={error.details} onDismiss={() => setError(null)} />}
      {canManage && !pause.switch.paused && (
        <div className="flex flex-wrap items-end gap-3">
          <div className="w-72">
            <label htmlFor="agents-pause-reason" className={labelClass}>Why (optional)</label>
            <input id="agents-pause-reason" value={reason} maxLength={1000} onChange={(e) => setReason(e.target.value)} className={inputClass} />
          </div>
          <Button icon={Pause} disabled={busy} onClick={() => void flip(true)}>Pause all agents</Button>
        </div>
      )}
      {canManage && pause.switch.paused && (
        <Button icon={Play} disabled={busy} onClick={() => void flip(false)}>Turn the pause switch off</Button>
      )}
    </div>
  );
};

const STATE_LABEL = {
  enabled: ['Enabled', 'bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-200'],
  disabled: ['Disabled', 'bg-gray-100 text-gray-800 dark:bg-gray-900 dark:text-gray-200'],
  paused: ['Paused', 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900/40 dark:text-yellow-200'],
  broken: ['Broken', 'bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-200'],
};
const BADGE = 'inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium';

/**
 * One row per agent: a click anywhere on it opens the agent's page.
 * @param {{ views: DefinitionView[] }} props
 */
const AgentTable = ({ views }) => {
  const navigate = useNavigate();
  return (
    <div className="overflow-x-auto rounded-md border border-gray-200 dark:border-gray-700">
      <table className="min-w-full">
        <thead className="bg-gray-50 dark:bg-gray-800">
          <tr>
            <th scope="col" className={headClass}>Agent</th>
            <th scope="col" className={headClass}>Status</th>
            <th scope="col" className={headClass}>Triggers</th>
            <th scope="col" className={headClass}>Runs</th>
            <th scope="col" className={headClass}>Failures (24 h)</th>
            <th scope="col" className={headClass}>Spend</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-gray-100 dark:divide-gray-800">
          {views.map((view) => {
            const { definition, runs, spend } = view;
            const { state, reason } = agentState(view);
            const [label, tone] = STATE_LABEL[state];
            const href = `/settings/agents/${encodeURIComponent(definition.name)}`;
            return (
              <tr key={definition.name} onClick={() => void navigate(href)} className="cursor-pointer hover:bg-gray-50 dark:hover:bg-gray-800/60">
                <td className={cellClass}>
                  <div className="flex flex-wrap items-center gap-2">
                    <Link to={href} onClick={(e) => e.stopPropagation()} className={`font-medium ${linkClass}`}>{definition.display_name}</Link>
                    <span className={`${BADGE} bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-200`}>{definition.builtin === true ? 'Built in' : 'UI-defined'}</span>
                  </div>
                  <div className="font-mono text-xs text-gray-500 dark:text-gray-400 break-all">{definition.name}</div>
                </td>
                <td className={cellClass}>
                  <span className={`${BADGE} ${tone}`}>{label}</span>
                  {reason && <div className="mt-1 max-w-xs text-xs text-gray-600 dark:text-gray-400 break-words">{reason}</div>}
                </td>
                <td className={cellClass}>{triggerSummary(definition)}</td>
                <td className={cellClass}>{runs ? `${runs.queued} queued, ${runs.running} running` : '-'}</td>
                <td className={cellClass}>{failuresShort(runs?.recent)}</td>
                <td className={cellClass}>{spendShort(spend)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
};

// The AI agents: their definitions and status (listed for those who can run them in the active project or manage the
// settings), edited with settings:Manage, the global pause, the chatbot's prompt (settings:Manage), and what the LLM
// has cost (system:Read), with links to the LLM tools (system:Operate)
const AgentsSection = () => {
  const navigate = useNavigate();
  const { canAny, canSystem } = useUser();
  const canManage = canSystem('settings:Manage');
  const canRun = canAny('assistants:RunAnalysis', 'assistants:RunTriage');
  const canListAgents = canManage || canRun;
  const canReadSystem = canSystem('system:Read');
  // The LiteLLM and Phoenix links open tools behind the operations proxy
  const canOperate = canSystem('system:Operate');

  const [views, setViews] = useState(/** @type {DefinitionView[]} */ ([]));
  const [loading, setLoading] = useState(canListAgents);
  const [error, setError] = useState(/** @type {Failure | null} */ (null));
  const [pause, setPause] = useState(/** @type {GlobalPause | null} */ (null));
  const [pauseError, setPauseError] = useState(/** @type {Failure | null} */ (null));
  const [spendData, setSpendData] = useState(/** @type {SpendData | null} */ (null));
  const [spendLoading, setSpendLoading] = useState(canReadSystem);
  const [spendError, setSpendError] = useState(/** @type {Failure | null} */ (null));

  useEffect(() => {
    if (!canListAgents) return undefined;
    let cancelled = false;
    void (async () => {
      try {
        const data = /** @type {{ definitions: DefinitionView[] }} */ (await apiJson('/api/agents/definitions'));
        if (!cancelled) setViews(data.definitions ?? []);
      } catch (err) {
        if (!cancelled) setError(reportFailure(err, "Couldn't load the agents"));
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    void (async () => {
      try {
        const data = /** @type {GlobalPause} */ (await apiJson('/api/agents/pause'));
        if (!cancelled) setPause(data);
      } catch (err) {
        if (!cancelled) setPauseError(reportFailure(err, "Couldn't read the global pause"));
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [canListAgents]);

  useEffect(() => {
    if (!canReadSystem) return;
    const fetchSpendData = async () => {
      try {
        setSpendLoading(true);

        const result = await apiJson('/api/agents/spend-data');

        // Transform the API response to match the expected format
        setSpendData({
          sum: {
            spend: result.total_spend,
            total_tokens: result.total_tokens,
            prompt_tokens: result.total_prompt_tokens,
            completion_tokens: result.total_completion_tokens
          },
          count: result.total_requests
        });

      } catch (err) {
        // Shown in the usage card only, not over the agents
        setSpendError(reportFailure(err, "Couldn't load the LLM usage"));
      } finally {
        setSpendLoading(false);
      }
    };

    void fetchSpendData();
  }, [canReadSystem]);

  const search = useSearch(views, (v) => [v.definition.name, v.definition.display_name, v.definition.description]);

  return (
    <>
      <Panel
        icon={Bot}
        title="Agents"
        description="The AI agents: whether each is running, what it has spent and what it started. Open one for its prompt, tools and triggers (with settings:Manage, to change them)."
        actions={canRun && (
          <Link to="/agent-runs" className="inline-flex items-center gap-1 text-sm text-blue-600 dark:text-blue-400 hover:underline">
            <ListChecks className="w-4 h-4" aria-hidden="true" />
            Agent runs
          </Link>
        )}
      >
        {pause && <GlobalPauseControl pause={pause} canManage={canManage} onChanged={setPause} />}
        {pauseError && <ErrorNotice message={pauseError.message} details={pauseError.details} />}
        {error && <ErrorNotice className="mb-4" message={error.message} details={error.details} />}

        {loading && views.length === 0 ? (
          <div className="flex justify-center items-center w-full py-8">
            <div className="animate-spin h-8 w-8 border-2 border-blue-500 rounded-full border-t-transparent" />
          </div>
        ) : views.length > 0 ? (
          <>
            <SearchBox
              label="Search agents" query={search.query} onChange={search.setQuery} shown={search.shown.length} total={views.length}
              action={canManage && <Button icon={Plus} onClick={() => void navigate('/settings/agents/new')}>New agent</Button>}
            />
            {search.shown.length === 0 && <NoMatches query={search.query} />}
            {search.shown.length > 0 && <AgentTable views={search.shown} />}
          </>
        ) : !error && (
          <div className="w-full text-center py-8 text-gray-500 dark:text-gray-400">
            {canListAgents
              ? 'No agents available. The agents service may be unavailable.'
              : 'The agents are listed for those who can run them in the active project or manage the settings.'}
          </div>
        )}

        {canManage && views.length === 0 && !loading && (
          <Button icon={Plus} onClick={() => void navigate('/settings/agents/new')}>New agent</Button>
        )}
      </Panel>

      {canReadSystem && (
        <div className="bg-white dark:bg-gray-800 rounded-lg shadow-sm border border-gray-200 dark:border-gray-700 p-4">
          <h3 className="text-lg font-semibold text-gray-800 dark:text-gray-200 mb-4">LLM Usage Statistics</h3>
          {spendLoading ? (
            <div className="flex justify-center items-center py-4">
              <div className="animate-spin h-6 w-6 border-2 border-blue-500 rounded-full border-t-transparent" />
            </div>
          ) : spendData ? (
            <>
              <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
                <div className="text-center">
                  <div className="text-2xl font-bold text-green-600 dark:text-green-400">
                    ${spendData.sum?.spend ? spendData.sum.spend.toFixed(4) : '0.0000'}
                  </div>
                  <div className="text-sm text-gray-600 dark:text-gray-400">Total Spend</div>
                </div>

                <div className="text-center">
                  <div className="text-2xl font-bold text-blue-600 dark:text-blue-400">
                    {spendData.sum?.total_tokens ? spendData.sum.total_tokens.toLocaleString() : '0'}
                  </div>
                  <div className="text-sm text-gray-600 dark:text-gray-400">Total Tokens</div>
                </div>

                <div className="text-center">
                  <div className="text-2xl font-bold text-orange-600 dark:text-orange-400">
                    {spendData.sum?.prompt_tokens ? spendData.sum.prompt_tokens.toLocaleString() : '0'}
                  </div>
                  <div className="text-sm text-gray-600 dark:text-gray-400">Prompt Tokens</div>
                </div>

                <div className="text-center">
                  <div className="text-2xl font-bold text-purple-600 dark:text-purple-400">
                    {spendData.sum?.completion_tokens ? spendData.sum.completion_tokens.toLocaleString() : '0'}
                  </div>
                  <div className="text-sm text-gray-600 dark:text-gray-400">Completion Tokens</div>
                </div>

                <div className="text-center">
                  <div className="text-2xl font-bold text-gray-600 dark:text-gray-400">
                    {spendData.count ? spendData.count.toLocaleString() : '0'}
                  </div>
                  <div className="text-sm text-gray-600 dark:text-gray-400">Total Requests</div>
                </div>
              </div>

              {/* Detailed tracking: the LLM tools are behind the operations proxy (system:Operate) */}
              {canOperate && (
                <div className="mt-4 pt-4 border-t border-gray-200 dark:border-gray-700">
                  <div className="text-sm text-gray-600 dark:text-gray-400 text-center">
                    For detailed tracking, visit{' '}
                    {/* eslint-disable-next-line react/jsx-no-target-blank -- same-origin link: the referrer is wanted (operationsLink) */}
                    <a
                      href={operationsLink('/llm/sso/key/generate')}
                      target="_blank"
                      rel="noopener"
                      className="text-blue-600 dark:text-blue-400 hover:text-blue-800 dark:hover:text-blue-300 underline"
                    >
                      LiteLLM Dashboard
                    </a>
                    {' '}or{' '}
                    {/* eslint-disable-next-line react/jsx-no-target-blank -- same-origin link: the referrer is wanted (operationsLink) */}
                    <a
                      href={operationsLink('/phoenix/')}
                      target="_blank"
                      rel="noopener"
                      className="text-blue-600 dark:text-blue-400 hover:text-blue-800 dark:hover:text-blue-300 underline"
                    >
                      Phoenix Tracing
                    </a>
                  </div>
                </div>
              )}
            </>
          ) : spendError ? (
            <ErrorNotice message={spendError.message} details={spendError.details} />
          ) : (
            <div className="text-center py-4 text-gray-500 dark:text-gray-400">
              No usage data available
            </div>
          )}
        </div>
      )}
    </>
  );
};

export default AgentsSection;
