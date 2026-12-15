import { Bot, ListChecks, Pause, Play, Plus } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';

import { Button, inputClass, labelClass, NoMatches, Panel, SearchBox, useSearch } from '@/components/Access/shared';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { useUser } from '@/contexts/UserContext';
import { apiFetch, apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';
import { operationsLink } from '@/utils/operations';

import { AgentDefinitionCard, DefinitionEditor } from '../AgentDefinitions';
import { NEW_AGENT_TEXT, pauseBanner } from '../agentSettings.js';

/** @typedef {import('../agentSettings.js').DefinitionView} DefinitionView */
/** @typedef {import('../agentSettings.js').GlobalPause} GlobalPause */
/** @typedef {import('@/utils/failure').Failure} Failure */
/**
 * LLM spend totals (from /api/agents/spend-data)
 * @typedef {{ sum: { spend?: number, total_tokens?: number, prompt_tokens?: number, completion_tokens?: number }, count?: number }} SpendData
 */

/** The chatbot's prompt is the one still kept apart from the definitions (agent_prompts) */
const CHATBOT = 'chatbot';

/**
 * The chatbot's system prompt and its editor, for those who may change settings. (The other agents' prompts are
 * part of their definitions, edited above.)
 */
const ChatbotPromptCard = () => {
  const [editing, setEditing] = useState(false);
  const [prompt, setPrompt] = useState('');
  const [saving, setSaving] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(/** @type {Failure | null} */ (null));

  /** @returns {Promise<string>} */
  const fetchCurrentPrompt = async () => {
    const query = {
      query: `
        query GetAgentPrompt($name: String!) {
          agent_prompts_by_pk(name: $name) {
            name
            description
            prompt
            enabled
          }
        }
      `,
      variables: { name: CHATBOT }
    };

    const response = await apiFetch('/hasura/v1/graphql', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(query)
    });

    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const result = await response.json();
    if (result.errors) throw new Error(result.errors[0].message);

    return result.data.agent_prompts_by_pk?.prompt || '';
  };

  /** @param {string} text */
  const savePrompt = async (text) => {
    const mutation = {
      query: `
        mutation UpsertAgentPrompt($name: String!, $prompt: String!, $description: String) {
          insert_agent_prompts_one(
            object: {
              name: $name,
              prompt: $prompt,
              description: $description,
              enabled: true
            },
            on_conflict: {
              constraint: agent_prompts_pkey,
              update_columns: [prompt, description, updated_at]
            }
          ) {
            name
          }
        }
      `,
      variables: {
        name: CHATBOT,
        prompt: text,
        description: 'Conversational interface for querying Nemesis data via MCP'
      }
    };

    const response = await apiFetch('/hasura/v1/graphql', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(mutation)
    });

    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const result = await response.json();
    if (result.errors) throw new Error(result.errors[0].message);
  };

  const edit = async () => {
    try {
      setLoading(true);
      setPrompt(await fetchCurrentPrompt());
      setEditing(true);
      setError(null);
    } catch (err) {
      setError(reportFailure(err, "Couldn't load the prompt of the chatbot"));
    } finally {
      setLoading(false);
    }
  };

  const save = async () => {
    try {
      setSaving(true);
      await savePrompt(prompt);
      setEditing(false);
      setPrompt('');
      setError(null);
    } catch (err) {
      setError(reportFailure(err, "Couldn't save the prompt of the chatbot"));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 p-4 space-y-3">
      <div className="flex items-center gap-2">
        <Bot className="h-5 w-5 text-blue-500 flex-shrink-0" aria-hidden="true" />
        <div className="min-w-0 flex-1">
          <h4 className="text-sm font-semibold text-gray-900 dark:text-gray-100">Chatbot prompt</h4>
          <p className="text-xs text-gray-500 dark:text-gray-400">The system prompt of the chatbot</p>
        </div>
        <Button size="sm" kind="primary" disabled={editing || loading || saving} onClick={() => void edit()}>Edit</Button>
      </div>
      {error && <ErrorNotice message={error.message} details={error.details} onDismiss={() => setError(null)} />}
      {editing && (
        <div className="space-y-3 border-t border-gray-200 dark:border-gray-700 pt-4">
          <div>
            <label htmlFor="agent-prompt-chatbot" className="block text-xs font-medium text-gray-700 dark:text-gray-300 mb-1">
              System Prompt
            </label>
            <textarea
              id="agent-prompt-chatbot"
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              className="w-full h-48 p-2 text-sm border border-gray-300 dark:border-gray-600 rounded resize-none focus:ring-2 focus:ring-blue-500 focus:border-transparent bg-white dark:bg-gray-700 text-gray-900 dark:text-white"
              placeholder="Enter the system prompt for the chatbot..."
            />
          </div>
          <div className="flex gap-2 justify-end">
            <Button size="sm" onClick={() => { setEditing(false); setPrompt(''); setError(null); }} disabled={saving}>Cancel</Button>
            <Button size="sm" kind="primary" onClick={() => void save()} disabled={saving || !prompt.trim()}>
              {saving ? 'Saving...' : 'Save'}
            </Button>
          </div>
        </div>
      )}
    </div>
  );
};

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

// The AI agents: their definitions and status (listed for those who can run them in the active project or manage the
// settings), edited with settings:Manage, the global pause, the chatbot's prompt (settings:Manage), and what the LLM
// has cost (system:Read), with links to the LLM tools (system:Operate)
const AgentsSection = () => {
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
  const [creating, setCreating] = useState(false);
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

  // An edit, reset or resume brings the agent's view again; a new agent is added in name order
  const replaceView = useCallback((/** @type {DefinitionView} */ view) => {
    setViews((current) => {
      const name = view.definition.name;
      const rest = current.filter((v) => v.definition.name !== name);
      return [...rest, view].sort((a, b) => a.definition.name.localeCompare(b.definition.name));
    });
  }, []);

  const search = useSearch(views, (v) => [v.definition.name, v.definition.display_name, v.definition.description]);

  return (
    <>
      <Panel
        icon={Bot}
        title="Agents"
        description="The AI agents: what each does, whether it is running, what it has spent, and (with settings:Manage) its definition"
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
          <SearchBox label="Search agents" query={search.query} onChange={search.setQuery} shown={search.shown.length} total={views.length} />
          {search.shown.length === 0 && <NoMatches query={search.query} />}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            {search.shown.map((view) => (
              <AgentDefinitionCard
                key={view.definition.name}
                view={view}
                canManage={canManage}
                onChanged={replaceView}
                onDeleted={(name) => setViews((current) => current.filter((v) => v.definition.name !== name))}
              />
            ))}
          </div>
          </>
        ) : !error && (
          <div className="w-full text-center py-8 text-gray-500 dark:text-gray-400">
            {canListAgents
              ? 'No agents available. The agents service may be unavailable.'
              : 'The agents are listed for those who can run them in the active project or manage the settings.'}
          </div>
        )}

        {canManage && !creating && (
          <Button icon={Plus} onClick={() => setCreating(true)}>New agent</Button>
        )}
        {canManage && creating && (
          <div className="rounded-lg border border-gray-200 dark:border-gray-700 p-4">
            <h4 className="text-sm font-semibold text-gray-900 dark:text-gray-100">New agent</h4>
            <DefinitionEditor
              idPrefix="agent-new"
              initialText={NEW_AGENT_TEXT}
              method="POST"
              path="/api/agents/definitions"
              onSaved={(view) => {
                setCreating(false);
                replaceView(view);
              }}
              onCancel={() => setCreating(false)}
            />
          </div>
        )}
      </Panel>

      {canManage && (
        <Panel icon={Bot} title="Chatbot" description="The chatbot's prompt is edited here; the agents' prompts are part of their definitions above">
          <ChatbotPromptCard />
        </Panel>
      )}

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
