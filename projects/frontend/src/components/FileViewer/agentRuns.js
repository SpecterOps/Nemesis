// The LLM actions on a file (summarize, extract credentials, translate): each starts a run of an agent
// (POST /api/agents/{name}/runs), and the file's runs (GET /api/agent-runs?object_id=) say how it went. The results
// arrive as transforms, which hide the button.
import { errorText, isActive } from '../AgentRuns/agentRunModel.js';

/**
 * Where one action stands on the page: not asked yet, being asked, accepted or under way (its results will arrive),
 * or refused or failed, in which case its button is offered again so the user can retry.
 * A refusal has what went wrong in plain words, and the underlying error as details when there is one.
 * A started job has the ID of its run, and so does a failure read from a run (dismissing it hides that run's failure).
 * @typedef {{ state: 'idle' } | { state: 'running' } | { state: 'started', runId?: string }
 *   | { state: 'error', message: string, details?: string, runId?: string }} AgentRun
 */

/** The agents behind the actions, by their definitions' names. @typedef {'text-summarizer' | 'credential-analyzer' | 'translator'} AgentName */

/** What each job is called in messages @type {Record<AgentName, string>} */
export const AGENT_JOBS = {
  'text-summarizer': 'summarization',
  'credential-analyzer': 'credential extraction',
  translator: 'translation',
};

/** @type {AgentRun} */
export const IDLE = { state: 'idle' };

/** @type {Record<AgentName, AgentRun>} */
export const NO_RUNS = {
  'text-summarizer': IDLE,
  'credential-analyzer': IDLE,
  translator: IDLE,
};

/** How often the file's runs are read while one is queued or running. */
export const POLL_MS = 3000;

/**
 * Ask the agents service to start AGENT on the input; resolves to `started` with the run's ID, or to `error` with
 * what went wrong. A refusal (403 for a missing permission, 409 for a disabled or paused agent, 422 for bad input)
 * brings its `detail` as the message; web-api explains the others. Never rejects.
 * @param {AgentName} agent
 * @param {Record<string, unknown>} input e.g. { object_id, target_language }
 * @param {(path: string, options: { method: string, body: unknown }) => Promise<unknown>} request apiJson
 * @returns {Promise<AgentRun>}
 */
export async function startAgentRun(agent, input, request) {
  const job = AGENT_JOBS[agent];
  try {
    const answer = await request(`/api/agents/${agent}/runs`, { method: 'POST', body: { input } });
    const runId = answer && typeof answer === 'object' && 'run_id' in answer && typeof answer.run_id === 'string'
      ? answer.run_id
      : undefined;
    return runId ? { state: 'started', runId } : { state: 'started' };
  } catch (error) {
    const { message, status, details } = /** @type {{ message?: string, status?: number, details?: string }} */ (
      error instanceof Error ? error : {}
    );
    // No HTTP status: the request never got an answer (offline, Nemesis unreachable)
    if (status === undefined) {
      return withDetails(`Nemesis couldn't be reached, so the ${job} didn't start. Check your connection and try again.`, message);
    }
    // An answer without web-api's explanation (a proxy's error page): name the status
    if (!message || /^Request failed \(\d+\)$/.test(message)) {
      return withDetails(`The ${job} didn't start: the server answered HTTP ${status}.`, details);
    }
    return withDetails(message, details);
  }
}

/** @param {string} message @param {string | undefined} details @returns {AgentRun} */
const withDetails = (message, details) => (details ? { state: 'error', message, details } : { state: 'error', message });

/**
 * Whether an action's button is offered: until its job is accepted, and again after a refusal (to retry).
 * @param {AgentRun} run
 */
export const offersAgentRun = (run) => run.state !== 'started';

/**
 * The label of an action's button: LABEL, 'Starting…' while asking, 'Retry: LABEL' after a refusal.
 * @param {AgentRun} run
 * @param {string} label
 */
export const agentButtonLabel = (run, label) => {
  if (run.state === 'running') return 'Starting…';
  return run.state === 'error' ? `Retry: ${label}` : label;
};

/** Whether the file's runs should be read again: one is queued or running. @param {Array<{ status: string }> | null | undefined} runs */
export const shouldPoll = (runs) => Boolean(runs?.some(isActive));

/**
 * @typedef {{ id: string, agent_name: string, status: string, error_kind: string | null, error: string | null }} FileRun
 * a run of the file, as the list gives it (newest first)
 */

/**
 * What a run says about its action: under way (started), failed or refused (error, with its kind and message), or
 * nothing to show (it succeeded, which its transform shows, or it was cancelled).
 * @param {FileRun} run
 * @param {AgentName} agent
 * @param {(runId: string | undefined) => boolean} isDismissed
 * @returns {AgentRun}
 */
function fromRun(run, agent, isDismissed) {
  const job = AGENT_JOBS[agent];
  if (isActive(run)) return { state: 'started', runId: run.id };
  /** @param {string} message @returns {AgentRun} */
  const failure = (message) => (isDismissed(run.id) ? IDLE : { state: 'error', message, runId: run.id });
  const reason = errorText(run);
  if (run.status === 'failed') return failure(`The ${job} failed${reason ? `: ${reason}` : '.'}`);
  if (run.status === 'budget_exceeded') {
    return failure(`The ${job} stopped because the agent's budget is spent${reason ? `: ${reason}` : '.'}`);
  }
  if (run.status === 'skipped') return failure(`The ${job} had nothing to do${reason ? `: ${reason}` : '.'}`);
  return IDLE;
}

/**
 * Where AGENT's job stands: this page's own request while it is under way or was refused, else the run it started
 * (kept as started until the file's runs list it), else the file's newest run of the agent.
 * @param {AgentRun} local this page's request (see startAgentRun)
 * @param {FileRun[] | null | undefined} runs the file's runs, newest first
 * @param {AgentName} agent
 * @param {(runId: string | undefined) => boolean} [isDismissed] whether the user dismissed a run's failure
 * @returns {AgentRun}
 */
export function agentRunStatus(local, runs, agent, isDismissed = () => false) {
  if (local.state === 'running' || local.state === 'error') return local;
  if (local.state === 'started' && local.runId) {
    const mine = runs?.find((run) => run.id === local.runId);
    return mine ? fromRun(mine, agent, isDismissed) : local;
  }
  const latest = runs?.find((run) => run.agent_name === agent);
  return latest ? fromRun(latest, agent, isDismissed) : local;
}
