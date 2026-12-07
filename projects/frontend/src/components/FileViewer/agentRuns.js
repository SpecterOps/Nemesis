// The LLM actions on a file (summarize, extract credentials, analyze .NET, translate): each asks the agents service
// to start a background job. The request answers once the job is queued; the results arrive later as transforms.

/**
 * Where one action stands on the page: not asked yet, being asked, accepted (its results will arrive), or refused,
 * in which case its button is offered again so the user can retry.
 * A refusal has what went wrong in plain words, and the underlying error as details when there is one.
 * @typedef {{ state: 'idle' } | { state: 'running' } | { state: 'started' }
 *   | { state: 'error', message: string, details?: string }} AgentRun
 */

/** @typedef {'text_summarizer' | 'llm_credential_analysis' | 'dotnet_analysis' | 'translate'} AgentName */

/** What each job is called in messages @type {Record<AgentName, string>} */
export const AGENT_JOBS = {
  text_summarizer: 'summarization',
  llm_credential_analysis: 'credential extraction',
  dotnet_analysis: '.NET analysis',
  translate: 'translation',
};

/** @type {AgentRun} */
export const IDLE = { state: 'idle' };

/** @type {Record<AgentName, AgentRun>} */
export const NO_RUNS = {
  text_summarizer: IDLE,
  llm_credential_analysis: IDLE,
  dotnet_analysis: IDLE,
  translate: IDLE,
};

/**
 * Ask the agents service to start AGENT's job; resolves to `started`, or to `error` with what went wrong (web-api
 * explains the agents service's refusals; its answer comes as details). Never rejects.
 * @param {AgentName} agent
 * @param {Record<string, unknown>} body
 * @param {(path: string, options: { method: string, body: unknown }) => Promise<unknown>} request apiJson
 * @returns {Promise<AgentRun>}
 */
export async function startAgentRun(agent, body, request) {
  const job = AGENT_JOBS[agent];
  try {
    const answer = await request(`/api/agents/${agent}`, { method: 'POST', body });
    // A 200 answer with { success: false, error }: the agents service did not start the job
    if (answer && typeof answer === 'object' && 'success' in answer && answer.success === false) {
      const reason = 'error' in answer && typeof answer.error === 'string' ? answer.error : undefined;
      return withDetails(`The AI service could not start the ${job}.`, reason);
    }
    return { state: 'started' };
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
