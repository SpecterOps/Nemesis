// The LLM actions on a file (summarize, extract credentials, analyze .NET, translate): each asks the agents service
// to start a background job. The request answers once the job is queued; the results arrive later as transforms.
// No imports, so node:test can run it: the caller passes the API call (apiJson).

/**
 * Where one action stands on the page: not asked yet, being asked, accepted (its results will arrive), or refused,
 * in which case its button is offered again so the user can retry.
 * @typedef {{ state: 'idle' } | { state: 'running' } | { state: 'started' } | { state: 'error', message: string }} AgentRun
 */

/** @typedef {'text_summarizer' | 'llm_credential_analysis' | 'dotnet_analysis' | 'translate'} AgentName */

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
 * Ask the agents service to start AGENT's job; resolves to `started`, or to `error` with the server's explanation
 * (an error status, or a 200 answer with `success: false`). Never rejects.
 * @param {AgentName} agent
 * @param {Record<string, unknown>} body
 * @param {(path: string, options: { method: string, body: unknown }) => Promise<unknown>} request apiJson
 * @returns {Promise<AgentRun>}
 */
export async function startAgentRun(agent, body, request) {
  try {
    const answer = await request(`/api/agents/${agent}`, { method: 'POST', body });
    // The agents service answers 200 with { success: false, error } when it could not start the job
    if (answer && typeof answer === 'object' && 'success' in answer && answer.success === false) {
      const reason = 'error' in answer && typeof answer.error === 'string' && answer.error;
      return { state: 'error', message: reason || 'The agents service did not start the job' };
    }
    return { state: 'started' };
  } catch (error) {
    const message = error instanceof Error && error.message ? error.message : 'Request failed';
    return { state: 'error', message };
  }
}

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
