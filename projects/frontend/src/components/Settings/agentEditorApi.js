// The two calls the agent editor makes besides saving (agents service, through web-api): a test run of the draft
// and the preview of a file trigger. Docs: docs/agents.md, "Controlling the agents". Neither rejects.
import { apiFetch, readError } from '@/utils/api';

/**
 * What a test run answered: the run to open and the write policy it runs with (`auto` is held as `approve`), or why
 * not (a 422 lists the draft's problems).
 * @typedef {{ ok: true, runId: string, status: string, writePolicy: Record<string, string> } | { ok: false, status: number | undefined, message: string,
 *   problems?: string[] }} TestRunOutcome
 */

/** @param {unknown} problems */
const problemsOf = (problems) => (Array.isArray(problems) ? problems.filter((p) => typeof p === 'string') : []);

/**
 * Run the draft once as the signed-in user: POST /api/agents/test-runs with the definition as it is in the editor
 * (saved or not) and the run's input. Every write the run tries is held for approval.
 * @param {Record<string, unknown>} definition
 * @param {Record<string, unknown>} input
 * @param {(input: string, init: RequestInit) => Promise<Response>} [request] apiFetch
 * @returns {Promise<TestRunOutcome>}
 */
export async function startTestRun(definition, input, request = apiFetch) {
  try {
    const response = await request('/api/agents/test-runs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ definition, input }),
    });
    if (response.ok) {
      const body = /** @type {{ run_id?: unknown, status?: unknown, write_policy?: unknown }} */ (await response.json());
      /** @type {Record<string, string>} */
      const writePolicy = {};
      if (typeof body.write_policy === 'object' && body.write_policy !== null) {
        for (const [tool, policy] of Object.entries(body.write_policy)) if (typeof policy === 'string') writePolicy[tool] = policy;
      }
      return { ok: true, runId: String(body.run_id), status: typeof body.status === 'string' ? body.status : 'queued', writePolicy };
    }
    /** @type {string[]} */
    let problems = [];
    try {
      problems = problemsOf(/** @type {{ problems?: unknown }} */ (await response.clone().json())?.problems);
    } catch {
      // Not JSON
    }
    const { message } = await readError(response);
    return { ok: false, status: response.status, message: problems.length ? "The draft can't be run" : message, ...(problems.length ? { problems } : {}) };
  } catch (error) {
    return { ok: false, status: undefined, message: `Nemesis couldn't be reached. ${error instanceof Error ? error.message : ''}`.trim() };
  }
}

/**
 * How many files a file trigger would have matched in the active project: POST /api/agents/file-trigger-preview.
 * Null when the call fails (the preview is a hint, never a reason to stop). AGENT, the saved agent's name, keeps
 * its own findings out of the count.
 * @param {Record<string, unknown>} trigger
 * @param {string | undefined} [agent]
 * @param {(input: string, init: RequestInit) => Promise<Response>} [request] apiFetch
 * @returns {Promise<{ last7Days: number, last24Hours: number } | null>}
 */
export async function previewFileTrigger(trigger, agent, request = apiFetch) {
  try {
    const response = await request('/api/agents/file-trigger-preview', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ trigger: { mime_types: trigger.mime_types, extensions: trigger.extensions, tags: trigger.tags, has_findings: trigger.has_findings ?? null }, ...(agent ? { agent } : {}) }),
    });
    if (!response.ok) return null;
    const body = /** @type {{ last_7d?: unknown, last_24h?: unknown }} */ (await response.json());
    if (typeof body.last_7d !== 'number' || typeof body.last_24h !== 'number') return null;
    return { last7Days: body.last_7d, last24Hours: body.last_24h };
  } catch {
    return null;
  }
}
