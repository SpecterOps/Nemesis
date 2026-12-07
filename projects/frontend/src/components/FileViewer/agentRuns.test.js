import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { NO_RUNS, agentButtonLabel, offersAgentRun, startAgentRun } from './agentRuns.js';

describe('startAgentRun', () => {
  it('posts the body to the agent and reports the job started', async () => {
    /** @type {unknown[]} */
    const calls = [];
    const request = async (/** @type {string} */ path, /** @type {unknown} */ options) => {
      calls.push([path, options]);
      return { success: true, message: 'started in background' };
    };
    const run = await startAgentRun('translate', { object_id: 'abc', target_language: 'French' }, request);
    assert.deepEqual(run, { state: 'started' });
    assert.deepEqual(calls, [
      ['/api/agents/translate', { method: 'POST', body: { object_id: 'abc', target_language: 'French' } }],
    ]);
  });

  it("reports a refusal with the server's explanation and the underlying error", async () => {
    const request = async () => {
      throw Object.assign(new Error("The AI service isn't reachable, so the summarization didn't start."), {
        status: 503,
        details: 'ERR_DIRECT_INVOKE: failed to invoke target agents',
      });
    };
    assert.deepEqual(await startAgentRun('text_summarizer', { object_id: 'abc' }, request), {
      state: 'error',
      message: "The AI service isn't reachable, so the summarization didn't start.",
      details: 'ERR_DIRECT_INVOKE: failed to invoke target agents',
    });
  });

  it('reports a job the agents service answered with success: false as failed, its reason as details', async () => {
    const refused = async () => ({ success: false, error: 'file has no text' });
    assert.deepEqual(await startAgentRun('text_summarizer', { object_id: 'abc' }, refused), {
      state: 'error',
      message: 'The AI service could not start the summarization.',
      details: 'file has no text',
    });
    const unexplained = async () => ({ success: false });
    assert.deepEqual(await startAgentRun('translate', { object_id: 'abc' }, unexplained), {
      state: 'error',
      message: 'The AI service could not start the translation.',
    });
  });

  it('explains a request that got no answer, with the browser error as details', async () => {
    const request = async () => {
      throw new TypeError('Failed to fetch');
    };
    assert.deepEqual(await startAgentRun('dotnet_analysis', { object_id: 'abc' }, request), {
      state: 'error',
      message: "Nemesis couldn't be reached, so the .NET analysis didn't start. Check your connection and try again.",
      details: 'Failed to fetch',
    });
  });

  it('names the status of an answer without an explanation', async () => {
    const request = async () => {
      throw Object.assign(new Error('Request failed (502)'), { status: 502 });
    };
    assert.deepEqual(await startAgentRun('llm_credential_analysis', { object_id: 'abc' }, request), {
      state: 'error',
      message: "The credential extraction didn't start: the server answered HTTP 502.",
    });
  });
});

describe('offersAgentRun', () => {
  it('offers the button until the job is accepted, and again after a failure', () => {
    assert.equal(offersAgentRun({ state: 'idle' }), true);
    assert.equal(offersAgentRun({ state: 'running' }), true);
    assert.equal(offersAgentRun({ state: 'error', message: 'x' }), true);
    assert.equal(offersAgentRun({ state: 'started' }), false);
  });

  it('starts with every action idle', () => {
    assert.ok(Object.values(NO_RUNS).every((run) => run.state === 'idle'));
  });
});

describe('agentButtonLabel', () => {
  it('names the action, says it is starting, or offers a retry after a failure', () => {
    assert.equal(agentButtonLabel({ state: 'idle' }, 'Translate'), 'Translate');
    assert.equal(agentButtonLabel({ state: 'running' }, 'Translate'), 'Starting…');
    assert.equal(agentButtonLabel({ state: 'error', message: 'x' }, 'Translate'), 'Retry: Translate');
  });
});
