import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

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

  it("reports a refusal with the server's explanation", async () => {
    const request = async () => {
      throw Object.assign(new Error('Agent service unavailable'), { status: 503 });
    };
    assert.deepEqual(await startAgentRun('text_summarizer', { object_id: 'abc' }, request), {
      state: 'error',
      message: 'Agent service unavailable',
    });
  });

  it('reports a job the agents service answered with success: false as failed', async () => {
    const refused = async () => ({ success: false, error: 'file has no text' });
    assert.deepEqual(await startAgentRun('text_summarizer', { object_id: 'abc' }, refused), {
      state: 'error',
      message: 'file has no text',
    });
    const unexplained = async () => ({ success: false });
    assert.deepEqual(await startAgentRun('text_summarizer', { object_id: 'abc' }, unexplained), {
      state: 'error',
      message: 'The agents service did not start the job',
    });
  });

  it('reports a network failure without an explanation as a failed request', async () => {
    const request = async () => {
      throw new Error('');
    };
    assert.deepEqual(await startAgentRun('dotnet_analysis', { object_id: 'abc' }, request), {
      state: 'error',
      message: 'Request failed',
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
