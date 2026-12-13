import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { NO_RUNS, agentButtonLabel, agentRunStatus, offersAgentRun, shouldPoll, startAgentRun } from './agentRuns.js';

/** @param {Record<string, unknown>} overrides */
const run = (overrides = {}) => ({
  id: 'r1', agent_name: 'text-summarizer', status: 'queued', error_kind: null, error: null, ...overrides,
});

describe('startAgentRun', () => {
  it("posts the input to the agent's runs route and reports the run started, with its ID", async () => {
    /** @type {unknown[]} */
    const calls = [];
    const request = async (/** @type {string} */ path, /** @type {unknown} */ options) => {
      calls.push([path, options]);
      return { run_id: 'run-9', status: 'queued', done: false };
    };
    const started = await startAgentRun('translator', { object_id: 'abc', target_language: 'French' }, request);
    assert.deepEqual(started, { state: 'started', runId: 'run-9' });
    assert.deepEqual(calls, [
      ['/api/agents/translator/runs', { method: 'POST', body: { input: { object_id: 'abc', target_language: 'French' } } }],
    ]);
  });

  it('shows the detail of a refusal: the 403 that names a missing permission, a 409, a 422', async () => {
    for (const [status, detail] of [
      [403, 'Summarizer writes its results as you (transform output), which needs files:AddTransform. Missing permission: files:AddTransform'],
      [409, 'Text summarizer is paused: 5 failed runs in a row'],
      [422, 'object_id must be a file\'s ID'],
    ]) {
      const request = async () => {
        throw Object.assign(new Error(String(detail)), { status });
      };
      assert.deepEqual(await startAgentRun('text-summarizer', { object_id: 'abc' }, request), { state: 'error', message: detail });
    }
  });

  it("keeps the underlying error as details", async () => {
    const request = async () => {
      throw Object.assign(new Error("The AI service isn't reachable, so the summarization didn't start."), {
        status: 503,
        details: 'ERR_DIRECT_INVOKE: failed to invoke target agents',
      });
    };
    assert.deepEqual(await startAgentRun('text-summarizer', { object_id: 'abc' }, request), {
      state: 'error',
      message: "The AI service isn't reachable, so the summarization didn't start.",
      details: 'ERR_DIRECT_INVOKE: failed to invoke target agents',
    });
  });

  it('explains a request that got no answer, with the browser error as details', async () => {
    const request = async () => {
      throw new TypeError('Failed to fetch');
    };
    assert.deepEqual(await startAgentRun('translator', { object_id: 'abc' }, request), {
      state: 'error',
      message: "Nemesis couldn't be reached, so the translation didn't start. Check your connection and try again.",
      details: 'Failed to fetch',
    });
  });

  it('names the status of an answer without an explanation', async () => {
    const request = async () => {
      throw Object.assign(new Error('Request failed (502)'), { status: 502 });
    };
    assert.deepEqual(await startAgentRun('credential-analyzer', { object_id: 'abc' }, request), {
      state: 'error',
      message: "The credential extraction didn't start: the server answered HTTP 502.",
    });
  });
});

describe('offersAgentRun and agentButtonLabel', () => {
  it('offers the button until the job is accepted, and again after a failure', () => {
    assert.equal(offersAgentRun({ state: 'idle' }), true);
    assert.equal(offersAgentRun({ state: 'running' }), true);
    assert.equal(offersAgentRun({ state: 'error', message: 'x' }), true);
    assert.equal(offersAgentRun({ state: 'started' }), false);
  });

  it('starts with every action idle', () => {
    assert.ok(Object.values(NO_RUNS).every((r) => r.state === 'idle'));
  });

  it('names the action, says it is starting, or offers a retry after a failure', () => {
    assert.equal(agentButtonLabel({ state: 'idle' }, 'Translate'), 'Translate');
    assert.equal(agentButtonLabel({ state: 'running' }, 'Translate'), 'Starting…');
    assert.equal(agentButtonLabel({ state: 'error', message: 'x' }, 'Translate'), 'Retry: Translate');
  });
});

describe('agentRunStatus', () => {
  it('shows this page\'s own request while it is being made or was refused', () => {
    const refused = /** @type {const} */ ({ state: 'error', message: 'no' });
    assert.deepEqual(agentRunStatus({ state: 'running' }, [run({ status: 'failed' })], 'text-summarizer'), { state: 'running' });
    assert.deepEqual(agentRunStatus(refused, [run({ status: 'running' })], 'text-summarizer'), refused);
  });

  it('shows a queued or running run as started, with its ID', () => {
    for (const status of ['queued', 'running']) {
      assert.deepEqual(agentRunStatus({ state: 'idle' }, [run({ status })], 'text-summarizer'), { state: 'started', runId: 'r1' });
    }
  });

  it('keeps a run this page started as started until the file\'s runs list it', () => {
    const local = /** @type {const} */ ({ state: 'started', runId: 'new' });
    assert.deepEqual(agentRunStatus(local, [], 'text-summarizer'), local);
    assert.deepEqual(agentRunStatus(local, null, 'text-summarizer'), local);
    // Not mistaken for an older run of the same agent
    assert.deepEqual(agentRunStatus(local, [run({ id: 'old', status: 'failed', error: 'x' })], 'text-summarizer'), local);
  });

  it('shows nothing for a run that succeeded (its transform shows) or was cancelled, and offers the button', () => {
    const local = /** @type {const} */ ({ state: 'started', runId: 'r1' });
    assert.deepEqual(agentRunStatus(local, [run({ status: 'succeeded' })], 'text-summarizer'), { state: 'idle' });
    assert.deepEqual(agentRunStatus({ state: 'idle' }, [run({ status: 'cancelled' })], 'text-summarizer'), { state: 'idle' });
    assert.equal(offersAgentRun(agentRunStatus(local, [run({ status: 'succeeded' })], 'text-summarizer')), true);
  });

  it('shows a failed run with its error kind and message, and offers a retry', () => {
    const failed = run({ status: 'failed', error_kind: 'model', error: 'the output did not match the schema' });
    const shown = agentRunStatus({ state: 'started', runId: 'r1' }, [failed], 'text-summarizer');
    assert.deepEqual(shown, {
      state: 'error',
      message: 'The summarization failed: model error: the output did not match the schema',
      runId: 'r1',
    });
    assert.equal(offersAgentRun(shown), true);
    // Also after a reload, when the page has no request of its own
    assert.equal(agentRunStatus({ state: 'idle' }, [failed], 'text-summarizer').state, 'error');
  });

  it('names a spent budget and a skipped run', () => {
    const spent = agentRunStatus({ state: 'idle' }, [run({ status: 'budget_exceeded', error_kind: 'limit', error: 'budget spent' })], 'text-summarizer');
    assert.match(spent.state === 'error' ? spent.message : '', /budget is spent: limit error: budget spent/);
    const skipped = agentRunStatus({ state: 'idle' }, [run({ status: 'skipped', error: 'No text content found in the file' })], 'text-summarizer');
    assert.match(skipped.state === 'error' ? skipped.message : '', /had nothing to do: No text content found/);
  });

  it('reads only the newest run of the agent asked about', () => {
    const runs = [
      run({ id: 'b', agent_name: 'translator', status: 'running' }),
      run({ id: 'a', status: 'failed', error: 'old' }),
    ];
    assert.deepEqual(agentRunStatus({ state: 'idle' }, runs, 'translator'), { state: 'started', runId: 'b' });
    assert.equal(agentRunStatus({ state: 'idle' }, runs, 'text-summarizer').state, 'error');
    assert.deepEqual(agentRunStatus({ state: 'idle' }, runs, 'credential-analyzer'), { state: 'idle' });
  });

  it('hides a failed run the user dismissed, until another run fails', () => {
    const failed = run({ id: 'r1', status: 'failed', error: 'x' });
    const dismissed = (/** @type {string | undefined} */ id) => id === 'r1';
    assert.deepEqual(agentRunStatus({ state: 'idle' }, [failed], 'text-summarizer', dismissed), { state: 'idle' });
    assert.equal(agentRunStatus({ state: 'idle' }, [run({ id: 'r2', status: 'failed', error: 'y' })], 'text-summarizer', dismissed).state, 'error');
  });
});

describe('shouldPoll', () => {
  it('polls while a run is queued or running, and stops once none is', () => {
    assert.equal(shouldPoll([run({ status: 'queued' })]), true);
    assert.equal(shouldPoll([run({ status: 'succeeded' }), run({ status: 'running' })]), true);
    assert.equal(shouldPoll([run({ status: 'succeeded' }), run({ status: 'failed' }), run({ status: 'cancelled' })]), false);
    assert.equal(shouldPoll([]), false);
    assert.equal(shouldPoll(null), false);
  });
});
