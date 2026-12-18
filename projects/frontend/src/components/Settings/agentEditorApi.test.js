import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { previewFileTrigger, startTestRun } from './agentEditorApi.js';

/** @param {unknown} body @param {number} [status] */
const respond = (body, status = 200) => async () =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

describe('startTestRun', () => {
  it('posts the draft and the input, and returns the run', async () => {
    /** @type {{ input: string, init: RequestInit }[]} */
    const seen = [];
    const outcome = await startTestRun({ name: 'x' }, { object_id: 'o1' }, async (input, init) => {
      seen.push({ input, init });
      return new Response(JSON.stringify({ run_id: 'r1', status: 'queued', write_policy: { tag_file: 'approve' } }), { status: 201 });
    });
    assert.deepEqual(outcome, { ok: true, runId: 'r1', status: 'queued', writePolicy: { tag_file: 'approve' } });
    assert.equal(seen[0].input, '/api/agents/test-runs');
    assert.deepEqual(JSON.parse(/** @type {string} */ (seen[0].init.body)), { definition: { name: 'x' }, input: { object_id: 'o1' } });
  });

  it('lists the problems of a 422', async () => {
    const outcome = await startTestRun({}, {}, respond({ detail: 'x', problems: ['a', 'b'] }, 422));
    assert.deepEqual(outcome, { ok: false, status: 422, message: "The draft can't be run", problems: ['a', 'b'] });
  });

  it('gives the reason of a 403, 409 or a string 422', async () => {
    for (const status of [403, 409, 422]) {
      const outcome = await startTestRun({}, {}, respond({ detail: 'not now' }, status));
      assert.deepEqual(outcome, { ok: false, status, message: 'not now' });
    }
  });

  it('says so when nothing answers', async () => {
    const outcome = await startTestRun({}, {}, async () => { throw new Error('offline'); });
    assert.equal(outcome.ok, false);
    assert.match(outcome.ok ? '' : outcome.message, /couldn't be reached.*offline/);
  });
});

describe('previewFileTrigger', () => {
  it('returns the counts', async () => {
    assert.deepEqual(await previewFileTrigger({ type: 'file', tags: ['x'] }, 'my-agent', respond({ last_24h: 3, last_7d: 12, projects: 1, trigger: {} })), { last7Days: 12, last24Hours: 3 });
  });

  it('is null when the call fails or answers something else', async () => {
    assert.equal(await previewFileTrigger({}, undefined, respond({ detail: 'x' }, 500)), null);
    assert.equal(await previewFileTrigger({}, undefined, respond({ last_7d: 'many' })), null);
    assert.equal(await previewFileTrigger({}, undefined, async () => { throw new Error('offline'); }), null);
  });
});
