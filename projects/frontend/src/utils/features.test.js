import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { featureLoader, hasToolFor, NO_FEATURES } from './features.js';

const ok = (/** @type {unknown} */ body) => ({ ok: true, json: async () => body });

describe('featureLoader', () => {
  it('reads the features once', async () => {
    let calls = 0;
    const load = featureLoader(async (/** @type {string} */ url) => {
      calls += 1;
      assert.equal(url, '/api/system/features');
      return ok({ monitoring: true, llm: false, mounted_containers: false, container_upload_api: true });
    });
    assert.deepEqual(await load(), { monitoring: true, llm: false, containerUploads: true });
    assert.deepEqual(await load(), { monitoring: true, llm: false, containerUploads: true });
    assert.equal(calls, 1);
  });

  it('counts anything but true as absent', async () => {
    const load = featureLoader(async () => ok({ llm: 'yes', mounted_containers: 'true', container_upload_api: 1 }));
    assert.deepEqual(await load(), NO_FEATURES);
  });

  it('asks again after a failure', async () => {
    const answers = [{ ok: false, status: 401, json: async () => ({}) }, ok({ monitoring: false, llm: true, mounted_containers: false, container_upload_api: false })];
    const load = featureLoader(async () => answers.shift() ?? assert.fail('asked too often'));
    await assert.rejects(load(), /401/);
    assert.deepEqual(await load(), { monitoring: false, llm: true, containerUploads: false });
  });

  it('has container uploads while either way to submit a container is on', async () => {
    /** @param {boolean} mounted @param {boolean} api */
    const containerUploads = async (mounted, api) =>
      (await featureLoader(async () => ok({ mounted_containers: mounted, container_upload_api: api }))()).containerUploads;
    assert.equal(await containerUploads(true, false), true);
    assert.equal(await containerUploads(false, true), true);
    assert.equal(await containerUploads(false, false), false);
  });
});

describe('hasToolFor', () => {
  it('needs the feature that brings the tool', () => {
    const llmOnly = { monitoring: false, llm: true, containerUploads: false };
    assert.equal(hasToolFor(llmOnly, '/llm/'), true);
    assert.equal(hasToolFor(llmOnly, '/phoenix/'), true);
    assert.equal(hasToolFor(llmOnly, '/grafana/'), false);
    assert.equal(hasToolFor(NO_FEATURES, '/llm/'), false);
    assert.equal(hasToolFor(NO_FEATURES, '/llmx/'), true);
    assert.equal(hasToolFor(NO_FEATURES, '/hasura/console/'), true);
  });
});
