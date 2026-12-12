// @vitest-environment jsdom
// The GraphQL websocket names the active project by its id, and reopens for another one.
import assert from 'node:assert/strict';
import { describe, it, vi } from 'vitest';

import { setActiveProject } from './activeProject.js';
import { getHasuraWsClient } from './hasura.js';
import { setSession } from './session.js';

const ws = vi.hoisted(() => ({
  /** @type {any} any: graphql-ws's client options, as the app passes them */
  options: null,
  terminate: vi.fn(),
}));
vi.mock('graphql-ws', () => ({
  createClient: (/** @type {any} */ options) => {
    ws.options = options;
    return { terminate: ws.terminate, subscribe: vi.fn() };
  },
}));

describe('getHasuraWsClient', () => {
  it('connects with the active project id, as it is, and reopens when it changes', async () => {
    setSession({ token: 'nms_t', expires_at: new Date(Date.now() + 60_000).toISOString() });
    getHasuraWsClient();
    setActiveProject('0b6f3c1e-6a39-4d4e-9a57-3f5c2d1e8a01');
    const params = await ws.options.connectionParams();
    assert.deepEqual(params, {
      headers: { Authorization: 'Bearer nms_t', 'X-Nemesis-Project': '0b6f3c1e-6a39-4d4e-9a57-3f5c2d1e8a01' },
    });
    ws.terminate.mockClear();
    setActiveProject('id-beta');
    assert.equal(ws.terminate.mock.calls.length, 1);
  });
});
