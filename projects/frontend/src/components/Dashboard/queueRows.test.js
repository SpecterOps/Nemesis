import assert from 'node:assert/strict';
import { test } from 'vitest';
import { buildQueueRows } from './queueRows.js';

/** @param {Record<string, unknown>} extra */
const q = (extra) => ({ total_messages: 0, ready_messages: 0, processing_messages: 0, consumers: 1, queue_exists: true, state: 'running', ...extra });

test('every reported topic is listed, known ones first in a fixed order', () => {
  const rows = buildQueueRows({
    zeta_custom: q({}),
    titus_input: q({ ready_messages: 2, processing_messages: 1 }),
    new_file: q({ ready_messages: 10, processing_messages: 3 }),
    alpha_custom: q({}),
  });
  assert.deepEqual(rows.map(r => r.topic), ['new_file', 'titus_input', 'alpha_custom', 'zeta_custom']);
  assert.deepEqual(rows[0], { topic: 'new_file', label: 'Files Queued for Processing', status: 'ok', ready: 10, inFlight: 3, consumers: 1, error: null });
  assert.equal(rows[2].label, 'alpha_custom');
});

test('missing and failing queues are marked instead of showing 0', () => {
  const rows = buildQueueRows({
    new_file: q({ queue_exists: false, state: 'missing', error: 'Queue not found' }),
    titus_input: q({ queue_exists: false, state: 'timeout', error: 'Timeout' }),
    dotnet_input: q({ queue_exists: false, state: 'error', error: 'HTTP 500' }),
  });
  assert.deepEqual(rows.map(r => [r.topic, r.status, r.error]), [
    ['new_file', 'missing', 'Queue not found'],
    ['titus_input', 'unavailable', 'Timeout'],
    ['dotnet_input', 'unavailable', 'HTTP 500'],
  ]);
});

test('malformed input yields no rows and bad counts become 0', () => {
  assert.deepEqual(buildQueueRows(null), []);
  assert.deepEqual(buildQueueRows({ x: null }), []);
  assert.equal(buildQueueRows({ new_file: q({ ready_messages: -1, processing_messages: 'x' }) })[0].ready, 0);
});
