import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import {
  errorText, formatCost, formatDuration, isActive, prettyValue, runPagePath, runsPath, startedBy, statusLabel,
} from './agentRunModel.js';

describe('runsPath', () => {
  it('filters by batch', () => {
    assert.equal(runsPath({ batchId: 'b-1' }), '/api/agent-runs?batch_id=b-1&limit=50');
  });

  it('names the filters that are set and the page, leaving blanks out', () => {
    assert.equal(runsPath({}), '/api/agent-runs?limit=50');
    assert.equal(
      runsPath({ agent: ' translator ', status: 'failed', objectId: 'f-1', offset: 100, limit: 25 }),
      '/api/agent-runs?agent=translator&status=failed&object_id=f-1&limit=25&offset=100',
    );
    assert.equal(runsPath({ agent: '  ', status: '' }), '/api/agent-runs?limit=50');
  });
});

describe('formatting', () => {
  it('shows statuses and the page of a run', () => {
    assert.equal(statusLabel('budget_exceeded'), 'budget exceeded');
    assert.equal(runPagePath('a/b'), '/agent-runs/a%2Fb');
    assert.equal(isActive({ status: 'running' }), true);
    assert.equal(isActive({ status: 'failed' }), false);
  });

  it('prints strings as they are and anything else as indented JSON', () => {
    assert.equal(prettyValue('<b>hi</b>'), '<b>hi</b>');
    assert.equal(prettyValue({ a: [1] }), '{\n  "a": [\n    1\n  ]\n}');
    assert.equal(prettyValue(undefined), 'undefined');
  });

  it('prints the cost in dollars, or nothing when none was recorded', () => {
    assert.equal(formatCost({ cost: 0.01234 }), '$0.0123');
    assert.equal(formatCost({ cost: '1.5' }), '$1.50');
    assert.equal(formatCost({}), null);
    assert.equal(formatCost(null), null);
    assert.equal(formatCost({ cost: 'lots' }), null);
  });

  it('prints how long a run took, or has been going', () => {
    assert.equal(formatDuration({ started_at: null, finished_at: null }), null);
    assert.equal(formatDuration({ started_at: '2026-12-08T10:00:00Z', finished_at: '2026-12-08T10:00:42Z' }), '42 s');
    assert.equal(formatDuration({ started_at: '2026-12-08T10:00:00Z', finished_at: '2026-12-08T10:03:05Z' }), '3 min 5 s');
    assert.equal(
      formatDuration({ started_at: '2026-12-08T10:00:00Z', finished_at: null }, Date.parse('2026-12-08T10:00:10Z')),
      '10 s',
    );
  });

  it('says who started a run and how, and what an error was', () => {
    assert.equal(startedBy({ started_by: 'alice', trigger_type: 'manual' }), 'alice (manual)');
    assert.equal(startedBy({ started_by: 'trigger', trigger_type: 'finding' }), 'a trigger (finding)');
    assert.equal(startedBy({ started_by: 'bob', trigger_type: 'batch', batch_id: 'b1' }), 'bob (batch, in a batch)');
    assert.equal(errorText({ error_kind: 'tool', error: 'boom' }), 'tool error: boom');
    assert.equal(errorText({ error_kind: null, error: 'boom' }), 'boom');
    assert.equal(errorText({ error_kind: null, error: null }), null);
  });
});
