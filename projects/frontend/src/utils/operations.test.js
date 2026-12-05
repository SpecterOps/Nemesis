import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { operationsLink, toolPath } from './operations.js';

describe('toolPath', () => {
  it('accepts paths under the tools, with their query', () => {
    assert.equal(toolPath('/grafana'), '/grafana');
    assert.equal(toolPath('/grafana/d/abc?from=now-1h'), '/grafana/d/abc?from=now-1h');
    assert.equal(toolPath('/rabbitmq/#/queues'), '/rabbitmq/#/queues');
    assert.equal(toolPath('/hasura/console/'), '/hasura/console/');
  });

  it('refuses everything else', () => {
    for (const next of [null, undefined, '', 'grafana', '/grafanax', '/api/files', '/prometheus/', '//evil.example/grafana',
      'https://evil.example/grafana', '/\\evil.example', '/grafana/../api']) {
      assert.equal(toolPath(next), null, String(next));
    }
  });
});

describe('operationsLink', () => {
  it('round-trips through the page', () => {
    const link = operationsLink('/llm/ui/?a=b&c=d');
    assert.equal(toolPath(new URL(link, 'https://n.test').searchParams.get('next')), '/llm/ui/?a=b&c=d');
  });
});
