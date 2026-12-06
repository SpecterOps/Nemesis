import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { cameFromNemesis, operationsLink, toolName, toolPath } from './operations.js';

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

describe('cameFromNemesis', () => {
  it('is true for a page of this origin', () => {
    assert.equal(cameFromNemesis('https://n.test/help', 'https://n.test'), true);
    assert.equal(cameFromNemesis('https://n.test/', 'https://n.test'), true);
  });

  it('is false for another site, another port or scheme, no referrer, or garbage', () => {
    for (const referrer of ['https://evil.example/', 'https://n.test.evil.example/', 'http://n.test/', 'https://n.test:8443/', '', 'not a url']) {
      assert.equal(cameFromNemesis(referrer, 'https://n.test'), false, referrer);
    }
  });
});

describe('toolName', () => {
  it('names the tool a path leads to', () => {
    assert.equal(toolName('/grafana/explore?x=1'), 'Grafana');
    assert.equal(toolName('/grafana'), 'Grafana');
    assert.equal(toolName('/rabbitmq/#/queues'), 'RabbitMQ');
    assert.equal(toolName('/llm/sso/key/generate'), 'LiteLLM');
  });
});
