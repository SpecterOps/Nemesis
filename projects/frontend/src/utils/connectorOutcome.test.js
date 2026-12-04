import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { connectorOutcome, isWebUrl } from './connectorOutcome.js';

describe('connectorOutcome', () => {
  it('reads the name of the connector that was connected', () => {
    assert.deepEqual(connectorOutcome('#connector=graph-1'), { connected: 'graph-1' });
  });

  it('explains a known reason and falls back for an unknown one', () => {
    assert.match(connectorOutcome('#connector_error=expired').error, /another browser/);
    assert.match(connectorOutcome('#connector_error=denied').error, /did not approve/);
    assert.equal(connectorOutcome('#connector_error=<script>').error, connectorOutcome('#connector_error=failed').error);
  });

  it('ignores other fragments, and names no connector could have', () => {
    assert.equal(connectorOutcome(''), null);
    assert.equal(connectorOutcome('#section'), null);
    assert.equal(connectorOutcome('#connector='), null);
    assert.equal(connectorOutcome('#connector=%3Cimg%20src%3Dx%3E'), null);
    assert.equal(connectorOutcome(undefined), null);
  });
});

describe('isWebUrl', () => {
  it('accepts only http(s) URLs', () => {
    assert.equal(isWebUrl('https://auth.example.test/authorize?state=x'), true);
    assert.equal(isWebUrl('http://localhost:8080/authorize'), true);
    assert.equal(isWebUrl('javascript:alert(1)'), false);
    assert.equal(isWebUrl('data:text/html,x'), false);
    assert.equal(isWebUrl('/relative'), false);
    assert.equal(isWebUrl(null), false);
  });
});
