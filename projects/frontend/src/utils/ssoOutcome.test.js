import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { ssoOutcome } from './ssoOutcome.js';

describe('ssoOutcome', () => {
  it('reads the one-time code', () => {
    assert.deepEqual(ssoOutcome('#sso=abc-_123'), { code: 'abc-_123' });
  });

  it('explains a known reason and falls back for an unknown one', () => {
    assert.match(ssoOutcome('#sso_error=not_allowed').error, /not allowed/);
    assert.match(ssoOutcome('#sso_error=expired').error, /Try again/);
    assert.equal(ssoOutcome('#sso_error=<script>').error, ssoOutcome('#sso_error=failed').error);
    assert.equal(ssoOutcome('#sso_error=').error, ssoOutcome('#sso_error=failed').error);
  });

  it('ignores other fragments', () => {
    assert.equal(ssoOutcome(''), null);
    assert.equal(ssoOutcome('#section'), null);
    assert.equal(ssoOutcome('#sso='), null);
    assert.equal(ssoOutcome(undefined), null);
  });
});
