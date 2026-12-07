import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { ssoOutcome } from './ssoOutcome.js';

/** The error message HASH reports (failing the test when it reports none) */
const errorOf = (/** @type {string} */ hash) => {
  const outcome = ssoOutcome(hash);
  assert.ok(outcome?.error, `no error in ${hash}`);
  return outcome.error;
};

describe('ssoOutcome', () => {
  it('reads the one-time code', () => {
    assert.deepEqual(ssoOutcome('#sso=done'), { signedIn: true });
  });

  it('explains a known reason and falls back for an unknown one', () => {
    assert.match(errorOf('#sso_error=not_allowed'), /not allowed/);
    assert.match(errorOf('#sso_error=expired'), /Try again/);
    assert.equal(errorOf('#sso_error=<script>'), errorOf('#sso_error=failed'));
    assert.equal(errorOf('#sso_error='), errorOf('#sso_error=failed'));
  });

  it('ignores other fragments', () => {
    assert.equal(ssoOutcome(''), null);
    assert.equal(ssoOutcome('#section'), null);
    assert.equal(ssoOutcome('#sso='), null);
    assert.equal(ssoOutcome(undefined), null);
  });
});
