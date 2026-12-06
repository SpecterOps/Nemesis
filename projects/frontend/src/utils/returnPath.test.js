import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { isLocalPath } from './returnPath.js';

describe('isLocalPath', () => {
  it('takes only paths on this site', () => {
    assert.equal(isLocalPath('/cli-login?code_challenge=x'), true);
    assert.equal(isLocalPath('/'), true);
    for (const path of ['//evil.example/x', '/\\evil.example', 'https://evil.example', 'cli-login', '', null]) {
      assert.equal(isLocalPath(path), false, String(path));
    }
  });
});
