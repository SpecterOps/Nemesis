import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { callbackUrl, isLoopbackRedirect, parseCliRequest } from './cliLogin.js';

const CHALLENGE = 'a'.repeat(43);

describe('isLoopbackRedirect', () => {
  it('takes only a port on the loopback interface, path /callback', () => {
    assert.equal(isLoopbackRedirect('http://127.0.0.1:43210/callback'), true);
    assert.equal(isLoopbackRedirect('http://localhost:8080/callback'), true);
    assert.equal(isLoopbackRedirect('http://[::1]:8080/callback'), true);
    for (const uri of [
      'https://127.0.0.1:1/callback',
      'http://127.0.0.1/callback',
      'http://127.0.0.1:1/other',
      'http://127.0.0.1:1/callback?x=1',
      'http://evil.example:1/callback',
      'http://127.0.0.1.evil.example:1/callback',
      'http://u@127.0.0.1:1/callback',
      'javascript:alert(1)',
      'nonsense',
    ]) {
      assert.equal(isLoopbackRedirect(uri), false, uri);
    }
  });
});

describe('parseCliRequest', () => {
  it('reads what nemesis login sends', () => {
    const search = `?code_challenge=${CHALLENGE}&code_challenge_method=S256&redirect_uri=${encodeURIComponent('http://127.0.0.1:5000/callback')}&state=s1&name=CLI%20on%20box`;
    assert.deepEqual(parseCliRequest(search), {
      challenge: CHALLENGE,
      redirect: 'http://127.0.0.1:5000/callback',
      state: 's1',
      name: 'CLI on box',
    });
  });

  it('has no redirect when the code is to be pasted', () => {
    const request = parseCliRequest(`?code_challenge=${CHALLENGE}`);
    if ('error' in request) assert.fail(request.error);
    assert.equal(request.redirect, null);
  });

  it('refuses a missing challenge, another method, or a redirect elsewhere', () => {
    assert.ok('error' in parseCliRequest(''));
    assert.ok('error' in parseCliRequest(`?code_challenge=${CHALLENGE}&code_challenge_method=plain`));
    assert.ok('error' in parseCliRequest(`?code_challenge=${CHALLENGE}&redirect_uri=https://evil.example/cb`));
  });
});

describe('callbackUrl', () => {
  it('adds the outcome and the state', () => {
    assert.equal(
      callbackUrl('http://127.0.0.1:5000/callback', { code: 'c&d' }, 's'),
      'http://127.0.0.1:5000/callback?code=c%26d&state=s'
    );
  });
});
