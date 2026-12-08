import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { currentProject, getActiveProject, onActiveProjectChange, projectPrompt, setActiveProject, whenActiveProjectKnown } from './activeProject.js';
import { clearSession, setSession } from './session.js';

const open = (/** @type {string} */ name) => ({ name, archived: false });
const archived = (/** @type {string} */ name) => ({ name, archived: true });

describe('currentProject', () => {
  it('is none while the projects load, or when there are none', () => {
    assert.equal(currentProject('alpha', null), '');
    assert.equal(currentProject('alpha', []), '');
  });

  it('keeps the stored choice while the user can reach it, archived or not', () => {
    assert.equal(currentProject('beta', [open('alpha'), open('beta')]), 'beta');
    assert.equal(currentProject('old', [open('alpha'), archived('old')]), 'old');
  });

  it('is none, never a project picked for the user, when there is no choice or it is out of reach', () => {
    assert.equal(currentProject('gone', [archived('old'), open('alpha'), open('beta')]), '');
    assert.equal(currentProject('', [open('alpha')]), '');
  });
});

describe('projectPrompt', () => {
  it('names a chosen project the user lost, and only that', () => {
    assert.equal(projectPrompt('gone', [open('alpha')]).lost, 'gone');
    assert.equal(projectPrompt('', [open('alpha')]).lost, '');
    assert.equal(projectPrompt('alpha', [open('alpha')]).lost, '');
    assert.equal(projectPrompt('gone', []).lost, 'gone');
  });

  it('offers the open projects first, then the archived ones', () => {
    const { choices } = projectPrompt('', [archived('old'), open('alpha'), open('beta')]);
    assert.deepEqual(choices.map((p) => p.name), ['alpha', 'beta', 'old']);
    assert.deepEqual(projectPrompt('', []).choices, []);
  });
});

describe('setActiveProject', () => {
  it('tells listeners about a change, once', () => {
    /** @type {string[]} */
    const seen = [];
    const stop = onActiveProjectChange((p) => seen.push(p));
    setActiveProject('alpha');
    setActiveProject('alpha');
    setActiveProject('beta');
    stop();
    setActiveProject('');
    assert.deepEqual(seen, ['alpha', 'beta']);
    assert.equal(getActiveProject(), '');
  });
});

describe('sign-out', () => {
  it('forgets the active project and waits for the next user to set one', async () => {
    setSession({ token: 't', expires_at: new Date(Date.now() + 60_000).toISOString() });
    setActiveProject('alpha');
    assert.equal(await whenActiveProjectKnown(), 'alpha');

    /** @type {string[]} */
    const seen = [];
    const stop = onActiveProjectChange((p) => seen.push(p));
    clearSession();
    stop();
    assert.equal(getActiveProject(), '');
    assert.deepEqual(seen, ['']);

    let settled = false;
    const next = whenActiveProjectKnown().then((p) => {
      settled = true;
      return p;
    });
    await new Promise((resolve) => setTimeout(resolve, 0));
    assert.equal(settled, false);
    setActiveProject('beta');
    assert.equal(await next, 'beta');
  });

  it('keeps the project when a new session starts', () => {
    setActiveProject('gamma');
    setSession({ token: 'u', expires_at: new Date(Date.now() + 60_000).toISOString() });
    assert.equal(getActiveProject(), 'gamma');
  });
});
