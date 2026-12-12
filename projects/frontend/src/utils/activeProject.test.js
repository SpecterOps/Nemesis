import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { currentProject, getActiveProject, onActiveProjectChange, projectPrompt, setActiveProject, whenActiveProjectKnown } from './activeProject.js';
import { clearSession, setSession } from './session.js';

// Projects are known by id; the name is only shown
const open = (/** @type {string} */ name) => ({ id: `id-${name}`, name, phase: 'active' });
const ended = (/** @type {string} */ name) => ({ id: `id-${name}`, name, phase: 'retention' });

describe('currentProject', () => {
  it('is none while the projects load, or when there are none', () => {
    assert.equal(currentProject('id-alpha', null), '');
    assert.equal(currentProject('id-alpha', []), '');
  });

  it('keeps the stored choice while the user can reach it, ended or not', () => {
    assert.equal(currentProject('id-beta', [open('alpha'), open('beta')]), 'id-beta');
    assert.equal(currentProject('id-old', [open('alpha'), ended('old')]), 'id-old');
  });

  it('matches the id, never the name', () => {
    assert.equal(currentProject('beta', [open('alpha'), open('beta')]), '');
    // A renamed project stays the active one
    const renamed = { ...open('beta'), name: 'renamed' };
    assert.equal(currentProject('id-beta', [renamed]), 'id-beta');
  });

  it('is none, never a project picked for the user, when there is no choice or it is out of reach', () => {
    assert.equal(currentProject('id-gone', [ended('old'), open('alpha'), open('beta')]), '');
    assert.equal(currentProject('', [open('alpha')]), '');
  });
});

describe('projectPrompt', () => {
  it('gives the id of a chosen project the user lost, and only that', () => {
    assert.equal(projectPrompt('id-gone', [open('alpha')]).lost, 'id-gone');
    assert.equal(projectPrompt('', [open('alpha')]).lost, '');
    assert.equal(projectPrompt('id-alpha', [open('alpha')]).lost, '');
    assert.equal(projectPrompt('id-gone', []).lost, 'id-gone');
  });

  it('offers the projects taking data first, then the ended ones', () => {
    const { choices } = projectPrompt('', [ended('old'), open('alpha'), open('beta')]);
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
