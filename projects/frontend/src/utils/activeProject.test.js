import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { currentProject, getActiveProject, onActiveProjectChange, setActiveProject } from './activeProject.js';

const open = (name) => ({ name, archived: false });
const archived = (name) => ({ name, archived: true });

describe('currentProject', () => {
  it('is none while the projects load, or when there are none', () => {
    assert.equal(currentProject('alpha', null), '');
    assert.equal(currentProject('alpha', []), '');
  });

  it('keeps the stored choice while the user can reach it, archived or not', () => {
    assert.equal(currentProject('beta', [open('alpha'), open('beta')]), 'beta');
    assert.equal(currentProject('old', [open('alpha'), archived('old')]), 'old');
  });

  it('otherwise takes the first open project, else the first one', () => {
    assert.equal(currentProject('gone', [archived('old'), open('alpha'), open('beta')]), 'alpha');
    assert.equal(currentProject('', [archived('old')]), 'old');
  });
});

describe('setActiveProject', () => {
  it('tells listeners about a change, once', () => {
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
