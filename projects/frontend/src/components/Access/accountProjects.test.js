import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { accountProjects } from './accountProjects.js';

const projects = [{ name: 'alpha' }, { name: 'beta' }, { name: 'gamma' }];
/** @type {Record<string, { id: string }[]>} */
const members = { alpha: [{ id: 'sa' }, { id: 'u1' }], beta: [{ id: 'u1' }], gamma: [{ id: 'sa' }] };

describe('accountProjects', () => {
  it('is the projects the account is a member of', async () => {
    const result = await accountProjects({ id: 'sa', permissions: [] }, projects, async (name) => members[name]);
    assert.deepEqual(result.map((p) => p.name), ['alpha', 'gamma']);
  });

  it('is none when the account is in no project', async () => {
    assert.deepEqual(await accountProjects({ id: 'other', permissions: [] }, projects, async (name) => members[name]), []);
  });

  it('is every project, without asking for members, when its role reaches all of them', async () => {
    const result = await accountProjects({ id: 'sa', permissions: ['projects:AccessAll'] }, projects, async () => {
      throw new Error('not called');
    });
    assert.deepEqual(result, projects);
  });

  it('fails when a member list cannot be read', async () => {
    await assert.rejects(
      accountProjects({ id: 'sa', permissions: [] }, projects, async () => {
        throw new Error('Forbidden');
      }),
      /Forbidden/,
    );
  });
});
