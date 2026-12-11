// @vitest-environment jsdom
// A link to a file of another of the user's projects offers to switch to that project, by its id.
import assert from 'node:assert/strict';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiFetch } from '@/utils/api';
import FileInOtherProject from './FileInOtherProject';

vi.mock('@/utils/api', () => ({ apiFetch: vi.fn() }));
const user = vi.hoisted(() => ({ projectId: 'id-alpha', projectName: 'alpha', setProjectId: vi.fn() }));
vi.mock('@/contexts/UserContext', () => ({ useUser: () => user }));

/** @param {unknown} body what GET /files/{object_id}/project answers @param {number} [status] */
const answer = (body, status = 200) => vi.mocked(apiFetch).mockResolvedValue(Response.json(body, { status }));

beforeEach(() => {
  vi.mocked(apiFetch).mockReset();
  user.setProjectId.mockReset();
});

describe('FileInOtherProject', () => {
  it('names both projects and switches to the file\'s by its id', async () => {
    answer({ project_id: 'id-beta', project_name: 'beta' });
    render(<FileInOtherProject objectId="o1"><p>missing</p></FileInOtherProject>);
    await userEvent.click(await screen.findByRole('button', { name: 'Switch to beta' }));
    assert.equal(vi.mocked(apiFetch).mock.calls[0][0], '/api/files/o1/project');
    screen.getByText((_, el) => el?.tagName === 'P' && el.textContent === 'This file is in the project beta, not in the active project alpha.');
    assert.deepEqual(user.setProjectId.mock.calls, [['id-beta']]);
  });

  it('shows the fallback when the file is in the active project, or unknown', async () => {
    answer({ project_id: 'id-alpha', project_name: 'alpha' });
    const view = render(<FileInOtherProject objectId="o1"><p>missing</p></FileInOtherProject>);
    await screen.findByText('missing');
    view.unmount();
    answer({ detail: 'Not found' }, 404);
    render(<FileInOtherProject objectId="o2"><p>missing</p></FileInOtherProject>);
    await screen.findByText('missing');
    assert.equal(screen.queryByRole('button'), null);
  });
});
