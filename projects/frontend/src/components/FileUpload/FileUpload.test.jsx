// @vitest-environment jsdom
// The upload form against a stubbed API: files go to the active project, and only while it takes data.
import assert from 'node:assert/strict';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiFetch } from '@/utils/api';
import FileUpload from './FileUpload';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiFetch: vi.fn() }));
const user = vi.hoisted(() => ({
  username: 'analyst', projectId: 'id-alpha', projectsLoaded: true,
  projects: /** @type {{ id: string, name: string, phase: string }[]} */ ([]),
  activeProject: /** @type {{ id: string, name: string, phase: string } | undefined} */ (undefined),
  can: () => true,
}));
vi.mock('@/contexts/UserContext', () => ({ useUser: () => user }));

/** @param {string} phase of the active project */
const renderUpload = (phase) => {
  user.projectId = 'id-alpha';
  user.projects = [{ id: 'id-alpha', name: 'alpha', phase }];
  user.activeProject = user.projects[0];
  const { container } = render(<MemoryRouter><FileUpload /></MemoryRouter>);
  return /** @type {HTMLInputElement} */ (container.querySelector('input[type="file"]'));
};

beforeEach(() => {
  vi.mocked(apiFetch).mockReset();
});

describe('FileUpload', () => {
  it('uploads to an active project, without a date of its own', async () => {
    vi.mocked(apiFetch).mockResolvedValue(new Response(JSON.stringify({ object_id: 'abc' })));
    const input = renderUpload('active');
    assert.equal(input.disabled, false);
    fireEvent.change(input, { target: { files: [new File(['hello'], 'notes.txt')] } });
    fireEvent.click(screen.getByRole('button', { name: 'Upload 1 File' }));

    await waitFor(() => assert.equal(vi.mocked(apiFetch).mock.calls.length, 1));
    const [path, init] = vi.mocked(apiFetch).mock.calls[0];
    assert.equal(path, '/api/files');
    const form = init?.body;
    assert.ok(form instanceof FormData);
    const sentMetadata = form.get('metadata');
    assert.ok(typeof sentMetadata === 'string');
    const metadata = JSON.parse(sentMetadata);
    assert.deepEqual(Object.keys(metadata).sort(), ['agent_id', 'path', 'project_id', 'timestamp']);
    assert.equal(metadata.project_id, 'id-alpha');
    await screen.findByText(/1 file uploaded successfully/);
  });

  it('is closed, and says why, for a project that has ended', () => {
    const input = renderUpload('retention');
    assert.equal(input.disabled, true);
    assert.equal(screen.getByRole('status').textContent, 'alpha has ended and takes no new data.');
    const submit = /** @type {HTMLButtonElement} */ (screen.getByRole('button', { name: /^Upload/ }));
    assert.equal(submit.disabled, true);
    fireEvent.submit(/** @type {HTMLFormElement} */ (submit.closest('form')));
    assert.equal(vi.mocked(apiFetch).mock.calls.length, 0);
  });

  it('is closed for a project whose data is deleted', () => {
    const input = renderUpload('raw_expunged');
    assert.equal(input.disabled, true);
    assert.equal(screen.getByRole('status').textContent, 'alpha is closed and takes no new data.');
  });

  it('says so when there is no project to upload to', () => {
    user.projectId = '';
    user.projects = [];
    user.activeProject = undefined;
    render(<MemoryRouter><FileUpload /></MemoryRouter>);
    assert.equal(screen.getByRole('status').textContent, 'You have no project to upload to.');
  });
});
