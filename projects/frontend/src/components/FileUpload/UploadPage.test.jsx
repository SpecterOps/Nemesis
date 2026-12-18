// @vitest-environment jsdom
// The upload page's tabs: Container Upload only while the deployment has a way to submit containers (the mounted folder
// or the API)
import assert from 'node:assert/strict';
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, it, vi } from 'vitest';

import UploadPage from './UploadPage';

const state = vi.hoisted(() => ({
  features: { monitoring: false, llm: false, containerUploads: true },
  loaded: true,
  held: ['files:Upload', 'files:List'],
  watched: /** @type {boolean[]} */ ([]),
}));
vi.mock('@/hooks/useFeatures', () => ({ useFeatures: () => [state.features, state.loaded] }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({ can: (/** @type {string[]} */ ...names) => names.every((n) => state.held.includes(n)) }),
}));
vi.mock('@/hooks/useActiveContainers', async (importOriginal) => ({
  ...(await importOriginal()),
  useActiveContainers: (/** @type {boolean} */ enabled) => {
    state.watched.push(enabled);
    return 0;
  },
}));
vi.mock('./FileUpload', () => ({ default: () => <h1>Upload form</h1> }));
vi.mock('@/components/Containers/Containers', () => ({ default: () => <h1>Container uploads</h1> }));

/** @param {string} path */
const renderAt = (path) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/upload" element={<UploadPage tab="files" />} />
        <Route path="/upload/containers" element={<UploadPage tab="containers" />} />
      </Routes>
    </MemoryRouter>
  );

beforeEach(() => {
  state.features = { monitoring: false, llm: false, containerUploads: true };
  state.loaded = true;
  state.held = ['files:Upload', 'files:List'];
  state.watched = [];
});
afterEach(cleanup);

describe('UploadPage with container uploads on', () => {
  it('shows both tabs and watches the container uploads', async () => {
    renderAt('/upload');
    assert.ok(await screen.findByRole('heading', { name: 'Upload form' }));
    assert.ok(screen.getByRole('link', { name: 'Container Upload' }));
    assert.ok(screen.getByRole('link', { name: 'Upload Files' }));
    assert.ok(state.watched.every(Boolean));
  });

  it('shows the container uploads at their path', async () => {
    renderAt('/upload/containers');
    assert.ok(await screen.findByRole('heading', { name: 'Container uploads' }));
  });

  it('sends one without files:List to the upload form', async () => {
    state.held = ['files:Upload'];
    renderAt('/upload/containers');
    assert.ok(await screen.findByRole('heading', { name: 'Upload form' }));
    assert.equal(screen.queryByRole('navigation', { name: 'Upload' }), null);
  });
});

describe('UploadPage with container uploads off', () => {
  beforeEach(() => {
    state.features = { monitoring: false, llm: false, containerUploads: false };
  });

  it('has no Container Upload tab, and no tab bar for the one left', async () => {
    renderAt('/upload');
    assert.ok(await screen.findByRole('heading', { name: 'Upload form' }));
    assert.equal(screen.queryByRole('link', { name: 'Container Upload' }), null);
    assert.equal(screen.queryByRole('navigation', { name: 'Upload' }), null);
    assert.ok(state.watched.every((enabled) => !enabled));
  });

  it('sends the container uploads path to the upload form', async () => {
    renderAt('/upload/containers');
    assert.ok(await screen.findByRole('heading', { name: 'Upload form' }));
    assert.equal(screen.queryByRole('heading', { name: 'Container uploads' }), null);
  });

  it('waits for the features before sending the container uploads path elsewhere', () => {
    state.features = { monitoring: false, llm: false, containerUploads: false };
    state.loaded = false;
    renderAt('/upload/containers');
    assert.equal(screen.queryByRole('heading', { name: 'Upload form' }), null);
    assert.equal(screen.queryByRole('heading', { name: 'Container uploads' }), null);
  });

  it('still says when nothing can be uploaded', () => {
    state.held = [];
    renderAt('/upload');
    assert.match(screen.getByRole('alert').textContent ?? '', /can't upload files/);
  });
});
