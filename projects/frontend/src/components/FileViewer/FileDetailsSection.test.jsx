// @vitest-environment jsdom
// A file's originating container links to the container uploads only while the deployment has them and the user
// may open them
import assert from 'node:assert/strict';
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, it, vi } from 'vitest';

import { apiFetch } from '@/utils/api';
import FileDetailsSection from './FileDetailsSection';

const features = vi.hoisted(() => ({ monitoring: false, llm: false, containerUploads: true }));
vi.mock('@/hooks/useFeatures', () => ({ useFeatures: () => [features, true] }));
vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiFetch: vi.fn() }));
vi.mock('@/utils/monacoSetup', () => ({}));
vi.mock('@monaco-editor/react', () => ({ default: () => null }));
vi.mock('@/components/ThemeProvider', () => ({ useTheme: () => ({ isDark: false }) }));
const me = vi.hoisted(() => ({ held: /** @type {string[]} */ ([]) }));
vi.mock('@/contexts/UserContext', () => ({
  useUser: () => ({ username: 'analyst', can: (/** @type {string[]} */ ...names) => names.every((n) => me.held.includes(n)) }),
}));

const CONTAINER_ID = '00000000-0000-0000-0000-0000000000c1';
const fileData = /** @type {import('./FileViewer.jsx').FileRecord} */ (
  /** @type {unknown} */ ({ object_id: '00000000-0000-0000-0000-0000000000ab', file_name: 'a.txt', originating_container_id: CONTAINER_ID, file_tags: [] })
);

const renderDetails = () =>
  render(
    <MemoryRouter>
      <FileDetailsSection fileData={fileData} setFileData={() => {}} />
    </MemoryRouter>
  );

beforeEach(() => {
  me.held = ['files:Upload', 'files:List'];
  vi.mocked(apiFetch).mockImplementation(async () => new Response(JSON.stringify({ data: { files_feedback: [], file_tags: [] } })));
});
afterEach(cleanup);

describe('FileDetailsSection originating container', () => {
  it('links to the container uploads while they are on', async () => {
    features.containerUploads = true;
    renderDetails();
    assert.ok(await screen.findByRole('button', { name: CONTAINER_ID }));
  });

  it('shows the id without a link while they are off', async () => {
    features.containerUploads = false;
    renderDetails();
    assert.ok(await screen.findByText(CONTAINER_ID));
    assert.equal(screen.queryByRole('button', { name: CONTAINER_ID }), null);
  });

  it('shows the id without a link to a user without files:Upload', async () => {
    features.containerUploads = true;
    me.held = ['files:List'];
    renderDetails();
    assert.ok(await screen.findByText(CONTAINER_ID));
    assert.equal(screen.queryByRole('button', { name: CONTAINER_ID }), null);
  });
});
