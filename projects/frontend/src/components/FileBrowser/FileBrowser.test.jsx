// @vitest-environment jsdom
// The file browser against a stubbed API: walking into containers' contents (files extracted from archives have
// the archive's path, "!/", then their path inside it) and back out by the breadcrumbs.
import assert from 'node:assert/strict';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import { fileBrowserUrl } from '@/utils/containerPath';
import FileBrowser from './FileBrowser';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));

const PROJECT = 'p-1';
const SOURCE = 'host://ws01';
const ARCHIVE_ID = '11111111-1111-1111-1111-111111111111';
const INNER_ID = '22222222-2222-2222-2222-222222222222';

/** @param {string} path @param {Record<string, unknown>} extra */
const level = (path, extra) => ({
  project_id: PROJECT, source: SOURCE, path, containers: [], folders: [], folders_truncated: false, files: [],
  total_files: 0, next_cursor: null, ...extra,
});

// The tree: C: holds an uploaded (unstored) container collect.zip and a stored archive loot.zip; collect.zip holds
// Users/ and a stored inner.7z, whose contents hold f.txt
const LEVELS = {
  '': level('', { folders: [{ name: 'C:', path: 'C:' }] }),
  'C:': level('C:', {
    folders: [{ name: 'collect.zip!', path: 'C:/collect.zip!', container: true }, { name: 'real!', path: 'C:/real!' }],
    files: [{ name: 'loot.zip', path: '/C:/loot.zip', object_id: ARCHIVE_ID, status: 'collected', contents_path: 'C:/loot.zip!' }],
    total_files: 1,
  }),
  'C:/collect.zip!': level('C:/collect.zip!', {
    containers: [{ path: 'C:/collect.zip!', name: 'collect.zip', object_id: null }],
    folders: [{ name: 'Users', path: 'C:/collect.zip!/Users' }],
    files: [{
      name: 'inner.7z', path: '/C:/collect.zip!/inner.7z', object_id: INNER_ID, status: 'collected',
      contents_path: 'C:/collect.zip!/inner.7z!',
    }],
    total_files: 1,
  }),
  'C:/collect.zip!/inner.7z!': level('C:/collect.zip!/inner.7z!', {
    containers: [
      { path: 'C:/collect.zip!', name: 'collect.zip', object_id: null },
      { path: 'C:/collect.zip!/inner.7z!', name: 'inner.7z', object_id: INNER_ID },
    ],
    files: [{ name: 'f.txt', path: '/C:/collect.zip!/inner.7z!/f.txt', object_id: null, status: 'collected' }],
    total_files: 1,
  }),
  'C:/loot.zip!': level('C:/loot.zip!', {
    containers: [{ path: 'C:/loot.zip!', name: 'loot.zip', object_id: ARCHIVE_ID }],
    files: [{ name: 'a.txt', path: '/C:/loot.zip!/a.txt', object_id: null, status: 'collected' }],
    total_files: 1,
  }),
};

/** @type {string[]} */
let asked = [];

beforeEach(() => {
  asked = [];
  vi.mocked(apiJson).mockReset();
  vi.mocked(apiJson).mockImplementation(async (/** @type {string} */ url) => {
    if (url === '/api/file-browser/sources') {
      return [{ project_id: PROJECT, source: SOURCE, total_files: 5, status_counts: { collected: 5 } }];
    }
    const params = new URL(url, 'https://x').searchParams;
    const path = params.get('path') ?? '';
    asked.push(path);
    const found = /** @type {Record<string, unknown>} */ (LEVELS)[path];
    if (!found) throw new Error(`unexpected path ${path}`);
    return found;
  });
  vi.spyOn(window, 'open').mockImplementation(() => null);
});

// Shows the current URL, for the test to read
const UrlProbe = () => {
  const location = useLocation();
  return <output data-testid="url">{`${location.pathname}${location.search}`}</output>;
};

/** @param {string} [url] */
const renderAt = (url = '/file-browser') => render(
  <MemoryRouter initialEntries={[url]}><FileBrowser /><UrlProbe /></MemoryRouter>,
);

const breadcrumb = () => /** @type {HTMLElement} */ (screen.getByRole('button', { name: /Root/ }).parentElement);

/** @param {ReturnType<typeof userEvent.setup>} user */
const openDriveC = async (user) => {
  renderAt();
  await user.click(await screen.findByText(SOURCE));
  await user.click(await screen.findByText('C:'));
  await screen.findByText('loot.zip');
};

describe('FileBrowser containers', () => {
  it('shows an unstored container as its archive, not as a "!" folder, and a real "!" folder as a folder', async () => {
    const user = userEvent.setup();
    await openDriveC(user);
    assert.ok(screen.getByText('collect.zip'));
    assert.equal(screen.queryByText('collect.zip!'), null);
    assert.ok(screen.getByText('archive · extracted contents'));
    assert.ok(screen.getByText('real!'));  // no import behind it: a plain folder
  });

  it('walks into an uploaded container and a nested stored archive, and back out by the breadcrumbs', async () => {
    const user = userEvent.setup();
    await openDriveC(user);
    await user.click(screen.getByText('collect.zip'));
    await screen.findByText('Users');
    assert.equal(asked.at(-1), 'C:/collect.zip!');
    // The breadcrumb names the archive, and a notice says where the files come from (no file to open: not stored)
    assert.ok(within(breadcrumb()).getByRole('button', { name: /collect\.zip/ }));
    assert.equal(within(breadcrumb()).queryByText('collect.zip!'), null);
    assert.match(screen.getByRole('note').textContent ?? '', /Inside the archive collect\.zip/);
    assert.equal(screen.queryByText('Open the archive file'), null);

    // The stored inner.7z is a file row (opens the file) with a button into its contents
    const innerRow = /** @type {HTMLElement} */ (screen.getByText('inner.7z').closest('[role="button"]'));
    await user.click(within(innerRow).getByRole('button', { name: /Browse contents/ }));
    await screen.findByText('f.txt');
    assert.equal(asked.at(-1), 'C:/collect.zip!/inner.7z!');
    assert.equal(vi.mocked(window.open).mock.calls.length, 0);  // browsing in did not also open the file
    const crumbs = within(breadcrumb()).getAllByRole('button').map((b) => b.textContent);
    assert.deepEqual(crumbs, ['Root', 'C:', 'collect.zip', 'inner.7z']);
    await user.click(screen.getByText('Open the archive file'));
    assert.deepEqual(vi.mocked(window.open).mock.calls.at(-1), [`/files/${INNER_ID}`, '_blank']);

    // Back out to the outer container, then to C:
    await user.click(within(breadcrumb()).getByRole('button', { name: /collect\.zip/ }));
    await screen.findByText('Users');
    assert.equal(asked.at(-1), 'C:/collect.zip!');
    await user.click(within(breadcrumb()).getByRole('button', { name: 'C:' }));
    await screen.findByText('loot.zip');
    assert.equal(asked.at(-1), 'C:');
    assert.equal(screen.queryByRole('note'), null);
  });

  it('opens a stored archive from its row, and its contents from the button', async () => {
    const user = userEvent.setup();
    await openDriveC(user);
    await user.click(screen.getByText('loot.zip'));
    assert.deepEqual(vi.mocked(window.open).mock.calls.at(-1), [`/files/${ARCHIVE_ID}`, '_blank']);
    const row = /** @type {HTMLElement} */ (screen.getByText('loot.zip').closest('[role="button"]'));
    await user.click(within(row).getByRole('button', { name: /Browse contents/ }));
    await waitFor(() => assert.ok(screen.getByText('a.txt')));
    assert.equal(asked.at(-1), 'C:/loot.zip!');
    assert.ok(screen.getByText('Open the archive file'));
  });

  it('opens the folder a link names, and keeps the URL on the folder shown', async () => {
    const user = userEvent.setup();
    renderAt(fileBrowserUrl({ projectId: PROJECT, source: SOURCE, path: 'C:/collect.zip!/inner.7z!' }));
    await screen.findByText('f.txt');
    assert.deepEqual(asked, ['C:/collect.zip!/inner.7z!']);
    await user.click(within(breadcrumb()).getByRole('button', { name: /collect\.zip/ }));
    await screen.findByText('Users');
    await waitFor(() => assert.equal(screen.getByTestId('url').textContent, fileBrowserUrl({ projectId: PROJECT, source: SOURCE, path: 'C:/collect.zip!' })));
  });
});

describe('FileBrowser failures', () => {
  it("says a folder took too long to list, and leads back to the sources", async () => {
    const user = userEvent.setup();
    const tooLong = 'The file browser query took longer than 30 seconds. Try again shortly.';
    vi.mocked(apiJson).mockImplementation(async (/** @type {string} */ url) => {
      if (url === '/api/file-browser/sources') {
        return [{ project_id: PROJECT, source: SOURCE, total_files: 5, status_counts: { collected: 5 } }];
      }
      throw Object.assign(new Error(tooLong), { status: 504, details: 'canceling statement due to statement timeout' });
    });
    vi.spyOn(console, 'error').mockImplementation(() => {});
    renderAt(fileBrowserUrl({ projectId: PROJECT, source: SOURCE, path: 'C:' }));
    await screen.findByText(`Couldn't load this folder. ${tooLong}`);
    await user.click(screen.getByRole('button', { name: 'Back to sources' }));
    await screen.findByText(SOURCE);
    await waitFor(() => assert.equal(screen.getByTestId('url').textContent, '/file-browser'));
  });
});
