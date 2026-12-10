// @vitest-environment jsdom
// The Decompile button against a stubbed API: each failure is explained, with its details on request, and logged.
import assert from 'node:assert/strict';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiFetch } from '@/utils/api';
import DecompilePanel from './DecompilePanel';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiFetch: vi.fn() }));

/** @type {import('./FileViewer.jsx').FileRecord} */
const FILE = /** @type {any} */ ({
  object_id: '11111111-1111-1111-1111-111111111111',
  file_name: 'tool.exe',
  magic_type: 'PE32+ executable (console) x86-64, for MS Windows',
  transforms: [],
});

const KUNA = { name: 'kuna', display_name: 'Kuna', available: true, formats: ['pe', 'elf'], options: [] };

/** @param {number} status @param {unknown} body */
const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

/** @type {ReturnType<typeof vi.spyOn>} */
let logged;

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  logged = vi.spyOn(console, 'error').mockImplementation(() => {});
});

describe('the decompilers list', () => {
  it("explains a decompiler service that can't be reached, with its answer as details, and logs it", async () => {
    vi.mocked(apiFetch).mockResolvedValue(
      json(503, { detail: "The decompiler service isn't reachable.", details: 'ConnectError(refused)' }),
    );
    const user = userEvent.setup();
    render(<DecompilePanel fileData={FILE} />);

    const alert = await screen.findByRole('alert');
    assert.match(alert.textContent ?? '', /Decompiling isn't available right now\. The decompiler service isn't reachable\./);
    // The details are there, folded away until asked for
    const details = within(alert).getByText('ConnectError(refused)');
    assert.equal(details.hidden, true);
    await user.click(within(alert).getByRole('button', { name: 'Details' }));
    assert.equal(details.hidden, false);
    assert.ok(logged.mock.calls.some((call) => String(call[0]).startsWith("Decompiling isn't available right now.")));
  });
});

describe('starting a decompilation', () => {
  it('shows the refusal in the dialog with its details, and logs it', async () => {
    vi.mocked(apiFetch).mockImplementation(async (url) => {
      if (url === '/api/decompilers') return json(200, { decompilers: [KUNA] });
      return json(503, { detail: "The decompilation couldn't be queued.", details: "RuntimeError('pubsub down')" });
    });
    const user = userEvent.setup();
    render(<DecompilePanel fileData={FILE} />);

    await user.click(await screen.findByRole('button', { name: 'Decompile…' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Decompile' }));
    const alert = await within(screen.getByRole('dialog')).findByRole('alert');
    assert.match(alert.textContent ?? '', /The decompilation couldn't be queued\./);
    within(alert).getByText("RuntimeError('pubsub down')");
    assert.ok(logged.mock.calls.some((call) => String(call[0]).startsWith("The decompilation with kuna didn't start.")));
  });
});

describe('a failed run', () => {
  it("links to the log's tab", async () => {
    vi.mocked(apiFetch).mockImplementation(async () => json(200, { decompilers: [KUNA] }));
    const logId = '33333333-3333-3333-3333-333333333333';
    const failed = {
      ...FILE,
      transforms: [{ type: 'decompilation', transform_object_id: logId, metadata: { decompiler: 'kuna', status: 'failed', error: 'x' } }],
    };
    const onShowTab = vi.fn();
    render(<DecompilePanel fileData={failed} onShowTab={onShowTab} />);
    await userEvent.setup().click(await screen.findByRole('button', { name: 'View log' }));
    assert.deepEqual(onShowTab.mock.calls, [[logId]]);
  });

  it("says which decompiler failed and where its log is, with the run's error as details", async () => {
    vi.mocked(apiFetch).mockImplementation(async () => json(200, { decompilers: [KUNA] }));
    const failed = {
      ...FILE,
      transforms: [{
        type: 'decompilation',
        transform_object_id: '33333333-3333-3333-3333-333333333333',
        metadata: {
          decompiler: 'kuna', status: 'failed', display_title: 'Decompilation failed (kuna)', display_type_in_dashboard: 'monaco',
          error: 'kuna exited with status 137 (out of memory)',
        },
      }],
    };
    const view = render(<DecompilePanel fileData={failed} canDownload />);

    const alert = await screen.findByRole('alert');
    assert.match(alert.textContent ?? '', /Decompiling with Kuna failed\./);
    // Its log: a link to its tab when the page can open one, and a download
    within(alert).getByRole('button', { name: 'Download log' });
    assert.equal(within(alert).queryByRole('button', { name: 'View log' }), null);
    within(alert).getByText('kuna exited with status 137 (out of memory)');

    // Dismissed, it stays hidden for this session, also when the page is opened again
    await userEvent.setup().click(within(alert).getByRole('button', { name: 'Dismiss' }));
    assert.equal(screen.queryByRole('alert'), null);
    view.unmount();
    render(<DecompilePanel fileData={failed} />);
    await screen.findByRole('button', { name: 'Decompile again…' });
    assert.equal(screen.queryByRole('alert'), null);
  });

  it('offers no log download without files:Download', async () => {
    vi.mocked(apiFetch).mockImplementation(async () => json(200, { decompilers: [KUNA] }));
    const failed = {
      ...FILE,
      transforms: [{
        type: 'decompilation',
        transform_object_id: '44444444-4444-4444-4444-444444444444',
        metadata: { decompiler: 'kuna', status: 'failed', display_title: 'Decompilation failed (kuna)', error: 'out of memory' },
      }],
    };
    render(<DecompilePanel fileData={/** @type {any} any: a partial file record */ (failed)} onShowTab={() => {}} />);
    const alert = await screen.findByRole('alert');
    within(alert).getByRole('button', { name: 'View log' });
    assert.equal(within(alert).queryByRole('button', { name: 'Download log' }), null);
  });
});
