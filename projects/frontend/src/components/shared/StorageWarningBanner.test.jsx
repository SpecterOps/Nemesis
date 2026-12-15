// @vitest-environment jsdom
// The administrators' low-storage banner: its snooze and dismissal come from the shared BannerControls.
import assert from 'node:assert/strict';
import { fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, it, vi } from 'vitest';

import StorageWarningBanner from './StorageWarningBanner';

const api = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock('@/utils/api', () => api);

const LOW = {
  enabled: true, threshold_percent: 10, status: 'low',
  disks: [{ path: '/storage', free_percent: 4.5, available_bytes: 1_610_612_736, low: true }],
};

afterEach(() => {
  api.apiFetch.mockReset();
  window.localStorage.clear();
  window.sessionStorage.clear();
});

describe('StorageWarningBanner', () => {
  it('warns of low storage', async () => {
    api.apiFetch.mockResolvedValue(Response.json(LOW));
    render(<StorageWarningBanner />);
    await screen.findByText('/storage: 4.5% free (1.5 GB available)');
  });

  for (const control of ['4 hours', 'Dismiss the storage warning for this tab', "Don't show the storage warning again in this browser"]) {
    it(`stays hidden after "${control}", without checking storage meanwhile`, async () => {
      api.apiFetch.mockResolvedValue(Response.json(LOW));
      const { unmount } = render(<StorageWarningBanner />);
      fireEvent.click(await screen.findByRole('button', { name: control }));
      assert.equal(screen.queryByRole('alert'), null);
      unmount();

      render(<StorageWarningBanner />);
      assert.equal(screen.queryByRole('alert'), null);
      assert.equal(api.apiFetch.mock.calls.length, 1);
    });
  }
});
