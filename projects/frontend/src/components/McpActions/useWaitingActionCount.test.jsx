// @vitest-environment jsdom
// The navigation badge's count of MCP actions waiting for a decision: cheap, refreshed, and silent when it can't count.
import assert from 'node:assert/strict';
import { act, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import { announceDecision } from './mcpActionsApi.js';
import { REFRESH_MS, useWaitingActionCount } from './useWaitingActionCount';

vi.mock('@/utils/api', async (importOriginal) => ({
  ...(await importOriginal()),
  apiJson: vi.fn(),
}));

/** @param {{ enabled?: boolean, projectId?: string }} props */
const Badge = ({ enabled = true, projectId = 'p1' }) => {
  const count = useWaitingActionCount(enabled, projectId);
  return <output data-testid="count">{count}</output>;
};

const shown = () => screen.getByTestId('count').textContent;

beforeEach(() => {
  vi.mocked(apiJson).mockReset();
  // Only the interval is faked, so the promises and Testing Library's waits run as usual
  vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
});

afterEach(() => {
  vi.useRealTimers();
});

describe('the waiting-actions badge', () => {
  it('counts with one cheap request, and again on its interval and after a decision', async () => {
    vi.mocked(apiJson).mockResolvedValueOnce({ actions: [{}], total: 3, next_before: 1 }).mockResolvedValue({ actions: [], total: 2, next_before: null });
    render(<Badge />);
    await waitFor(() => assert.equal(shown(), '3'));
    assert.deepEqual(vi.mocked(apiJson).mock.calls[0][0], '/api/mcp-actions?status=pending&limit=1');

    await act(async () => {
      await vi.advanceTimersByTimeAsync(REFRESH_MS);
    });
    await waitFor(() => assert.equal(shown(), '2'));
    assert.equal(vi.mocked(apiJson).mock.calls.length, 2);

    await act(async () => {
      announceDecision();
    });
    await waitFor(() => assert.equal(vi.mocked(apiJson).mock.calls.length, 3));
  });

  it('shows nothing when the queue is not there (500), and stops asking', async () => {
    vi.mocked(apiJson).mockRejectedValue(Object.assign(new Error('Internal Server Error'), { status: 500 }));
    const errors = vi.spyOn(console, 'error');
    render(<Badge />);
    await waitFor(() => assert.equal(vi.mocked(apiJson).mock.calls.length, 1));
    assert.equal(shown(), '0');
    await act(async () => {
      await vi.advanceTimersByTimeAsync(REFRESH_MS * 3);
    });
    assert.equal(vi.mocked(apiJson).mock.calls.length, 1);
    assert.equal(errors.mock.calls.length, 0);
  });

  it('keeps counting after a passing failure, and drops a stale count', async () => {
    vi.mocked(apiJson)
      .mockResolvedValueOnce({ actions: [], total: 4, next_before: null })
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValue({ actions: [], total: 1, next_before: null });
    render(<Badge />);
    await waitFor(() => assert.equal(shown(), '4'));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(REFRESH_MS);
    });
    await waitFor(() => assert.equal(shown(), '0'));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(REFRESH_MS);
    });
    await waitFor(() => assert.equal(shown(), '1'));
  });

  it('asks nothing when disabled', async () => {
    render(<Badge enabled={false} />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(REFRESH_MS);
    });
    assert.equal(shown(), '0');
    assert.equal(vi.mocked(apiJson).mock.calls.length, 0);
  });
});
