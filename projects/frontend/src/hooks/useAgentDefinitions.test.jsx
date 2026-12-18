// @vitest-environment jsdom
// Reading the agent definitions: one request for the components that ask at once, none when not enabled, and null
// (offer nothing) when they can't be read.
import assert from 'node:assert/strict';
import { render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, it, vi } from 'vitest';

import { apiJson } from '@/utils/api';
import { useAgentDefinitions } from './useAgentDefinitions';

vi.mock('@/utils/api', async (importOriginal) => ({ ...(await importOriginal()), apiJson: vi.fn() }));

/** @param {{ enabled?: boolean, id: string }} props */
const Probe = ({ enabled = true, id }) => {
  const { views, error } = useAgentDefinitions(enabled);
  const text = error ? 'error' : views ? views.map((v) => v.definition.name).join(',') : 'none';
  return <p data-testid={id}>{text}</p>;
};

const VIEW = { definition: { name: 'translator' } };

beforeEach(() => {
  vi.mocked(apiJson).mockReset();
});

describe('useAgentDefinitions', () => {
  it('reads them once for the components that ask at the same time', async () => {
    vi.mocked(apiJson).mockResolvedValue({ definitions: [VIEW] });
    render(<><Probe id="a" /><Probe id="b" /></>);
    await waitFor(() => assert.equal(screen.getByTestId('a').textContent, 'translator'));
    assert.equal(screen.getByTestId('b').textContent, 'translator');
    assert.deepEqual(vi.mocked(apiJson).mock.calls, [['/api/agents/definitions']]);
  });

  it('reads nothing when not enabled', async () => {
    render(<Probe id="a" enabled={false} />);
    await new Promise((resolve) => setTimeout(resolve, 10));
    assert.equal(screen.getByTestId('a').textContent, 'none');
    assert.equal(vi.mocked(apiJson).mock.calls.length, 0);
  });

  it('gives the error, and no definitions, when they can\'t be read', async () => {
    vi.mocked(apiJson).mockRejectedValue(new Error('down'));
    render(<Probe id="a" />);
    await waitFor(() => assert.equal(screen.getByTestId('a').textContent, 'error'));
    vi.mocked(apiJson).mockResolvedValue({ nothing: true });
    render(<Probe id="b" />);
    await waitFor(() => assert.equal(screen.getByTestId('b').textContent, 'error'));
  });
});
