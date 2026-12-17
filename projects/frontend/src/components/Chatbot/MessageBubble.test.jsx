// @vitest-environment jsdom
// How a chat message is drawn: GFM tables in a scroll box, tool lines on one truncated line, and the classes that keep
// long text from widening the column (layout itself is CSS, so the key classes are asserted).
import assert from 'node:assert/strict';
import { render, screen } from '@testing-library/react';
import { describe, it } from 'vitest';

import MessageBubble from './MessageBubble';

const TABLE = '| Client IP | Occurrences |\n|---|---|\n| 192.0.2.46 | 4,907 |\n| 198.51.100.161 | 4,378 |';

describe('MessageBubble', () => {
  it('renders a GFM table as a table inside a horizontal scroll container', () => {
    const { container } = render(<MessageBubble isStreaming={false} message={{ role: 'assistant', content: `Here:\n\n${TABLE}` }} />);
    const table = container.querySelector('table');
    assert.ok(table, container.innerHTML);
    assert.equal(table.querySelectorAll('tbody tr').length, 2);
    assert.equal(table.querySelectorAll('th').length, 2);
    const box = table.parentElement;
    assert.ok(box?.classList.contains('overflow-x-auto'));
    assert.ok(box?.classList.contains('max-w-full'));
  });

  it('shows a tool on one truncated line with the full arguments in a tooltip', () => {
    const args = '{"pattern":"client=[0-9]{1,3}","object_id":"c0f25cba-8ea9-408a-ab5b-5fddb5f1176b"}';
    render(<MessageBubble isStreaming={false} message={{ role: 'assistant', content: 'x', tools: [{ id: 'a', tool: 'search_content', args, state: 'done' }] }} />);
    const line = screen.getByTestId('tool-line');
    assert.ok(line.classList.contains('whitespace-nowrap'));
    const shown = [...line.querySelectorAll('span')].find((e) => e.getAttribute('title') === args);
    assert.ok(shown);
    assert.ok(shown.classList.contains('truncate'));
    assert.equal(shown.textContent, args);
  });

  it('keeps long text from widening the column', () => {
    const long = 'x'.repeat(500);
    const { container } = render(<MessageBubble isStreaming={false} message={{ role: 'assistant', content: `Use \`${long}\`\n\n\`\`\`\n${long}\n\`\`\`` }} />);
    const inline = [...container.querySelectorAll('code')].find((c) => !c.closest('pre'));
    assert.ok(inline?.className.includes('[overflow-wrap:anywhere]'));
    assert.ok(container.querySelector('pre')?.classList.contains('overflow-x-auto'));
    assert.ok(/** @type {HTMLElement} */ (container.firstElementChild).classList.contains('min-w-0'));
  });

  it('wraps a long pasted user message', () => {
    render(<MessageBubble isStreaming={false} message={{ role: 'user', content: 'y'.repeat(500) }} />);
    const p = screen.getByText('y'.repeat(500));
    assert.ok(p.className.includes('break-words'));
    assert.ok(p.className.includes('[overflow-wrap:anywhere]'));
  });
});
