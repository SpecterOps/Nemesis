// @vitest-environment jsdom
// How a chat message is drawn: GFM tables in a scroll box, tool lines on one truncated line, and the classes that keep
// long text from widening the column (layout itself is CSS, so the key classes are asserted).
import assert from 'node:assert/strict';
import { fireEvent, render, screen } from '@testing-library/react';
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
    render(<MessageBubble isStreaming={false} message={{ role: 'assistant', content: 'x', steps: [{ kind: 'tool', id: 'a', tool: 'search_content', args, state: 'done' }] }} />);
    fireEvent.click(screen.getByRole('button', { name: '1 tool call' }));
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

  describe('working notes', () => {
    /** @type {import('./chatMessages.js').Step[]} */
    const STEPS = [
      { kind: 'note', text: 'Checking the hosts.' },
      { kind: 'tool', id: 'a', tool: 'search_files', args: 'q', state: 'done' },
      { kind: 'tool', id: 'b', tool: 'get_file', args: 'r', state: 'done' },
      { kind: 'note', text: 'One more.' },
      { kind: 'tool', id: 'c', tool: 'read_file', args: 's', state: 'failed' },
    ];

    it('folds into one line with pluralized counts, and opens with the keyboard-reachable button', () => {
      render(<MessageBubble isStreaming={false} message={{ role: 'assistant', content: 'The answer.', steps: STEPS }} />);
      const button = screen.getByRole('button', { name: '3 tool calls · 2 notes' });
      assert.equal(button.tagName, 'BUTTON');
      assert.equal(button.getAttribute('aria-expanded'), 'false');
      assert.equal(screen.queryByTestId('note-line'), null);
      assert.equal(screen.queryByTestId('tool-line'), null);
      screen.getByText('The answer.');
      fireEvent.click(button);
      assert.equal(button.getAttribute('aria-expanded'), 'true');
      assert.deepEqual(
        screen.getAllByRole('listitem').map((li) => li.getAttribute('data-testid')),
        ['note-line', 'tool-line', 'tool-line', 'note-line', 'tool-line'],
      );
      fireEvent.click(button);
      assert.equal(button.getAttribute('aria-expanded'), 'false');
      assert.equal(screen.queryByTestId('note-line'), null);
    });

    it('omits the notes part when there are none and uses singular forms', () => {
      render(<MessageBubble isStreaming={false} message={{ role: 'assistant', content: 'x', steps: [STEPS[1]] }} />);
      screen.getByRole('button', { name: '1 tool call' });
    });

    it('folds notes even when no tool was called', () => {
      render(<MessageBubble isStreaming={false} message={{ role: 'assistant', content: 'x', steps: [STEPS[0]] }} />);
      screen.getByRole('button', { name: '1 note' });
    });

    it('shows nothing to fold for a turn without steps', () => {
      render(<MessageBubble isStreaming={false} message={{ role: 'assistant', content: 'x', steps: [] }} />);
      assert.equal(screen.queryByRole('button'), null);
    });

    it('keeps the notes foldable on a failed turn, next to its error', () => {
      render(<MessageBubble isStreaming={false} message={{ role: 'assistant', content: '', steps: [STEPS[0]], error: { message: 'It failed.' } }} />);
      screen.getByRole('button', { name: '1 note' });
      screen.getByRole('alert');
    });

    it('shows the steps open, with no fold line, while the turn streams', () => {
      render(<MessageBubble isStreaming message={{ role: 'assistant', content: 'Partial', steps: STEPS }} />);
      assert.equal(screen.queryByRole('button'), null);
      assert.equal(screen.getAllByTestId('note-line').length, 2);
      assert.equal(screen.getAllByTestId('tool-line').length, 3);
    });
  });
});
