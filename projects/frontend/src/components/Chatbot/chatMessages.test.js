import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { applyStreamEvent, errorOfTurn, messagesFromTurns, refusalText } from './chatMessages.js';

/** @type {import('./chatMessages.js').ChatMessage[]} */
const START = [{ role: 'user', content: 'q' }, { role: 'assistant', content: '', tools: [] }];

describe('applyStreamEvent', () => {
  it('appends text to the answer, leaving the question alone', () => {
    const one = applyStreamEvent(START, 'text', { delta: 'Hel' });
    const two = applyStreamEvent(one, 'text', { delta: 'lo' });
    assert.equal(two[1].content, 'Hello');
    assert.equal(two[0].content, 'q');
    assert.equal(START[1].content, '');
  });

  it('starts a new paragraph for text after a tool call or a finished model request', () => {
    let m = applyStreamEvent(START, 'text', { delta: 'Before.' });
    m = applyStreamEvent(m, 'tool_start', { id: 'a', tool: 't', args: '' });
    m = applyStreamEvent(m, 'tool_end', { id: 'a', ok: true });
    m = applyStreamEvent(m, 'text', { delta: 'After' });
    m = applyStreamEvent(m, 'text', { delta: ' more.' });
    assert.equal(m[1].content, 'Before.\n\nAfter more.');
    assert.equal(m[1].pendingBreak, undefined);
    m = applyStreamEvent(m, 'usage', {});
    m = applyStreamEvent(m, 'text', { delta: 'Third.' });
    assert.equal(m[1].content, 'Before.\n\nAfter more.\n\nThird.');
  });

  it('adds no break before the first text, even after tools', () => {
    let m = applyStreamEvent(START, 'tool_start', { id: 'a', tool: 't', args: '' });
    m = applyStreamEvent(m, 'tool_end', { id: 'a', ok: true });
    m = applyStreamEvent(m, 'text', { delta: 'First.' });
    assert.equal(m[1].content, 'First.');
  });

  it('adds a running tool line, then ends it as done or failed by id', () => {
    let m = applyStreamEvent(START, 'tool_start', { id: 'a', tool: 'search_files', args: 'x' });
    m = applyStreamEvent(m, 'tool_start', { id: 'b', tool: 'read_file', args: '' });
    assert.deepEqual(m[1].tools?.map((t) => t.state), ['running', 'running']);
    m = applyStreamEvent(m, 'tool_end', { id: 'a', tool: 'search_files', ok: true });
    m = applyStreamEvent(m, 'tool_end', { id: 'b', tool: 'read_file', ok: false });
    assert.deepEqual(m[1].tools?.map((t) => t.state), ['done', 'failed']);
  });

  it('never shows a result: only the name and arguments are kept', () => {
    const m = applyStreamEvent(START, 'tool_start', { id: 'a', tool: 't', args: 'q', result: 'SECRET' });
    assert.deepEqual(m[1].tools, [{ id: 'a', tool: 't', args: 'q', state: 'running' }]);
  });

  it('changes nothing for other events, malformed data, or when no answer is being written', () => {
    for (const [event, data] of [['usage', {}], ['future', {}], ['text', null], ['text', { delta: 5 }], ['tool_end', {}]]) {
      assert.equal(applyStreamEvent(START, /** @type {string} */ (event), data), START);
    }
    const asked = [{ role: /** @type {const} */ ('user'), content: 'q' }];
    assert.equal(applyStreamEvent(asked, 'text', { delta: 'x' }), asked);
    assert.deepEqual(applyStreamEvent([], 'text', { delta: 'x' }), []);
  });
});

describe('messagesFromTurns', () => {
  it('turns each stored turn into a question and an answer with its tools', () => {
    const m = messagesFromTurns([{ sequence: 1, status: 'succeeded', message: 'q', reply: 'a', tools: [{ id: 't', tool: 'read_file', args: 'p', ok: true }], error_code: null, error: null }]);
    assert.deepEqual(m, [{ role: 'user', content: 'q' }, { role: 'assistant', content: 'a', tools: [{ id: 't', tool: 'read_file', args: 'p', state: 'done' }] }]);
  });

  it('shows the stored reply as it is (the service keeps one string per turn)', () => {
    const [, answer] = messagesFromTurns([{ sequence: 1, status: 'succeeded', message: 'q', reply: 'One.\n\nTwo.', tools: [], error_code: null, error: null }]);
    assert.equal(answer.content, 'One.\n\nTwo.');
  });

  it('marks a failed turn with its error, and a tool without an outcome as failed', () => {
    const [, answer] = messagesFromTurns([{ sequence: 1, status: 'failed', message: 'q', reply: '', tools: [{ tool: 'x', ok: null }], error_code: 'model', error: 'boom' }]);
    assert.equal(answer.tools?.[0].state, 'failed');
    assert.deepEqual(answer.error, { message: 'The model failed to answer.', detail: 'boom' });
  });

  it('is empty for no turns', () => {
    assert.deepEqual(messagesFromTurns([]), []);
  });
});

describe('errorOfTurn and refusalText', () => {
  it('uses the service text for an unknown code', () => {
    assert.deepEqual(errorOfTurn('weird', 'it broke'), { message: 'it broke' });
    assert.deepEqual(errorOfTurn(null, undefined), { message: 'The chatbot failed.' });
  });

  it('keeps the service text as the detail of a known code', () => {
    assert.equal(errorOfTurn('limit', 'max_requests').detail, 'max_requests');
  });

  it('words every refusal, falling back to the service text', () => {
    for (const code of ['context_full', 'turn_in_progress', 'unavailable', 'budget_exceeded', 'busy', 'not_found']) {
      assert.notEqual(refusalText({ status: 409, code, message: 'raw' }), 'raw', code);
    }
    assert.equal(refusalText({ status: 502, message: 'bad gateway' }), 'bad gateway');
    assert.match(refusalText({ status: 422, message: 'x' }), /32,000/);
  });
});
