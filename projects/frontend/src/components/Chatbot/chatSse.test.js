import assert from 'node:assert/strict';
import { describe, it } from 'vitest';

import { createSseParser, readSse } from './chatSse.js';

/** @param {string[]} pieces the stream's text cut as given */
function parse(pieces) {
  /** @type {import('./chatSse.js').SseEvent[]} */
  const events = [];
  const parser = createSseParser((e) => events.push(e));
  pieces.forEach((p) => parser.feed(p));
  parser.end();
  return events;
}

const TEXT = 'event: text\ndata: {"delta":"Hello"}\n\n';

describe('createSseParser', () => {
  it('reads one event', () => {
    assert.deepEqual(parse([TEXT]), [{ event: 'text', data: { delta: 'Hello' } }]);
  });

  it('reads several events in one chunk, in order', () => {
    const events = parse([`${TEXT}event: tool_start\ndata: {"id":"1","tool":"search_files","args":"q"}\n\n${TEXT}`]);
    assert.deepEqual(events.map((e) => e.event), ['text', 'tool_start', 'text']);
  });

  it('joins an event cut at any byte', () => {
    const whole = `${TEXT}event: usage\ndata: {"context_tokens":5}\n\n`;
    for (let cut = 1; cut < whole.length; cut += 1) {
      const events = parse([whole.slice(0, cut), whole.slice(cut)]);
      assert.deepEqual(events.map((e) => e.event), ['text', 'usage'], `cut at ${cut}`);
      assert.deepEqual(events[1].data, { context_tokens: 5 });
    }
  });

  it('reads an event fed one character at a time', () => {
    assert.deepEqual(parse([...TEXT]), [{ event: 'text', data: { delta: 'Hello' } }]);
  });

  it('ignores comment lines such as keepalives, also between events and inside one', () => {
    const events = parse([`: keepalive\n\n${TEXT}: keepalive\n\n`, 'event: done\n: note\ndata: {"ok":true}\n\n']);
    assert.deepEqual(events.map((e) => e.event), ['text', 'done']);
  });

  it('accepts \\r\\n line ends, even when the \\r and \\n arrive apart', () => {
    assert.deepEqual(parse(['event: text\r\ndata: {"delta":"a"}\r', '\n\r\n']), [{ event: 'text', data: { delta: 'a' } }]);
  });

  it('joins multi-line data with a newline', () => {
    assert.deepEqual(parse(['event: text\ndata: {"delta":\ndata: "x"}\n\n']), [{ event: 'text', data: { delta: 'x' } }]);
  });

  it('passes an unknown event on by name, for the caller to ignore', () => {
    assert.deepEqual(parse(['event: future\ndata: {"a":1}\n\n']), [{ event: 'future', data: { a: 1 } }]);
  });

  it('gives null data for data that is not JSON', () => {
    assert.deepEqual(parse(['event: text\ndata: not json\n\n']), [{ event: 'text', data: null }]);
  });

  it('keeps an event whose last blank line never came, at the end of the stream', () => {
    assert.deepEqual(parse(['event: done\ndata: {"a":1}']), [{ event: 'done', data: { a: 1 } }]);
  });

  it('gives nothing for an empty stream or one of comments', () => {
    assert.deepEqual(parse([]), []);
    assert.deepEqual(parse([': keepalive\n\n']), []);
  });
});

describe('readSse', () => {
  it('reads a body in pieces, including a multi-byte character cut in two', async () => {
    const bytes = new TextEncoder().encode('event: text\ndata: {"delta":"héllo"}\n\n');
    const cut = bytes.indexOf(0xc3) + 1;
    const body = new ReadableStream({
      start(controller) {
        controller.enqueue(bytes.slice(0, cut));
        controller.enqueue(bytes.slice(cut));
        controller.close();
      },
    });
    /** @type {unknown[]} */
    const seen = [];
    await readSse(body, (e) => seen.push(e.data));
    assert.deepEqual(seen, [{ delta: 'héllo' }]);
  });

  it('rejects when the stream fails', async () => {
    const body = new ReadableStream({
      start(controller) {
        controller.error(new Error('connection reset'));
      },
    });
    await assert.rejects(readSse(body, () => {}), /connection reset/);
  });
});
