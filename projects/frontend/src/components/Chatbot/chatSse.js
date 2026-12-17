// Reads a chat's answer, a text/event-stream (docs/chatbot.md "Chat API"), from a fetch body. No imports, so it runs in
// any test.

/**
 * One server-sent event, its data parsed as JSON (`null` when it isn't JSON).
 * @typedef {{ event: string, data: unknown }} SseEvent
 */

/**
 * A parser fed the stream's text in pieces cut anywhere (in the middle of a line, or of a multi-byte character the
 * decoder already joined). It calls ON_EVENT for each complete event, in order. Comment lines (`: keepalive`) are
 * dropped; an event without data, or whose data isn't JSON, is passed on with `data` null so a caller can ignore it.
 * @param {(event: SseEvent) => void} onEvent
 */
export function createSseParser(onEvent) {
  let buffer = '';
  let name = '';
  /** @type {string[]} */
  let data = [];

  const dispatch = () => {
    if (data.length > 0 || name) {
      /** @type {unknown} */
      let parsed = null;
      if (data.length > 0) {
        try {
          parsed = JSON.parse(data.join('\n'));
        } catch {
          parsed = null;
        }
      }
      onEvent({ event: name || 'message', data: parsed });
    }
    name = '';
    data = [];
  };

  /** @param {string} text one line, without its end */
  const readLine = (text) => {
    if (text === '') {
      dispatch();
      return;
    }
    if (text.startsWith(':')) return;
    const colon = text.indexOf(':');
    const field = colon === -1 ? text : text.slice(0, colon);
    let value = colon === -1 ? '' : text.slice(colon + 1);
    if (value.startsWith(' ')) value = value.slice(1);
    if (field === 'event') name = value;
    else if (field === 'data') data.push(value);
  };

  return {
    /** @param {string} text the next piece of the stream */
    feed(text) {
      buffer += text;
      // A line ends at \n, \r\n or \r; a trailing \r may be the first half of \r\n, so it waits for the next piece
      const lines = buffer.split(/\r\n|\n|\r(?!$)/);
      buffer = lines.pop() ?? '';
      lines.forEach(readLine);
    },
    /** The stream ended: the event being built, if its last line was complete, is not lost. */
    end() {
      if (buffer !== '') readLine(buffer.replace(/\r$/, ''));
      buffer = '';
      dispatch();
    },
  };
}

/**
 * Read the response BODY to its end, calling ON_EVENT for each event. Rejects as the reader does (an abort, a lost
 * connection).
 * @param {ReadableStream<Uint8Array>} body
 * @param {(event: SseEvent) => void} onEvent
 */
export async function readSse(body, onEvent) {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  const parser = createSseParser(onEvent);
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    parser.feed(decoder.decode(value, { stream: true }));
  }
  parser.feed(decoder.decode());
  parser.end();
}
