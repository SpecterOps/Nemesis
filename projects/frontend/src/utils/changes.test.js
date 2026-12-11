import assert from 'node:assert/strict';
import { afterEach, beforeEach, describe, it, vi } from 'vitest';

import { setActiveProject } from './activeProject.js';
import { apiFetch } from './api.js';
import { onChangesOf, resetChangesForTests, subscribeToChanges } from './changes.js';
import { clearSession, setSession } from './session.js';

vi.mock('./api.js', () => ({ apiFetch: vi.fn() }));

const fetchMock = vi.mocked(apiFetch);
const FUTURE = new Date(Date.now() + 3600_000).toISOString();

// A stand-in for the browser document: only its visibility matters here
const doc = Object.assign(new EventTarget(), { visibilityState: 'visible' });
vi.stubGlobal('document', doc);

/** @param {'visible' | 'hidden'} state */
const setVisibility = (state) => {
  doc.visibilityState = state;
  doc.dispatchEvent(new Event('visibilitychange'));
};

/** @param {Partial<import('./changes.js').Changes>} [markers] */
const markers = (markers = {}) => ({ files: null, findings: 1, triage: 1, views: null, active_containers: 0, ...markers });

/** @param {unknown} value */
const event = (value) => `event: changes\ndata: ${JSON.stringify(value)}\n\n`;

/**
 * A server-sent-events response whose body the test writes to.
 */
function sseStream() {
  /** @type {ReadableStreamDefaultController<Uint8Array>} */
  let controller;
  let cancelled = false;
  const body = new ReadableStream({
    start(c) {
      controller = c;
    },
    cancel() {
      cancelled = true;
    },
  });
  const encoder = new TextEncoder();
  return {
    response: new Response(body, { status: 200, headers: { 'Content-Type': 'text/event-stream' } }),
    /** @param {string} text */
    send: (text) => controller.enqueue(encoder.encode(text)),
    /** @param {Uint8Array} bytes */
    sendBytes: (bytes) => controller.enqueue(bytes),
    end: () => controller.close(),
    get cancelled() {
      return cancelled;
    },
  };
}

/** @typedef {ReturnType<typeof sseStream>} SseStream */

/** @type {SseStream[]} */
let streams = [];

/** Every stream request is answered with a new stream the test controls (streams[n] for the nth request). */
const serveStreams = () => {
  fetchMock.mockImplementation(async () => {
    const stream = sseStream();
    streams.push(stream);
    return stream.response;
  });
};

// Let the stream's reads and the module's awaits run (fake timers leave setImmediate real)
const settle = () => new Promise((resolve) => setImmediate(resolve));

/** @param {number} ms */
const advance = async (ms) => {
  await vi.advanceTimersByTimeAsync(ms);
  await settle();
};

beforeEach(async () => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  streams = [];
  doc.visibilityState = 'visible';
  setSession({ token: 'nms_t', expires_at: FUTURE });
  setActiveProject('project-a');
  await settle();
  resetChangesForTests();
  fetchMock.mockReset();
  serveStreams();
});

afterEach(() => {
  resetChangesForTests();
  vi.useRealTimers();
});

describe('subscribeToChanges', () => {
  it('opens one stream with the event-stream request and delivers the first event to every listener', async () => {
    /** @type {unknown[]} */
    const first = [];
    /** @type {unknown[]} */
    const second = [];
    subscribeToChanges((c) => first.push(c));
    subscribeToChanges((c) => second.push(c));
    await settle();
    assert.equal(fetchMock.mock.calls.length, 1);
    assert.equal(fetchMock.mock.calls[0][0], '/api/data/changes/stream');
    assert.ok(fetchMock.mock.calls[0][1]?.signal instanceof AbortSignal);

    streams[0].send(event(markers()));
    await settle();
    assert.deepEqual(first, [markers()]);
    assert.deepEqual(second, [markers()]);
  });

  it('gives a late listener the latest markers at once, without another stream', async () => {
    subscribeToChanges(() => {});
    await settle();
    streams[0].send(event(markers({ findings: 7 })));
    await settle();

    /** @type {unknown[]} */
    const late = [];
    subscribeToChanges((c) => late.push(c));
    assert.deepEqual(late, [markers({ findings: 7 })]);
    await settle();
    assert.equal(fetchMock.mock.calls.length, 1);
  });

  it('parses events split across chunks, with \\r\\n endings, comments and several data lines', async () => {
    /** @type {unknown[]} */
    const seen = [];
    subscribeToChanges((c) => seen.push(c));
    await settle();
    const json = JSON.stringify(markers({ files: '2026-01-01T00:00:00Z' }));
    const split = json.indexOf(',') + 1;
    const text = `: ping 1\r\n\r\nevent: changes\r\ndata: ${json.slice(0, split)}\r\n`;
    // Split inside a field name, between a \r and its \n, and inside the JSON (which spans two data lines)
    streams[0].send(text.slice(0, 5));
    streams[0].send(text.slice(5, text.length - 1));
    await settle();
    streams[0].send(text.slice(text.length - 1));
    streams[0].send(`data: ${json.slice(split)}\r`);
    await settle();
    assert.deepEqual(seen, []);
    streams[0].send('\n\r\n');
    await settle();
    // Two data lines are joined with a newline, which JSON allows between tokens
    assert.deepEqual(seen, [markers({ files: '2026-01-01T00:00:00Z' })]);

    // An event of another type, a comment alone and bad JSON are ignored
    streams[0].send('event: other\ndata: {}\n\n: ping 2\n\nevent: changes\ndata: not json\n\n');
    await settle();
    assert.equal(seen.length, 1);
  });

  it('decodes a multi-byte character split across chunks', async () => {
    /** @type {unknown[]} */
    const seen = [];
    subscribeToChanges((c) => seen.push(c));
    await settle();
    const bytes = new TextEncoder().encode(event(markers({ files: 'é' })));
    const cut = bytes.indexOf(0xc3) + 1; // between the two bytes of é
    streams[0].sendBytes(bytes.slice(0, cut));
    await settle();
    streams[0].sendBytes(bytes.slice(cut));
    await settle();
    assert.deepEqual(seen, [markers({ files: 'é' })]);
  });

  it('closes the stream when the last listener leaves', async () => {
    const stopA = subscribeToChanges(() => {});
    const stopB = subscribeToChanges(() => {});
    await settle();
    stopA();
    await settle();
    assert.equal(streams[0].cancelled, false);
    stopB();
    await settle();
    assert.equal(fetchMock.mock.calls[0][1]?.signal?.aborted, true);
    assert.equal(streams[0].cancelled, true);
    // ...and does not reconnect
    await advance(60_000);
    assert.equal(fetchMock.mock.calls.length, 1);
  });

  it('opens no stream while signed out', async () => {
    clearSession();
    subscribeToChanges(() => {});
    await advance(60_000);
    assert.equal(fetchMock.mock.calls.length, 0);
    // Signing out forgot the project: the stream waits for the next user's too
    setSession({ token: 'nms_u', expires_at: FUTURE });
    await settle();
    assert.equal(fetchMock.mock.calls.length, 0);
    setActiveProject('project-a');
    await settle();
    assert.equal(fetchMock.mock.calls.length, 1);
  });
});

describe('reconnecting', () => {
  it('reconnects after the server ends the stream, backing off and starting over once an event arrives', async () => {
    subscribeToChanges(() => {});
    await settle();
    streams[0].end();
    await settle();
    await advance(999);
    assert.equal(fetchMock.mock.calls.length, 1);
    await advance(1);
    assert.equal(fetchMock.mock.calls.length, 2);

    // Ended again without an event: the wait doubles
    streams[1].end();
    await settle();
    await advance(1_999);
    assert.equal(fetchMock.mock.calls.length, 2);
    await advance(1);
    assert.equal(fetchMock.mock.calls.length, 3);

    // An event resets the wait
    streams[2].send(event(markers()));
    streams[2].end();
    await settle();
    await advance(1_000);
    assert.equal(fetchMock.mock.calls.length, 4);
  });

  it('caps the wait between attempts', async () => {
    fetchMock.mockImplementation(async () => new Response('down', { status: 502 }));
    subscribeToChanges(() => {});
    await settle();
    // 1 + 2 + 4 + 8 + 15 + 15 s
    for (const wait of [1_000, 2_000, 4_000, 8_000, 15_000, 15_000]) await advance(wait);
    assert.equal(fetchMock.mock.calls.length, 7);
  });

  it('reconnects after a refused response or a network error', async () => {
    fetchMock.mockImplementationOnce(async () => new Response('{}', { status: 503 }));
    fetchMock.mockImplementationOnce(async () => {
      throw new TypeError('Failed to fetch');
    });
    /** @type {unknown[]} */
    const seen = [];
    subscribeToChanges((c) => seen.push(c));
    await settle();
    await advance(1_000);
    assert.equal(fetchMock.mock.calls.length, 2);
    await advance(2_000);
    assert.equal(fetchMock.mock.calls.length, 3);
    streams[0].send(event(markers()));
    await settle();
    assert.deepEqual(seen, [markers()]);
  });

  it('treats a silent stream as dead, but not one that sends keep-alives', async () => {
    subscribeToChanges(() => {});
    await settle();
    // Keep-alives every 15 s keep it open
    for (let i = 0; i < 4; i++) {
      await advance(15_000);
      streams[0].send(': ping\n\n');
      await settle();
    }
    assert.equal(streams[0].cancelled, false);
    assert.equal(fetchMock.mock.calls.length, 1);

    await advance(45_000);
    assert.equal(streams[0].cancelled, true);
    await advance(1_000);
    assert.equal(fetchMock.mock.calls.length, 2);
  });

  it('never runs two streams at once', async () => {
    subscribeToChanges(() => {});
    await settle();
    setVisibility('visible');
    subscribeToChanges(() => {});
    await settle();
    assert.equal(fetchMock.mock.calls.length, 1);
  });
});

describe('onChangesOf', () => {
  it('fires when a watched marker moves, not for the baseline or other markers', async () => {
    let fired = 0;
    onChangesOf(['findings', 'triage'], () => (fired += 1));
    await settle();
    streams[0].send(event(markers()));
    await settle();
    assert.equal(fired, 0);
    streams[0].send(event(markers({ views: 9 })));
    await settle();
    assert.equal(fired, 0);
    streams[0].send(event(markers({ views: 9, triage: 2 })));
    await settle();
    assert.equal(fired, 1);
  });

  it('closes the stream while the tab is hidden and, back, fires for what moved meanwhile', async () => {
    let fired = 0;
    onChangesOf(['findings'], () => (fired += 1));
    await settle();
    streams[0].send(event(markers()));
    await settle();

    setVisibility('hidden');
    await settle();
    assert.equal(streams[0].cancelled, true);
    await advance(60_000);
    assert.equal(fetchMock.mock.calls.length, 1);

    setVisibility('visible');
    await settle();
    assert.equal(fetchMock.mock.calls.length, 2);
    // The new connection's first event is the current markers: a finding arrived while away
    streams[1].send(event(markers({ findings: 2 })));
    await settle();
    assert.equal(fired, 1);
  });

  it('back from a hidden tab, does not fire when nothing moved', async () => {
    let fired = 0;
    onChangesOf(['findings'], () => (fired += 1));
    await settle();
    streams[0].send(event(markers()));
    await settle();
    setVisibility('hidden');
    setVisibility('visible');
    await settle();
    streams[1].send(event(markers()));
    await settle();
    assert.equal(fired, 0);
  });

  for (const [what, change] of /** @type {const} */ ([
    ['project', () => setActiveProject('project-b')],
    ['session', () => setSession({ token: 'nms_other', expires_at: FUTURE })],
  ])) {
    it(`reopens the stream on a ${what} switch and takes its first markers as a new baseline`, async () => {
      let fired = 0;
      /** @type {unknown[]} */
      const seen = [];
      onChangesOf(['findings'], () => (fired += 1));
      await settle();
      streams[0].send(event(markers()));
      await settle();

      change();
      await settle();
      assert.equal(streams[0].cancelled, true);
      assert.equal(fetchMock.mock.calls.length, 2);
      // The old markers are forgotten: a new listener waits for the new project's
      subscribeToChanges((c) => seen.push(c));
      assert.deepEqual(seen, []);

      streams[1].send(event(markers({ findings: 50 })));
      await settle();
      assert.equal(fired, 0);
      assert.deepEqual(seen, [markers({ findings: 50 })]);
      streams[1].send(event(markers({ findings: 51 })));
      await settle();
      assert.equal(fired, 1);
    });
  }

  it("ignores a superseded stream's events and never reconnects it", async () => {
    /** @type {unknown[]} */
    const seen = [];
    subscribeToChanges((c) => seen.push(c));
    await settle();
    const old = streams[0];
    // The old stream's body ignores the abort (as if already buffered): its events must still be dropped
    setActiveProject('project-b');
    await settle();
    try {
      old.send(event(markers({ findings: 99 })));
    } catch {
      // Already cancelled
    }
    await settle();
    assert.deepEqual(seen, []);
    // (less than the liveness limit, which would reopen the current one)
    await advance(30_000);
    assert.equal(fetchMock.mock.calls.length, 2);
  });

  it('drops events of a response that arrives after a switch', async () => {
    /** @type {(response: Response) => void} */
    let answer = () => {};
    fetchMock.mockImplementationOnce(() => new Promise((resolve) => (answer = resolve)));
    /** @type {unknown[]} */
    const seen = [];
    subscribeToChanges((c) => seen.push(c));
    await settle();
    setActiveProject('project-b');
    await settle();
    assert.equal(fetchMock.mock.calls.length, 2);

    const late = sseStream();
    answer(late.response);
    await settle();
    try {
      late.send(event(markers({ findings: 99 })));
    } catch {
      // Already cancelled
    }
    await settle();
    assert.deepEqual(seen, []);
    // The late response is closed, not read or reconnected
    assert.equal(late.cancelled, true);
    // (less than the liveness limit, which would reopen the current one)
    await advance(30_000);
    assert.equal(fetchMock.mock.calls.length, 2);
  });
});
