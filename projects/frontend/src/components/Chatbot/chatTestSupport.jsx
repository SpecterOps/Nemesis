// Shared by the chat tests: a stubbed chat API (one route table), SSE bodies, and chat fixtures. Not a test file.
import { vi } from 'vitest';

/** @param {number} status @param {unknown} body */
export const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

/** @param {string} event @param {unknown} data */
export const frame = (event, data) => `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;

/**
 * An event stream the test feeds as it goes: push() sends text, close() ends it, fail() breaks it.
 * @returns {{ response: Response, push: (text: string) => void, close: () => void, fail: (e: Error) => void }}
 */
export function liveStream() {
  const encoder = new TextEncoder();
  /** @type {ReadableStreamDefaultController<Uint8Array>} */
  let controller = /** @type {never} */ (null);
  const body = new ReadableStream({ start(c) { controller = c; } });
  return {
    response: new Response(body, { status: 200, headers: { 'Content-Type': 'text/event-stream' } }),
    push: (text) => controller.enqueue(encoder.encode(text)),
    close: () => controller.close(),
    fail: (e) => controller.error(e),
  };
}

/** A finished event stream of FRAMES (strings). @param {string[]} frames */
export function sseResponse(frames) {
  return new Response(frames.join(''), { status: 200, headers: { 'Content-Type': 'text/event-stream' } });
}

/** @param {Record<string, unknown>} [more] a chat as GET /api/chat/sessions/{id} answers */
export function chat(more = {}) {
  return {
    id: 's1', project_id: 'p1', title: 'Which hosts have SSH keys?', context: null, from_summary: false,
    totals: { input_tokens: 1000, output_tokens: 200, cost: 0.5, cost_estimated: false, cost_incomplete: false },
    last_context_tokens: 1000, max_context_tokens: 200_000, context_full: false, connectors_withheld: null,
    created_at: '2026-12-16T10:00:00Z', updated_at: '2026-12-16T10:00:00Z',
    messages: [
      { sequence: 1, status: 'succeeded', message: 'Which hosts have SSH keys?', reply: 'Two hosts: **web01** and db02.', answer: 'Two hosts: **web01** and db02.', steps: [{ kind: 'tool', id: 't1', tool: 'search_findings', args: 'category=credential', ok: true }], tools: [{ id: 't1', tool: 'search_findings', args: 'category=credential', ok: true }], usage: {}, error_code: null, error: null },
    ],
    ...more,
  };
}

/** @param {string} id @param {string} title @param {Record<string, unknown>} [more] */
export const summary = (id, title, more = {}) => ({
  id, project_id: 'p1', title, context: null, from_summary: false, updated_at: '2026-12-16T10:00:00Z', ...more,
});

/** The URL a fetch was given. @param {RequestInfo | URL} input */
export const urlOf = (input) => (typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);

/**
 * Route the stubbed apiFetch to HANDLERS, keyed "METHOD /path" (the query string left out); anything else is a 404.
 * @param {typeof import('@/utils/api').apiFetch} apiFetch a vi.fn
 * @param {Record<string, (url: string, init?: RequestInit) => Response | Promise<Response>>} handlers
 */
export function routeApi(apiFetch, handlers) {
  vi.mocked(apiFetch).mockImplementation(async (input, init) => {
    const url = urlOf(input);
    const key = `${init?.method ?? 'GET'} ${url.split('?')[0]}`;
    const handler = handlers[key];
    return handler ? handler(url, init) : json(404, { detail: `unexpected ${key}` });
  });
}

/** The JSON body of a stubbed request. @param {RequestInit | undefined} init */
export const bodyOf = (init) => JSON.parse(typeof init?.body === 'string' ? init.body : '');
