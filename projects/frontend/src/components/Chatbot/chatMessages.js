// What the chat shows, and how a turn's events and the stored turns become it, and what each refusal or error says in
// words. No imports, so it runs in any test.

/**
 * A tool the chatbot called, as a line in its message: the name and a short summary of the arguments, never a result.
 * @typedef {{ kind: 'tool', id: string, tool: string, args: string, state: 'running' | 'done' | 'failed' }} ToolLine
 */

/**
 * Text the chatbot wrote before a tool call: a working note.
 * @typedef {{ kind: 'note', text: string }} NoteLine
 */

/**
 * What the chatbot did before its answer, in order: its working notes and tool calls.
 * @typedef {NoteLine | ToolLine} Step
 */

/**
 * A message of the chat as shown. An assistant message has STEPS (what it did before answering) and CONTENT, the
 * answer: while streaming, the text written since the last tool call (it becomes a note if a tool call follows). One
 * that ended in an error has it. PENDINGBREAK (live streams only): a model request ended, so the next text starts a
 * new paragraph.
 * @typedef {{ role: 'user' | 'assistant', content: string, steps?: Step[], error?: { message: string, detail?: string }, pendingBreak?: boolean }} ChatMessage
 */

/**
 * The stored turns as the messages they show: the question, then the answer with the steps before it. A turn from a
 * service without steps shows its reply as the answer and its tools as the steps. A tool without an outcome in a
 * stored turn was cut off with it: it shows as failed.
 * @param {import('./chatApi.js').StoredTurn[]} turns
 * @returns {ChatMessage[]}
 */
export function messagesFromTurns(turns) {
  return turns.flatMap((turn, index) => {
    /** @type {Step[]} */
    const steps = turn.steps
      ? turn.steps.map((step, n) =>
          step.kind === 'note'
            ? { kind: 'note', text: step.text }
            : { kind: 'tool', id: step.id ?? `${index}-${n}`, tool: step.tool, args: step.args ?? '', state: step.ok === true ? 'done' : 'failed' })
      : (turn.tools ?? []).map((t, n) => ({
          kind: 'tool',
          id: t.id ?? `${index}-${n}`,
          tool: t.tool,
          args: t.args ?? '',
          state: t.ok === true ? 'done' : 'failed',
        }));
    /** @type {ChatMessage} */
    const answer = { role: 'assistant', content: (turn.steps ? turn.answer : turn.reply) ?? '', steps };
    if (turn.status === 'failed') answer.error = errorOfTurn(turn.error_code, turn.error ?? undefined);
    return [{ role: 'user', content: turn.message }, answer];
  });
}

/**
 * The messages after a stream event for the answer being written (the last message). Text is the answer so far; a tool
 * call after it makes that text a working note (so the answer is the text after the last tool call). Any other event,
 * or one without what it needs, changes nothing.
 * @param {ChatMessage[]} messages
 * @param {string} event
 * @param {unknown} data
 * @returns {ChatMessage[]}
 */
export function applyStreamEvent(messages, event, data) {
  const last = messages[messages.length - 1];
  if (!last || last.role !== 'assistant' || typeof data !== 'object' || data === null) return messages;
  const d = /** @type {Record<string, unknown>} */ (data);
  /** @param {ChatMessage} next */
  const replace = (next) => [...messages.slice(0, -1), next];
  const steps = last.steps ?? [];
  // Text of one model request and text of the next are separate paragraphs
  const marked = (/** @type {ChatMessage} */ next) => (next.content && !next.pendingBreak ? { ...next, pendingBreak: true } : next);
  if (event === 'text' && typeof d.delta === 'string') {
    if (d.delta === '') return messages;
    const { pendingBreak, ...rest } = last;
    return replace({ ...rest, content: pendingBreak && last.content ? `${last.content}\n\n${d.delta}` : last.content + d.delta });
  }
  if (event === 'usage') {
    const next = marked(last);
    return next === last ? messages : replace(next);
  }
  if (event === 'tool_start' && typeof d.tool === 'string') {
    const id = typeof d.id === 'string' ? d.id : `${steps.length}`;
    /** @type {ToolLine} */
    const line = { kind: 'tool', id, tool: d.tool, args: typeof d.args === 'string' ? d.args : '', state: 'running' };
    const rest = { ...last };
    delete rest.pendingBreak;
    // The text before this call is a working note
    const before = last.content.trim() ? [...steps, /** @type {NoteLine} */ ({ kind: 'note', text: last.content })] : steps;
    return replace({ ...rest, content: '', steps: [...before, line] });
  }
  if (event === 'tool_end' && typeof d.id === 'string') {
    return replace({ ...last, steps: steps.map((t) => (t.kind === 'tool' && t.id === d.id ? { ...t, state: d.ok === true ? 'done' : 'failed' } : t)) });
  }
  return messages;
}

// What a turn's error says, by its code (the `error` event and a failed stored turn)
const ERROR_TEXT = {
  model: 'The model failed to answer.',
  tool: 'A tool the chatbot used failed.',
  limit: 'This message used up its limits (model requests, tool calls, tokens or time) before there was an answer. Try a narrower question.',
  budget_exceeded: "The chatbot's budget is spent. Ask an administrator.",
  unavailable: 'The chatbot is disabled or paused. An administrator can turn it on under Settings > Agents.',
  cancelled: 'The answer was cancelled.',
  internal: 'The chatbot failed.',
  stream_lost: 'The connection was lost while the chatbot was answering.',
};

/**
 * The words for a turn that failed.
 * @param {string | null | undefined} code
 * @param {string | undefined} serverMessage the service's own text, kept as the detail
 * @returns {{ message: string, detail?: string }}
 */
export function errorOfTurn(code, serverMessage) {
  const known = code && Object.hasOwn(ERROR_TEXT, code) ? ERROR_TEXT[/** @type {keyof typeof ERROR_TEXT} */ (code)] : undefined;
  const message = known ?? serverMessage ?? 'The chatbot failed.';
  return serverMessage && serverMessage !== message ? { message, detail: serverMessage } : { message };
}

// What a refusal before the stream says, by its code
const REFUSAL_TEXT = {
  context_full: 'This chat is full. Start a new chat, or a new chat from a summary of this one.',
  turn_in_progress: 'This chat is still answering a message. Wait for it to finish.',
  unavailable: 'The chatbot is disabled or paused. An administrator can turn it on under Settings > Agents.',
  budget_exceeded: "The chatbot's budget is spent. Ask an administrator.",
  busy: 'The chatbot is answering as many messages as it may at once. Try again in a moment.',
  not_found: 'This chat no longer exists.',
};

/**
 * The words for a request the chat API refused. Without a known code (a 422, a gateway error) the service's own
 * explanation stands.
 * @param {{ status?: number, code?: string, message: string }} refusal
 */
export function refusalText({ status, code, message }) {
  if (code && Object.hasOwn(REFUSAL_TEXT, code)) return REFUSAL_TEXT[/** @type {keyof typeof REFUSAL_TEXT} */ (code)];
  if (status === 422) return "That message can't be sent: it is empty, or over 32,000 characters.";
  return message;
}

/**
 * Whether the chat API's refusal has words of its own (a known code, or an invalid message): else it is a failure of
 * another kind (a gateway error, a server error) that a page reports with what it was doing.
 * @param {{ status?: number, code?: string }} refusal
 */
export const hasRefusalText = ({ status, code }) => status === 422 || Boolean(code && Object.hasOwn(REFUSAL_TEXT, code));
