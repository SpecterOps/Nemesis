import { ArrowUp, Bot, Link2Off, List, Loader2 } from 'lucide-react';
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';

import { Button } from '@/components/Access/shared';
import AssistantsWarning from '@/components/shared/AssistantsWarning';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { useUser } from '@/contexts/UserContext';
import { reportFailure } from '@/utils/failure';
import { createChat, getChat, sendChatMessage, TURN_POLL_MS } from './chatApi.js';
import { applyStreamEvent, errorOfTurn, hasRefusalText, messagesFromTurns, refusalText } from './chatMessages.js';
import { readSse } from './chatSse.js';
import { contextState } from './chatUsage.js';
import ChatList from './ChatList';
import ChatUsageBar, { ContextBar } from './ChatUsageBar';
import ExampleQueries from './ExampleQueries';
import MessageBubble from './MessageBubble';
import { fitTextarea } from './textareaGrow.js';

/** @import { ChatSession } from './chatApi.js' */
/** @import { ChatMessage } from './chatMessages.js' */
/** @import { Failure } from '@/utils/failure' */

/** The longest message the chat takes */
const MAX_MESSAGE_CHARS = 32000;

const WITHHELD_NOTE = 'Connector tools are off for the rest of this chat because it read file content. Start a new chat to use them again.';
const WITHHELD_FROM_SUMMARY = 'A new chat from a summary of this one keeps them off: the summary carries what this chat read.';

/**
 * The session after a `usage` or `done` event: the totals and the size of the last request.
 * @param {ChatSession} session
 * @param {unknown} data
 * @returns {ChatSession}
 */
function withUsage(session, data) {
  if (typeof data !== 'object' || data === null) return session;
  const d = /** @type {Record<string, any>} */ (data);
  return {
    ...session,
    totals: typeof d.totals === 'object' && d.totals !== null ? d.totals : session.totals,
    last_context_tokens: typeof d.context_tokens === 'number' ? d.context_tokens : session.last_context_tokens,
    max_context_tokens: typeof d.max_context_tokens === 'number' ? d.max_context_tokens : session.max_context_tokens,
    context_full: typeof d.context_full === 'boolean' ? d.context_full : session.context_full,
  };
}

/** @param {{ context: { kind: string, id: string | number }, label: string | undefined }} props */
const ContextLine = ({ context, label }) => (
  <p className="text-xs text-gray-600 dark:text-gray-400">
    About {context.kind}{' '}
    {context.kind === 'file' ? (
      <Link to={`/files/${encodeURIComponent(String(context.id))}`} className="text-blue-600 dark:text-blue-400 hover:underline break-all">{label ?? context.id}</Link>
    ) : (
      <span className="font-medium break-all">{label ?? `#${context.id}`}</span>
    )}
  </p>
);

const ChatbotPage = () => {
  const { sessionId } = useParams();
  const navigate = useNavigate();
  const location = useLocation();
  const { activeProject, projectId } = useUser();
  // A chat opened from a page is named in the header by what the page knew (the file's name), else by the label the
  // service stored with the chat
  const stateLabel = /** @type {{ contextLabel?: string } | null} */ (location.state)?.contextLabel;

  const [session, setSession] = useState(/** @type {ChatSession | null} */ (null));
  const [messages, setMessages] = useState(/** @type {ChatMessage[]} */ ([]));
  const [loading, setLoading] = useState(Boolean(sessionId));
  const [unavailable, setUnavailable] = useState(false);
  const [currentMessage, setCurrentMessage] = useState('');
  const [isStreaming, setIsStreaming] = useState(false);
  const [summarizing, setSummarizing] = useState(false);
  // A turn of the loaded chat is being answered on the server (this page isn't streaming it): read again until done
  const [answering, setAnswering] = useState(false);
  const [error, setError] = useState(/** @type {Failure | null} */ (null));
  const [listRefresh, setListRefresh] = useState(0);
  const [showList, setShowList] = useState(false);

  const messagesEndRef = useRef(/** @type {HTMLDivElement | null} */ (null));
  const abortControllerRef = useRef(/** @type {AbortController | null} */ (null));
  const textareaRef = useRef(/** @type {HTMLTextAreaElement | null} */ (null));
  // The chat the state holds: a chat the page made itself is not read back from the API when the address follows it
  const heldId = useRef(/** @type {string | null} */ (null));

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages]);

  // Leaving the page stops reading a reply still streaming; the turn finishes on the server and the chat shows it when
  // opened again
  useEffect(() => () => abortControllerRef.current?.abort(), []);

  // The chat the address names: read from the API, or empty for a new one
  useEffect(() => {
    if ((sessionId ?? null) === heldId.current) return undefined;
    abortControllerRef.current?.abort();
    heldId.current = null;
    setSession(null);
    setMessages([]);
    setError(null);
    setIsStreaming(false);
    setAnswering(false);
    setUnavailable(false);
    setShowList(false);
    if (!sessionId) {
      // eslint-disable-next-line react-hooks/set-state-in-effect -- another chat starts from a clean page
      setLoading(false);
      return undefined;
    }
    setLoading(true);
    const controller = new AbortController();
    void (async () => {
      try {
        const chat = await getChat(sessionId, controller.signal);
        if (controller.signal.aborted) return;
        if (chat.project_id && projectId && chat.project_id !== projectId) {
          setUnavailable(true);
          return;
        }
        heldId.current = chat.id;
        setSession(chat);
        setMessages(messagesFromTurns(chat.messages ?? []));
        setAnswering(Boolean(chat.turn_running));
      } catch (e) {
        if (controller.signal.aborted) return;
        if (/** @type {{ code?: string }} */ (e).code === 'not_found') setUnavailable(true);
        else setError(reportFailure(e, "Couldn't load the chat"));
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    })();
    return () => controller.abort();
  }, [sessionId, projectId]);

  // While a turn is answered elsewhere: read the chat every few seconds until it is done, then show the stored answer
  useEffect(() => {
    const id = session?.id;
    if (!answering || !id) return undefined;
    let stopped = false;
    /** @type {ReturnType<typeof setTimeout> | undefined} */
    let timer;
    const poll = async () => {
      try {
        const chat = await getChat(id);
        if (stopped || heldId.current !== id) return;
        if (!chat.turn_running) {
          setSession(chat);
          setMessages(messagesFromTurns(chat.messages ?? []));
          setAnswering(false);
          setListRefresh((n) => n + 1);
          return;
        }
      } catch (e) {
        if (stopped) return;
        if (/** @type {{ code?: string }} */ (e).code === 'not_found') {
          setUnavailable(true);
          setAnswering(false);
          return;
        }
        // Anything else is a hiccup: the next read tries again
      }
      if (!stopped) timer = setTimeout(() => void poll(), TURN_POLL_MS);
    };
    timer = setTimeout(() => void poll(), TURN_POLL_MS);
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [answering, session?.id]);

  // The box fits its text: one line, up to a few, then it scrolls
  useLayoutEffect(() => {
    if (textareaRef.current) fitTextarea(textareaRef.current);
  }, [currentMessage]);

  // Refocus the input after an answer
  useEffect(() => {
    if (!isStreaming && messages.length > 0) {
      const timer = setTimeout(() => textareaRef.current?.focus(), 100);
      return () => clearTimeout(timer);
    }
    return undefined;
  }, [isStreaming, messages.length]);

  // Read chat ID again: its numbers always, and its messages when REPLACE (after a stream was lost). Resolves with how
  // many turns it holds, null when it couldn't be read
  const reload = useCallback(async (/** @type {string} */ id, /** @type {boolean} */ replace) => {
    try {
      const chat = await getChat(id);
      if (heldId.current !== id) return null;
      setSession((current) => (replace || !current ? chat : { ...chat, messages: undefined }));
      if (replace) {
        setMessages(messagesFromTurns(chat.messages ?? []));
        setAnswering(Boolean(chat.turn_running));
      }
      return chat.messages?.length ?? 0;
    } catch (e) {
      if (heldId.current === id) setError(reportFailure(e, "Couldn't reload the chat"));
      return null;
    }
  }, []);

  /** @param {string} text */
  const sendMessage = async (text) => {
    const message = text.trim();
    if (!message || isStreaming || session?.context_full || message.length > MAX_MESSAGE_CHARS) return;

    setError(null);
    setIsStreaming(true);
    const controller = new AbortController();
    abortControllerRef.current = controller;
    const live = () => !controller.signal.aborted;
    /** @type {string | null} */
    let id = session?.id ?? null;
    let streamStarted = false;
    const turnsBefore = messages.length / 2;

    try {
      if (!id) {
        // The first message makes the chat, so a page opened and left makes none
        const created = await createChat({});
        if (!live()) return;
        id = created.id;
        heldId.current = id;
        setSession(created);
        setListRefresh((n) => n + 1);
        void navigate(`/chatbot/${encodeURIComponent(id)}`, { replace: true });
      }

      const response = await sendChatMessage(id, message, controller.signal);
      if (!live()) return;
      if (!response.body) throw new Error('The response had no body');
      streamStarted = true;
      setCurrentMessage('');
      setMessages((prev) => [...prev, { role: 'user', content: message }, { role: 'assistant', content: '', steps: [] }]);

      let finished = false;
      /** @type {{ code?: string, message?: string } | null} */
      let failure = null;
      await readSse(response.body, ({ event, data }) => {
        if (!live()) return;
        if (event === 'text' || event === 'tool_start' || event === 'tool_end') {
          setMessages((prev) => applyStreamEvent(prev, event, data));
        } else if (event === 'usage') {
          // A usage event ends a model request: the next text is a new paragraph
          setMessages((prev) => applyStreamEvent(prev, event, data));
          setSession((s) => (s ? withUsage(s, data) : s));
        } else if (event === 'connectors_withheld') {
          const reason = /** @type {{ reason?: unknown } | null} */ (data)?.reason;
          setSession((s) => (s && !s.connectors_withheld ? { ...s, connectors_withheld: { at: null, reason: typeof reason === 'string' ? reason : null } } : s));
        } else if (event === 'done') {
          finished = true;
          setSession((s) => (s ? withUsage(s, data) : s));
        } else if (event === 'error') {
          failure = /** @type {{ code?: string, message?: string }} */ (data ?? {});
        }
      });
      if (!live()) return;

      const lost = failure === null && !finished;
      const lostStream = lost || /** @type {{ code?: string } | null} */ (failure)?.code === 'stream_lost';
      if (lostStream) {
        // The turn goes on in the service and is stored: the chat is read again from there
        const turns = await reload(id, true);
        if (live() && turns !== null && turns <= turnsBefore) {
          setError({ message: 'The connection was lost while the chatbot was answering. The answer may still be on its way: open this chat again in a moment.' });
        }
      } else if (failure) {
        const { code, message: text_ } = /** @type {{ code?: string, message?: string }} */ (failure);
        setMessages((prev) => {
          const last = prev[prev.length - 1];
          return last?.role === 'assistant' ? [...prev.slice(0, -1), { ...last, error: errorOfTurn(code, text_) }] : prev;
        });
        void reload(id, false);
      }
    } catch (err) {
      if (!live()) return;
      const refusal = /** @type {{ name?: string, status?: number, code?: string, message: string }} */ (err);
      if (refusal.name === 'ChatRefusal' && !streamStarted) {
        // Refused before the turn started: nothing was added to the chat, and the text stays in the box
        setError(hasRefusalText(refusal) ? { message: refusalText(refusal) } : reportFailure(err, "Couldn't get an answer from the chatbot"));
        if (refusal.code === 'context_full') setSession((s) => (s ? { ...s, context_full: true } : s));
        if (refusal.code === 'not_found') setUnavailable(true);
      } else if (id && streamStarted) {
        // The connection failed mid-answer: what the service stored is the truth
        setError(reportFailure(err, "Couldn't read the chatbot's answer"));
        void reload(id, true);
      } else {
        setError(reportFailure(err, "Couldn't get an answer from the chatbot"));
      }
    } finally {
      if (live()) {
        setIsStreaming(false);
        setListRefresh((n) => n + 1);
      }
      if (abortControllerRef.current === controller) abortControllerRef.current = null;
    }
  };

  const newChat = () => {
    void navigate('/chatbot');
  };

  const newChatFromSummary = async () => {
    if (!session || summarizing) return;
    setSummarizing(true);
    setError(null);
    try {
      const created = await createChat({ from_session: session.id });
      setListRefresh((n) => n + 1);
      void navigate(`/chatbot/${encodeURIComponent(created.id)}`);
    } catch (e) {
      const refusal = /** @type {{ name?: string, status?: number, code?: string, message: string }} */ (e);
      setError(hasRefusalText(refusal) ? { message: refusalText(refusal) } : reportFailure(e, "Couldn't start a chat from a summary"));
    } finally {
      setSummarizing(false);
    }
  };

  /** @param {{ preventDefault: () => void }} e a form submit, or Enter in the box */
  const handleSubmit = (e) => {
    e.preventDefault();
    void sendMessage(currentMessage);
  };

  /** @param {React.KeyboardEvent<HTMLTextAreaElement>} e */
  const handleKeyDown = (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSubmit(e);
    }
  };

  const full = Boolean(session?.context_full) || (session ? contextState(session.last_context_tokens, session.max_context_tokens).level === 'full' : false);
  const withheld = Boolean(session?.connectors_withheld);
  const busy = isStreaming || summarizing || answering;
  const inputOff = busy || full || loading || unavailable;
  const contextLabel = stateLabel ?? session?.context?.label;

  return (
    <div className="flex h-[calc(100dvh-4rem)] md:h-[calc(100vh-1rem)] max-w-7xl mx-auto px-4 pt-4 pb-2 gap-4">
      <aside className={`${showList ? 'flex' : 'hidden'} md:flex w-full md:w-64 shrink-0 flex-col min-h-0`}>
        <ChatList projectId={projectId} activeId={sessionId} refresh={listRefresh} onNew={newChat} onDeleted={(id) => { if (id === sessionId) newChat(); }} />
      </aside>

      <section className={`${showList ? 'hidden md:flex' : 'flex'} flex-1 min-w-0 flex-col`}>
        {/* Header */}
        <div className="flex flex-wrap gap-2 items-center justify-between mb-2 pb-2 border-b border-gray-200 dark:border-gray-700">
          <div className="flex items-center gap-3 min-w-0 max-w-full flex-1">
            <Bot className="w-5 h-5 text-blue-500 shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <h1 className="text-lg font-semibold leading-tight text-gray-800 dark:text-white truncate">{session?.title.trim() || 'Chatbot'}</h1>
              {session?.context && <ContextLine context={session.context} label={contextLabel} />}
              {session?.from_summary && <p className="text-xs text-gray-500 dark:text-gray-400">Started from a summary of an earlier chat</p>}
            </div>
          </div>
          <button
            type="button"
            onClick={() => setShowList(true)}
            className="md:hidden flex items-center gap-1 px-2.5 py-1 text-sm rounded-lg bg-gray-200 dark:bg-gray-700 text-gray-800 dark:text-gray-200"
          >
            <List className="w-4 h-4" aria-hidden="true" /> Chats
          </button>
        </div>

        {/* Scrollable content */}
        <div className="flex-1 overflow-y-auto overflow-x-hidden space-y-4 min-h-0 min-w-0">
          {/* What the chatbot leaves out: it reads only what the user may read in the project */}
          <AssistantsWarning missing={activeProject?.assistants_missing ?? []} what="The chatbot" />

          {error && <ErrorNotice message={error.message} details={error.details} onDismiss={() => setError(null)} />}

          {unavailable && (
            <div role="alert" className="flex items-start gap-3 rounded-md border border-gray-200 dark:border-gray-700 p-4 text-sm text-gray-700 dark:text-gray-300">
              <Link2Off className="w-5 h-5 shrink-0 text-gray-400" aria-hidden="true" />
              <div className="space-y-2">
                <p>This chat isn&apos;t available: it was deleted, it is in another project, or it isn&apos;t yours.</p>
                <Button kind="primary" onClick={newChat}>New chat</Button>
              </div>
            </div>
          )}

          {loading && <p className="px-2 text-sm text-gray-500 dark:text-gray-400">Loading chat...</p>}

          {!loading && !unavailable && messages.length === 0 && (
            <ExampleQueries onExampleClick={setCurrentMessage} />
          )}

          <div className="space-y-4 px-2">
            {messages.map((msg, idx) => (
              <MessageBubble
                // eslint-disable-next-line react/no-array-index-key -- messages have no id; the list only grows at the end
                key={idx}
                message={msg}
                isStreaming={isStreaming && idx === messages.length - 1}
              />
            ))}
            <div ref={messagesEndRef} />
          </div>
        </div>

        {/* The input: the context bar along its top edge, the send button inside it, a status line below */}
        <form onSubmit={handleSubmit} className="flex-shrink-0 pt-2 pb-3">
          <div className="flex flex-wrap items-end gap-2">
            <div className={`relative min-w-0 flex-1 basis-60 overflow-hidden rounded-lg border border-gray-300 focus-within:ring-2 focus-within:ring-blue-500 dark:border-gray-600 ${inputOff ? 'bg-gray-100 dark:bg-gray-800' : 'bg-white dark:bg-gray-700'}`}>
              {session && <ContextBar contextTokens={session.last_context_tokens} maxContextTokens={session.max_context_tokens} />}
              <textarea
                ref={textareaRef}
                value={currentMessage}
                onChange={(e) => setCurrentMessage(e.target.value)}
                onKeyDown={handleKeyDown}
                placeholder={full ? 'This chat is full' : 'Ask a question about your data\u2026 (Shift+Enter for a new line)'}
                aria-label="Message"
                maxLength={MAX_MESSAGE_CHARS}
                disabled={inputOff}
                rows={1}
                className="block w-full resize-none border-0 bg-transparent py-2.5 pl-3 pr-12 text-base leading-6 text-gray-900 placeholder-gray-500 focus:outline-none focus:ring-0 disabled:cursor-not-allowed dark:text-white dark:placeholder-gray-400"
              />
              <button
                type="submit"
                aria-label={isStreaming || answering ? 'Answering...' : 'Send'}
                title={isStreaming || answering ? 'The chatbot is answering. Leaving the page does not stop it: the answer is kept in the chat.' : 'Send (Enter)'}
                disabled={!currentMessage.trim() || inputOff}
                className="absolute bottom-1.5 right-1.5 flex h-8 w-8 items-center justify-center rounded-md bg-blue-600 text-white transition-colors hover:bg-blue-700 disabled:cursor-not-allowed disabled:bg-gray-400 dark:disabled:bg-gray-600"
              >
                {isStreaming || answering ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <ArrowUp className="h-4 w-4" aria-hidden="true" />}
              </button>
            </div>
            {full && (
              <div className="flex shrink-0 flex-wrap items-center gap-2">
                <Button kind="primary" onClick={newChat} disabled={summarizing}>New chat</Button>
                <span title="A summary costs one model request.">
                  <Button onClick={() => void newChatFromSummary()} disabled={summarizing} aria-busy={summarizing}>
                    {summarizing ? 'Summarizing...' : 'New chat from a summary'}
                  </Button>
                </span>
              </div>
            )}
          </div>
          {session && (
            <ChatUsageBar
              contextTokens={session.last_context_tokens}
              maxContextTokens={session.max_context_tokens}
              totals={session.totals}
              connectorsNote={withheld ? `${WITHHELD_NOTE}${full ? ` ${WITHHELD_FROM_SUMMARY}` : ''}` : null}
              busyNote={isStreaming || answering ? 'Answering\u2026 leaving the page does not stop it.' : null}
            />
          )}
        </form>
      </section>
    </div>
  );
};

export default ChatbotPage;
