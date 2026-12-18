import { useState } from 'react';

import { Bot, CheckCircle2, ChevronDown, ChevronRight, Loader2, User, XCircle } from 'lucide-react';

import remarkGfm from 'remark-gfm';

import SafeMarkdown from '@/components/shared/SafeMarkdown';

/** @import { Components } from 'react-markdown' */
/** @import { ChatMessage, Step, ToolLine } from './chatMessages.js' */

const TypingIndicator = () => (
  <div className="flex space-x-1">
    <div className="w-2 h-2 bg-gray-400 rounded-full animate-bounce" style={{ animationDelay: '0ms' }}></div>
    <div className="w-2 h-2 bg-gray-400 rounded-full animate-bounce" style={{ animationDelay: '150ms' }}></div>
    <div className="w-2 h-2 bg-gray-400 rounded-full animate-bounce" style={{ animationDelay: '300ms' }}></div>
  </div>
);

// Renderers live at module level: an object built in render would give react-markdown new component types each
// time, remounting the message on every streamed chunk
/** @type {Components} */
const markdownComponents = {
  // Customize code blocks
  // react-markdown v10 dropped the `inline` prop, so infer it: fenced blocks carry a
  // language className or span multiple lines
  code({ className, children, ...props }) {
    delete props.node;
    // With no rehype plugins a code element's only child is its text
    const text = /** @type {string} */ (children);
    const inline = !className && !String(text).includes('\n');
    return inline ? (
      <code
        className="px-1 py-0.5 bg-gray-200 dark:bg-gray-700 rounded text-xs break-words [overflow-wrap:anywhere]"
        {...props}
      >
        {children}
      </code>
    ) : (
      <pre className="bg-gray-200 dark:bg-gray-900 p-3 rounded-lg overflow-x-auto max-w-full">
        <code className="text-xs" {...props}>
          {children}
        </code>
      </pre>
    );
  },
  // The code renderer above draws its own <pre> for blocks; avoid nesting a second one
  pre({ children }) {
    return <>{children}</>;
  },
  // GFM tables: a wide table scrolls inside its own box instead of widening the bubble
  table({ children }) {
    return (
      <div data-testid="table-scroll" className="overflow-x-auto max-w-full my-3">
        <table className="min-w-full border-collapse text-sm">{children}</table>
      </div>
    );
  },
  thead({ children }) {
    return <thead className="bg-gray-200 dark:bg-gray-700">{children}</thead>;
  },
  th({ children, style }) {
    return (
      <th
        style={style}
        className="border border-gray-300 dark:border-gray-600 px-2.5 py-1 text-left font-semibold whitespace-nowrap"
      >
        {children}
      </th>
    );
  },
  td({ children, style }) {
    return (
      <td style={style} className="border border-gray-300 dark:border-gray-600 px-2.5 py-1 align-top">
        {children}
      </td>
    );
  },
};

const REMARK_PLUGINS = [remarkGfm];

const TOOL_STATE = {
  running: { Icon: Loader2, label: 'running', tone: 'text-blue-600 dark:text-blue-400', spin: true },
  done: { Icon: CheckCircle2, label: 'done', tone: 'text-green-600 dark:text-green-400', spin: false },
  failed: { Icon: XCircle, label: 'failed', tone: 'text-red-600 dark:text-red-400', spin: false },
};

/**
 * One tool the chatbot called: its name, a short summary of the arguments and whether it is running, done or failed.
 * A tool's result is never shown.
 * @param {{ line: ToolLine }} props
 */
export const ToolActivity = ({ line }) => {
  const { Icon, label, tone, spin } = TOOL_STATE[line.state];
  return (
    <li className="flex items-center gap-2 text-xs text-gray-600 dark:text-gray-400 min-w-0 max-w-full whitespace-nowrap" data-testid="tool-line">
      <Icon className={`w-3.5 h-3.5 shrink-0 ${tone} ${spin ? 'animate-spin' : ''}`} aria-hidden="true" />
      <span className="font-mono font-medium shrink-0 text-gray-800 dark:text-gray-200">{line.tool}</span>
      {line.args && <span className="font-mono truncate min-w-0 flex-1" title={line.args}>{line.args}</span>}
      <span className={`shrink-0 ${tone}`}>{label}</span>
    </li>
  );
};

/**
 * What the chatbot did before its answer, in order: a note is small muted text like a tool line. While the turn is
 * answered the list is open; after it, it folds into one line ("3 tool calls · 2 notes") that opens it again.
 * @param {{ steps: Step[], streaming: boolean }} props
 */
const WorkingNotes = ({ steps, streaming }) => {
  const [expanded, setExpanded] = useState(false);
  const tools = steps.filter((s) => s.kind === 'tool').length;
  const notes = steps.length - tools;
  const label = [tools > 0 && `${tools} tool ${tools === 1 ? 'call' : 'calls'}`, notes > 0 && `${notes} ${notes === 1 ? 'note' : 'notes'}`]
    .filter(Boolean)
    .join(' · ');
  const open = streaming || expanded;
  return (
    <div className="min-w-0 max-w-full">
      {!streaming && (
        <button
          type="button"
          aria-expanded={expanded}
          onClick={() => setExpanded((v) => !v)}
          className="flex items-center gap-1 text-xs text-gray-600 dark:text-gray-400 hover:text-gray-900 dark:hover:text-gray-200"
        >
          {expanded ? <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" /> : <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />}
          <span>{label}</span>
        </button>
      )}
      {open && (
        <ul aria-label="Working notes and tools used" className={`space-y-1 min-w-0 ${streaming ? '' : 'mt-1.5'}`}>
          {steps.map((step, i) =>
            step.kind === 'tool' ? (
              <ToolActivity key={step.id} line={step} />
            ) : (
              <li
                // eslint-disable-next-line react/no-array-index-key -- notes have no id; the list only grows at the end
                key={`note-${i}`}
                data-testid="note-line"
                className="text-xs text-gray-600 dark:text-gray-400 whitespace-pre-wrap break-words [overflow-wrap:anywhere]"
              >
                {step.text}
              </li>
            ),
          )}
        </ul>
      )}
    </div>
  );
};

/** @param {{ message: ChatMessage, isStreaming: boolean }} props */
const MessageBubble = ({ message, isStreaming }) => {
  const isUser = message.role === 'user';

  return (
    <div className={`flex min-w-0 ${isUser ? 'justify-end' : 'justify-start'}`}>
      <div className={`flex min-w-0 max-w-3xl ${isUser ? 'flex-row-reverse' : 'flex-row'} items-start gap-3`}>
        {/* Avatar */}
        <div
          className={`flex-shrink-0 w-8 h-8 rounded-full flex items-center justify-center ${
            isUser
              ? 'bg-blue-600 text-white'
              : 'bg-gray-200 dark:bg-gray-700 text-gray-600 dark:text-gray-300'
          }`}
        >
          {isUser ? <User className="w-5 h-5" /> : <Bot className="w-5 h-5" />}
        </div>

        {/* Message Content */}
        <div
          className={`flex-1 min-w-0 max-w-full px-4 py-3 rounded-lg ${
            isUser
              ? 'bg-blue-600 text-white ml-3'
              : 'bg-gray-100 dark:bg-gray-800 text-gray-900 dark:text-gray-100 mr-3'
          }`}
        >
          {isUser ? (
            // User messages are plain text
            <p className="text-sm whitespace-pre-wrap break-words [overflow-wrap:anywhere]">{message.content}</p>
          ) : (
            // Assistant messages support markdown
            <>
              {message.steps && message.steps.length > 0 && (
                <div className={message.content ? 'mb-3' : ''}>
                  <WorkingNotes steps={message.steps} streaming={isStreaming} />
                </div>
              )}
              {message.content ? (
                <div className="prose prose-sm dark:prose-invert max-w-none min-w-0 break-words">
                  {/* The shared markdown rules: no raw HTML, no external images, safe links */}
                  <SafeMarkdown components={markdownComponents} remarkPlugins={REMARK_PLUGINS}>
                    {message.content}
                  </SafeMarkdown>
                </div>
              ) : isStreaming && !message.error && !message.steps?.some((t) => t.kind === 'tool' && t.state === 'running') ? (
                <TypingIndicator />
              ) : null}
              {message.error && (
                <div role="alert" className={`text-sm text-red-700 dark:text-red-300 ${message.content || message.steps?.length ? 'mt-3' : ''}`}>
                  <p>{message.error.message}</p>
                  {message.error.detail && <p className="mt-1 text-xs opacity-80 break-words">{message.error.detail}</p>}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};

export default MessageBubble;
