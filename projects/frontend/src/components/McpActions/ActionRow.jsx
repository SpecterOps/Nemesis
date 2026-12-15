// One MCP action in the approval list. Every text in it came from an AI model or a person: it is shown as plain text
// (actionModel.js), and links come only from ids that pass a strict check.
import { Check, ChevronDown, ChevronRight, X } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';

import { Button } from '@/components/Access/shared';
import { useUser } from '@/contexts/UserContext';

import { APPROVE_WAITS, EXPIRED_DETAILS, actionLinks, blockText, callerText, detailsExpired, formatTime, oneLine, statusOf, valueText } from './actionModel.js';

/** @typedef {import('./actionModel.js').McpAction} McpAction */

const TONES = {
  waiting: 'bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-200',
  running: 'bg-blue-100 text-blue-800 dark:bg-blue-900/40 dark:text-blue-200',
  good: 'bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-200',
  bad: 'bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-200',
  neutral: 'bg-gray-100 text-gray-700 dark:bg-gray-700 dark:text-gray-200',
};

const SHORT = 600;
const preClass =
  'max-h-60 overflow-auto whitespace-pre-wrap break-all rounded bg-gray-50 dark:bg-gray-900/60 p-2 font-mono text-xs text-gray-800 dark:text-gray-200';

/**
 * Text that may be very long (an argument can be 16,000 characters): its start, with a button to show all of it, in a
 * box that scrolls instead of growing past the page.
 * @param {{ text: string, label: string }} props
 */
export const LongText = ({ text, label }) => {
  const [all, setAll] = useState(false);
  const long = text.length > SHORT;
  return (
    <div>
      <pre className={preClass}>{long && !all ? `${text.slice(0, SHORT)}…` : text}</pre>
      {long && (
        <button
          type="button"
          onClick={() => setAll(!all)}
          className="mt-1 text-xs text-blue-600 dark:text-blue-400 hover:underline"
          aria-label={all ? `Show less of ${label}` : `Show all of ${label}`}
        >
          {all ? 'Show less' : `Show all ${text.length.toLocaleString()} characters`}
        </button>
      )}
    </div>
  );
};

/** @param {{ term: string, children: import('react').ReactNode }} props */
const Field = ({ term, children }) => (
  <div className="min-w-0">
    <dt className="text-xs font-medium text-gray-500 dark:text-gray-400">{term}</dt>
    <dd className="text-sm text-gray-900 dark:text-gray-100 break-words">{children}</dd>
  </div>
);

/** The arguments, one per line: each name and its value as text. @param {{ args: Record<string, unknown> }} props */
const Arguments = ({ args }) => {
  const entries = Object.entries(args);
  if (entries.length === 0) return <p className="text-sm text-gray-500 dark:text-gray-400">No arguments.</p>;
  return (
    <dl className="space-y-2">
      {entries.map(([name, value]) => {
        const shownName = oneLine(name, 80);
        return (
          <div key={name}>
            <dt className="text-xs font-mono font-medium text-gray-600 dark:text-gray-300">{shownName}</dt>
            <dd>
              {value === null || ['number', 'boolean'].includes(typeof value) ? (
                <span className="font-mono text-sm text-gray-900 dark:text-gray-100">{String(value)}</span>
              ) : (
                <LongText text={valueText(value)} label={shownName} />
              )}
            </dd>
          </div>
        );
      })}
    </dl>
  );
};

/**
 * The files and findings the arguments name: links for those who may open the Files and Findings pages
 * (files:List, findings:List), plain text for the others.
 * @param {{ args: Record<string, unknown> }} props
 */
const Touches = ({ args }) => {
  const { can } = useUser();
  const { files, findings, more } = actionLinks(args);
  if (files.length === 0 && findings.length === 0) return null;
  const linkClass = 'font-mono text-xs text-blue-600 dark:text-blue-400 hover:underline';
  const textClass = 'font-mono text-xs text-gray-700 dark:text-gray-300';
  const canListFiles = can('files:List');
  const canListFindings = can('findings:List');
  return (
    <div>
      <h4 className="text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">What it touches</h4>
      <ul className="flex flex-wrap gap-x-3 gap-y-1">
        {files.map((f) => (
          <li key={f.id}>
            {canListFiles ? <Link className={linkClass} to={f.href}>File {f.id}</Link> : <span className={textClass}>File {f.id}</span>}
          </li>
        ))}
        {findings.map((f) => (
          <li key={f.id}>
            {canListFindings ? <Link className={linkClass} to={f.href}>Finding {f.id}</Link> : <span className={textClass}>Finding {f.id}</span>}
          </li>
        ))}
        {more > 0 && <li className="text-xs text-gray-500 dark:text-gray-400">and {more.toLocaleString()} more</li>}
      </ul>
    </div>
  );
};

/**
 * CANDECIDE: whether the signed-in user can approve or reject it (mcp:ApproveActions, and the server's `can_decide`);
 * Approve is enabled only when they may also approve it (the server's `can_approve`: the server runs its tool now), and
 * otherwise disabled, saying why.
 * @param {{ action: McpAction, canDecide: boolean, selected: boolean, onSelect: (id: number, selected: boolean) => void,
 *   onDecide: (action: McpAction, approve: boolean) => void, busy: boolean }} props
 */
const ActionRow = ({ action, canDecide, selected, onSelect, onDecide, busy }) => {
  const [open, setOpen] = useState(false);
  const status = statusOf(action);
  const expired = detailsExpired(action);
  const summary = expired ? 'Details expired' : oneLine(action.summary || '(no summary)');
  const tool = oneLine(action.tool_name, 64);
  const waiting = status.tone === 'waiting';
  const detailsId = `mcp-action-${action.id}-details`;

  return (
    <li className="border-b border-gray-200 dark:border-gray-700 last:border-b-0" data-testid={`action-${action.id}`}>
      <div className="flex items-start gap-3 p-3">
        <div className="w-5 pt-1 shrink-0">
          {canDecide && (
            <input
              type="checkbox"
              checked={selected}
              onChange={(e) => onSelect(action.id, e.target.checked)}
              aria-label={`Select action ${action.id}`}
              className="h-4 w-4"
            />
          )}
        </div>

        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`px-2 py-0.5 rounded-full text-xs font-medium ${TONES[status.tone]}`}>{status.label}</span>
            <span className="px-2 py-0.5 rounded bg-gray-100 dark:bg-gray-700 font-mono text-xs text-gray-700 dark:text-gray-200">
              {tool}
            </span>
            <span className="text-xs text-gray-500 dark:text-gray-400">#{action.id}</span>
          </div>
          <p
            className={`text-sm font-medium break-words ${expired ? 'italic text-gray-500 dark:text-gray-400' : 'text-gray-900 dark:text-gray-100'}`}
            data-testid="summary"
          >
            <bdi>{summary}</bdi>
          </p>
          <p className="text-xs text-gray-600 dark:text-gray-400 break-words">
            By <bdi>{callerText(action)}</bdi> in project <bdi>{oneLine(action.project_name || action.project_id, 80)}</bdi>
            {' · '}asked {formatTime(action.created_at)}
            {waiting && action.expires_at && <>{' · '}expires {formatTime(action.expires_at)}</>}
          </p>
          {action.decided_at && (
            <p className="text-xs text-gray-600 dark:text-gray-400 break-words">
              {action.status === 'rejected' ? 'Rejected' : 'Approved'} by <bdi>{oneLine(action.decided_by ?? 'unknown', 80)}</bdi>{' '}
              {formatTime(action.decided_at)}
              {action.decision_note && <>: <bdi>{oneLine(action.decision_note, 200)}</bdi></>}
            </p>
          )}
          {action.error && (
            <p className="text-xs text-red-700 dark:text-red-300 break-words">
              Error: <bdi>{oneLine(action.error, 200)}</bdi>
            </p>
          )}
          <button
            type="button"
            onClick={() => setOpen(!open)}
            aria-expanded={open}
            aria-controls={detailsId}
            className="inline-flex items-center gap-1 text-xs text-blue-600 dark:text-blue-400 hover:underline"
          >
            {open ? <ChevronDown className="w-3 h-3" aria-hidden="true" /> : <ChevronRight className="w-3 h-3" aria-hidden="true" />}
            {open ? 'Hide details' : 'Details'}
          </button>
        </div>

        {canDecide && (
          <div className="flex shrink-0 gap-2">
            <Button
              size="sm"
              kind="primary"
              icon={Check}
              disabled={busy || !action.can_approve}
              title={action.can_approve ? undefined : APPROVE_WAITS}
              onClick={() => onDecide(action, true)}
              aria-label={`Approve action ${action.id}`}
            >
              Approve
            </Button>
            <Button size="sm" kind="danger" icon={X} disabled={busy} onClick={() => onDecide(action, false)} aria-label={`Reject action ${action.id}`}>
              Reject
            </Button>
          </div>
        )}
      </div>

      {open && (
        <div id={detailsId} className="px-3 pb-4 pl-11 space-y-4">
          {expired ? (
            <p className="text-sm text-gray-600 dark:text-gray-300" data-testid="details-expired">
              {EXPIRED_DETAILS} Removed {formatTime(action.content_expired_at)}.
            </p>
          ) : (
            <>
              <Touches args={action.arguments} />
              <div>
                <h4 className="text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">Arguments</h4>
                <Arguments args={action.arguments} />
              </div>
            </>
          )}
          <dl className="grid gap-3 sm:grid-cols-2">
            <Field term="Policy">{oneLine(action.policy, 20)}</Field>
            {action.token_project_ids && (
              <Field term="Token limited to projects">{oneLine((action.token_project_names ?? action.token_project_ids).join(', '))}</Field>
            )}
            {action.agent_name && <Field term="Agent">{oneLine(action.agent_name, 80)}</Field>}
            {action.agent_run_id && <Field term="Agent run">{oneLine(action.agent_run_id, 40)}</Field>}
            {action.executed_at && <Field term="Finished">{formatTime(action.executed_at)}</Field>}
          </dl>
          {action.decision_note && (
            <div>
              <h4 className="text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">Note</h4>
              <LongText text={blockText(action.decision_note)} label="the note" />
            </div>
          )}
          {action.error && (
            <div>
              <h4 className="text-xs font-medium text-red-600 dark:text-red-400 mb-1">Error</h4>
              <LongText text={blockText(action.error)} label="the error" />
            </div>
          )}
          {action.result !== null && (
            <div>
              <h4 className="text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">Result</h4>
              <LongText text={valueText(action.result)} label="the result" />
            </div>
          )}
          {action.downstream_ref !== null && (
            <div>
              <h4 className="text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">What it started</h4>
              <LongText text={valueText(action.downstream_ref)} label="what it started" />
            </div>
          )}
        </div>
      )}
    </li>
  );
};

export default ActionRow;
