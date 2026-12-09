// The confirmation before approving or rejecting one or more MCP actions, with an optional note. It puts what the
// decision does first: the summaries, how many findings they touch, and a warning when approving hides findings.
import { AlertTriangle } from 'lucide-react';
import { useState } from 'react';

import { Button, inputClass, labelClass } from '@/components/Access/shared';
import Dialog from '@/components/ui/dialog';

import { findingCount, hidesFindings, oneLine } from './actionModel.js';

/** @typedef {import('./actionModel.js').McpAction} McpAction */

export const NOTE_MAX = 2000;
const LISTED = 10;

/**
 * @param {{ actions: McpAction[], approve: boolean, onConfirm: (note: string) => void, onCancel: () => void }} props
 */
const DecisionDialog = ({ actions, approve, onConfirm, onCancel }) => {
  const [note, setNote] = useState('');
  const verb = approve ? 'Approve' : 'Reject';
  const many = actions.length > 1;
  const findings = actions.reduce((sum, a) => sum + findingCount(a), 0);
  const hiding = approve ? actions.filter(hidesFindings).reduce((sum, a) => sum + findingCount(a), 0) : 0;

  return (
    <Dialog open onOpenChange={(open) => !open && onCancel()}>
      <form
        className="space-y-4"
        aria-label={`${verb} ${many ? `${actions.length} actions` : 'action'}`}
        onSubmit={(e) => {
          e.preventDefault();
          onConfirm(note);
        }}
      >
        <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">
          {verb} {many ? `${actions.length.toLocaleString()} actions` : 'this action'}?
        </h2>

        <ul className="max-h-48 overflow-auto space-y-2">
          {actions.slice(0, LISTED).map((a) => (
            <li key={a.id} className="text-sm">
              <span className="block font-semibold text-gray-900 dark:text-gray-100 break-words"><bdi>{oneLine(a.summary || '(no summary)')}</bdi></span>
              <span className="block font-mono text-xs text-gray-500 dark:text-gray-400">
                #{a.id} {oneLine(a.tool_name, 64)} · {oneLine(a.username, 80)}
              </span>
            </li>
          ))}
          {actions.length > LISTED && (
            <li className="text-sm text-gray-500 dark:text-gray-400">and {(actions.length - LISTED).toLocaleString()} more</li>
          )}
        </ul>

        {findings > 0 && (
          <p className="text-base font-semibold text-gray-900 dark:text-gray-100" data-testid="finding-count">
            {findings.toLocaleString()} {findings === 1 ? 'finding' : 'findings'} in all
          </p>
        )}
        {hiding > 0 && (
          <p role="alert" className="flex gap-2 rounded-md bg-red-50 dark:bg-red-900/30 p-2 text-sm text-red-800 dark:text-red-200">
            <AlertTriangle className="w-5 h-5 shrink-0" aria-hidden="true" />
            <span>
              This marks {hiding.toLocaleString()} {hiding === 1 ? 'finding' : 'findings'} as false positive, which hides
              them from analysts. The request came from an AI client: check that the summary matches what you expect.
            </span>
          </p>
        )}
        {approve && (
          <p className="text-xs text-gray-600 dark:text-gray-400">
            Approving runs {many ? 'each one' : 'it'} now, as the user who asked for it.
          </p>
        )}

        <div>
          <label htmlFor="mcp-decision-note" className={labelClass}>Note (optional)</label>
          <textarea
            id="mcp-decision-note"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            maxLength={NOTE_MAX}
            rows={3}
            className={inputClass}
          />
        </div>

        <div className="flex justify-end gap-3">
          <Button onClick={onCancel}>Cancel</Button>
          <Button type="submit" kind={approve ? 'primary' : 'danger'}>
            {verb}{many ? ` ${actions.length.toLocaleString()}` : ''}
          </Button>
        </div>
      </form>
    </Dialog>
  );
};

export default DecisionDialog;
