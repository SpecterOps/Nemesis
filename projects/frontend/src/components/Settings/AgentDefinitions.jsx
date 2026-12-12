// The agents as definitions (settings > Agents): a card per agent with its status, runs, spend and effective write
// policy, and for holders of settings:Manage an editor and the actions. Changing the service account also needs
// users:Manage: the service refuses without it and its reason is shown. Names, prompts and descriptions are shown
// as text.
import { Bot } from 'lucide-react';
import { useState } from 'react';

import { Button, labelClass, useConfirm } from '@/components/Access/shared';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';

import { editorText, failureText, parseEditorText, saveDefinition, spendText } from './agentSettings.js';

/** @typedef {import('./agentSettings.js').DefinitionView} DefinitionView */
/** @typedef {import('@/utils/failure').Failure} Failure */

const BADGE = 'inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium';

/**
 * The editor of a definition: its JSON, saved with PUT (or POST for a new agent). A 422 lists every problem.
 * @param {{ initialText: string, method: 'PUT' | 'POST', path: string, idPrefix: string,
 *   onSaved: (view: DefinitionView) => void, onCancel: () => void }} props
 */
export const DefinitionEditor = ({ initialText, method, path, idPrefix, onSaved, onCancel }) => {
  const [text, setText] = useState(initialText);
  const [saving, setSaving] = useState(false);
  const [failure, setFailure] = useState(/** @type {{ message: string, details?: string, problems?: string[] } | null} */ (null));

  const save = async () => {
    const parsed = parseEditorText(text);
    if (!parsed.ok) {
      setFailure({ message: parsed.error });
      return;
    }
    setSaving(true);
    setFailure(null);
    const outcome = await saveDefinition(method, path, parsed.value);
    setSaving(false);
    if (outcome.ok) onSaved(outcome.view);
    else setFailure({ message: outcome.message, details: outcome.details, problems: outcome.problems });
  };

  return (
    <div className="space-y-3 border-t border-gray-200 dark:border-gray-700 pt-4">
      <div>
        <label htmlFor={`${idPrefix}-definition`} className={labelClass}>Definition (JSON)</label>
        <textarea
          id={`${idPrefix}-definition`}
          value={text}
          spellCheck={false}
          onChange={(e) => setText(e.target.value)}
          className="w-full h-96 p-2 font-mono text-xs border border-gray-300 dark:border-gray-600 rounded focus:ring-2 focus:ring-blue-500 focus:border-transparent bg-white dark:bg-gray-700 text-gray-900 dark:text-white"
        />
        <p className="mt-1 text-xs text-gray-500 dark:text-gray-400">
          The prompts, model, limits, budget, triggers, input and output. The service checks the whole definition and lists
          every problem. Naming or changing the service_account that triggered runs act as also needs users:Manage.
        </p>
      </div>
      {failure && (
        <ErrorNotice message={failure.message} details={failure.details}>
          {failure.problems && (
            <ul className="list-disc pl-5 space-y-0.5 basis-full">
              {failure.problems.map((problem) => <li key={problem}>{problem}</li>)}
            </ul>
          )}
        </ErrorNotice>
      )}
      <div className="flex gap-2 justify-end">
        <Button size="sm" disabled={saving} onClick={onCancel}>Cancel</Button>
        <Button size="sm" kind="primary" disabled={saving || !text.trim()} onClick={() => void save()}>
          {saving ? 'Saving...' : 'Save'}
        </Button>
      </div>
    </div>
  );
};

/**
 * One agent. ONCHANGED gets the view after an edit, reset or resume; ONDELETED the name of a deleted agent.
 * @param {{ view: DefinitionView, canManage: boolean, onChanged: (view: DefinitionView) => void,
 *   onDeleted: (name: string) => void }} props
 */
export const AgentDefinitionCard = ({ view, canManage, onChanged, onDeleted }) => {
  const { definition, effective, status, spend, runs, problems } = view;
  const name = definition.name;
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(/** @type {Failure | null} */ (null));
  const { ask, dialog } = useConfirm();
  const path = `/api/agents/definitions/${encodeURIComponent(name)}`;

  /**
   * Call an action on the agent, and show its refusal (the service's reason) when it fails.
   * @param {string} verb
   * @param {() => Promise<unknown>} call
   * @param {(answer: any) => void} done any: each action's answer is its own shape
   */
  const act = async (verb, call, done) => {
    setBusy(true);
    setError(null);
    try {
      done(await call());
    } catch (e) {
      setError(reportFailure(e, `Couldn't ${verb} ${definition.display_name}`));
    } finally {
      setBusy(false);
    }
  };

  const reset = async () => {
    const confirmed = await ask({
      title: `Reset ${definition.display_name}?`,
      message: 'Your edits are discarded: the agent follows its built-in default again, at every start.',
      confirmLabel: 'Reset',
    });
    if (confirmed) await act('reset', () => apiJson(`${path}/reset`, { method: 'POST' }), onChanged);
  };
  const resume = () => act('resume', () => apiJson(`${path}/resume`, { method: 'POST' }), onChanged);
  const remove = async () => {
    const confirmed = await ask({
      title: `Delete ${definition.display_name}?`,
      message: 'The agent is deleted. Its runs stay, with the definition they ran with.',
      confirmLabel: 'Delete',
    });
    if (confirmed) await act('delete', () => apiJson(path, { method: 'DELETE' }), () => onDeleted(name));
  };

  const builtin = definition.builtin === true;
  const pausedReason = status.paused_reason ?? definition.paused_reason ?? null;
  const dispatchReason = status.dispatch?.reason;
  const policy = Object.entries(effective?.write_policy ?? {});
  return (
    <article
      aria-label={definition.display_name}
      className="bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 p-4 space-y-3"
    >
      <div className="flex items-start gap-2">
        <Bot className="h-5 w-5 mt-0.5 text-blue-500 flex-shrink-0" aria-hidden="true" />
        <div className="min-w-0 flex-1">
          <h4 className="text-sm font-semibold text-gray-900 dark:text-gray-100">{definition.display_name}</h4>
          <p className="text-xs font-mono text-gray-500 dark:text-gray-400 break-all">{name}</p>
        </div>
        <div className="flex flex-wrap justify-end gap-1">
          <span className={`${BADGE} bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-200`}>{builtin ? 'Built in' : 'UI-defined'}</span>
          {status.enabled === false ? (
            <span className={`${BADGE} bg-gray-100 text-gray-800 dark:bg-gray-900 dark:text-gray-200`}>Disabled</span>
          ) : (
            <span className={`${BADGE} bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-200`}>Enabled</span>
          )}
          {pausedReason && <span className={`${BADGE} bg-yellow-100 text-yellow-800 dark:bg-yellow-900/40 dark:text-yellow-200`}>Paused</span>}
        </div>
      </div>

      {definition.description && <p className="text-sm text-gray-700 dark:text-gray-300">{definition.description}</p>}

      {pausedReason && (
        <p role="status" className="rounded-md bg-yellow-50 dark:bg-yellow-900/20 p-2 text-sm text-yellow-800 dark:text-yellow-200">
          Paused: {pausedReason}
        </p>
      )}
      {problems && (
        <div role="alert" className="rounded-md border border-red-200 bg-red-50 dark:border-red-900/70 dark:bg-red-950/40 p-2 text-sm text-red-800 dark:text-red-200">
          This stored definition no longer passes, so the agent starts no runs. Fix it or delete it:
          <ul className="list-disc pl-5 mt-1">{problems.map((problem) => <li key={problem}>{problem}</li>)}</ul>
        </div>
      )}

      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        {dispatchReason && (
          <>
            <dt className="text-gray-500 dark:text-gray-400">Triggers</dt>
            <dd className="text-gray-900 dark:text-gray-100">{dispatchReason}</dd>
          </>
        )}
        {runs && (
          <>
            <dt className="text-gray-500 dark:text-gray-400">Runs</dt>
            <dd className="text-gray-900 dark:text-gray-100">{runs.queued} queued, {runs.running} running</dd>
            <dt className="text-gray-500 dark:text-gray-400">Failures</dt>
            <dd className="text-gray-900 dark:text-gray-100">{failureText(runs.recent)}</dd>
          </>
        )}
        {spend && (
          <>
            <dt className="text-gray-500 dark:text-gray-400">Spend</dt>
            <dd className="text-gray-900 dark:text-gray-100">
              {spendText(spend)}
              {spend.error && <span className="block text-yellow-700 dark:text-yellow-300">{spend.error}</span>}
            </dd>
          </>
        )}
        {effective && (
          <>
            <dt className="text-gray-500 dark:text-gray-400">Write policy</dt>
            <dd className="text-gray-900 dark:text-gray-100">
              {policy.length > 0 ? policy.map(([tool, value]) => `${tool}: ${value}`).join(', ') : 'no write tools'}
            </dd>
            <dt className="text-gray-500 dark:text-gray-400">Writes need</dt>
            <dd className="text-gray-900 dark:text-gray-100">
              {effective.write_permissions.length > 0 ? effective.write_permissions.join(', ') : 'no permission'}
            </dd>
          </>
        )}
      </dl>

      {error && <ErrorNotice message={error.message} details={error.details} onDismiss={() => setError(null)} />}

      {canManage && (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" kind="primary" disabled={busy || editing} onClick={() => setEditing(true)}>Edit</Button>
          {pausedReason && <Button size="sm" disabled={busy} onClick={() => void resume()}>Resume</Button>}
          {builtin && <Button size="sm" disabled={busy} onClick={() => void reset()}>Reset to default</Button>}
          {!builtin && <Button size="sm" kind="danger" disabled={busy} onClick={() => void remove()}>Delete</Button>}
        </div>
      )}

      {editing && (
        <DefinitionEditor
          idPrefix={`agent-${name}`}
          initialText={editorText(definition)}
          method="PUT"
          path={path}
          onSaved={(saved) => {
            setEditing(false);
            onChanged(saved);
          }}
          onCancel={() => setEditing(false)}
        />
      )}
      {dialog}
    </article>
  );
};
