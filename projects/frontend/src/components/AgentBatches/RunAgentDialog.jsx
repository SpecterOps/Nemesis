// "Run agent on...": run one agent on many files or findings at once (docs/agents.md, "Batches"). The dialog picks an
// agent that takes the input kind, refines a filter selection, previews what the batch would do (counts and
// worst-case spend, nothing created) and, once the user confirms, creates it and opens its page. RunAgentButton is
// the entry point to put on a page: it shows only when a batch could be started (some agent for the input kind is the
// user's to run).
import { Play } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';

import { Button, inputClass, labelClass } from '@/components/Access/shared';
import ErrorNotice from '@/components/shared/ErrorNotice';
import Dialog from '@/components/ui/dialog';
import { useUser } from '@/contexts/UserContext';
import { useAgentDefinitions } from '@/hooks/useAgentDefinitions';
import { useFeatures } from '@/hooks/useFeatures';
import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';

import {
  agentChoices, batchPagePath, batchRequest, buildSelection, isExplicit, NO_FIELDS, selectionText, TRIAGE_VALUES,
  worstCaseText,
} from './batchModel.js';

/** @typedef {import('./batchModel.js').BatchInputKind} BatchInputKind */
/** @typedef {import('./batchModel.js').InitialSelection} InitialSelection */
/** @typedef {import('./batchModel.js').BatchPreview} BatchPreview */
/** @typedef {import('./batchModel.js').BatchCreated} BatchCreated */
/** @typedef {import('./batchModel.js').RefineFields} RefineFields */
/** @typedef {import('@/utils/failure').Failure} Failure */

/** The agent that takes a target language. */
const TRANSLATOR = 'translator';

const KIND_WORDS = {
  object_id: { many: 'files', one: 'file' },
  finding_id: { many: 'findings', one: 'finding' },
};

/** @param {{ initial: InitialSelection, inputKind: BatchInputKind }} props */
const InitialSummary = ({ initial, inputKind }) => {
  const words = KIND_WORDS[inputKind];
  if (isExplicit(inputKind, initial)) {
    const count = (inputKind === 'object_id' ? initial.objectIds : initial.findingIds)?.length ?? 0;
    return <>{count.toLocaleString()} {count === 1 ? words.one : words.many} chosen in the list</>;
  }
  return <>All {words.many}{initial.filter?.source ? <> from the source <strong>{initial.filter.source}</strong></> : ' in the project'}, narrowed by the fields below</>;
};

/** One labelled text field. @param {{ id: string, label: string, value: string, onChange: (value: string) => void, placeholder?: string }} props */
const TextField = ({ id, label, value, onChange, placeholder }) => (
  <div>
    <label htmlFor={id} className={labelClass}>{label}</label>
    <input id={id} value={value} onChange={(e) => onChange(e.target.value)} className={inputClass} placeholder={placeholder} />
  </div>
);

/** @param {{ preview: BatchPreview, projectName: string }} props */
const PreviewView = ({ preview, projectName }) => (
  <section aria-label="Preview" className="rounded-md border border-gray-200 dark:border-gray-700 p-3 text-sm space-y-1 text-gray-800 dark:text-gray-200">
    <p>
      <strong>{preview.would_create.toLocaleString()}</strong> {preview.would_create === 1 ? 'run' : 'runs'} would be created in
      project {projectName || preview.project_id}.
    </p>
    <ul className="list-disc pl-5 text-gray-600 dark:text-gray-400">
      <li>{preview.matched.toLocaleString()} matched</li>
      <li>{preview.skipped_done.toLocaleString()} skipped: this agent already succeeded on them (tick &quot;Run again&quot; to include them)</li>
      <li>{preview.not_visible.toLocaleString()} not visible: not in this project, not yours to see, or gone</li>
    </ul>
    {preview.would_create > 0 && <p>Worst case: {worstCaseText(preview.worst_case)}.</p>}
    {preview.over_limit && (
      <p role="alert" className="rounded-md bg-amber-50 dark:bg-amber-900/30 p-2 text-amber-800 dark:text-amber-200">
        This is more than the {preview.max_batch_size.toLocaleString()} runs one batch may create (max_batch_size). Narrow
        the selection.
      </p>
    )}
    {preview.would_create === 0 && !preview.over_limit && (
      <p role="alert" className="rounded-md bg-amber-50 dark:bg-amber-900/30 p-2 text-amber-800 dark:text-amber-200">
        There is nothing to run.
      </p>
    )}
  </section>
);

/**
 * The dialog's content; mounted only while open, so each opening starts afresh.
 * @param {{ inputKind: BatchInputKind, initial: InitialSelection, onClose: () => void }} props
 */
const DialogBody = ({ inputKind, initial, onClose }) => {
  const navigate = useNavigate();
  const { can, projectName } = useUser();
  const { views, error } = useAgentDefinitions();
  const loadError = useMemo(() => (error ? reportFailure(error, "Couldn't load the agents") : null), [error]);
  const [agent, setAgent] = useState('');
  const [fields, setFields] = useState(/** @type {RefineFields} */ (NO_FIELDS));
  const [rerun, setRerun] = useState(false);
  const [targetLanguage, setTargetLanguage] = useState('');
  // The preview, with the request it was made for: it stands only while the form still says the same
  const [preview, setPreview] = useState(/** @type {{ key: string, answer: BatchPreview } | null} */ (null));
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState(/** @type {Failure | null} */ (null));

  const choices = useMemo(() => (views ? agentChoices(views, inputKind, can) : []), [views, inputKind, can]);
  const explicit = isExplicit(inputKind, initial);
  const selection = buildSelection(inputKind, initial, fields);
  const withLanguage = agent === TRANSLATOR && inputKind === 'object_id';
  /** @param {boolean} dryRun */
  const requestBody = (dryRun) => batchRequest({ selection, rerun, targetLanguage: withLanguage ? targetLanguage : '', dryRun });
  const key = JSON.stringify([agent, requestBody(true)]);
  const previewed = preview?.key === key ? preview.answer : null;

  /** @param {Partial<RefineFields>} change */
  const refine = (change) => setFields((current) => ({ ...current, ...change }));

  const runPreview = async () => {
    setBusy(true);
    setActionError(null);
    try {
      const answer = /** @type {BatchPreview} */ (
        await apiJson(`/api/agents/${encodeURIComponent(agent)}/batches`, { method: 'POST', body: requestBody(true) })
      );
      setPreview({ key, answer });
    } catch (e) {
      setPreview(null);
      setActionError(reportFailure(e, "Couldn't preview the batch"));
    } finally {
      setBusy(false);
    }
  };

  const create = async () => {
    setBusy(true);
    setActionError(null);
    try {
      const created = /** @type {BatchCreated} */ (
        await apiJson(`/api/agents/${encodeURIComponent(agent)}/batches`, { method: 'POST', body: requestBody(false) })
      );
      void navigate(batchPagePath(created.batch_id));
    } catch (e) {
      setActionError(reportFailure(e, "Couldn't start the batch"));
      setBusy(false);
    }
  };

  const chosen = choices.find((c) => c.name === agent);
  const canStart = previewed !== null && previewed.would_create > 0 && !previewed.over_limit;
  return (
    // The lists behind the dialog have single-key shortcuts: keep the keys here (Escape closes)
    <div
      role="presentation"
      className="space-y-4"
      onKeyDown={(e) => {
        if (e.key === 'Escape') onClose();
        e.stopPropagation();
      }}
    >
      <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">Run agent on {KIND_WORDS[inputKind].many}</h2>
      <p className="text-sm text-gray-600 dark:text-gray-400"><InitialSummary initial={initial} inputKind={inputKind} /></p>

      {loadError ? (
        <ErrorNotice message={loadError.message} details={loadError.details} />
      ) : !views ? (
        <p role="status" className="text-sm text-gray-500 dark:text-gray-400">Loading the agents...</p>
      ) : (
        <>
          <div>
            <label htmlFor="batch-agent" className={labelClass}>Agent</label>
            <select id="batch-agent" value={agent} onChange={(e) => setAgent(e.target.value)} className={inputClass}>
              <option value="">Choose an agent</option>
              {choices.map((c) => (
                <option key={c.name} value={c.name} disabled={c.reason !== null}>
                  {c.reason ? `${c.label} (unavailable: ${c.reason})` : c.label}
                </option>
              ))}
            </select>
            {choices.length === 0 && (
              <p className="mt-1 text-sm text-gray-500 dark:text-gray-400">No agent you may run takes {KIND_WORDS[inputKind].many}.</p>
            )}
            {chosen && <p className="mt-1 text-sm text-gray-500 dark:text-gray-400">Every run acts as you, in your active project.</p>}
          </div>

          {!explicit && inputKind === 'object_id' && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <TextField id="batch-path" label="Path starts with" value={fields.pathPrefix} onChange={(pathPrefix) => refine({ pathPrefix })} />
              <TextField id="batch-ext" label="Extensions" value={fields.extensions} onChange={(extensions) => refine({ extensions })} placeholder="txt, md" />
              <TextField id="batch-mime" label="MIME types" value={fields.mimeTypes} onChange={(mimeTypes) => refine({ mimeTypes })} placeholder="text/plain" />
              <TextField id="batch-tags" label="Tags" value={fields.tags} onChange={(tags) => refine({ tags })} placeholder="any of these" />
              <div>
                <label htmlFor="batch-has-findings" className={labelClass}>Findings</label>
                <select id="batch-has-findings" value={fields.hasFindings} onChange={(e) => refine({ hasFindings: /** @type {RefineFields['hasFindings']} */ (e.target.value) })} className={inputClass}>
                  <option value="">With or without</option>
                  <option value="true">With findings</option>
                  <option value="false">Without findings</option>
                </select>
              </div>
            </div>
          )}
          {!explicit && inputKind === 'finding_id' && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <TextField id="batch-categories" label="Categories" value={fields.categories} onChange={(categories) => refine({ categories })} placeholder="credential, network" />
              <div>
                <label htmlFor="batch-severity" className={labelClass}>Minimum severity (0 to 10)</label>
                <input id="batch-severity" type="number" min={0} max={10} value={fields.minSeverity} onChange={(e) => refine({ minSeverity: e.target.value })} className={inputClass} />
              </div>
              <label className="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
                <input type="checkbox" checked={fields.untriagedOnly} onChange={(e) => refine({ untriagedOnly: e.target.checked })} />
                Untriaged only
              </label>
              <fieldset>
                <legend className={labelClass}>Latest triage</legend>
                <div className="flex flex-wrap gap-x-3 gap-y-1">
                  {TRIAGE_VALUES.map((value) => (
                    <label key={value} className="flex items-center gap-1 text-sm text-gray-700 dark:text-gray-300">
                      <input
                        type="checkbox"
                        checked={fields.triageValues.includes(value)}
                        onChange={(e) => refine({
                          triageValues: e.target.checked ? [...fields.triageValues, value] : fields.triageValues.filter((v) => v !== value),
                        })}
                      />
                      {value.replace(/_/g, ' ')}
                    </label>
                  ))}
                </div>
              </fieldset>
            </div>
          )}

          {withLanguage && (
            <TextField id="batch-language" label="Target language" value={targetLanguage} onChange={setTargetLanguage} placeholder="English" />
          )}
          <label className="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
            <input type="checkbox" checked={rerun} onChange={(e) => setRerun(e.target.checked)} />
            Run again on {KIND_WORDS[inputKind].many} this agent already succeeded on
          </label>

          <p className="text-xs text-gray-500 dark:text-gray-400">Selection: {selectionText({ ...selection, rerun })}</p>
        </>
      )}

      {actionError && <ErrorNotice message={actionError.message} details={actionError.details} onDismiss={() => setActionError(null)} />}
      {previewed && <PreviewView preview={previewed} projectName={projectName} />}

      <div className="flex justify-end gap-2">
        <Button onClick={onClose}>Cancel</Button>
        <Button disabled={!agent || busy} onClick={() => void runPreview()}>Preview</Button>
        <Button kind="primary" icon={Play} disabled={!canStart || busy} onClick={() => void create()}>
          Start the batch
        </Button>
      </div>
    </div>
  );
};

/**
 * The dialog.
 * @param {{ open: boolean, onClose: () => void, inputKind: BatchInputKind, initial: InitialSelection }} props
 */
const RunAgentDialog = ({ open, onClose, inputKind, initial }) => (
  <Dialog open={open} onOpenChange={(next) => !next && onClose()} size="lg">
    <DialogBody inputKind={inputKind} initial={initial} onClose={onClose} />
  </Dialog>
);

/**
 * A button that opens the dialog, shown only when a batch could be started: the LLM services are deployed, there is
 * an active project, and at least one agent that takes INPUT_KIND is the user's to run there (agentChoices: its run
 * permission, its writes' permissions and the one that opens its items; one paused or disabled still counts, the
 * dialog says why it waits). The selection is taken when the dialog opens.
 * @param {{ inputKind: BatchInputKind, initial: InitialSelection, label?: string, className?: string }} props
 */
export const RunAgentButton = ({ inputKind, initial, label = 'Run agent on...', className = '' }) => {
  const [features] = useFeatures();
  const { can, canAny, projectId } = useUser();
  const [snapshot, setSnapshot] = useState(/** @type {InitialSelection | null} */ (null));
  // The definitions are read only by those who may run some agent (the route refuses the others)
  const mayRunAgents = features.llm && canAny('assistants:RunAnalysis', 'assistants:RunTriage') && Boolean(projectId);
  const { views } = useAgentDefinitions(mayRunAgents);
  const offered = useMemo(() => (views ? agentChoices(views, inputKind, can).length > 0 : false), [views, inputKind, can]);
  if (!mayRunAgents || !offered) return null;
  return (
    <>
      <Button size="sm" icon={Play} className={className} onClick={() => setSnapshot(initial)}>{label}</Button>
      {snapshot && <RunAgentDialog open onClose={() => setSnapshot(null)} inputKind={inputKind} initial={snapshot} />}
    </>
  );
};

export default RunAgentDialog;
