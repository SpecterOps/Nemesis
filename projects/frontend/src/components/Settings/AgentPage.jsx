// One agent's page (settings > Agents > an agent, /settings/agents/:name, or /settings/agents/new): the whole width
// of the content, a header with the actions (Save stays in view while the page scrolls) and a tab per part of the
// definition. The draft lives here, so switching tabs never loses an edit. Without settings:Manage the page shows the
// Overview only. Names, prompts and descriptions are shown as text. Docs: docs/agents.md, "Controlling the agents".
import { ArrowLeft, Bot } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';

import { Button, inputClass, TabBar, useConfirm } from '@/components/Access/shared';
import AccessDenied from '@/components/shared/AccessDenied';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { LoadingState } from '@/components/shared/LoadingSpinner';
import { useUser } from '@/contexts/UserContext';
import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';

import AgentBasicsTab from './AgentBasicsTab.jsx';
import AgentLimitsTab from './AgentLimitsTab.jsx';
import AgentOverview from './AgentOverview.jsx';
import AgentPromptTab from './AgentPromptTab.jsx';
import AgentTestRun from './AgentTestRun.jsx';
import AgentToolsTab from './AgentToolsTab.jsx';
import AgentTriggersTab from './AgentTriggersTab.jsx';
import { draftProblems, GENERIC_INPUT_BUILDERS, GENERIC_OUTPUT_HANDLERS, reconcilePolicy, sortProblems } from './agentDraft.js';
import { agentState, editorText, NEW_AGENT_TEXT, parseEditorText, saveDefinition } from './agentSettings.js';
import { TABS, tabsWithProblems } from './agentTabs.js';

/** @typedef {import('./agentSettings.js').DefinitionView} DefinitionView */
/** @typedef {import('./agentDraft.js').Draft} Draft */
/** @typedef {import('@/utils/failure').Failure} Failure */

const LIST_PATH = '/settings/agents';
const BADGE = 'inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium';
const STATE_BADGE = {
  enabled: 'bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-200',
  disabled: 'bg-gray-100 text-gray-800 dark:bg-gray-900 dark:text-gray-200',
  paused: 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900/40 dark:text-yellow-200',
  broken: 'bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-200',
};

/** @param {string} name */
const agentPath = (name) => `${LIST_PATH}/${encodeURIComponent(name)}`;

/**
 * A new agent's draft, copied from VIEW: a new name, switched off, and without the hooks only built-in agents may use.
 * @param {DefinitionView} view
 * @returns {Draft}
 */
function copyOf(view) {
  const copy = /** @type {Draft} */ (JSON.parse(editorText(view.definition)));
  copy.name = `${view.definition.name}-copy`;
  copy.display_name = `${view.definition.display_name} (copy)`;
  copy.enabled = false;
  if (typeof copy.input_builder === 'string' && !GENERIC_INPUT_BUILDERS.includes(copy.input_builder)) copy.input_builder = 'none';
  if (typeof copy.output_handler === 'string' && !GENERIC_OUTPUT_HANDLERS.includes(copy.output_handler)) copy.output_handler = 'none';
  return reconcilePolicy(copy);
}

/**
 * Ask before the page is left with unsaved edits: on closing or reloading the tab, and on a click on any link of the
 * app (the sidebar included), which is held back and followed only when confirmed.
 * @param {boolean} dirty
 * @param {ReturnType<typeof useConfirm>['ask']} ask
 */
function useUnsavedGuard(dirty, ask) {
  const navigate = useNavigate();
  useEffect(() => {
    if (!dirty) return undefined;
    /** @param {BeforeUnloadEvent} e */
    const beforeUnload = (e) => {
      e.preventDefault();
      e.returnValue = '';
    };
    /** @param {MouseEvent} e */
    const onClick = (e) => {
      if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      const link = e.target instanceof Element ? e.target.closest('a[href]') : null;
      if (!(link instanceof HTMLAnchorElement) || link.target === '_blank' || link.hasAttribute('download')) return;
      const url = new URL(link.href, window.location.href);
      if (url.origin !== window.location.origin) return;
      e.preventDefault();
      e.stopPropagation();
      void ask({
        title: 'Leave without saving?',
        message: 'This agent has edits that are not saved. They are lost if you leave.',
        confirmLabel: 'Leave',
      }).then((leave) => {
        if (leave) void navigate(`${url.pathname}${url.search}${url.hash}`);
      });
    };
    window.addEventListener('beforeunload', beforeUnload);
    document.addEventListener('click', onClick, true);
    return () => {
      window.removeEventListener('beforeunload', beforeUnload);
      document.removeEventListener('click', onClick, true);
    };
  }, [dirty, ask, navigate]);
}

/**
 * @param {{ name: string | undefined, view: DefinitionView | null, views: DefinitionView[], canManage: boolean,
 *   canRun: boolean, onSaved: (view: DefinitionView) => void, onDeleted: (name: string) => void }} props
 */
const AgentEditor = ({ name, view, views, canManage, canRun, onSaved, onDeleted }) => {
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const { ask, dialog } = useConfirm();
  const isNew = name === undefined;
  const builtin = view?.definition.builtin === true;
  const path = isNew ? '/api/agents/definitions' : `/api/agents/definitions/${encodeURIComponent(name)}`;

  const [initial] = useState(() => {
    const from = isNew ? views.find((v) => v.definition.name === params.get('from')) : undefined;
    return /** @type {Draft} */ (from ? copyOf(from) : JSON.parse(isNew ? NEW_AGENT_TEXT : editorText(/** @type {DefinitionView} */ (view).definition)));
  });
  const [draft, setDraft] = useState(initial);
  // What the draft is compared with: the agent as saved (a new agent: the template or the copy it started from)
  const [baseline, setBaseline] = useState(() => editorText(initial));
  const [text, setText] = useState(() => editorText(initial));
  // Counts the times the draft was replaced as a whole, so that fields keeping their own text start from the new one
  const [revision, setRevision] = useState(0);
  const [blockers, setBlockers] = useState(/** @type {Record<string, string>} */ ({}));
  const [saving, setSaving] = useState(false);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [failure, setFailure] = useState(/** @type {{ message: string, details?: string, problems?: string[] } | null} */ (null));
  const [actionError, setActionError] = useState(/** @type {Failure | null} */ (null));

  const wanted = params.get('tab');
  // The chatbot answers only in a chat: a test run of it would be refused
  const chatOnly = builtin && name === 'chatbot';
  const available = canManage ? TABS.filter((t) => !(isNew && t.id === 'overview') && !(chatOnly && t.id === 'test')) : TABS.filter((t) => t.id === 'overview');
  const tab = available.find((t) => t.id === wanted)?.id ?? available[0].id;

  const setBlocker = useCallback((/** @type {string} */ key, /** @type {string | null} */ message) => {
    setBlockers((current) => {
      if ((current[key] ?? null) === message) return current;
      const rest = { ...current };
      delete rest[key];
      return message === null ? rest : { ...rest, [key]: message };
    });
  }, []);

  /** The definition as the page holds it now: the draft, or the JSON text on the JSON tab. */
  /** @type {ReturnType<typeof parseEditorText>} */
  const working = tab === 'json' ? parseEditorText(text) : { ok: true, value: draft };
  const dirty = canManage && (!working.ok || editorText(working.value) !== baseline);
  const formProblems = working.ok ? draftProblems(working.value) : [];
  const blocking = [...(tab === 'json' ? [] : Object.values(blockers)), ...(tab === 'json' ? [] : formProblems.map((p) => p.message))];
  const canSave = canManage && !saving && !busy && blocking.length === 0 && (isNew || dirty) && !(tab === 'json' && !text.trim());

  // A 422's problems: under their fields (and a marker on their tab), the rest in the banner; on the JSON tab all in the banner
  const sorted = failure?.problems && tab !== 'json' ? sortProblems(failure.problems) : null;
  const byField = sorted?.byField ?? {};
  const bannerProblems = sorted ? sorted.general : failure?.problems;
  const mapped = Object.keys(byField).length > 0;
  const marked = tabsWithProblems(draft, Object.keys(blockers), Object.keys(byField));
  const tabs = available.map((t) => ({
    id: t.id,
    label: t.label,
    ...(marked.has(t.id) || (t.id === 'json' && tab === 'json' && !working.ok) ? { marker: 'has a problem' } : {}),
  }));

  useUnsavedGuard(dirty, ask);

  /** Follow PATH, asking first when there are unsaved edits. @param {string} to */
  const leave = async (to) => {
    if (dirty && !(await ask({
      title: 'Leave without saving?',
      message: 'This agent has edits that are not saved. They are lost if you leave.',
      confirmLabel: 'Leave',
    }))) return;
    void navigate(to);
  };

  /** @param {string} next */
  const selectTab = (next) => {
    if (next === tab) return;
    if (tab === 'json') {
      const parsed = parseEditorText(text);
      if (!parsed.ok) {
        setFailure({ message: parsed.error });
        return;
      }
      if (editorText(parsed.value) !== editorText(draft)) {
        setDraft(parsed.value);
        setRevision((n) => n + 1);
      }
      setFailure(null);
    }
    if (next === 'json') setText(editorText(draft));
    setParams((current) => {
      const copy = new URLSearchParams(current);
      copy.set('tab', next);
      return copy;
    }, { replace: true });
  };

  /** @param {Draft} next */
  const edit = (next) => {
    setDraft(next);
    setSaved(false);
  };

  const save = async () => {
    if (!working.ok) {
      setFailure({ message: working.error });
      return;
    }
    const mistakes = draftProblems(working.value);
    if (mistakes.length > 0) {
      setFailure({ message: "The definition can't be saved:", problems: mistakes.map((m) => m.message) });
      return;
    }
    setSaving(true);
    setFailure(null);
    const outcome = await saveDefinition(isNew ? 'POST' : 'PUT', path, working.value);
    setSaving(false);
    if (!outcome.ok) {
      setFailure({ message: outcome.message, details: outcome.details, problems: outcome.problems });
      return;
    }
    const savedText = editorText(outcome.view.definition);
    setDraft(JSON.parse(savedText));
    setText(savedText);
    setBaseline(savedText);
    setRevision((n) => n + 1);
    setSaved(true);
    onSaved(outcome.view);
    if (isNew) void navigate(agentPath(outcome.view.definition.name), { replace: true });
  };

  /**
   * Call an action on the saved agent, and show its refusal (the service's reason) when it fails.
   * @param {string} verb
   * @param {() => Promise<unknown>} call
   * @param {(answer: any) => void} done any: each action's answer is its own shape
   */
  const act = async (verb, call, done) => {
    setBusy(true);
    setActionError(null);
    try {
      done(await call());
    } catch (e) {
      setActionError(reportFailure(e, `Couldn't ${verb} ${view?.definition.display_name ?? 'the agent'}`));
    } finally {
      setBusy(false);
    }
  };

  /** A reset brings the default again: the page shows it. @param {DefinitionView} reset */
  const showView = (reset) => {
    const resetText = editorText(reset.definition);
    setDraft(JSON.parse(resetText));
    setText(resetText);
    setBaseline(resetText);
    setRevision((n) => n + 1);
    setFailure(null);
    onSaved(reset);
  };

  const reset = async () => {
    const confirmed = await ask({
      title: `Reset ${view?.definition.display_name}?`,
      message: 'Your edits are discarded: the agent follows its built-in default again, at every start.',
      confirmLabel: 'Reset',
    });
    if (confirmed) await act('reset', () => apiJson(`${path}/reset`, { method: 'POST' }), showView);
  };
  const resume = () => act('resume', () => apiJson(`${path}/resume`, { method: 'POST' }), onSaved);
  const remove = async () => {
    const confirmed = await ask({
      title: `Delete ${view?.definition.display_name}?`,
      message: 'The agent is deleted. Its runs stay, with the definition they ran with.',
      confirmLabel: 'Delete',
    });
    if (!confirmed) return;
    await act('delete', () => apiJson(path, { method: 'DELETE' }), () => {
      onDeleted(/** @type {string} */ (name));
      void navigate(LIST_PATH, { replace: true });
    });
  };
  // Enable and Disable save the stored definition with its switch turned, at once; the edits in the draft stay
  const flipEnabled = () => {
    if (!view) return;
    const enabled = view.status.enabled === false;
    const stored = /** @type {Draft} */ (JSON.parse(editorText(view.definition)));
    void act(enabled ? 'enable' : 'disable', async () => {
      const outcome = await saveDefinition('PUT', path, { ...stored, enabled });
      if (!outcome.ok) throw Object.assign(new Error(outcome.problems?.join('; ') || outcome.message), { status: outcome.status });
      return outcome.view;
    }, (/** @type {DefinitionView} */ next) => {
      setBaseline(editorText(next.definition));
      setDraft((current) => {
        const copy = { ...current };
        if (enabled) delete copy.enabled;
        else copy.enabled = false;
        return copy;
      });
      onSaved(next);
    });
  };

  /** @param {string} from the name of the agent to copy, or '' for the blank template */
  const startFrom = async (from) => {
    if (dirty && !(await ask({
      title: 'Replace what you have typed?',
      message: 'The agent you are writing is replaced by the one you chose. Your edits are lost.',
      confirmLabel: 'Replace',
    }))) return;
    const source = views.find((v) => v.definition.name === from);
    const next = /** @type {Draft} */ (source ? copyOf(source) : JSON.parse(NEW_AGENT_TEXT));
    setDraft(next);
    setText(editorText(next));
    setBaseline(editorText(next));
    setRevision((n) => n + 1);
    setFailure(null);
    setParams((current) => {
      const copy = new URLSearchParams(current);
      if (from) copy.set('from', from);
      else copy.delete('from');
      return copy;
    }, { replace: true });
  };

  const state = view ? agentState(view) : null;
  const title = isNew ? 'New agent' : view?.definition.display_name ?? name;
  const common = { draft, onChange: edit, problems: byField, setBlocker, builtin, isNew, idPrefix: 'agent' };
  const contextLimit = view?.effective?.context_limit ?? null;
  const savedEffective = !isNew && editorText(draft) === baseline ? view?.effective?.write_policy ?? null : null;
  const pausedReason = state?.state === 'paused';

  return (
    <div className="w-full space-y-4 px-2 pb-8">
      <div className="sticky top-12 z-30 -mx-2 space-y-3 border-b border-gray-200 bg-gray-100 px-4 pb-0 pt-2 md:top-0 dark:border-gray-700 dark:bg-dark-primary">
        <div className="flex flex-wrap items-center gap-3">
          <Link to={LIST_PATH} className="inline-flex items-center gap-1 text-sm text-blue-600 hover:underline dark:text-blue-400">
            <ArrowLeft className="h-4 w-4" aria-hidden="true" />
            Agents
          </Link>
          {!isNew && views.length > 1 && (
            <select
              aria-label="Switch agent" value={name} className={`${inputClass} !w-auto !py-1 text-sm`}
              onChange={(e) => void leave(agentPath(e.target.value))}
            >
              {views.map((v) => <option key={v.definition.name} value={v.definition.name}>{v.definition.display_name}</option>)}
            </select>
          )}
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex min-w-0 items-center gap-3">
            <Bot className="h-6 w-6 shrink-0 text-blue-500" aria-hidden="true" />
            <div className="min-w-0">
              <h1 className="truncate text-xl font-semibold text-gray-900 dark:text-gray-100">{title}</h1>
              {!isNew && <p className="break-all font-mono text-xs text-gray-500 dark:text-gray-400">{name}</p>}
            </div>
            <div className="flex flex-wrap gap-1">
              {isNew ? (
                <span className={`${BADGE} bg-blue-100 text-blue-800 dark:bg-blue-900/40 dark:text-blue-200`}>Not saved yet</span>
              ) : (
                <>
                  <span className={`${BADGE} bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-200`}>{builtin ? 'Built in' : 'UI-defined'}</span>
                  {state && <span className={`${BADGE} ${STATE_BADGE[state.state]}`}>{state.state === 'enabled' ? 'Enabled' : state.state === 'disabled' ? 'Disabled' : state.state === 'paused' ? 'Paused' : 'Broken'}</span>}
                </>
              )}
              {dirty && <span className={`${BADGE} bg-yellow-100 text-yellow-800 dark:bg-yellow-900/40 dark:text-yellow-200`}>Unsaved changes</span>}
              {saved && !dirty && <span role="status" className={`${BADGE} bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-200`}>Saved</span>}
            </div>
          </div>
          {canManage && (
            <div className="flex flex-wrap items-center gap-2">
              {!isNew && pausedReason && <Button size="sm" disabled={busy} onClick={() => void resume()}>Resume</Button>}
              {!isNew && view && (
                <Button size="sm" disabled={busy} onClick={flipEnabled}>{view.status.enabled === false ? 'Enable' : 'Disable'}</Button>
              )}
              {!isNew && builtin && <Button size="sm" disabled={busy} onClick={() => void reset()}>Reset to default</Button>}
              {!isNew && !builtin && <Button size="sm" kind="danger" disabled={busy} onClick={() => void remove()}>Delete</Button>}
              <Button size="sm" kind="primary" disabled={!canSave} onClick={() => void save()}>{saving ? 'Saving...' : 'Save'}</Button>
            </div>
          )}
        </div>
        {canManage && (
          <TabBar label="Agent sections" tabs={tabs} current={tab} onChange={selectTab} />
        )}
        {!canManage && <div className="pb-2" />}
      </div>

      {actionError && <ErrorNotice message={actionError.message} details={actionError.details} onDismiss={() => setActionError(null)} />}
      {failure && (
        <ErrorNotice
          message={mapped && bannerProblems?.length === 0 ? "The definition can't be saved. The problems are marked on their tabs, under their fields." : failure.message}
          details={failure.details}
        >
          {bannerProblems && bannerProblems.length > 0 && (
            <ul className="list-disc pl-5 space-y-0.5 basis-full">
              {bannerProblems.map((problem) => <li key={problem}>{problem}</li>)}
            </ul>
          )}
        </ErrorNotice>
      )}
      {blocking.length > 0 && (
        <p className="text-sm text-red-600 dark:text-red-400">Fix the {blocking.length === 1 ? 'problem' : `${blocking.length} problems`} marked on the tabs before saving.</p>
      )}

      {isNew && (
        <div className="flex flex-wrap items-end gap-3 rounded-lg border border-gray-200 bg-white p-4 dark:border-gray-700 dark:bg-dark-secondary">
          <div className="min-w-64">
            <label htmlFor="agent-start-from" className="mb-1 block text-sm font-medium text-gray-700 dark:text-gray-300">Start from (optional)</label>
            <select
              id="agent-start-from" className={inputClass} value={views.some((v) => v.definition.name === params.get('from')) ? params.get('from') ?? '' : ''}
              onChange={(e) => void startFrom(e.target.value)}
            >
              <option value="">Nothing: a blank agent</option>
              {views.map((v) => <option key={v.definition.name} value={v.definition.name}>{v.definition.display_name} ({v.definition.name})</option>)}
            </select>
          </div>
          <p className="max-w-xl text-xs text-gray-500 dark:text-gray-400">
            Copies an existing agent&apos;s definition under a new name, switched off. Hooks that only built-in agents may use are reset to none.
          </p>
        </div>
      )}

      {/* Every tab stays mounted, so that what a tab keeps (its text, a test run being read) survives a switch */}
      {view && (
        <div role="tabpanel" aria-label="Overview" hidden={tab !== 'overview'}>
          <AgentOverview view={view} showRuns={canRun || canManage} />
        </div>
      )}
      {canManage && (
        <>
          <div role="tabpanel" aria-label="Basics" hidden={tab !== 'basics'}><AgentBasicsTab key={revision} {...common} /></div>
          <div role="tabpanel" aria-label="Prompt" hidden={tab !== 'prompt'}><AgentPromptTab key={revision} {...common} /></div>
          <div role="tabpanel" aria-label="Tools and writes" hidden={tab !== 'tools'}><AgentToolsTab key={revision} {...common} savedEffective={savedEffective} /></div>
          <div role="tabpanel" aria-label="Triggers" hidden={tab !== 'triggers'}><AgentTriggersTab key={revision} {...common} /></div>
          <div role="tabpanel" aria-label="Limits and budget" hidden={tab !== 'limits'}><AgentLimitsTab key={revision} {...common} contextLimit={contextLimit} /></div>
          <div role="tabpanel" aria-label="Test run" hidden={tab !== 'test'}>
            <AgentTestRun idPrefix="agent" definition={working.ok ? working.value : null} />
          </div>
          <div role="tabpanel" aria-label="JSON" hidden={tab !== 'json'}>
            <section className="space-y-2 rounded-lg border border-gray-200 bg-white p-5 dark:border-gray-700 dark:bg-dark-secondary">
              <label htmlFor="agent-definition-json" className="block text-sm font-medium text-gray-700 dark:text-gray-300">Definition (JSON)</label>
              <textarea
                id="agent-definition-json" value={text} spellCheck={false} onChange={(e) => { setText(e.target.value); setSaved(false); }}
                className="h-[36rem] w-full rounded border border-gray-300 bg-white p-3 font-mono text-xs text-gray-900 focus:border-transparent focus:ring-2 focus:ring-blue-500 dark:border-gray-600 dark:bg-gray-700 dark:text-white"
              />
              <p className="text-xs text-gray-500 dark:text-gray-400">
                Every field of the definition, as the service stores it: the other tabs show the usual ones. The service checks the
                whole definition and lists every problem. Naming or changing the service_account that triggered runs act as also
                needs users:Manage.
              </p>
            </section>
          </div>
        </>
      )}
      {dialog}
    </div>
  );
};

/** Who sees an agent's page: those who may run agents in the active project, or manage the settings */
const VIEW_REQUIREMENTS = /** @type {import('@/utils/pageAccess').Requirement[]} */ ([
  { permission: 'assistants:RunAnalysis', scope: 'project' },
  { permission: 'assistants:RunTriage', scope: 'project' },
  { permission: 'settings:Manage', scope: 'system' },
]);
/** Who creates an agent */
const MANAGE_REQUIREMENTS = /** @type {import('@/utils/pageAccess').Requirement[]} */ ([{ permission: 'settings:Manage', scope: 'system' }]);

/**
 * Loads the agents, then shows the page of one (NAME) or of a new one (undefined).
 * @param {{ name: string | undefined }} props
 */
const AgentPageLoader = ({ name }) => {
  const { canAny, canSystem } = useUser();
  const canManage = canSystem('settings:Manage');
  const canRun = canAny('assistants:RunAnalysis', 'assistants:RunTriage');
  const allowed = canManage || canRun;
  const [views, setViews] = useState(/** @type {DefinitionView[] | null} */ (null));
  const [error, setError] = useState(/** @type {Failure | null} */ (null));

  useEffect(() => {
    if (!allowed) return undefined;
    let cancelled = false;
    void (async () => {
      try {
        const data = /** @type {{ definitions: DefinitionView[] }} */ (await apiJson('/api/agents/definitions'));
        if (!cancelled) setViews(data.definitions ?? []);
      } catch (e) {
        if (!cancelled) setError(reportFailure(e, "Couldn't load the agents"));
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [allowed]);

  const replaceView = useCallback((/** @type {DefinitionView} */ view) => {
    setViews((current) => {
      const rest = (current ?? []).filter((v) => v.definition.name !== view.definition.name);
      return [...rest, view].sort((a, b) => a.definition.name.localeCompare(b.definition.name));
    });
  }, []);
  const removeView = useCallback((/** @type {string} */ gone) => setViews((current) => (current ?? []).filter((v) => v.definition.name !== gone)), []);

  const back = (
    <Link to={LIST_PATH} className="inline-flex items-center gap-1 text-sm text-blue-600 hover:underline dark:text-blue-400">
      <ArrowLeft className="h-4 w-4" aria-hidden="true" />
      Agents
    </Link>
  );
  if (!allowed) {
    return (
      <div className="space-y-3 px-2">
        {back}
        <AccessDenied what="the agents" requirements={VIEW_REQUIREMENTS} />
      </div>
    );
  }
  if (error) return <div className="space-y-3 px-2">{back}<ErrorNotice message={error.message} details={error.details} /></div>;
  if (!views) return <LoadingState message="Loading the agent..." />;
  const view = name === undefined ? null : views.find((v) => v.definition.name === name) ?? null;
  if (name !== undefined && !view) {
    return (
      <div className="space-y-3 px-2">
        {back}
        <p role="alert" className="rounded-md bg-amber-50 p-3 text-sm text-amber-800 dark:bg-amber-900/30 dark:text-amber-200">There is no agent named {name}.</p>
      </div>
    );
  }
  if (name === undefined && !canManage) {
    return <div className="space-y-3 px-2">{back}<AccessDenied what="the new agent page" requirements={MANAGE_REQUIREMENTS} /></div>;
  }
  return (
    <AgentEditor
      name={name} view={view} views={views} canManage={canManage} canRun={canRun}
      onSaved={replaceView} onDeleted={removeView}
    />
  );
};

// Keyed by the agent: another agent (or a new one) starts from a clean page
const AgentPage = () => {
  const { name } = useParams();
  return <AgentPageLoader key={name ?? 'new'} name={name} />;
};

export default AgentPage;
