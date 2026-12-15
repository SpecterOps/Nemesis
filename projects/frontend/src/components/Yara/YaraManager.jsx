// src/components/Yara/YaraManager.jsx
import { apiFetch, httpError } from '@/utils/api';
import { reportFailure } from '@/utils/failure';
import ErrorNotice from '@/components/shared/ErrorNotice';
import '@/utils/monacoSetup';
import { EDITOR_SCROLLBAR, editorTheme } from '@/utils/editorTheme';
import { useTheme } from '@/components/ThemeProvider';
import { formatTimestamp } from '@/components/Chromium/hasuraTableQuery';
import DataTable from '@/components/FileViewer/DataTable';
import { useUser } from '@/contexts/UserContext';
import Editor from "@monaco-editor/react";
import { AlertCircle, AlertTriangle, Check, PlusCircle, Save, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

// Editor modal: closes on Escape, the X button or a click outside it. With unsaved edits those ask
// first (an inline "discard?" bar), so a stray click or keypress can't throw work away.
/** @param {{ isOpen: boolean, onClose: () => void, isDirty?: boolean, children: import('react').ReactNode }} props */
const Modal = ({ isOpen, onClose, isDirty = false, children }) => {
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const keepEditingRef = useRef(/** @type {HTMLButtonElement | null} */ (null));
  const [wasOpen, setWasOpen] = useState(isOpen);
  if (wasOpen !== isOpen) {
    setWasOpen(isOpen);
    setConfirmDiscard(false);
  }

  const requestClose = useCallback(() => {
    if (isDirty) setConfirmDiscard(true);
    else onClose();
  }, [isDirty, onClose]);

  useEffect(() => {
    if (!isOpen) return undefined;
    const handleEsc = (/** @type {KeyboardEvent} */ e) => {
      if (e.key !== 'Escape') return;
      // Let Monaco close its own popups (suggestions, find widget) first
      if (e.target instanceof Element && e.target.closest('.monaco-editor')
        && document.querySelector('.monaco-editor .suggest-widget.visible, .monaco-editor .find-widget.visible')) return;
      if (confirmDiscard) setConfirmDiscard(false);
      else requestClose();
    };
    document.addEventListener('keydown', handleEsc);
    return () => document.removeEventListener('keydown', handleEsc);
  }, [isOpen, requestClose, confirmDiscard]);

  // Move focus to the safe choice so a stray Enter/Space keeps the edits
  useEffect(() => {
    if (confirmDiscard) keepEditingRef.current?.focus();
  }, [confirmDiscard]);

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 overflow-y-auto">
      <div className="fixed inset-0 bg-black bg-opacity-50 transition-opacity" role="presentation" onClick={requestClose} />
      {/* Clicks on the area around the dialog (not inside it) count as "close"; keyboard users use
          Escape or the Close button */}
      <div
        className="relative flex min-h-full items-center justify-center p-4"
        role="presentation"
        onClick={(e) => { if (e.target === e.currentTarget) requestClose(); }}
      >
        <div role="dialog" aria-modal="true" className="relative bg-white dark:bg-dark-secondary rounded-lg shadow-xl max-w-4xl w-full h-[80vh] overflow-hidden">
          <button
            onClick={requestClose}
            className="absolute top-3 right-3 z-10 p-1 rounded hover:bg-gray-200 dark:hover:bg-gray-700 transition-colors"
            aria-label="Close"
          >
            <X className="w-5 h-5 text-gray-500 dark:text-gray-400" />
          </button>
          {confirmDiscard && (
            <div role="alertdialog" aria-label="Discard unsaved changes" className="absolute inset-x-0 top-0 z-20 px-6 py-3 bg-amber-50 dark:bg-amber-900/40 border-b border-amber-200 dark:border-amber-800 flex flex-wrap items-center gap-2 text-sm">
              <span className="text-amber-800 dark:text-amber-200 font-medium">Discard unsaved changes?</span>
              <span className="flex gap-2 ml-auto">
                <button onClick={onClose} className="px-3 py-1 rounded bg-amber-600 hover:bg-amber-700 text-white">Discard</button>
                <button ref={keepEditingRef} onClick={() => setConfirmDiscard(false)} className="px-3 py-1 rounded bg-gray-200 hover:bg-gray-300 dark:bg-gray-700 dark:hover:bg-gray-600 text-gray-800 dark:text-gray-200">Keep editing</button>
              </span>
            </div>
          )}
          {children}
        </div>
      </div>
    </div>
  );
};

/** The rules table's columns (each row's values in this order: see `rows`) */
const RULE_COLUMNS = ['Enabled', 'Name', 'Compiles', 'Source', 'Created (UTC)', 'Updated (UTC)'];
// Name and Source are sized from the rules themselves
const RULE_WIDTHS = [100, undefined, 110, undefined, 180, 180];
const COL = { enabled: 0, name: 1, compiles: 2 };
// Newest first
const DEFAULT_SORTING = [{ id: '4', desc: true }];
const INITIAL_QUERY = { sorting: DEFAULT_SORTING };

// File enrichment picks up saved rules within a few seconds (each worker checks for changes, YARA_RULESET_CHECK_SECONDS)
// and then records whether each rule compiles: after a save the list is fetched again a few times to show that
const STATUS_REFRESH_INTERVAL_MS = 3000;
const STATUS_REFRESH_COUNT = 5;

/**
 * A yara_rules row of the active project as the list query returns it (the rule body is loaded on demand).
 * compile_error is set by file enrichment when the rule doesn't compile (null: it compiles, is disabled, or hasn't
 * been checked yet)
 * @typedef {{ name: string, source: string | null, enabled: boolean,
 *   compile_error: string | null, created_at: string, updated_at: string }} YaraRule
 */

const RULES_QUERY = `
  query YaraQuery($projectId: uuid!) {
    yara_rules(where: { project_id: { _eq: $projectId } }) {
      created_at
      source
      updated_at
      enabled
      name
      compile_error
    }
  }
`;

/**
 * The active project's rules
 * @param {string} projectId
 * @returns {Promise<YaraRule[]>}
 */
async function fetchRules(projectId) {
  const response = await apiFetch('/hasura/v1/graphql', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ query: RULES_QUERY, variables: { projectId } })
  });
  if (!response.ok) {
    throw await httpError(response);
  }
  const result = await response.json();
  if (result.errors) {
    throw new Error(result.errors[0].message);
  }
  return result.data.yara_rules;
}

const YaraRulesManager = () => {
  const { isDark } = useTheme();
  // The rules are the active project's: reading them takes yara:View there, adding and changing them yara:Manage
  const { username, can, projectId } = useUser();
  const manage = can('yara:Manage');
  const [rules, setRules] = useState(/** @type {YaraRule[]} */ ([]));
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));
  const [operationError, setOperationError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));

  // Editor states
  // The rule open in the editor, with its body; null when creating a rule or with the editor closed
  const [selectedRule, setSelectedRule] = useState(/** @type {(YaraRule & { content: string }) | null} */ (null));
  const [editedContent, setEditedContent] = useState('');
  const [isEditorOpen, setIsEditorOpen] = useState(false);
  const [isNewRule, setIsNewRule] = useState(false);
  const [newRuleSource, setNewRuleSource] = useState('');
  // Fetches of the list still to come after a save (see STATUS_REFRESH_INTERVAL_MS)
  const [refreshesLeft, setRefreshesLeft] = useState(0);

  /** @param {string} content @returns {string | null} */
  const extractRuleName = (content) => {
    const ruleRegex = /(?:private\s+)?rule\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:\/\/[^\n]*)?[\s\n]*{/;
    const match = content.match(ruleRegex);
    return match ? match[1] : null;
  };

  useEffect(() => {
    let cancelled = false;
    void fetchRules(projectId)
      .then(
        (list) => { if (!cancelled) setRules(list); },
        (err) => { if (!cancelled) setError(reportFailure(err, "Couldn't load the Yara rules")); },
      )
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [projectId]);

  // After a save: fetch the list again a few times, so whether the saved rule compiles shows without a page reload.
  // A refresh that fails keeps the list shown (the next one may succeed). The count goes down once a fetch is done:
  // counting down first re-ran this effect, whose cleanup then threw away the list the fetch brought back.
  useEffect(() => {
    if (refreshesLeft <= 0) return undefined;
    const timer = setTimeout(() => {
      void fetchRules(projectId)
        .then(
          (list) => { setRules(list); },
          (err) => { reportFailure(err, "Couldn't refresh the Yara rules"); },
        )
        .finally(() => { setRefreshesLeft((left) => left - 1); });
    }, STATUS_REFRESH_INTERVAL_MS);
    return () => { clearTimeout(timer); };
  }, [refreshesLeft, projectId]);

  const refreshStatusSoon = () => setRefreshesLeft(STATUS_REFRESH_COUNT);

  // The rules as table rows; a row's id is its index here, which `rules` shares
  const rows = useMemo(() => rules.map((rule) => [
    rule.enabled ? 'Yes' : 'No',
    rule.name,
    rule.compile_error ? 'No' : 'Yes',
    rule.source ?? null,
    formatTimestamp(rule.created_at),
    formatTimestamp(rule.updated_at),
  ]), [rules]);

  // Load a rule's body on demand and open it in the editor
  /** @param {YaraRule} rule */
  const openRuleEditor = async (rule) => {
    try {
      const response = await apiFetch('/hasura/v1/graphql', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          query: `
            query GetYaraRuleContent($projectId: uuid!, $name: String!) {
              yara_rules_by_pk(project_id: $projectId, name: $name) { content }
            }
          `,
          variables: { projectId, name: rule.name }
        })
      });
      if (!response.ok) throw await httpError(response);
      const result = await response.json();
      if (result.errors) throw new Error(result.errors[0].message);
      const content = result.data.yara_rules_by_pk?.content ?? '';
      setSelectedRule({ ...rule, content });
      setEditedContent(content);
      setIsEditorOpen(true);
      setIsNewRule(false);
    } catch (err) {
      setOperationError(reportFailure(err, "Couldn't load the rule"));
    }
  };

  // Handle rule updates
  /** @param {YaraRule} rule @param {string} newContent */
  const updateRule = async (rule, newContent) => {
    try {
      const mutation = {
        query: `
          mutation UpdateRule($projectId: uuid!, $name: String!, $content: String!) {
            update_yara_rules(
              where: { project_id: { _eq: $projectId }, name: { _eq: $name } },
              _set: { content: $content, updated_at: "now()" }
            ) {
              affected_rows
            }
          }
        `,
        variables: {
          projectId,
          name: rule.name,
          content: newContent
        }
      };

      const response = await apiFetch('/hasura/v1/graphql', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(mutation)
      });

      if (!response.ok) throw await httpError(response);

      const result = await response.json();
      if (result.errors) throw new Error(result.errors[0].message);

      // Update local state
      setRules(rules.map(r =>
        r.name === rule.name ? { ...r, updated_at: new Date().toISOString() } : r
      ));
      refreshStatusSoon();
      setIsEditorOpen(false);
    } catch (err) {
      setOperationError(reportFailure(err, "Couldn't save the rule"));
    }
  };

  // The compile error of the rule open in the editor, from the list (which is refreshed after saves)
  const openRuleError = selectedRule ? (rules.find(r => r.name === selectedRule.name)?.compile_error ?? null) : null;

  // Derive duplicate-name check for the Create dialog
  const extractedRuleName = isNewRule ? extractRuleName(editedContent) : null;
  const isDuplicateName = extractedRuleName ? rules.some(r => r.name === extractedRuleName) : false;

  // Handle creating new rules
  const createRule = async () => {
    try {
      const ruleName = extractRuleName(editedContent);
      if (!ruleName) {
        throw new Error('No valid rule name found in content');
      }

      if (rules.some(r => r.name === ruleName)) {
        throw new Error(`A rule named "${ruleName}" already exists. Change the rule name to create a new rule.`);
      }

      const mutation = {
        query: `
          mutation CreateRule($rule: yara_rules_insert_input!) {
            insert_yara_rules_one(object: $rule) {
              name
              content
              source
              enabled
              compile_error
              created_at
              updated_at
            }
          }
        `,
        variables: {
          rule: {
            project_id: projectId,
            name: ruleName,
            content: editedContent,
            source: newRuleSource,
            enabled: true,
          }
        }
      };

      const response = await apiFetch('/hasura/v1/graphql', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(mutation)
      });

      if (!response.ok) throw await httpError(response);

      const result = await response.json();
      if (result.errors) throw new Error(result.errors[0].message);

      // Update local state
      /** @type {YaraRule & { content?: string }} */
      const createdRule = { ...result.data.insert_yara_rules_one };
      delete createdRule.content;
      setRules([...rules, createdRule]);
      refreshStatusSoon();
      setIsEditorOpen(false);
      setIsNewRule(false);
      setNewRuleSource('');
      setEditedContent('');
    } catch (err) {
      setOperationError(reportFailure(err, "Couldn't create the rule"));
    }
  };

  // Handle toggling rule enabled state
  /** @param {YaraRule} rule */
  const toggleRuleEnabled = async (rule) => {
    try {
      const mutation = {
        query: `
          mutation ToggleRule($projectId: uuid!, $name: String!, $enabled: Boolean!) {
            update_yara_rules(
              where: { project_id: { _eq: $projectId }, name: { _eq: $name } },
              _set: { enabled: $enabled }
            ) {
              affected_rows
            }
          }
        `,
        variables: {
          projectId,
          name: rule.name,
          enabled: !rule.enabled
        }
      };

      const response = await apiFetch('/hasura/v1/graphql', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(mutation)
      });

      if (!response.ok) throw await httpError(response);

      const result = await response.json();
      if (result.errors) throw new Error(result.errors[0].message);

      // Update local state
      setRules(rules.map(r =>
        r.name === rule.name ? { ...r, enabled: !r.enabled } : r
      ));
      refreshStatusSoon();
    } catch (err) {
      setOperationError(reportFailure(err, "Couldn't change whether the rule is enabled"));
    }
  };

  /** @type {import('@/components/FileViewer/DataTable').CellRenderer} */
  const renderCell = (value, col, row) => {
    const rule = rules.find((r) => r.name === row[COL.name]);
    if (!rule) return undefined;
    const stateClass = rule.enabled
      ? 'bg-green-100 dark:bg-green-900/20 text-green-600 dark:text-green-400'
      : 'bg-red-100 dark:bg-red-900/20 text-red-600 dark:text-red-400';
    const icon = rule.enabled ? <Check className="w-4 h-4" aria-hidden="true" /> : <X className="w-4 h-4" aria-hidden="true" />;
    switch (col) {
      case COL.enabled:
        // Only yara:Manage turns a rule on or off; others see its state, not a control
        return manage ? (
          <button
            type="button"
            onClick={() => void toggleRuleEnabled(rule)}
            aria-label={rule.enabled ? 'Enabled' : 'Disabled'}
            title={rule.enabled ? 'Enabled: click to turn off' : 'Disabled: click to turn on'}
            className={`inline-flex p-1 rounded-full ${stateClass} hover:opacity-80 transition-opacity`}
          >
            {icon}
          </button>
        ) : (
          <span role="img" aria-label={rule.enabled ? 'Enabled' : 'Disabled'} title={rule.enabled ? 'Enabled' : 'Disabled'}
            className={`inline-flex p-1 rounded-full ${stateClass}`}>
            {icon}
          </span>
        );
      case COL.name:
        return (
          <button
            type="button"
            onClick={() => void openRuleEditor(rule)}
            title={manage ? 'Edit rule' : 'View rule'}
            className="max-w-full truncate text-left text-blue-600 dark:text-blue-400 hover:underline"
          >
            {rule.name}
          </button>
        );
      case COL.compiles:
        return rule.compile_error ? (
          <span
            className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs font-medium bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300"
            title={rule.compile_error}
          >
            <AlertCircle className="w-3 h-3" aria-hidden="true" />
            Doesn&apos;t compile
          </span>
        ) : undefined;
      default:
        return undefined;
    }
  };

  if (error) {
    return (
      <ErrorNotice message={error.message} details={error.details} />
    );
  }

  return (
    <div className="space-y-6 w-full overflow-x-hidden">
      <div className="bg-white dark:bg-dark-secondary rounded-lg shadow-lg overflow-hidden w-full">
        <div className="px-6 py-4 border-b dark:border-gray-700">
          <div className="flex justify-between items-center">
            <div>
              <h2 className="text-2xl font-bold text-gray-900 dark:text-gray-100">Yara Rules</h2>
              <p className="mt-1 text-sm text-gray-500 dark:text-gray-400">
                Scans this project&apos;s files and raises a finding for each rule that matches.
              </p>
            </div>
            {manage && <div className="flex space-x-2">
              <button
                onClick={() => {
                  setIsNewRule(true);
                  setIsEditorOpen(true);
                  setEditedContent('');
                  // Default the source to the current user
                  if (username) setNewRuleSource(`Created manually by ${username}`);
                }}
                className="flex items-center space-x-2 px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors"
              >
                <PlusCircle className="w-4 h-4" />
                <span>New Rule</span>
              </button>
            </div>}
          </div>

          {/* Alert Messages */}
          {operationError && (
            <ErrorNotice className="mt-4" message={operationError.message} details={operationError.details} onDismiss={() => setOperationError(null)} />
          )}

        </div>

        <p className="px-6 py-2 text-xs text-gray-500 dark:text-gray-400 border-b dark:border-gray-700">
          {manage
            ? "An enabled rule scans every new file in this project. Click a rule's check or X to turn it on or off; its name opens it."
            : 'An enabled rule scans every new file in this project. A rule\'s name opens it.'}
        </p>
        {loading ? (
          <div className="flex justify-center py-6">
            <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-600 dark:border-blue-400"></div>
          </div>
        ) : (
          <DataTable
            className="max-h-[70vh]"
            columns={RULE_COLUMNS}
            rows={rows}
            label="Yara rules"
            initialQuery={INITIAL_QUERY}
            defaultSorting={DEFAULT_SORTING}
            initialWidths={RULE_WIDTHS}
            renderCell={renderCell}
            emptyMessage="No Yara rules"
            stickyHeader
            uppercaseHeaders={false}
          />
        )}
      </div>

      {/* Editor Modal */}
      <Modal
        isOpen={isEditorOpen}
        isDirty={isNewRule ? editedContent.trim() !== '' : editedContent !== (selectedRule?.content ?? '')}
        onClose={() => {
          setIsEditorOpen(false);
          setSelectedRule(null);
          setEditedContent('');
          setIsNewRule(false);
          setNewRuleSource('');
        }}
      >
        <div className="flex flex-col h-full">
          <div className="px-6 py-4 border-b dark:border-gray-700">
            <h3 className="text-lg font-semibold text-gray-900 dark:text-gray-100">
              {isNewRule ? 'Create New Yara Rule' : manage ? 'Edit Yara Rule' : 'Yara Rule'}
            </h3>
            <p className="mt-1 text-sm text-gray-500 dark:text-gray-400">
              {isNewRule
                ? 'Create a new Yara rule. The rule name will be extracted from your rule definition.'
                : manage ? `Editing rule: ${selectedRule?.name}` : selectedRule?.name
              }
            </p>
          </div>

          <div className="flex-1 overflow-y-auto p-6">
            {openRuleError && (
              <ErrorNotice
                className="mb-4"
                message="This rule doesn't compile, so it isn't in use. Fix it and save it."
                details={openRuleError}
              />
            )}
            {isNewRule && (
              <div className="flex flex-col space-y-4 mb-4">
                <div>
                  <label htmlFor="yara-new-rule-source" className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                    Source
                  </label>
                  <input
                    id="yara-new-rule-source"
                    type="text"
                    value={newRuleSource}
                    onChange={(e) => setNewRuleSource(e.target.value)}
                    className="w-full border dark:border-gray-700 rounded-md px-3 py-2 dark:bg-gray-800 dark:text-gray-100"
                    placeholder="Rule source or origin"
                  />
                </div>
              </div>
            )}

            <div className="h-[calc(100%-2rem)]">
              <Editor
                height="100%"
                language="yara"
                theme={editorTheme(isDark)}
                value={editedContent}
                onChange={(value) => setEditedContent(value ?? '')}
                options={{
                  readOnly: !manage,
                  minimap: { enabled: true },
                  scrollBeyondLastLine: false,
                  fontSize: 14,
                  wordWrap: 'on',
                  scrollbar: EDITOR_SCROLLBAR
                }}
              />
            </div>
          </div>

          <div className="px-6 py-4 border-t dark:border-gray-700 flex items-center justify-between">
            {isNewRule && isDuplicateName ? (
              <div className="flex items-center space-x-2 text-yellow-600 dark:text-yellow-400">
                <AlertTriangle className="w-4 h-4 flex-shrink-0" />
                <span className="text-sm">A rule named &quot;{extractedRuleName}&quot; already exists. Change the rule name to create a new rule.</span>
              </div>
            ) : (
              <div />
            )}
            <div className="flex space-x-2">
              <button
                onClick={() => {
                  setIsEditorOpen(false);
                  setSelectedRule(null);
                  setEditedContent('');
                  setIsNewRule(false);
                  setNewRuleSource('');
                }}
                className="px-4 py-2 text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700 rounded-lg transition-colors"
              >
                Cancel
              </button>
              {manage && <button
                onClick={() => {
                  if (isNewRule) {
                    void createRule();
                  } else if (selectedRule) {
                    void updateRule(selectedRule, editedContent);
                  }
                }}
                className="flex items-center space-x-2 px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
                disabled={isNewRule
                  ? (!newRuleSource || !editedContent || !extractRuleName(editedContent) || isDuplicateName)
                  : (editedContent === selectedRule?.content)
                }
              >
                <Save className="w-4 h-4" />
                <span>{isNewRule ? 'Create' : 'Save'}</span>
              </button>}
            </div>
          </div>
        </div>
      </Modal>
    </div>
  );
};

export default YaraRulesManager;
