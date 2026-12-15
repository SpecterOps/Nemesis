// src/components/Yara/YaraManager.jsx
import { apiFetch, httpError } from '@/utils/api';
import { reportFailure } from '@/utils/failure';
import ErrorNotice from '@/components/shared/ErrorNotice';
import '@/utils/monacoSetup';
import { EDITOR_SCROLLBAR, editorTheme } from '@/utils/editorTheme';
import { useTheme } from '@/components/ThemeProvider';
import { useUser } from '@/contexts/UserContext';
import Editor from "@monaco-editor/react";
import {
  AlertCircle,
  AlertTriangle,
  Check,
  Clock,
  Edit,
  Eye,
  Filter, Info, PlusCircle,
  Save,
  Search,
  X
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

/**
 * Shown on hover, and on keyboard focus of what it wraps. `wide`: a sentence, wrapped and starting at the left edge
 * (for the first column, where a centred tooltip would run off the table).
 * @param {{ children: import('react').ReactNode, content: import('react').ReactNode, position?: 'top' | 'bottom',
 *   wide?: boolean }} props
 */
const Tooltip = ({ children, content, position = 'top', wide = false }) => {
  const [isVisible, setIsVisible] = useState(false);
  const placement = wide ? 'left-0 w-72 whitespace-normal font-normal normal-case' : 'whitespace-nowrap left-1/2 transform -translate-x-1/2';
  const vertical = position === 'bottom' ? 'top-full mt-2' : (wide ? 'bottom-full mb-2' : '-top-8');
  return (
    <div className="relative inline-block"
      onMouseEnter={() => setIsVisible(true)}
      onMouseLeave={() => setIsVisible(false)}
      onFocus={() => setIsVisible(true)}
      onBlur={() => setIsVisible(false)}>
      {children}
      {isVisible && (
        <div role="tooltip" className={`absolute z-10 px-2 py-1 text-sm text-white bg-gray-900 rounded-md ${placement} ${vertical}`}>
          {content}
          <div className={`absolute ${wide ? 'left-3' : 'left-1/2 transform -translate-x-1/2'} w-2 h-2 bg-gray-900 rotate-45 ${position === 'bottom' ? '-top-1' : '-bottom-1'
            }`}></div>
        </div>
      )}
    </div>
  );
};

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

const RULES_PAGE_SIZE = 100;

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

  // Filter states
  const [nameFilter, setNameFilter] = useState('');
  const [sourceFilter, setSourceFilter] = useState('');
  const [enabledFilter, setEnabledFilter] = useState('all');
  const [sortNewest, setSortNewest] = useState(true);
  const [page, setPage] = useState(0);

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

  // Filter and sort rules
  const filteredRules = useMemo(() => {
    return rules
      .filter(rule => {
        if (nameFilter && !rule.name.toLowerCase().includes(nameFilter.toLowerCase())) return false;
        if (sourceFilter && !(rule.source ?? '').toLowerCase().includes(sourceFilter.toLowerCase())) return false;
        if (enabledFilter === 'enabled' && !rule.enabled) return false;
        if (enabledFilter === 'disabled' && rule.enabled) return false;
        if (enabledFilter === 'failing' && !rule.compile_error) return false;
        return true;
      })
      .sort((a, b) => {
        const dateA = new Date(a.created_at).getTime();
        const dateB = new Date(b.created_at).getTime();
        return sortNewest ? dateB - dateA : dateA - dateB;
      });
  }, [rules, nameFilter, sourceFilter, enabledFilter, sortNewest]);

  // Only one page of rules is rendered (thousands of rows with tooltips are slow to mount).
  // The filter/sort handlers below reset to the first page.
  const pageCount = Math.max(1, Math.ceil(filteredRules.length / RULES_PAGE_SIZE));
  const currentPage = Math.min(page, pageCount - 1);
  const pageRules = filteredRules.slice(currentPage * RULES_PAGE_SIZE, (currentPage + 1) * RULES_PAGE_SIZE);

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

        <div className="p-6">
          {/* Filters */}
          <div className="flex flex-wrap gap-4 items-center mb-6">
            <div className="flex items-center space-x-2">
              <Search className="w-5 h-5 text-gray-500 dark:text-gray-400" />
              <input
                type="text"
                placeholder="Filter by name"
                className="border dark:border-gray-700 dark:bg-dark-secondary dark:text-gray-100 rounded p-2"
                value={nameFilter}
                onChange={(e) => {
                  setNameFilter(e.target.value);
                  setPage(0);
                }}
              />
            </div>

            <div className="flex items-center space-x-2">
              <Search className="w-5 h-5 text-gray-500 dark:text-gray-400" />
              <input
                type="text"
                placeholder="Filter by source"
                className="border dark:border-gray-700 dark:bg-dark-secondary dark:text-gray-100 rounded p-2"
                value={sourceFilter}
                onChange={(e) => {
                  setSourceFilter(e.target.value);
                  setPage(0);
                }}
              />
            </div>

            <div className="flex items-center space-x-2">
              <Filter className="w-5 h-5 text-gray-500 dark:text-gray-400" />
              <select
                className="border dark:border-gray-700 dark:bg-dark-secondary dark:text-gray-300 rounded p-2"
                value={enabledFilter}
                onChange={(e) => {
                  setEnabledFilter(e.target.value);
                  setPage(0);
                }}
              >
                <option value="all">All Rules</option>
                <option value="enabled">Enabled Only</option>
                <option value="disabled">Disabled Only</option>
                <option value="failing">Not Compiling</option>
              </select>
            </div>

            <Tooltip content={sortNewest ? "Showing newest first" : "Showing oldest first"}>
              <button
                className="flex items-center space-x-2 px-3 py-2 border dark:border-gray-700 rounded hover:bg-gray-100 dark:hover:bg-gray-700"
                onClick={() => {
                  setSortNewest(!sortNewest);
                  setPage(0);
                }}
              >
                <Clock className="w-5 h-5 text-gray-500 dark:text-gray-400" />
                <span className="text-sm text-gray-700 dark:text-gray-300">
                  {sortNewest ? "Newest First" : "Oldest First"}
                </span>
              </button>
            </Tooltip>
          </div>

          {/* Rules Table */}
          <div className="overflow-x-auto relative w-full">
            <table className="min-w-full table-fixed">
              <thead>
                <tr className="bg-gray-50 dark:bg-gray-800">
                  <th className="w-24 px-3 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-400">
                    <Tooltip position="bottom" wide content={manage
                      ? "An enabled rule scans every new file in this project. Click a rule's check or X to turn it on or off."
                      : 'An enabled rule scans every new file in this project.'}>
                      {/* Focusable, so the explanation opens from the keyboard too */}
                      <button type="button" className="inline-flex items-center gap-1 cursor-help rounded font-medium focus:outline-none focus:ring-2 focus:ring-blue-500">
                        Enabled
                        <Info className="w-3 h-3" aria-hidden="true" />
                      </button>
                    </Tooltip>
                  </th>
                  <th className="px-3 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-400">Name</th>
                  <th className="px-3 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-400">Source</th>
                  <th className="w-36 px-3 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-400">Created</th>
                  <th className="w-36 px-3 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-400">Updated</th>
                  <th className="w-16 px-3 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-400">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
                {loading ? (
                  <tr>
                    <td colSpan={6} className="px-6 py-4 text-center">
                      <div className="flex justify-center">
                        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-600 dark:border-blue-400"></div>
                      </div>
                    </td>
                  </tr>
                ) : (
                  pageRules.map((rule) => (
                    <tr
                      key={rule.name}
                      className="hover:bg-gray-50 dark:hover:bg-gray-800 transition-colors"
                    >
                      <td className="px-3 py-1.5">
                        {/* Only yara:Manage turns a rule on or off; others see its state, not a control */}
                        {manage ? (
                          <button
                            onClick={() => void toggleRuleEnabled(rule)}
                            aria-label={rule.enabled ? 'Enabled' : 'Disabled'}
                            className={`p-1 rounded-full ${rule.enabled
                              ? 'bg-green-100 dark:bg-green-900/20 text-green-600 dark:text-green-400'
                              : 'bg-red-100 dark:bg-red-900/20 text-red-600 dark:text-red-400'
                              } hover:opacity-80 transition-opacity`}
                          >
                            {rule.enabled ? <Check className="w-4 h-4" /> : <X className="w-4 h-4" />}
                          </button>
                        ) : (
                          <span
                            role="img"
                            aria-label={rule.enabled ? 'Enabled' : 'Disabled'}
                            title={rule.enabled ? 'Enabled' : 'Disabled'}
                            className={`inline-flex p-1 rounded-full ${rule.enabled
                              ? 'bg-green-100 dark:bg-green-900/20 text-green-600 dark:text-green-400'
                              : 'bg-red-100 dark:bg-red-900/20 text-red-600 dark:text-red-400'}`}
                          >
                            {rule.enabled ? <Check className="w-4 h-4" aria-hidden="true" /> : <X className="w-4 h-4" aria-hidden="true" />}
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-1.5 text-sm text-gray-900 dark:text-gray-100">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="truncate">{rule.name}</span>
                          {rule.compile_error && (
                            <span
                              className="inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 text-xs font-medium bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300"
                              title={rule.compile_error}
                            >
                              <AlertCircle className="w-3 h-3" aria-hidden="true" />
                              Doesn&apos;t compile
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-1.5 text-sm text-gray-600 dark:text-gray-400 truncate">
                        {rule.source}
                      </td>
                      <td className="px-3 py-1.5 text-sm text-gray-600 dark:text-gray-400 whitespace-nowrap">
                        {new Date(rule.created_at).toLocaleString()}
                      </td>
                      <td className="px-3 py-1.5 text-sm text-gray-600 dark:text-gray-400 whitespace-nowrap">
                        {new Date(rule.updated_at).toLocaleString()}
                      </td>
                      <td className="px-3 py-1.5">
                        <Tooltip content={manage ? 'Edit Rule' : 'View Rule'}>
                          <button
                            onClick={() => void openRuleEditor(rule)}
                            aria-label={manage ? 'Edit Rule' : 'View Rule'}
                            className="p-1 hover:bg-gray-100 dark:hover:bg-gray-700 rounded"
                          >
                            {manage
                              ? <Edit className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                              : <Eye className="w-4 h-4 text-blue-600 dark:text-blue-400" />}
                          </button>
                        </Tooltip>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {!loading && filteredRules.length > RULES_PAGE_SIZE && (
            <div className="flex items-center justify-between px-3 py-3 text-sm text-gray-600 dark:text-gray-400">
              <span>
                {(currentPage * RULES_PAGE_SIZE + 1).toLocaleString()}-
                {Math.min((currentPage + 1) * RULES_PAGE_SIZE, filteredRules.length).toLocaleString()} of{' '}
                {filteredRules.length.toLocaleString()} rules
              </span>
              <div className="flex items-center space-x-2">
                <button
                  onClick={() => setPage(currentPage - 1)}
                  disabled={currentPage === 0}
                  className="px-3 py-1 rounded-md border dark:border-gray-700 disabled:opacity-40 hover:bg-gray-100 dark:hover:bg-gray-700"
                >
                  Previous
                </button>
                <span>Page {currentPage + 1} of {pageCount}</span>
                <button
                  onClick={() => setPage(currentPage + 1)}
                  disabled={currentPage >= pageCount - 1}
                  className="px-3 py-1 rounded-md border dark:border-gray-700 disabled:opacity-40 hover:bg-gray-100 dark:hover:bg-gray-700"
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </div>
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
