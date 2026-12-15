import { useCallback, useEffect, useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import { useFeatures } from '@/hooks/useFeatures';
import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';

import { projectPath } from './access';
import { inputClass, labelClass } from './shared';

/**
 * A project's alert filters, as GET /projects/{id}/alert-filters answers (common.alert_filters.AlertFilters)
 * @typedef {{
 *   minimum_severity: number, category_included: string[], category_excluded: string[],
 *   file_path_included_regex: string[], file_path_excluded_regex: string[], llm_triage_values_to_alert: string[],
 * }} Filters
 * The form's values: what is typed, as typed
 * @typedef {{
 *   minimum_severity: string, category_included: string, category_excluded: string,
 *   file_path_included_regex: string, file_path_excluded_regex: string, llm_triage_values_to_alert: string[],
 * }} Draft
 */

const TRIAGE_VALUES = [
  { value: 'true_positive', label: 'True positive' },
  { value: 'needs_review', label: 'Needs review' },
  { value: 'false_positive', label: 'False positive' },
];

/** @param {Filters} filters @returns {Draft} */
const draftOf = (filters) => ({
  minimum_severity: String(filters.minimum_severity),
  category_included: filters.category_included.join(', '),
  category_excluded: filters.category_excluded.join(', '),
  file_path_included_regex: filters.file_path_included_regex.join('\n'),
  file_path_excluded_regex: filters.file_path_excluded_regex.join('\n'),
  llm_triage_values_to_alert: filters.llm_triage_values_to_alert,
});

/** @param {string} text */
const categories = (text) => text.split(',').map((part) => part.trim()).filter(Boolean);
/** @param {string} text */
const patterns = (text) => text.split('\n').filter((line) => line.trim() !== '');

/** @param {Draft} draft @returns {Filters} */
const filtersOf = (draft) => ({
  minimum_severity: Number(draft.minimum_severity),
  category_included: categories(draft.category_included),
  category_excluded: categories(draft.category_excluded),
  file_path_included_regex: patterns(draft.file_path_included_regex),
  file_path_excluded_regex: patterns(draft.file_path_excluded_regex),
  llm_triage_values_to_alert: draft.llm_triage_values_to_alert,
});

const hintClass = 'text-xs font-normal text-gray-500 dark:text-gray-400';
// The card's two columns: its purpose (30%) and its configuration (70%), one above the other on narrow screens
const COLUMNS = 'p-6 grid gap-6 lg:grid-cols-[3fr_7fr] items-start';

/**
 * A project's alert filters as a form edits them: DRAFT (null until read), what is SAVED, whether the draft CHANGED,
 * EDIT to change it, SAVE to store it (throws as apiJson does) and the failure to read them.
 * Read only once ENABLED.
 * @param {string} projectId @param {boolean} enabled
 */
export const useAlertFilters = (projectId, enabled) => {
  const path = `${projectPath(projectId)}/alert-filters`;
  const [saved, setSaved] = useState(/** @type {Draft | null} */ (null));
  const [draft, setDraft] = useState(/** @type {Draft | null} */ (null));
  const [loadError, setLoadError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));

  const load = useCallback(async () => {
    try {
      const filters = draftOf(/** @type {Filters} */ (await apiJson(path)));
      setSaved(filters);
      setDraft(filters);
      setLoadError(null);
    } catch (e) {
      setLoadError(reportFailure(e, "Couldn't load the alert filters"));
    }
  }, [path]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- read once shown
    if (enabled) void load();
  }, [load, enabled]);

  /** @param {Partial<Draft>} change */
  const edit = (change) => setDraft((current) => current && { ...current, ...change });

  const save = async () => {
    if (!draft) return;
    const filters = draftOf(/** @type {Filters} */ (await apiJson(path, { method: 'PUT', body: filtersOf(draft) })));
    setSaved(filters);
    setDraft(filters);
  };

  const changed = draft !== null && JSON.stringify(draft) !== JSON.stringify(saved);
  return { draft, changed, edit, save, loadError };
};

/** @typedef {ReturnType<typeof useAlertFilters>} AlertFilterState */

/**
 * The saved filters as text, for those who may not change them.
 * @param {{ draft: Draft, llm: boolean }} props
 */
const FilterValues = ({ draft, llm }) => {
  /** @param {string[]} values @param {string} none @param {string} [separator] */
  const list = (values, none, separator = ', ') => (values.length ? values.join(separator) : none);
  const triage = TRIAGE_VALUES.filter(({ value }) => draft.llm_triage_values_to_alert.includes(value)).map(({ label }) => label);
  /** @type {[string, string, boolean?][]} a term, its value, and whether the value is code */
  const rows = [
    ['Minimum severity', draft.minimum_severity],
    ...(llm ? [/** @type {[string, string]} */ (['LLM triage values to alert on', list(triage, 'None')])] : []),
    ['Included categories', list(categories(draft.category_included), 'Every category')],
    ['Excluded categories', list(categories(draft.category_excluded), 'None')],
    // One per line, as they are typed
    ['Included file paths', list(patterns(draft.file_path_included_regex), 'Every path', '\n'), true],
    ['Excluded file paths', list(patterns(draft.file_path_excluded_regex), 'None', '\n'), true],
  ];
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
      {rows.map(([term, value, code]) => (
        <div key={term} className="contents">
          <dt className="text-gray-500 dark:text-gray-400">{term}</dt>
          <dd className={`text-gray-900 dark:text-gray-100 break-words whitespace-pre-line ${code ? 'font-mono' : ''}`}>{value}</dd>
        </div>
      ))}
    </dl>
  );
};

/**
 * Which of a project's findings are alerted on: its minimum severity, the categories and file paths to alert on or
 * not, and (with LLM triage) the triage values that alert. The lower part of the project's Alerts card
 * (AlertDestination), there while its alerts are on; that card's Save stores them. Fields only when EDITABLE; the
 * values as text otherwise.
 * @param {{ filters: AlertFilterState, editable: boolean }} props
 */
const AlertFilters = ({ filters, editable }) => {
  const [features] = useFeatures();
  const { draft, edit, loadError } = filters;
  /** @param {keyof Draft} name */
  const field = (name) => ({
    id: `alert-filters-${name}`, name: `alert_filter_${name}`, spellCheck: false,
    value: /** @type {string} */ (draft?.[name] ?? ''),
    /** @param {{ target: { value: string } }} e */
    onChange: (e) => edit({ [name]: e.target.value }),
  });
  /** @param {keyof Draft} name @param {string} text @param {string} hint */
  const label = (name, text, hint) => (
    <label htmlFor={`alert-filters-${name}`} className={labelClass}>
      {text}
      <span className={`block ${hintClass}`}>{hint}</span>
    </label>
  );

  return (
    <div id="project-alert-filters" role="group" aria-labelledby="project-alert-filters-title" className={`${COLUMNS} border-t border-gray-200 dark:border-gray-700 scroll-mt-4`}>
      <div className="space-y-1">
        <h4 id="project-alert-filters-title" className="text-base font-semibold text-gray-900 dark:text-gray-100">Filters</h4>
        <p className="text-sm text-gray-500 dark:text-gray-400">Which of the project&apos;s findings are alerted on.</p>
      </div>
      <div className="space-y-4">
        {loadError && <ErrorNotice message={loadError.message} details={loadError.details} />}
        {draft && !editable && <FilterValues draft={draft} llm={Boolean(features.llm)} />}
        {draft && editable && (
          <>
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                {label('minimum_severity', 'Minimum severity', 'Alert only on findings at least this severe (0-10).')}
                <input {...field('minimum_severity')} className={inputClass} type="number" min={0} max={10} required />
              </div>
              {features.llm && (
                <fieldset>
                  <legend className={labelClass}>
                    LLM triage values to alert on
                    <span className={`block ${hintClass}`}>Alert only on findings LLM triage decided are one of these.</span>
                  </legend>
                  <div className="flex flex-wrap gap-x-4 gap-y-2">
                    {TRIAGE_VALUES.map(({ value, label: text }) => (
                      <label key={value} className="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
                        <input
                          type="checkbox" className="h-4 w-4 rounded border-gray-300 text-blue-600"
                          checked={draft.llm_triage_values_to_alert.includes(value)}
                          onChange={(e) => edit({
                            llm_triage_values_to_alert: e.target.checked
                              ? [...draft.llm_triage_values_to_alert, value]
                              : draft.llm_triage_values_to_alert.filter((v) => v !== value),
                          })}
                        />
                        {text}
                      </label>
                    ))}
                  </div>
                </fieldset>
              )}
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                {label('category_included', 'Included categories', 'Comma-separated, like credential, pii. Empty: every category.')}
                <input {...field('category_included')} className={inputClass} />
              </div>
              <div>
                {label('category_excluded', 'Excluded categories', 'Comma-separated, like informational, misc. Never alerted on.')}
                <input {...field('category_excluded')} className={inputClass} />
              </div>
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                {label('file_path_included_regex', 'Included file paths', 'Regular expressions, one per line, like ^/etc/. Empty: every path.')}
                <textarea {...field('file_path_included_regex')} rows={3} className={`${inputClass} font-mono`} />
              </div>
              <div>
                {label('file_path_excluded_regex', 'Excluded file paths', 'Regular expressions, one per line, like \\.bak$. Never alerted on.')}
                <textarea {...field('file_path_excluded_regex')} rows={3} className={`${inputClass} font-mono`} />
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
};

export default AlertFilters;
