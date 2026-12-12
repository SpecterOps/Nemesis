// Small pieces shared by the access-management pages (projects, users, roles, account).
import { AlertTriangle, Check, Copy, Search, X } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';

import Dialog from '@/components/ui/dialog';

import { apiJson } from '@/utils/api';
import { copyText } from '@/utils/clipboard';
import { reportFailure } from '@/utils/failure';

/** @typedef {import('@/utils/failure').Failure} Failure */

// The same look as the Settings and YARA pages: bordered cards with an icon and a title, solid buttons, boxed alerts
export const inputClass =
  'w-full px-3 py-2 border rounded-md dark:bg-gray-800 dark:border-gray-600 dark:text-gray-200 focus:outline-none focus:ring-2 focus:ring-blue-500 disabled:opacity-60 disabled:cursor-not-allowed';
export const labelClass = 'block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1';
// The label of a field that must be filled in: a red asterisk after it, drawn by CSS so the label's text (and its
// name to assistive technology, which hears the field's `required`) stays the same
export const requiredLabelClass = `${labelClass} after:content-['*'] after:ml-0.5 after:text-red-500`;
export const cellClass = 'px-3 py-2 text-sm text-gray-900 dark:text-gray-100 align-top';
export const headClass = 'px-3 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-400';
export const successClass = 'text-sm text-green-600 dark:text-green-400';

const BUTTON_KINDS = {
  primary: 'bg-blue-600 hover:bg-blue-700 dark:bg-blue-500 dark:hover:bg-blue-600 text-white',
  plain: 'bg-gray-200 hover:bg-gray-300 dark:bg-gray-700 dark:hover:bg-gray-600 text-gray-800 dark:text-gray-200',
  danger: 'bg-red-600 hover:bg-red-700 dark:bg-red-700 dark:hover:bg-red-800 text-white',
  // Undoing something on one row of a list (revoke, remove): plain, in red, so a list isn't a column of red buttons
  subtleDanger: 'bg-gray-200 hover:bg-red-100 dark:bg-gray-700 dark:hover:bg-red-900/40 text-red-700 dark:text-red-400',
};
// One size, as tall as the inputs, like the buttons of the Files, File Upload and Findings pages (size is kept so
// callers can still say which they mean)
const BUTTON = 'px-4 py-2 rounded-md text-sm font-medium';
const BUTTON_SIZES = { md: BUTTON, sm: BUTTON };

/** @param {{ kind?: 'primary' | 'plain' | 'danger' | 'subtleDanger', size?: 'md' | 'sm', icon?: import('react').ElementType } & import('react').ButtonHTMLAttributes<HTMLButtonElement>} props */
export const Button = ({ kind = 'plain', size = 'md', icon: Icon, className = '', type = 'button', children, ...props }) => (
  <button
    type={type}
    className={`inline-flex items-center justify-center gap-2 whitespace-nowrap transition-colors disabled:opacity-50 disabled:cursor-not-allowed ${BUTTON_SIZES[size]} ${BUTTON_KINDS[kind]} ${className}`}
    {...props}
  >
    {Icon && <Icon className="w-4 h-4" aria-hidden="true" />}
    {children}
  </button>
);

/**
 * A Button that copies TEXT, then says for a moment whether it worked ("Copied", or "Copy failed": select the text
 * and copy it by hand). Screen readers hear the outcome too.
 * @param {{ text: string, size?: 'md' | 'sm', label?: string }} props
 */
export const CopyButton = ({ text, size = 'sm', label = 'Copy' }) => {
  const [outcome, setOutcome] = useState(/** @type {'copied' | 'failed' | null} */ (null));
  useEffect(() => {
    if (!outcome) return undefined;
    const timer = setTimeout(() => setOutcome(null), 2000);
    return () => clearTimeout(timer);
  }, [outcome]);
  const Icon = outcome === 'copied' ? Check : outcome === 'failed' ? X : Copy;
  const tint =
    outcome === 'copied' ? 'text-green-600 dark:text-green-400' : outcome === 'failed' ? 'text-red-600 dark:text-red-400' : '';
  return (
    <Button size={size} onClick={() => void copyText(text).then((ok) => setOutcome(ok ? 'copied' : 'failed'))}>
      <Icon className={`w-4 h-4 ${tint}`} aria-hidden="true" />
      <span aria-live="polite">{outcome === 'copied' ? 'Copied' : outcome === 'failed' ? 'Copy failed' : label}</span>
    </Button>
  );
};

/**
 * A card with a title. ID, when given, names the section after its title (a landmark) and is where an address can
 * scroll to.
 * TITLEEXTRA follows the title, outside the heading.
 * @param {{ title: string, titleExtra?: import('react').ReactNode, icon?: import('react').ElementType, description?: import('react').ReactNode, actions?: import('react').ReactNode, id?: string, children?: import('react').ReactNode }} props
 */
export const Panel = ({ title, titleExtra, icon: Icon, description, actions, id, children }) => (
  <section
    id={id} aria-labelledby={id && `${id}-title`}
    className="bg-white dark:bg-dark-secondary rounded-lg shadow-sm border border-gray-200 dark:border-gray-700 scroll-mt-4"
  >
    <div className="p-6">
      <div className="flex items-center justify-between gap-4 mb-1">
        <div className="flex items-center gap-2 min-w-0">
          {Icon && <Icon className="w-5 h-5 shrink-0 text-gray-500 dark:text-gray-400" aria-hidden="true" />}
          <h3 id={id && `${id}-title`} className="text-lg font-semibold text-gray-900 dark:text-gray-100 truncate">{title}</h3>
          {titleExtra}
        </div>
        {actions}
      </div>
      {description && <p className="text-sm text-gray-500 dark:text-gray-400">{description}</p>}
      <div className="mt-4 space-y-3">{children}</div>
    </div>
  </section>
);

/**
 * Ask before something that can't be undone, in the app's dialog (as Settings does before deleting data).
 * Render `dialog` once; `await ask({...})` resolves to whether the user confirmed.
 * @returns {{ ask: (question: { title: string, message: string, confirmLabel: string }) => Promise<boolean>, dialog: import('react').ReactNode }}
 */
export function useConfirm() {
  const [question, setQuestion] = useState(
    /** @type {{ title: string, message: string, confirmLabel: string, resolve: (confirmed: boolean) => void } | null} */ (null),
  );
  const ask = useCallback(
    /** @param {{ title: string, message: string, confirmLabel: string }} asked @returns {Promise<boolean>} */
    (asked) => new Promise((resolve) => setQuestion({ ...asked, resolve })),
    [],
  );
  /** @param {boolean} confirmed */
  const answer = (confirmed) => {
    question?.resolve(confirmed);
    setQuestion(null);
  };
  const dialog = (
    <Dialog open={question !== null} onOpenChange={() => answer(false)}>
      {question && (
        <div className="space-y-6 p-2">
          <div className="flex flex-col items-center text-center">
            <AlertTriangle className="w-12 h-12 text-red-500 mb-2" aria-hidden="true" />
            <h2 className="text-xl font-semibold text-gray-900 dark:text-gray-100">{question.title}</h2>
            <p className="text-gray-600 dark:text-gray-400 mt-2">{question.message}</p>
          </div>
          <div className="flex justify-center gap-4">
            <Button onClick={() => answer(false)}>Cancel</Button>
            <Button kind="danger" onClick={() => answer(true)}>{question.confirmLabel}</Button>
          </div>
        </div>
      )}
    </Dialog>
  );
  return { ask, dialog };
}

/** @param {string | null | undefined} value */
export const formatDate = (value) => (value ? new Date(value).toLocaleString() : 'Never');

/**
 * Load a list from the REST API, and reload it on demand. A null PATH loads nothing (the caller may not read it).
 * @param {string | null} path
 * @param {string} context what failed, if it fails, in plain words ("Couldn't load the users")
 * @returns {{ rows: any[], loading: boolean, error: Failure | null, reload: () => Promise<void> }}
 */
export function useRows(path, context) {
  // any: each caller's API returns its own row shape
  const [rows, setRows] = useState(/** @type {any[]} */ ([]));
  const [loading, setLoading] = useState(path !== null);
  const [error, setError] = useState(/** @type {Failure | null} */ (null));

  const reload = useCallback(async () => {
    if (path === null) {
      setRows([]);
      setLoading(false);
      return;
    }
    try {
      setRows(await apiJson(path));
      setError(null);
    } catch (e) {
      setError(reportFailure(e, context));
    } finally {
      setLoading(false);
    }
  }, [path, context]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- data fetch on mount
    void reload();
  }, [reload]);

  return { rows, loading, error, reload };
}

/**
 * Run an action against the API, keeping its failure for display. run's CONTEXT says what failed, if it fails, in
 * plain words ("Couldn't create the project").
 * @returns {{ error: Failure | null, busy: boolean, run: (context: string, action: () => Promise<unknown>) => Promise<boolean>,
 *   clear: () => void }}
 */
export function useAction() {
  const [error, setError] = useState(/** @type {Failure | null} */ (null));
  const [busy, setBusy] = useState(false);
  const run = useCallback(async (/** @type {string} */ context, /** @type {() => Promise<unknown>} */ action) => {
    setBusy(true);
    setError(null);
    try {
      await action();
      return true;
    } catch (e) {
      setError(reportFailure(e, context));
      return false;
    } finally {
      setBusy(false);
    }
  }, []);
  return { error, busy, run, clear: () => setError(null) };
}

const BADGE_TONES = {
  gray: 'bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-300',
  blue: 'bg-blue-100 dark:bg-blue-900/40 text-blue-700 dark:text-blue-300',
  green: 'bg-green-100 dark:bg-green-900/40 text-green-700 dark:text-green-300',
  amber: 'bg-amber-100 dark:bg-amber-900/40 text-amber-800 dark:text-amber-200',
};

export const linkClass = 'text-blue-600 dark:text-blue-400 hover:underline';

/**
 * A small label beside a name: a phase, a status. TITLE explains it on hover.
 * @param {{ tone?: keyof typeof BADGE_TONES, title?: string, children: import('react').ReactNode }} props
 */
export const Badge = ({ tone = 'gray', title, children }) => (
  <span title={title} className={`ml-2 text-xs font-normal px-2 py-0.5 rounded-full whitespace-nowrap ${BADGE_TONES[tone]}`}>{children}</span>
);

/**
 * A date field whose whole box opens the browser's date picker (not only its calendar icon).
 * @param {import('react').InputHTMLAttributes<HTMLInputElement>} props
 */
export const DateInput = ({ className = inputClass, onClick, ...props }) => (
  <input
    type="date"
    className={className}
    onClick={(e) => {
      onClick?.(e);
      try {
        e.currentTarget.showPicker();
      } catch {
        // A browser without showPicker, or a field that can't show it now: the field still takes typing
      }
    }}
    {...props}
  />
);

/**
 * Tabs over parts of one item (a project's access, tools, settings, history), in the look of the app's other tabs.
 * @param {{ label: string, tabs: { id: string, label: string }[], current: string, onChange: (id: string) => void }} props
 */
export const TabBar = ({ label, tabs, current, onChange }) => (
  // The baseline is an inset shadow, under the tabs' own underline: a border the tabs overlap (-mb-px) would make
  // the scrolling bar overflow by a pixel and show a vertical scrollbar
  <div
    role="tablist" aria-label={label}
    className="flex gap-6 overflow-x-auto shadow-[inset_0_-1px_0_0_#e5e7eb] dark:shadow-[inset_0_-1px_0_0_#374151]"
  >
    {tabs.map((tab) => (
      <button
        key={tab.id}
        type="button"
        role="tab"
        aria-selected={tab.id === current}
        onClick={() => onChange(tab.id)}
        className={`py-2 px-1 border-b-2 text-sm font-medium whitespace-nowrap transition-colors ${tab.id === current
          ? 'border-blue-500 text-blue-600 dark:text-blue-400'
          : 'border-transparent text-gray-500 hover:text-gray-700 hover:border-gray-300 dark:text-gray-400 dark:hover:text-gray-200'}`}
      >
        {tab.label}
      </button>
    ))}
  </div>
);

/**
 * Whether ITEM matches the search QUERY: every word of the query is found, ignoring case, in one of the texts
 * FIELDS gives for it (an empty query matches everything).
 * @template T
 * @param {string} query
 * @param {T} item
 * @param {(item: T) => (string | false | null | undefined)[]} fields
 */
export const matchesSearch = (query, item, fields) => {
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return true;
  const text = fields(item).filter(Boolean).join(' ').toLowerCase();
  return words.every((word) => text.includes(word));
};

/**
 * A list's search: the query, its setter, and the ROWS that match it (by the texts FIELDS gives for each).
 * @template T
 * @param {T[]} rows
 * @param {(item: T) => (string | false | null | undefined)[]} fields
 */
export function useSearch(rows, fields) {
  const [query, setQuery] = useState('');
  const shown = rows.filter((row) => matchesSearch(query, row, fields));
  return { query, setQuery, shown };
}

/**
 * The row above a list: its search box, named LABEL (e.g. "Search accounts"), with a button to clear it and, while
 * something is typed, how many of TOTAL rows match; ACTION (the list's Add button) at the right. The search box only
 * shows once there is something to search.
 * @param {{ label: string, query: string, onChange: (query: string) => void, shown: number, total: number,
 *   placeholder?: string, action?: import('react').ReactNode, className?: string }} props
 */
export const SearchBox = ({ label, query, onChange, shown, total, placeholder, action, className = '' }) => {
  if (total === 0 && !action) return null;
  return (
    <div className={`flex flex-wrap items-center gap-3 ${className}`}>
      {total > 0 && (
        <div className="relative w-full max-w-sm">
          <Search className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-400" aria-hidden="true" />
          <input
            type="search"
            aria-label={label}
            value={query}
            onChange={(e) => onChange(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Escape' && query) { e.stopPropagation(); onChange(''); } }}
            placeholder={placeholder ?? `${label}…`}
            className={`${inputClass} pl-9 pr-9 text-sm [&::-webkit-search-cancel-button]:hidden`}
          />
          {query && (
            <button
              type="button"
              onClick={() => onChange('')}
              aria-label="Clear the search"
              className="absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded text-gray-400 hover:text-gray-600 dark:hover:text-gray-200"
            >
              <X className="w-4 h-4" aria-hidden="true" />
            </button>
          )}
        </div>
      )}
      {total > 0 && query.trim() && (
        <span role="status" className="shrink-0 text-xs text-gray-500 dark:text-gray-400">{shown} of {total}</span>
      )}
      {action && <div className="ml-auto flex shrink-0 gap-2">{action}</div>}
    </div>
  );
};

/** What a list says when nothing matches its search. @param {{ query: string }} props */
export const NoMatches = ({ query }) => (
  <p className="py-3 text-sm text-gray-500 dark:text-gray-400">Nothing matches &ldquo;{query.trim()}&rdquo;.</p>
);
