// Small pieces shared by the access-management pages (projects, users, roles, account).
import { useCallback, useEffect, useState } from 'react';

import { apiJson } from '@/utils/api';

export const inputClass =
  'w-full px-3 py-2 border rounded-md text-sm bg-white dark:bg-gray-800 border-gray-300 dark:border-gray-600 text-gray-900 dark:text-gray-200 focus:outline-none focus:ring-2 focus:ring-blue-500';
export const labelClass = 'block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1';
export const cellClass = 'px-3 py-2 text-sm text-gray-900 dark:text-gray-100 align-top';
export const headClass = 'px-3 py-2 text-left text-xs font-medium uppercase tracking-wide text-gray-500 dark:text-gray-400';

const BUTTON_KINDS = {
  primary: 'bg-blue-600 hover:bg-blue-700 text-white',
  plain: 'border border-gray-300 dark:border-gray-600 text-gray-800 dark:text-gray-200 hover:bg-gray-100 dark:hover:bg-gray-700',
  danger: 'border border-red-300 dark:border-red-700 text-red-700 dark:text-red-300 hover:bg-red-50 dark:hover:bg-red-900/30',
};

/** @param {{ kind?: 'primary' | 'plain' | 'danger' } & import('react').ButtonHTMLAttributes<HTMLButtonElement>} props */
export const Button = ({ kind = 'plain', className = '', type = 'button', ...props }) => (
  <button
    type={type}
    className={`px-3 py-1.5 rounded-md text-sm transition-colors disabled:opacity-50 ${BUTTON_KINDS[kind]} ${className}`}
    {...props}
  />
);

export const ErrorNote = ({ children }) =>
  children ? (
    <p role="alert" className="text-sm text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-900/30 rounded-md p-3">
      {children}
    </p>
  ) : null;

/** @param {{ title: string, actions?: import('react').ReactNode, children?: import('react').ReactNode }} props */
export const Panel = ({ title, actions, children }) => (
  <section className="bg-white dark:bg-dark-secondary rounded-lg shadow p-4 space-y-3">
    <div className="flex items-center justify-between gap-4">
      <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">{title}</h2>
      {actions}
    </div>
    {children}
  </section>
);

export const formatDate = (value) => (value ? new Date(value).toLocaleString() : 'Never');

/**
 * Load a list from the REST API, and reload it on demand.
 * @param {string} path
 * @returns {{ rows: any[], loading: boolean, error: string, reload: () => Promise<void> }}
 */
export function useRows(path) {
  const [rows, setRows] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const reload = useCallback(async () => {
    try {
      setRows(await apiJson(path));
      setError('');
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }, [path]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- data fetch on mount
    reload();
  }, [reload]);

  return { rows, loading, error, reload };
}

/**
 * Run an action against the API, keeping its failure for display.
 * @returns {{ error: string, busy: boolean, run: (action: () => Promise<any>) => Promise<boolean>, clear: () => void }}
 */
export function useAction() {
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const run = useCallback(async (action) => {
    setBusy(true);
    setError('');
    try {
      await action();
      return true;
    } catch (e) {
      setError(e.message);
      return false;
    } finally {
      setBusy(false);
    }
  }, []);
  return { error, busy, run, clear: () => setError('') };
}
