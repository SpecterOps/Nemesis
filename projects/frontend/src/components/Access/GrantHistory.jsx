import { useCallback, useEffect, useState } from 'react';

import ErrorNotice from '@/components/shared/ErrorNotice';
import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';

import { projectPath } from './access';
import { grantDates } from './GrantsPanel';
import { Button, cellClass, formatDate, headClass, scrollTableClass, stickyHeadClass } from './shared';

/** @typedef {import('./access').GrantEvent} GrantEvent */

/** Entries per page. */
export const HISTORY_PAGE = 50;

/** @type {Record<GrantEvent['event'], string>} */
const EVENT_LABELS = { granted: 'Granted', changed: 'Changed', revoked: 'Revoked', removed: 'Removed' };

/**
 * The access history of a project (by its id, PROJECTID) or of the global access grants (PROJECTID null), or with KIND
 * 'system' of the system-role grants: every grant given, changed, revoked or removed, newest first, a page at a time.
 * A new VERSION (a grant given, changed or revoked on the page) loads the newest page again, the table staying in
 * view meanwhile.
 * @param {{ projectId: string | null, kind?: import('./access').GrantKind, version?: number }} props
 */
const GrantHistory = ({ projectId, kind = 'project', version = 0 }) => {
  const [events, setEvents] = useState(/** @type {GrantEvent[]} */ ([]));
  const [more, setMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));
  const base = kind === 'system'
    ? '/api/system-access/history'
    : projectId === null ? '/api/global-project-access/history' : `${projectPath(projectId)}/history`;

  const load = useCallback(async (/** @type {number | null} */ before) => {
    setLoading(true);
    try {
      /** @type {GrantEvent[]} */
      const page = await apiJson(`${base}?limit=${HISTORY_PAGE}${before === null ? '' : `&before=${before}`}`);
      setEvents((current) => (before === null ? page : [...current, ...page]));
      setMore(page.length === HISTORY_PAGE);
      setError(null);
    } catch (e) {
      setError(reportFailure(e, "Couldn't load the history"));
    } finally {
      setLoading(false);
    }
  }, [base]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- data fetch on mount
    void load(null);
  }, [load, version]);

  return (
    <div className="space-y-3">
      {error && <ErrorNotice message={error.message} details={error.details} />}
      {!loading && events.length === 0 && !error && (
        <p className="text-sm text-gray-600 dark:text-gray-400">No changes yet.</p>
      )}
      {events.length > 0 && (
        <div className={scrollTableClass}>
          <table className="min-w-full">
            <thead className={stickyHeadClass}>
              <tr>
                <th className={headClass}>When</th>
                <th className={headClass}>What</th>
                <th className={headClass}>Who</th>
                <th className={headClass}>Role</th>
                <th className={headClass}>Dates</th>
                <th className={headClass}>By</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
              {events.map((e) => (
                <tr key={e.id}>
                  <td className={`${cellClass} whitespace-nowrap`}>{formatDate(e.at)}</td>
                  <td className={cellClass}>{EVENT_LABELS[e.event] ?? e.event}</td>
                  <td className={cellClass}>{e.subject_name}{e.subject_kind === 'group' ? ' (group)' : ''}</td>
                  <td className={cellClass}>{e.role_name}</td>
                  <td className={`${cellClass} whitespace-nowrap`}>
                    {grantDates(e)}
                    {e.retention_access && <span className="text-gray-500 dark:text-gray-400"> · in retention</span>}
                  </td>
                  <td className={cellClass}>{e.actor ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {more && (
        <div className="flex items-center gap-3 text-sm text-gray-600 dark:text-gray-400">
          <span>{`${events.length.toLocaleString()} shown`}</span>
          <Button size="sm" disabled={loading} onClick={() => void load(events.at(-1)?.id ?? null)}>Load older</Button>
        </div>
      )}
    </div>
  );
};

export default GrantHistory;
