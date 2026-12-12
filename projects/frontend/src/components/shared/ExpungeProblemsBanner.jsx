import { useEffect, useState } from 'react';

import { apiFetch } from '@/utils/api';
import { formatDay } from '@/utils/projectLifecycle';

const POLL_INTERVAL_MS = 10 * 60 * 1000;

/**
 * A project whose data deletion needs attention, as GET /api/system/project-expunges lists it (web_api's
 * ExpungeProblemResponse).
 * @typedef {object} ExpungeProblem
 * @property {string} project_id
 * @property {string} project_name
 * @property {'raw' | 'retained'} stage
 * @property {string} due_at
 * @property {number} attempts
 * @property {string | null} last_error_class
 * @property {boolean} overdue
 * @property {boolean} failing
 */

/**
 * One sentence per deletion that needs attention.
 * @param {ExpungeProblem[]} problems
 * @returns {string[]}
 */
export const expungeNotices = (problems) =>
  problems.map((p) => {
    const data = p.stage === 'raw' ? 'data' : 'retained data';
    const why = p.failing
      ? `deleting it has failed ${p.attempts} times in a row${p.last_error_class ? ` (last: ${p.last_error_class})` : ''}`
      : 'housekeeping has not deleted it yet';
    return `${p.project_name}: its ${data} was due for deletion on ${formatDay(p.due_at)} and is still stored; ${why}.`;
  });

/**
 * For holders of system:Read, above every page: projects whose data is past its deletion date or whose deletion keeps
 * failing. Nothing most of the time, and nothing when the list can't be fetched.
 */
const ExpungeProblemsBanner = () => {
  const [problems, setProblems] = useState(/** @type {ExpungeProblem[]} */ ([]));

  useEffect(() => {
    let mounted = true;
    const controller = new AbortController();
    /** @type {number | undefined} */
    let timeoutId;
    const poll = async () => {
      try {
        const response = await apiFetch('/api/system/project-expunges', { signal: controller.signal });
        if (!response.ok) throw new Error(`Expunge status request failed: ${response.status}`);
        const data = await response.json();
        if (mounted) setProblems(Array.isArray(data) ? data : []);
      } catch {
        if (mounted) setProblems([]);
      } finally {
        if (mounted) timeoutId = window.setTimeout(() => void poll(), POLL_INTERVAL_MS);
      }
    };
    void poll();
    return () => {
      mounted = false;
      window.clearTimeout(timeoutId);
      controller.abort();
    };
  }, []);

  if (problems.length === 0) return null;

  return (
    <aside
      role="alert"
      aria-label="Data deletions that need attention"
      className="mb-3 rounded-md border border-red-400 bg-red-50 px-4 py-3 text-sm text-red-950 dark:border-red-700 dark:bg-red-950/50 dark:text-red-100"
    >
      <h2 className="font-semibold">Project data not deleted on time</h2>
      <ul className="mt-1 space-y-1">
        {expungeNotices(problems).map((notice) => <li key={notice} className="break-words">{notice}</li>)}
      </ul>
      <p className="mt-2">Housekeeping keeps retrying; its logs name the project id. See the Data Lifecycle docs.</p>
    </aside>
  );
};

export default ExpungeProblemsBanner;
