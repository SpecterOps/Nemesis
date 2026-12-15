import { useEffect, useState } from 'react';

import { apiFetch } from '@/utils/api';
import { formatDay } from '@/utils/projectLifecycle';
import BannerControls from './BannerControls';
import { bannerDismissal } from './bannerDismissal';
import useBannerDismissal from './useBannerDismissal';

const POLL_INTERVAL_MS = 10 * 60 * 1000;
// Notices shown before "Show all": the banner sits above every page, so it stays a few lines high
export const COLLAPSED_NOTICES = 3;
const DISMISSAL = bannerDismissal('expungeProblems');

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
 * What a snooze or dismissal covers: the project, the stage, and whether it was failing, so that a new late project,
 * the next stage of one, or a late deletion that starts failing shows the banner again.
 * @param {ExpungeProblem} p
 */
export const problemKey = (p) => `${p.project_id}:${p.stage}:${p.failing ? 'failing' : 'overdue'}`;

/**
 * For holders of system:Read, above every page: projects whose data is past its deletion date or whose deletion keeps
 * failing. Nothing most of the time, and nothing when the list can't be fetched. A long list shows its first few
 * notices; "Show all" opens the rest in a box of bounded height that scrolls, so the page stays in view. It can be
 * snoozed or dismissed for the tab, never for good: late deletions need someone to act. Either lasts until the list
 * holds something it didn't (projects leaving it keep the banner hidden); it goes for good when the data is deleted.
 */
const ExpungeProblemsBanner = () => {
  const [problems, setProblems] = useState(/** @type {ExpungeProblem[]} */ ([]));
  const [expanded, setExpanded] = useState(false);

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

  const { hidden, snooze, dismiss } = useBannerDismissal(DISMISSAL, problems.map(problemKey));
  if (problems.length === 0 || hidden) return null;

  const notices = expungeNotices(problems);
  const folded = notices.length - COLLAPSED_NOTICES;
  const shown = expanded || folded <= 0 ? notices : notices.slice(0, COLLAPSED_NOTICES);

  return (
    <aside
      role="alert"
      aria-label="Data deletions that need attention"
      className="relative mb-3 rounded-md border border-red-400 bg-red-50 py-3 pl-4 pr-20 text-sm text-red-950 dark:border-red-700 dark:bg-red-950/50 dark:text-red-100"
    >
      <BannerControls label="deletion warning" tone="red" onSnooze={snooze} onDismiss={dismiss} />
      <h2 className="font-semibold">
        Project data not deleted on time{notices.length > 1 ? ` (${notices.length} projects)` : ''}
      </h2>
      <ul id="expunge-problems" className={`mt-1 space-y-1 ${expanded ? 'max-h-48 overflow-y-auto pr-2' : ''}`}>
        {shown.map((notice) => <li key={notice} className="break-words">{notice}</li>)}
      </ul>
      {folded > 0 && (
        <button
          type="button"
          onClick={() => setExpanded((open) => !open)}
          aria-expanded={expanded}
          aria-controls="expunge-problems"
          className="mt-1 font-medium underline hover:no-underline"
        >
          {expanded ? 'Show fewer' : `Show all ${notices.length}`}
        </button>
      )}
      <p className="mt-2">Housekeeping keeps retrying; its logs name the project id. See the Data Lifecycle docs.</p>
    </aside>
  );
};

export default ExpungeProblemsBanner;
