import { useEffect, useState } from 'react';

import { useUser } from '@/contexts/UserContext';
import { lifecycleNotices, noticeLevel } from '@/utils/projectLifecycle';

const RECHECK_MS = 60 * 60 * 1000;

// Information within 14 days of a date, a warning within 7, urgent within a day
/** @type {Record<import('@/utils/projectLifecycle').NoticeLevel, string>} */
const LEVEL_STYLES = {
  info: 'border-blue-300 bg-blue-50 text-blue-950 dark:border-blue-700 dark:bg-blue-950/50 dark:text-blue-100',
  warning: 'border-amber-400 bg-amber-50 text-amber-950 dark:border-amber-700 dark:bg-amber-950/50 dark:text-amber-100',
  urgent: 'border-red-400 bg-red-50 text-red-950 dark:border-red-700 dark:bg-red-950/50 dark:text-red-100',
};

/**
 * Above every page, what the people working in the active project should know about its lifetime: it ends soon, it
 * has ended, or its data is about to be deleted. Nothing most of the time.
 */
const ProjectLifecycleBanner = () => {
  const { project, projects } = useUser();
  // The day counts follow the clock while the tab stays open
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), RECHECK_MS);
    return () => clearInterval(timer);
  }, []);

  const active = projects.find((p) => p.name === project);
  const notices = active ? lifecycleNotices(active, now) : [];
  if (notices.length === 0 || !active) return null;
  const level = noticeLevel(active, now);

  return (
    <aside
      role="status"
      aria-label="Project lifetime"
      data-level={level}
      className={`mb-3 space-y-1 rounded-md border px-4 py-3 text-sm ${LEVEL_STYLES[level]}`}
    >
      {notices.map((notice) => <p key={notice}>{notice}</p>)}
    </aside>
  );
};

export default ProjectLifecycleBanner;
