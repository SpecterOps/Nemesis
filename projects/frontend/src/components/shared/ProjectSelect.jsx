import { ArrowLeftRight, CalendarDays, Check, Folder, FolderOpen, Search, SearchX, UserCheck, X } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';

import Tooltip from '@/components/shared/Tooltip';
import Dialog from '@/components/ui/dialog';
import { useUser } from '@/contexts/UserContext';
import { closedReason, endText, formatDay, phaseHint, phaseLabel, takesData } from '@/utils/projectLifecycle';

/** @type {Record<string, string>} */
const PHASE_BADGES = {
  active: 'bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-300',
  retention: 'bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-300',
};
const ENDED_BADGE = 'bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-300';
/** @param {string} phase */
const badgeClass = (phase) =>
  `inline-flex shrink-0 items-center rounded-full px-2 py-0.5 text-xs font-medium ${PHASE_BADGES[phase] ?? ENDED_BADGE}`;

// This many projects or more and the picker offers a filter
const FILTER_FROM = 6;

const groupHeading = 'px-1 pb-1.5 text-xs font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400';

/**
 * One project in the picker: a card to click, marked when it is the active one.
 * @param {{ project: import('@/utils/permissions').MyProject, current: boolean, onChoose: (id: string) => void }} props
 */
const PickerRow = ({ project: p, current, onChoose }) => {
  const Icon = current ? FolderOpen : Folder;
  return (
    <li>
      <button
        type="button"
        onClick={() => onChoose(p.id)}
        aria-current={current ? 'true' : undefined}
        className={`flex w-full items-center gap-3 rounded-lg border px-3 py-2.5 text-left transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 ${
          current
            ? 'border-blue-500/70 bg-blue-50 dark:bg-blue-500/10'
            : 'border-transparent hover:border-gray-200 hover:bg-gray-50 dark:hover:border-gray-600 dark:hover:bg-gray-700/50'
        }`}
      >
        <span
          className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-md ${
            current ? 'bg-blue-100 text-blue-600 dark:bg-blue-900/50 dark:text-blue-300' : 'bg-gray-100 text-gray-500 dark:bg-gray-700 dark:text-gray-400'
          }`}
        >
          <Icon className="h-4 w-4" aria-hidden="true" />
        </span>
        <span className="min-w-0 flex-1">
          <span className="block truncate font-medium text-gray-900 dark:text-gray-100">{p.name}</span>
          <span className="mt-0.5 flex items-center gap-1.5 text-xs text-gray-500 dark:text-gray-400">
            <CalendarDays className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            {takesData(p) ? endText(p) : `${endText(p)} · read only`}
          </span>
        </span>
        {!takesData(p) && <span className={badgeClass(p.phase)}>{phaseLabel(p.phase)}</span>}
        {current && (
          <span className="inline-flex shrink-0 items-center gap-1 rounded-full bg-blue-600 px-2 py-0.5 text-xs font-medium text-white dark:bg-blue-500">
            <Check className="h-3 w-3" aria-hidden="true" />
            Active
          </span>
        )}
      </button>
    </li>
  );
};

/**
 * Choose the active project from a list of the user's projects, in a dialog: those taking new data first, then those
 * that have ended (read only). The active one is marked.
 * @param {{ open: boolean, onClose: () => void }} props
 */
const ActiveProjectPickerDialog = ({ open, onClose }) => {
  const { projectId, projects, setProjectId } = useUser();
  const [filter, setFilter] = useState('');
  const bodyRef = useRef(/** @type {HTMLDivElement | null} */ (null));
  // Focus moves into the dialog: to the filter, or else to the active project
  useEffect(() => {
    if (!open) return;
    const target = bodyRef.current?.querySelector('input, [aria-current]') ?? bodyRef.current?.querySelector('li button');
    if (target instanceof HTMLElement) target.focus();
  }, [open]);
  const close = useCallback(() => {
    setFilter('');
    onClose();
  }, [onClose]);
  const needle = filter.trim().toLowerCase();
  const shown = needle ? projects.filter((p) => p.name.toLowerCase().includes(needle)) : projects;
  const groups = [
    { key: 'open', title: 'Open', items: shown.filter(takesData) },
    { key: 'ended', title: 'Ended', items: shown.filter((p) => !takesData(p)) },
  ].filter((g) => g.items.length > 0);
  /** @param {string} id */
  const choose = (id) => {
    if (id !== projectId) setProjectId(id);
    close();
  };
  return (
    <Dialog open={open} onOpenChange={(o) => !o && close()} size="wide">
      <div ref={bodyRef}>
        <div className="mb-4 flex items-start gap-3">
          <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-blue-50 text-blue-600 dark:bg-blue-900/30 dark:text-blue-400">
            <ArrowLeftRight className="h-5 w-5" aria-hidden="true" />
          </span>
          <div className="min-w-0 flex-1">
            <h2 id="active-project-picker-title" className="text-lg font-semibold text-gray-900 dark:text-white">Switch project</h2>
            <p className="text-sm text-gray-500 dark:text-gray-400">Every page shows its data, and new data goes to it.</p>
          </div>
          <button
            type="button"
            onClick={close}
            aria-label="Close"
            className="-mr-2 -mt-1 rounded-md p-1.5 text-gray-400 hover:bg-gray-100 hover:text-gray-600 dark:hover:bg-gray-700 dark:hover:text-gray-200 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>
        {projects.length >= FILTER_FROM && (
          <div className="relative mb-4">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-gray-400" aria-hidden="true" />
            <input
              type="search"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              placeholder="Filter projects"
              aria-label="Filter projects"
              className="w-full rounded-md border border-gray-300 bg-white py-2 pl-9 pr-3 text-sm text-gray-900 placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-blue-500 dark:border-gray-600 dark:bg-gray-900 dark:text-gray-100"
            />
          </div>
        )}
        {groups.length === 0 ? (
          <div className="flex flex-col items-center gap-2 py-8 text-sm text-gray-500 dark:text-gray-400">
            <SearchX className="h-6 w-6" aria-hidden="true" />
            <p>No project matches.</p>
          </div>
        ) : (
          <div className="-mx-2 max-h-[60vh] space-y-4 overflow-y-auto px-2">
            {groups.map((g) => (
              <div key={g.key}>
                {groups.length > 1 && <h3 id={`active-project-picker-${g.key}`} className={groupHeading}>{g.title}</h3>}
                <ul aria-labelledby={groups.length > 1 ? `active-project-picker-${g.key}` : 'active-project-picker-title'} className="space-y-1">
                  {g.items.map((p) => (
                    <PickerRow key={p.id} project={p} current={p.id === projectId} onChoose={choose} />
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}
      </div>
    </Dialog>
  );
};

/**
 * The project's phase as a coloured badge, its meaning in a tooltip.
 * @param {{ phase: string }} props
 */
export const PhaseBadge = ({ phase }) => (
  <Tooltip content={<span className="block p-2">{phaseHint(phase)}</span>}>
    <span className={`${badgeClass(phase)} cursor-default`}>
      {phaseLabel(phase)}
    </span>
  </Tooltip>
);

/**
 * The active project: what every page shows and where new data goes. Its name and phase, when it ends and when the
 * user's access does, and a button that opens a picker to switch to another (which reloads the pages). With a HEADING
 * it is the page's header: an icon and the HEADING as the page's title, then the active project, then ASIDE at the far
 * end (the Dashboard). Otherwise it sits in a panel that names it (Settings › Profile).
 * @param {{ id?: string, heading?: string, aside?: import('react').ReactNode }} props
 */
export const ActiveProjectCard = ({ id = 'active-project', heading, aside }) => {
  const { projectId, projects, projectsLoaded } = useUser();
  const [open, setOpen] = useState(false);
  const onClose = useCallback(() => setOpen(false), []);
  const none = projectsLoaded && projects.length === 0;
  const active = projects.find((p) => p.id === projectId);
  const name = active?.name || (projectsLoaded ? 'No project chosen' : 'Loading...');

  const project = none ? (
    <p className="text-sm text-amber-700 dark:text-amber-400">You have no project to work in. Ask a manager to add you to one.</p>
  ) : (
    <>
      <div className="min-w-0">
        {heading && (
          <p className="text-xs font-medium uppercase tracking-wide text-gray-500 dark:text-gray-400">Active project</p>
        )}
        <div className="flex min-w-0 items-center gap-2">
          <span className="truncate text-lg font-semibold text-gray-900 dark:text-gray-100" title={active?.name}>{name}</span>
          {active && <PhaseBadge phase={active.phase} />}
          <button
            type="button"
            onClick={() => setOpen(true)}
            disabled={!projectsLoaded}
            aria-haspopup="dialog"
            className="ml-1 inline-flex shrink-0 items-center gap-1.5 rounded-md border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 px-2.5 py-1 text-sm font-medium text-gray-700 dark:text-gray-200 hover:bg-gray-50 dark:hover:bg-gray-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 disabled:opacity-50"
          >
            <ArrowLeftRight className="h-4 w-4" aria-hidden="true" />
            Switch project
          </button>
        </div>
      </div>
      {active && (
        <div data-testid="project-summary" className={`flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-gray-600 dark:text-gray-400 ${heading ? 'self-end mb-0.5' : ''}`}>
          <span className="inline-flex items-center gap-1.5">
            <CalendarDays className="h-4 w-4 text-gray-400 dark:text-gray-500" aria-hidden="true" />
            {endText(active)}
          </span>
          {active.access_ends_at && (
            <span className="inline-flex items-center gap-1.5">
              <UserCheck className="h-4 w-4 text-gray-400 dark:text-gray-500" aria-hidden="true" />
              Your access ends {formatDay(active.access_ends_at)}
            </span>
          )}
        </div>
      )}
      <ActiveProjectPickerDialog open={open} onClose={onClose} />
    </>
  );

  if (!heading) {
    return (
      <section id={id} aria-label="Active project" className="flex flex-wrap items-center gap-x-8 gap-y-3">
        {project}
      </section>
    );
  }
  return (
    <header id={id} className="flex flex-wrap items-center gap-x-4 gap-y-3 border-b border-gray-200 dark:border-gray-800 pt-1 pb-4">
      <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-blue-50 dark:bg-blue-900/30">
        <FolderOpen className="h-6 w-6 text-blue-600 dark:text-blue-400" aria-hidden="true" />
      </span>
      <h1 className="text-2xl font-bold text-gray-900 dark:text-white">{heading}</h1>
      <span className="hidden h-10 w-px bg-gray-300 dark:bg-gray-700 sm:block" aria-hidden="true" />
      <section aria-label="Active project" className="flex min-w-0 flex-wrap items-center gap-x-5 gap-y-2">
        {project}
      </section>
      {aside && <div className="ml-auto self-end mb-1.5">{aside}</div>}
    </header>
  );
};

/**
 * The active project, shown where new data is submitted: it goes there. Changing it (on the Dashboard) reloads the
 * pages, so it isn't changed in the middle of a form. A project that has ended takes no new data.
 * @param {{ id?: string }} props
 */
export const ActiveProjectField = ({ id }) => {
  const { projectId, projects, projectsLoaded } = useUser();
  const active = projects.find((p) => p.id === projectId);
  if (projectsLoaded && !projectId) {
    return (
      <p id={id} className="text-sm text-amber-700 dark:text-amber-400 py-2">
        You have no project to work in. Ask a manager to add you to one.
      </p>
    );
  }
  return (
    <div id={id} className="py-2 text-sm">
      <span className="font-medium text-gray-900 dark:text-gray-100">{active?.name || 'Loading...'}</span>{' '}
      <a href="/" className="text-blue-600 dark:text-blue-400 hover:underline">change on the Dashboard</a>
      {active && !takesData(active) && (
        <p className="mt-1 text-amber-700 dark:text-amber-400">{closedReason(active)}</p>
      )}
    </div>
  );
};

/** Whether new data can go to the active project (it exists and hasn't ended). */
export const useActiveProjectOpen = () => {
  const { projectId, projects } = useUser();
  return projects.some((p) => p.id === projectId && takesData(p));
};
