// A project's lifetime, which is also the lifetime of its data: it is worked on until its end date (`active`), kept
// for a retention period (`retention`), then its data is permanently deleted (the remaining phases). No imports, so
// it runs in any test.

/** @typedef {'active' | 'retention' | 'expunging_raw' | 'raw_expunged' | 'expunging_retained' | 'expunged'} ProjectPhase */

/**
 * A project as GET /api/projects returns it (web_api's ProjectResponse). Dates are ISO 8601 strings.
 * @typedef {object} Project
 * @property {string} name
 * @property {string} id
 * @property {string} description
 * @property {string} starts_at
 * @property {string} ends_at work stops then: no new data, and most members lose access
 * @property {number} raw_retention_days days after ends_at that the data is kept
 * @property {number} retained_retention_days days after ends_at that anonymized records are kept
 * @property {string} raw_expunge_at when the data is deleted
 * @property {string} retained_expunge_at when the anonymized records are deleted too
 * @property {ProjectPhase} phase
 * @property {string} created_at
 * @property {number} members grants in the project that are not revoked (global access grants not counted)
 * @property {string[]} permissions the project and tool permissions the caller holds there now
 * @property {string | null} access_ends_at when the caller's access ends (null: they have none now)
 * @property {boolean} [alert_destination_configured] whether its finding alerts go to a destination of its own
 */

const DAY_MS = 24 * 60 * 60 * 1000;

/** How close an end date or a deletion date must be for the app to warn about it. */
export const NOTICE_DAYS = 14;

/** What the server uses when a new project names no retention periods. */
export const DEFAULT_RAW_RETENTION_DAYS = 90;

/** @type {Record<string, string>} */
const PHASE_LABELS = {
  active: 'Open',
  retention: 'Ended, in retention',
  expunging_raw: 'Deleting data',
  raw_expunged: 'Data deleted',
  expunging_retained: 'Deleting remaining records',
  expunged: 'All data deleted',
};

/**
 * A phase in plain words.
 * @param {string} phase
 */
export const phaseLabel = (phase) => PHASE_LABELS[phase] ?? phase;

/** @type {Record<string, string>} */
const PHASE_HINTS = {
  active: 'This project is open: you can add files and other data to it until its end date.',
  retention: "This project has ended: you can still look at its data, but can't add any. Its data is kept until its deletion date.",
  expunging_raw: "The project's data is being permanently deleted.",
  raw_expunged: "The project's data has been permanently deleted. Anonymized records are kept a while longer.",
  expunging_retained: "The project's remaining anonymized records are being deleted.",
  expunged: 'Everything the project held has been permanently deleted.',
};

/**
 * What a phase means, in a sentence for a tooltip.
 * @param {string} phase
 */
export const phaseHint = (phase) => PHASE_HINTS[phase] ?? '';

/**
 * Whether new data can go to the project: only until its end date.
 * @param {{ phase: string }} project
 */
export const takesData = (project) => project.phase === 'active';

/**
 * Whether the project's dates and retention period can still change, and its data still be deleted on request:
 * not once deleting has started.
 * @param {{ phase: string }} project
 */
export const datesEditable = (project) => project.phase === 'active' || project.phase === 'retention';

/**
 * The project's name as a choice in a list, saying so when it takes no new data.
 * @param {{ name: string, phase: string }} project
 */
export const projectLabel = (project) =>
  takesData(project) ? project.name : `${project.name} (${phaseLabel(project.phase).toLowerCase()})`;

/**
 * Why nothing can be submitted to a project that takes no new data.
 * @param {{ name: string, phase: string }} project
 */
export const closedReason = (project) =>
  project.phase === 'retention'
    ? `${project.name} has ended and takes no new data.`
    : `${project.name} is closed and takes no new data.`;

/**
 * Whole days from `now` until the date, rounded up (anything later today is 1); 0 or less once it has passed, null
 * when it isn't a date.
 * @param {string | null | undefined} dateString
 * @param {number} [now] milliseconds since the epoch
 * @returns {number | null}
 */
export const daysUntil = (dateString, now = Date.now()) => {
  const time = dateString ? new Date(dateString).getTime() : NaN;
  return Number.isNaN(time) ? null : Math.ceil((time - now) / DAY_MS);
};

/**
 * A date as the pages show it, in this browser's time zone and language.
 * @param {string | null | undefined} dateString
 */
export const formatDay = (dateString) => {
  const date = dateString ? new Date(dateString) : null;
  return date && !Number.isNaN(date.getTime()) ? date.toLocaleDateString() : 'an unknown date';
};

/** @param {string | null | undefined} dateString @param {number} now */
const hasPassed = (dateString, now) => (daysUntil(dateString, now) ?? 1) <= 0;

/**
 * The project's end, in words fit for its phase: "Ends DATE" while it is worked on, "Ended DATE" once it has, and
 * "Closed early" when its data was deleted before the end date.
 * @param {{ phase: string, ends_at: string }} project
 * @param {number} [now]
 */
export const endText = (project, now = Date.now()) => {
  if (project.phase === 'active') return `Ends ${formatDay(project.ends_at)}`;
  return hasPassed(project.ends_at, now) ? `Ended ${formatDay(project.ends_at)}` : 'Closed early';
};

const RAW_DELETED = ['raw_expunged', 'expunging_retained', 'expunged'];

/**
 * When the project's data (WHICH: 'raw', the data; 'retained', the anonymized records) is or was deleted, in words fit
 * for its phase: due on a date, being deleted now, or deleted (on its date, or early when that date is still to come).
 * @param {{ phase: string, raw_expunge_at: string, retained_expunge_at?: string }} project
 * @param {'raw' | 'retained'} which
 * @param {number} [now]
 */
export const deletionText = (project, which, now = Date.now()) => {
  const at = which === 'raw' ? project.raw_expunge_at : project.retained_expunge_at;
  const deleting = which === 'raw' ? 'expunging_raw' : 'expunging_retained';
  const deleted = which === 'raw' ? RAW_DELETED.includes(project.phase) : project.phase === 'expunged';
  if (project.phase === deleting) return 'being deleted now';
  if (deleted) return hasPassed(at, now) ? `deleted ${formatDay(at)}` : 'deleted early';
  return `to be deleted ${formatDay(at)}`;
};

/**
 * When a project's data is deleted: its retention period after its end date. Null when the end date isn't a date.
 * @param {string} endsAt
 * @param {number} rawRetentionDays
 * @returns {Date | null}
 */
export const dataDeletionDate = (endsAt, rawRetentionDays) => {
  const end = new Date(endsAt).getTime();
  return Number.isNaN(end) ? null : new Date(end + rawRetentionDays * DAY_MS);
};

const pad = (/** @type {number} */ n) => String(n).padStart(2, '0');

/**
 * A date as a date input's YYYY-MM-DD, in this browser's time zone ('' when it isn't a date).
 * @param {string | null | undefined} dateString
 */
export const toDateInput = (dateString) => {
  const d = dateString ? new Date(dateString) : null;
  if (!d || Number.isNaN(d.getTime())) return '';
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
};

/**
 * The end of the day chosen in a date input, in this browser's time zone, as an ISO string. Null when nothing valid
 * is chosen.
 * @param {string} dateInput YYYY-MM-DD
 * @returns {string | null}
 */
export const endOfDay = (dateInput) => {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dateInput)) return null;
  const d = new Date(`${dateInput}T23:59:59`);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
};

/**
 * The day a month after DATEINPUT (YYYY-MM-DD), as YYYY-MM-DD: the last day of that month when it is shorter
 * (31 January gives 28 or 29 February). '' for no valid day.
 * @param {string} dateInput
 */
export const monthAfter = (dateInput) => {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dateInput);
  if (!match) return '';
  const [year, month, day] = [Number(match[1]), Number(match[2]), Number(match[3])];
  const lastDay = new Date(year, month + 1, 0).getDate();
  return toDateInput(new Date(year, month, Math.min(day, lastDay)).toISOString());
};

/** @param {number} days */
const inDays = (days) => (days === 1 ? 'less than a day' : `${days} days`);

/** How close a date must be for its notice to be a warning, and then urgent. */
export const WARNING_DAYS = 7;
export const URGENT_DAYS = 1;

/** @typedef {'info' | 'warning' | 'urgent'} NoticeLevel */

/** @param {number | null} days */
const soon = (days) => days !== null && days > 0 && days <= NOTICE_DAYS;

/** Dates this close count as the same moment (an access that ends with the project). */
const SAME_TIME_MS = 60 * 1000;

/**
 * What someone working in the project should know about its lifetime right now: that it ends soon, that it has
 * ended, that its data is about to be deleted, that their own access ends soon. Empty most of the time.
 * @param {Pick<Project, 'name' | 'phase' | 'ends_at' | 'raw_expunge_at'> & { access_ends_at?: string | null }} project
 * @param {number} [now] milliseconds since the epoch
 * @returns {string[]}
 */
export function lifecycleNotices(project, now = Date.now()) {
  /** @type {string[]} */
  const notices = [];
  if (!datesEditable(project)) return notices;
  const deletedOn = formatDay(project.raw_expunge_at);
  const accessEnd = project.access_ends_at ? new Date(project.access_ends_at).getTime() : NaN;
  // When the phase the project is in ends: the end date, or the deletion of its data
  const phaseEnd = new Date(project.phase === 'active' ? project.ends_at : project.raw_expunge_at).getTime();
  const accessEndsFirst = !Number.isNaN(accessEnd) && accessEnd < phaseEnd - SAME_TIME_MS;
  if (project.phase === 'active') {
    const days = daysUntil(project.ends_at, now);
    if (days !== null && soon(days)) {
      const endsWithProject = !Number.isNaN(accessEnd) && Math.abs(accessEnd - phaseEnd) <= SAME_TIME_MS;
      const who = endsWithProject ? 'Your access stops then.' : 'Access for most members stops then.';
      notices.push(`${project.name} ends in ${inDays(days)}. ${who}`);
    }
  } else {
    notices.push(`${project.name} has ended. Uploads are closed; its data will be deleted on ${deletedOn}.`);
  }
  const days = daysUntil(project.raw_expunge_at, now);
  if (days !== null && soon(days)) {
    notices.push(`All data in ${project.name} will be permanently deleted in ${inDays(days)}, on ${deletedOn}.`);
  }
  const accessDays = daysUntil(project.access_ends_at, now);
  if (accessEndsFirst && accessDays !== null && soon(accessDays)) {
    notices.push(`Your access to ${project.name} ends in ${inDays(accessDays)}, on ${formatDay(project.access_ends_at)}.`);
  }
  return notices;
}

/**
 * How pressing the project's lifetime notices are (lifecycleNotices): by the nearest date they count down to, a
 * notice within 14 days is information, within 7 a warning, within a day urgent. Information too when they count
 * down to nothing (the project has ended, its data kept).
 * @param {Pick<Project, 'name' | 'phase' | 'ends_at' | 'raw_expunge_at'> & { access_ends_at?: string | null }} project
 * @param {number} [now]
 * @returns {NoticeLevel}
 */
export function noticeLevel(project, now = Date.now()) {
  if (!datesEditable(project)) return 'info';
  const accessEnd = project.access_ends_at ? new Date(project.access_ends_at).getTime() : NaN;
  const phaseEnd = new Date(project.phase === 'active' ? project.ends_at : project.raw_expunge_at).getTime();
  const accessEndsFirst = !Number.isNaN(accessEnd) && accessEnd < phaseEnd - SAME_TIME_MS;
  const counted = [
    project.phase === 'active' ? daysUntil(project.ends_at, now) : null,
    daysUntil(project.raw_expunge_at, now),
    accessEndsFirst ? daysUntil(project.access_ends_at, now) : null,
  ].filter((days) => days !== null && soon(days));
  if (counted.length === 0) return 'info';
  const nearest = Math.min(.../** @type {number[]} */ (counted));
  if (nearest <= URGENT_DAYS) return 'urgent';
  return nearest <= WARNING_DAYS ? 'warning' : 'info';
}
