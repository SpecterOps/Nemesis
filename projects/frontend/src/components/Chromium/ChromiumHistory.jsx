import HasuraTablePage from './HasuraTablePage';
import { csvTimestamp, OBJECT_ID_COLUMN, SOURCE_COLUMNS, todayFilename } from './tableColumns';
import { csvEscape } from './useHasuraTable';

/** @type {import('./HasuraTablePage').PageColumn[]} */
const COLUMNS = [
  OBJECT_ID_COLUMN,
  ...SOURCE_COLUMNS,
  { field: 'title', label: 'Title', width: 260 },
  { field: 'visit_count', label: 'Visits', type: 'int', width: 90, placeholder: '0' },
  { field: 'last_visit_time', label: 'Last Visit', type: 'timestamp', width: 180 },
  { field: 'url', label: 'URL', width: 420 },
];

const CSV = {
  headers: ['Object ID', 'Source', 'Username', 'Browser', 'Title', 'URL', 'Visit Count', 'Last Visit Time'],
  /** @param {import('./hasuraTableQuery').HasuraRow} record */
  toCsvRow: (record) => [
    csvEscape(record.originating_object_id),
    csvEscape(record.source),
    csvEscape(record.username),
    csvEscape(record.browser),
    csvEscape(record.title),
    csvEscape(record.url),
    record.visit_count || 0,
    csvTimestamp(record.last_visit_time),
  ],
  filename: todayFilename('chromium_history'),
};

const DEFAULT_SORT = { field: 'last_visit_time', desc: true };

/** @param {{renderActions?: (node: import('react').ReactNode) => void}} props */
const ChromiumHistory = ({ renderActions = undefined }) => (
  <HasuraTablePage
    table="chromium_history"
    columns={COLUMNS}
    defaultSort={DEFAULT_SORT}
    label="chromium history"
    emptyMessage="No chromium history found"
    csv={CSV}
    renderActions={renderActions}
  />
);

export default ChromiumHistory;
