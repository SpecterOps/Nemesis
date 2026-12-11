import ServerTablePage from './ServerTablePage';
import { csvTimestamp, OBJECT_ID_COLUMN, SOURCE_COLUMNS, todayFilename } from './tableColumns';
import { csvEscape } from './useServerTable';

/** @type {import('./ServerTablePage').PageColumn[]} */
const COLUMNS = [
  OBJECT_ID_COLUMN,
  ...SOURCE_COLUMNS,
  { field: 'url', label: 'URL', width: 280 },
  { field: 'end_time', label: 'End Time', type: 'timestamp', width: 180 },
  { field: 'download_path', label: 'Download Path', width: 400 },
];

const CSV = {
  headers: ['Object ID', 'Source', 'Username', 'Browser', 'URL', 'Download Path', 'End Time'],
  /** @param {import('./serverTableQuery').Row} record */
  toCsvRow: (record) => [
    csvEscape(record.originating_object_id),
    csvEscape(record.source),
    csvEscape(record.username),
    csvEscape(record.browser),
    csvEscape(record.url),
    csvEscape(record.download_path),
    csvTimestamp(record.end_time),
  ],
  filename: todayFilename('chromium_downloads'),
};

const DEFAULT_SORT = { field: 'end_time', desc: true };

/** @param {{renderActions?: (node: import('react').ReactNode) => void}} props */
const ChromiumDownloads = ({ renderActions = undefined }) => (
  <ServerTablePage
    table="chromium_downloads"
    columns={COLUMNS}
    defaultSort={DEFAULT_SORT}
    label="chromium downloads"
    emptyMessage="No chromium downloads found"
    csv={CSV}
    renderActions={renderActions}
  />
);

export default ChromiumDownloads;
