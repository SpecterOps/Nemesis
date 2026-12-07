import HasuraTablePage from './HasuraTablePage';
import { csvBool, csvTimestamp, OBJECT_ID_COLUMN, SOURCE_COLUMNS, todayFilename } from './tableColumns';
import { csvEscape } from './useHasuraTable';

/** @type {import('./HasuraTablePage').PageColumn[]} */
const COLUMNS = [
  OBJECT_ID_COLUMN,
  { field: 'is_decrypted', label: 'Decrypted', type: 'bool', width: 110 },
  ...SOURCE_COLUMNS,
  { field: 'host_key', label: 'Host Key', width: 200 },
  { field: 'expires_utc', label: 'Expires UTC', type: 'timestamp', width: 180 },
  { field: 'last_access_utc', label: 'Last Access UTC', type: 'timestamp', width: 180 },
  { field: 'name', label: 'Name', width: 180 },
  { field: 'value_dec', label: 'Value (decrypted)', width: 260, hidden: true },
];

const CSV = {
  headers: ['Object ID', 'Decrypted', 'Source', 'Username', 'Browser', 'Host Key', 'Name', 'Expires UTC', 'Last Access UTC', 'Value Decrypted'],
  /** @param {import('./hasuraTableQuery').HasuraRow} record */
  toCsvRow: (record) => [
    csvEscape(record.originating_object_id),
    csvBool(record.is_decrypted),
    csvEscape(record.source),
    csvEscape(record.username),
    csvEscape(record.browser),
    csvEscape(record.host_key),
    csvEscape(record.name),
    csvTimestamp(record.expires_utc),
    csvTimestamp(record.last_access_utc),
    csvEscape(record.value_dec),
  ],
  filename: todayFilename('chromium_cookies'),
};

const DEFAULT_SORT = { field: 'last_access_utc', desc: true };

/** @param {{renderActions?: (node: import('react').ReactNode) => void}} props */
const ChromiumCookies = ({ renderActions = undefined }) => (
  <HasuraTablePage
    table="chromium_cookies"
    columns={COLUMNS}
    defaultSort={DEFAULT_SORT}
    label="chromium cookies"
    emptyMessage="No chromium cookies found"
    csv={CSV}
    renderActions={renderActions}
  />
);

export default ChromiumCookies;
