import HasuraTablePage from './HasuraTablePage';
import { csvBool, OBJECT_ID_COLUMN, SOURCE_COLUMNS, todayFilename } from './tableColumns';
import { csvEscape } from './useHasuraTable';

/** @type {import('./HasuraTablePage').PageColumn[]} */
const COLUMNS = [
  { ...OBJECT_ID_COLUMN, width: 310 },
  ...SOURCE_COLUMNS,
  { field: 'key_is_decrypted', label: 'Key Decrypted', type: 'bool', width: 140 },
  { field: 'app_bound_key_is_decrypted', label: 'App Bound Key Decrypted', type: 'bool', width: 210 },
];

const CSV = {
  headers: ['Object ID', 'Source', 'Username', 'Browser', 'Key Is Decrypted', 'App Bound Key Is Decrypted'],
  /** @param {import('./hasuraTableQuery').HasuraRow} record */
  toCsvRow: (record) => [
    csvEscape(record.originating_object_id),
    csvEscape(record.source),
    csvEscape(record.username),
    csvEscape(record.browser),
    csvBool(record.key_is_decrypted),
    csvBool(record.app_bound_key_is_decrypted),
  ],
  filename: todayFilename('chromium_state_keys'),
};

const DEFAULT_SORT = { field: 'originating_object_id', desc: false };

/** @param {{renderActions?: (node: import('react').ReactNode) => void}} props */
const ChromiumStateKeys = ({ renderActions = undefined }) => (
  <HasuraTablePage
    table="chromium_state_keys"
    columns={COLUMNS}
    defaultSort={DEFAULT_SORT}
    label="chromium state keys"
    emptyMessage="No chromium state keys found"
    csv={CSV}
    renderActions={renderActions}
  />
);

export default ChromiumStateKeys;
