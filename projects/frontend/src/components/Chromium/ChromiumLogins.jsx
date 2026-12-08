import HasuraTablePage from './HasuraTablePage';
import { csvBool, OBJECT_ID_COLUMN, SOURCE_COLUMNS, todayFilename } from './tableColumns';
import { csvEscape } from './useHasuraTable';

const [SOURCE, USERNAME, BROWSER] = SOURCE_COLUMNS;

/** @type {import('./HasuraTablePage').PageColumn[]} */
const COLUMNS = [
  OBJECT_ID_COLUMN,
  { field: 'is_decrypted', label: 'Decrypted', type: 'bool', width: 110 },
  SOURCE,
  USERNAME,
  { field: 'password_value_dec', label: 'Password', width: 170, mono: true, placeholder: 'N/A' },
  BROWSER,
  { field: 'username_value', label: 'Login Name', width: 160 },
  { field: 'times_used', label: 'Times Used', type: 'int', width: 120, placeholder: '0' },
  { field: 'signon_realm', label: 'Signon Realm', width: 240 },
  { field: 'origin_url', label: 'Origin URL', width: 240 },
];

const CSV = {
  headers: ['Object ID', 'Decrypted', 'Source', 'Username', 'Password', 'Browser', 'Origin URL', 'Signon Realm', 'Username Value', 'Times Used'],
  /** @param {import('./hasuraTableQuery').HasuraRow} record */
  toCsvRow: (record) => [
    csvEscape(record.originating_object_id),
    csvBool(record.is_decrypted),
    csvEscape(record.source),
    csvEscape(record.username),
    csvEscape(record.password_value_dec),
    csvEscape(record.browser),
    csvEscape(record.origin_url),
    csvEscape(record.signon_realm),
    csvEscape(record.username_value),
    record.times_used || 0,
  ],
  filename: todayFilename('chromium_logins'),
};

const DEFAULT_SORT = { field: 'times_used', desc: true };

/** @param {{renderActions?: (node: import('react').ReactNode) => void}} props */
const ChromiumLogins = ({ renderActions = undefined }) => (
  <HasuraTablePage
    table="chromium_logins"
    columns={COLUMNS}
    defaultSort={DEFAULT_SORT}
    label="chromium logins"
    emptyMessage="No chromium logins found"
    csv={CSV}
    renderActions={renderActions}
  />
);

export default ChromiumLogins;
