import HasuraTablePage from '../Chromium/HasuraTablePage';
import { columnsCsv } from '../Chromium/tableColumns';

/** @type {import('../Chromium/HasuraTablePage').PageColumn[]} */
const COLUMNS = [
  { field: 'project', label: 'Project', width: 180 },
  { field: 'guid', label: 'GUID', width: 330, mono: true },
  { field: 'plaintext_key_sha1', label: 'Plaintext Key SHA1', type: 'bytea', width: 360, mono: true, placeholder: 'Not decrypted' },
  { field: 'backup_key_guid', label: 'Backup Key GUID', width: 330, mono: true, placeholder: 'None' },
];

const CSV = columnsCsv(COLUMNS, 'dpapi_masterkeys');

// A GUID is only unique within a project; the id tiebreaker keeps paging stable
const DEFAULT_SORT = { field: 'guid', desc: false };

const DpapiMasterKeys = () => (
  <HasuraTablePage
    table="dpapi_masterkeys"
    columns={COLUMNS}
    defaultSort={DEFAULT_SORT}
    label="DPAPI masterkeys"
    csv={CSV}
    emptyMessage="No masterkeys found"
  />
);

export default DpapiMasterKeys;
