import HasuraTablePage from '../Chromium/HasuraTablePage';
import { columnsCsv } from '../Chromium/tableColumns';

/** @type {import('../Chromium/HasuraTablePage').PageColumn[]} */
const COLUMNS = [
  { field: 'id', label: 'ID', type: 'int', width: 90, mono: true },
  { field: 'project', label: 'Project', width: 180 },
  { field: 'guid', label: 'GUID', width: 330, mono: true },
  // `dc` is the URL parameter links have always used for this filter
  { field: 'domain_controller', label: 'Domain Controller', width: 320, placeholder: 'None', urlParam: 'dc' },
];

const CSV = columnsCsv(COLUMNS, 'dpapi_domain_backup_keys');

const DEFAULT_SORT = { field: 'id', desc: false };

const DpapiDomainBackupKeys = () => (
  <HasuraTablePage
    table="dpapi_domain_backup_keys"
    columns={COLUMNS}
    defaultSort={DEFAULT_SORT}
    label="DPAPI domain backup keys"
    csv={CSV}
    emptyMessage="No domain backup keys found"
  />
);

export default DpapiDomainBackupKeys;
