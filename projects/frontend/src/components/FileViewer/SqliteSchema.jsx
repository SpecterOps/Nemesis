import ErrorNotice from '@/components/shared/ErrorNotice';
import { copyText } from '@/utils/clipboard';
import { reportFailure } from '@/utils/failure';
import { Check, Copy, Eye, Table } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import DataTable from './DataTable';
import { quoteIdent } from './tableModel';

const COLUMN_HEADERS = ['#', 'Name', 'Type', 'Not null', 'Default', 'Primary key'];

/**
 * Every table and view in the database with its columns (PRAGMA table_info), indexes, triggers and CREATE SQL.
 * @param {import('sql.js').Database} db
 * @returns {Array<{type: string, name: string, sql: string, columns: unknown[][], indexes: Array<{name: string, sql: string}>,
 *   triggers: Array<{name: string, sql: string}>}>}
 */
export const loadSchema = (db) => {
  const objects = db.exec(
    `SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'
     ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'view' THEN 1 ELSE 2 END, name`,
  )[0]?.values ?? [];
  /** @param {string} type @param {import('sql.js').SqlValue} tbl */
  const children = (type, tbl) => objects
    .filter(([t, , owner, sql]) => t === type && owner === tbl && sql)
    .map(([, name, , sql]) => ({ name: String(name), sql: String(sql) }));
  return objects
    .filter(([type]) => type === 'table' || type === 'view')
    .map(([type, name, , sql]) => ({
      type: String(type),
      name: String(name),
      sql: String(sql ?? ''),
      columns: (db.exec(`PRAGMA table_info(${quoteIdent(String(name))})`)[0]?.values ?? [])
        .map(([cid, colName, colType, notnull, dflt, pk]) => [
          cid, colName, colType || '', notnull ? 'yes' : '', dflt, pk ? `yes${Number(pk) > 1 ? ` (${Number(pk)})` : ''}` : '',
        ]),
      indexes: children('index', name),
      triggers: children('trigger', name),
    }));
};

/** Copy button with brief "Copied" feedback. @param {{text: string, label: string}} props */
const CopyButton = ({ text, label }) => {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return undefined;
    const t = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(t);
  }, [copied]);
  return (
    <button
      type="button"
      onClick={() => { void copyText(text).then((ok) => { if (ok) setCopied(true); }); }}
      className="inline-flex items-center gap-1 text-xs text-gray-500 dark:text-gray-400 hover:text-blue-600 dark:hover:text-blue-400"
    >
      {copied ? <Check className="w-3.5 h-3.5 text-green-600" /> : <Copy className="w-3.5 h-3.5" />}
      {copied ? 'Copied' : label}
    </button>
  );
};

/** A SQL statement, selectable, with its copy button. @param {{sql: string, label?: string}} props */
const SqlBlock = ({ sql, label = 'Copy SQL' }) => (
  <div className="relative">
    <div className="absolute right-2 top-1.5"><CopyButton text={sql} label={label} /></div>
    <pre className="text-xs font-mono whitespace-pre-wrap [overflow-wrap:anywhere] select-text rounded border dark:border-gray-700 bg-gray-50 dark:bg-gray-900 text-gray-800 dark:text-gray-200 p-2 pr-24">{sql}</pre>
  </div>
);

/**
 * The database schema: every table and view, or only `focus` (picked from the table list).
 * @param {{db: import('sql.js').Database | null, focus: string | null, onShowAll: () => void, onOpenData: (name: string) => void}} props
 */
const SqliteSchema = ({ db, focus, onShowAll, onOpenData }) => {
  const schema = useMemo(() => {
    // The viewer opens the database before showing this view
    if (!db) return { objects: /** @type {ReturnType<typeof loadSchema>} */ ([]), error: null };
    try {
      return { objects: loadSchema(db), error: null };
    } catch (err) {
      return { objects: /** @type {ReturnType<typeof loadSchema>} */ ([]), error: reportFailure(err, "Couldn't read the database schema") };
    }
  }, [db]);
  const shown = focus ? schema.objects.filter(o => o.name === focus) : schema.objects;
  const fullSql = schema.objects
    .flatMap(o => [o.sql, ...o.indexes.map(i => i.sql), ...o.triggers.map(t => t.sql)])
    .filter(Boolean)
    .map(s => `${s.trim()};`)
    .join('\n\n');

  return (
    <div className="h-full overflow-auto bg-white dark:bg-gray-800 p-4 space-y-6">
      {schema.error && <ErrorNotice message={schema.error.message} details={schema.error.details} />}
      <div className="flex items-center gap-4 text-sm">
        {focus ? (
          <button type="button" onClick={onShowAll} className="text-blue-600 dark:text-blue-400 hover:underline">
            Show the whole schema ({schema.objects.length} tables and views)
          </button>
        ) : (
          <span className="text-gray-600 dark:text-gray-400">
            {schema.objects.length} tables and views
          </span>
        )}
        {!focus && fullSql && <CopyButton text={fullSql} label="Copy full schema" />}
      </div>
      {shown.map(obj => (
        <section key={obj.name} aria-label={`Schema of ${obj.name}`} className="space-y-2">
          <div className="flex items-center gap-2">
            {obj.type === 'view' ? <Eye className="w-4 h-4 text-gray-500" /> : <Table className="w-4 h-4 text-gray-500" />}
            <h4 className="font-medium text-gray-900 dark:text-gray-100 font-mono">{obj.name}</h4>
            <span className="text-xs text-gray-500 dark:text-gray-400">{obj.type}</span>
            <button type="button" onClick={() => onOpenData(obj.name)} className="ml-2 text-xs text-blue-600 dark:text-blue-400 hover:underline">
              View data
            </button>
          </div>
          <div className="overflow-x-auto rounded border dark:border-gray-700">
            <DataTable columns={COLUMN_HEADERS} rows={obj.columns} toolbar={false} label={`Columns of ${obj.name}`} emptyMessage="No columns" />
          </div>
          {obj.sql && <SqlBlock sql={obj.sql} label="Copy CREATE" />}
          {obj.indexes.length > 0 && (
            <div className="space-y-1">
              <p className="text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Indexes</p>
              {obj.indexes.map(i => <SqlBlock key={i.name} sql={i.sql} />)}
            </div>
          )}
          {obj.triggers.length > 0 && (
            <div className="space-y-1">
              <p className="text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Triggers</p>
              {obj.triggers.map(t => <SqlBlock key={t.name} sql={t.sql} />)}
            </div>
          )}
        </section>
      ))}
    </div>
  );
};

export default SqliteSchema;
