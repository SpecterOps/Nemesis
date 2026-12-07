import '@/utils/monacoSetup';
import { useTheme } from '@/components/ThemeProvider';
import Editor from "@monaco-editor/react";
import { AlertCircle, Database, Download, ExternalLink, FileWarning, Info, ListTree, Play, RefreshCw, Table } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import initSQLJS from 'sql.js';
import sqlWasmUrl from 'sql.js/dist/sql-wasm.wasm?url';
import { downloadBlob } from './blobUrl';
import DataTable from './DataTable';
import SqliteSchema from './SqliteSchema';
import { sqlOrderBy, sqlSummaryQueries, sqlWhere, summaryFromSql } from './tableModel';

/** @typedef {import('./DataTable').TableQuery} TableQuery */
const EMPTY_QUERY = /** @type {TableQuery} */ ({ sorting: [], globalFilter: '', columnFilters: [] });

/**
 * sql.js types (from @types/sql.js), named for this viewer.
 * @typedef {import('sql.js').SqlValue} SqlValue
 * @typedef {import('sql.js').Database} SqlDatabase
 * @typedef {import('sql.js').SqlJsStatic} SqlJsStatic
 * @typedef {import('monaco-editor').editor.IStandaloneCodeEditor} MonacoEditor
 * @typedef {{columns: string[], values: SqlValue[][], truncated: boolean}} QueryResult
 */

// Maximum number of rows to display at once
const MAX_ROWS = 1000;

// Helper function to escape SQL identifiers
/** @param {string} identifier */
const escapeSQLIdentifier = (identifier) => {
    // SQLite identifiers should be wrapped in double quotes if they contain special characters
    return `"${identifier.replace(/"/g, '""')}"`;
};

/** @param {{fileBuffer: ArrayBuffer | null, fileName?: string}} props */
const SQLiteViewer = ({ fileBuffer, fileName }) => {
    const [db, setDb] = useState(/** @type {SqlDatabase | null} */ (null));
    const [tables, setTables] = useState(/** @type {string[]} */ ([]));
    const [views, setViews] = useState(/** @type {string[]} */ ([]));
    const [selectedTable, setSelectedTable] = useState(/** @type {string | null} */ (null));
    const [sqlQuery, setSqlQuery] = useState('');
    const [queryResult, setQueryResult] = useState(/** @type {QueryResult | null} */ (null));
    const [loading, setLoading] = useState(true);
    const [queryLoading, setQueryLoading] = useState(false);
    const [error, setError] = useState(/** @type {string | null} */ (null));
    const [activeTab, setActiveTab] = useState('tables');
    // The table view's sort/search/filters, run as SQL over the whole table
    const [tableQuery, setTableQuery] = useState(EMPTY_QUERY);
    // Schema view: one table's schema (picked from the list) or, when null, the whole database's
    const [schemaFocus, setSchemaFocus] = useState(/** @type {string | null} */ (null));
    const [sqlJsInitialized, setSqlJsInitialized] = useState(false);
    const sqlJsRef = useRef(/** @type {SqlJsStatic | null} */ (null));

    const editorRef = useRef(/** @type {MonacoEditor | null} */ (null));
    /** @param {MonacoEditor} editor */
    const setEditorRef = (editor) => {
        editorRef.current = editor;
    };

    // Switching tables starts the table view's query over and points the SQL editor at the table
    const selectTable = useCallback((/** @type {string} */ name) => {
        setSelectedTable(name);
        setTableQuery(EMPTY_QUERY);
        setSqlQuery(`SELECT * FROM ${escapeSQLIdentifier(name)} LIMIT 100;`);
    }, []);

    // Initialize SQL.js once when component loads
    useEffect(() => {
        const loadSqlJs = async () => {
            try {
                const SQL = await initSQLJS({
                    locateFile: () => sqlWasmUrl,
                });

                console.log('Successfully loaded SQL.js WASM');
                sqlJsRef.current = SQL;
                setSqlJsInitialized(true);
            } catch (err) {
                console.error('Failed to initialize SQL.js:', err);
                setError(`Failed to initialize SQL.js: ${err instanceof Error ? err.message : String(err)}`);
            }
        };

        void loadSqlJs();
    }, []);

    // Extract file header to help diagnose file issues
    const fileHeaderHex = useMemo(() => {
        if (!fileBuffer || fileBuffer.byteLength === 0) return '';
        // Get the first 32 bytes for header inspection
        const headerBytes = new Uint8Array(fileBuffer.slice(0, Math.min(32, fileBuffer.byteLength)));
        return Array.from(headerBytes)
            .map(byte => byte.toString(16).padStart(2, '0'))
            .join(' ');
    }, [fileBuffer]);

    // Then try to open the database with enhanced error handling
    useEffect(() => {
        const SQL = sqlJsRef.current;
        // sqlJsInitialized is set only after sqlJsRef is filled
        if (!sqlJsInitialized || !SQL || !fileBuffer) return;

        try {
            // Before passing to SQL.js, validate that the file looks like a SQLite file
            // SQLite files start with "SQLite format 3\0" (magic number)
            const header = new Uint8Array(fileBuffer.slice(0, 16));
            const isSQLiteHeader = header[0] === 0x53 && // 'S'
                header[1] === 0x51 && // 'Q'
                header[2] === 0x4C && // 'L'
                header[3] === 0x69;   // 'i'

            if (!isSQLiteHeader) {
                throw new Error(`File doesn't appear to be a valid SQLite database. File header: ${fileHeaderHex}`);
            }

            // New approach - wrap this in a try/catch and convert any errors
            try {
                const sqlDb = new SQL.Database(new Uint8Array(fileBuffer));
                setDb(sqlDb);

                // Get table list
                const tableResult = sqlDb.exec("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name");
                if (tableResult && tableResult.length > 0) {
                    const tableNames = tableResult[0].values.flat().map(String);
                    setTables(tableNames);

                    // Select first table by default
                    if (tableNames.length > 0) {
                        selectTable(tableNames[0]);
                    }
                }

                // Get view list
                const viewResult = sqlDb.exec("SELECT name FROM sqlite_master WHERE type='view' ORDER BY name");
                if (viewResult && viewResult.length > 0) {
                    const viewNames = viewResult[0].values.flat().map(String);
                    setViews(viewNames);
                }

                setLoading(false);
            } catch (dbError) {
                console.error('Error creating database:', dbError);
                throw new Error(`Failed to read SQLite database: ${dbError instanceof Error ? dbError.message : String(dbError)}`);
            }
        } catch (err) {
            console.error('Error initializing SQLite database:', err);
            setError(`${err instanceof Error ? err.message : String(err)}`);
            setLoading(false);
        }
    }, [sqlJsInitialized, fileBuffer, fileHeaderHex, selectTable]);

    // The rest of your component remains the same...

    // Render file analysis section when there's an error
    const renderFileAnalysis = () => {
        if (!fileBuffer) return null;

        return (
            <div className="mt-4 p-4 bg-gray-50 dark:bg-gray-800 rounded-lg border dark:border-gray-700">
                <h3 className="text-lg font-medium text-gray-900 dark:text-gray-100 mb-3 flex items-center">
                    <FileWarning className="w-5 h-5 mr-2 text-yellow-500" />
                    File Analysis
                </h3>

                <div className="space-y-3">
                    <div>
                        <h4 className="text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">File Header (Hex)</h4>
                        <pre className="bg-gray-100 dark:bg-gray-700 p-2 rounded text-xs font-mono overflow-x-auto">
                            {fileHeaderHex}
                        </pre>
                    </div>

                    <p className="text-sm text-gray-600 dark:text-gray-400">
                        <Info className="inline w-4 h-4 mr-1 text-blue-500" />
                        A valid SQLite database should start with &quot;SQLite format 3&quot; (hex: 53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00).
                    </p>

                    <div className="flex flex-col space-y-2">
                        <p className="text-sm text-gray-700 dark:text-gray-300">This file may be:</p>
                        <ul className="list-disc list-inside text-sm text-gray-600 dark:text-gray-400 pl-4">
                            <li>Not a SQLite database</li>
                            <li>Corrupted or incomplete</li>
                            <li>A newer SQLite format not supported by SQL.js</li>
                            <li>Encrypted</li>
                        </ul>
                    </div>

                    <div className="mt-4 flex space-x-3">
                        <a
                            href="https://www.sqlite.org/fileformat.html"
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center text-sm text-blue-600 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
                        >
                            <ExternalLink className="w-4 h-4 mr-1" />
                            SQLite File Format Documentation
                        </a>
                    </div>
                </div>
            </div>
        );
    };

    // Selected table: column names (even when it has no rows) and total row count
    const tableInfo = useMemo(() => {
        if (!db || !selectedTable) return null;
        try {
            const table = escapeSQLIdentifier(selectedTable);
            const stmt = db.prepare(`SELECT * FROM ${table} LIMIT 0`);
            const columns = stmt.getColumnNames();
            stmt.free();
            const countResult = db.exec(`SELECT COUNT(*) FROM ${table}`);
            return {
                columns,
                rowCount: Number(countResult[0]?.values[0][0] ?? 0),
                error: null,
            };
        } catch (err) {
            console.error('Error loading table:', err);
            return { columns: [], rowCount: 0, error: `Failed to load table: ${err instanceof Error ? err.message : String(err)}` };
        }
    }, [db, selectedTable]);
    const tableColumns = useMemo(() => tableInfo?.columns ?? [], [tableInfo]);

    // Rows for the current sort/search/filters: the first MAX_ROWS matches, and how many match in all
    const tableRows = useMemo(() => {
        if (!db || !selectedTable || tableColumns.length === 0) return null;
        try {
            const where = sqlWhere(tableColumns, tableQuery.globalFilter, tableQuery.columnFilters);
            const orderBy = sqlOrderBy(tableColumns, tableQuery.sorting);
            const table = escapeSQLIdentifier(selectedTable);
            const countResult = db.exec(`SELECT COUNT(*) FROM ${table} ${where.sql}`, where.params);
            const dataResult = db.exec(`SELECT * FROM ${table} ${where.sql} ${orderBy} LIMIT ${MAX_ROWS}`, where.params);
            return { values: dataResult[0]?.values ?? [], matching: Number(countResult[0]?.values[0][0] ?? 0), error: null };
        } catch (err) {
            console.error('Error loading table data:', err);
            return { values: [], matching: 0, error: `Failed to load table data: ${err instanceof Error ? err.message : String(err)}` };
        }
    }, [db, selectedTable, tableColumns, tableQuery]);
    const matchingCount = tableRows?.matching ?? 0;


    // Column summary over every row of the table that matches the search and filters
    const summarizeTableColumn = useCallback(async (/** @type {number} */ colIndex, /** @type {TableQuery} */ query) => {
        // Only asked by the table view, which renders once a table of an open database is selected
        if (!db || !selectedTable) throw new Error('No table is open');
        const where = sqlWhere(tableColumns, query.globalFilter, query.columnFilters);
        const q = sqlSummaryQueries(selectedTable, tableColumns[colIndex], where);
        const stats = db.exec(q.stats.sql, q.stats.params)[0]?.values[0] ?? [0, 0, 0, 0, null, null, null];
        const top = db.exec(q.top.sql, q.top.params)[0]?.values ?? [];
        return summaryFromSql(stats, top);
    }, [db, selectedTable, tableColumns]);

    const tableManual = useMemo(() => ({
        totalRows: matchingCount,
        onQueryChange: setTableQuery,
        summarize: summarizeTableColumn,
    }), [matchingCount, summarizeTableColumn]);

    // Execute custom SQL query
    // Runs `text` (the editor's current content, from the Ctrl/Cmd+Enter command) or the query in state
    /** @param {unknown} [text] */
    const executeQuery = (text) => {
        const query = typeof text === 'string' ? text : sqlQuery;
        if (!db || !query.trim()) return;

        setQueryLoading(true);
        setError(null);

        try {
            // Step through statements ourselves instead of db.exec() so an unbounded
            // SELECT on a huge table only materializes the first MAX_ROWS rows.
            /** @type {QueryResult | null} */
            let firstResult = null;
            for (const stmt of db.iterateStatements(query)) {
                const columns = stmt.getColumnNames();
                /** @type {SqlValue[][]} */
                const values = [];
                let truncated = false;
                while (stmt.step()) {
                    if (values.length >= MAX_ROWS) {
                        truncated = true;
                        break;
                    }
                    values.push(stmt.get());
                }
                if (!firstResult && columns.length > 0) {
                    firstResult = { columns, values, truncated };
                }
            }
            // Statements like INSERT, UPDATE, DELETE produce no result set
            setQueryResult(firstResult || { columns: [], values: [], truncated: false });
        } catch (err) {
            console.error('Error executing SQL query:', err);
            setError(`SQL error: ${err instanceof Error ? err.message : String(err)}`);
            setQueryResult(null);
        } finally {
            setQueryLoading(false);
        }
    };

    // Keep the latest executeQuery (it closes over db) for the editor's Ctrl/Cmd+Enter command
    const executeQueryRef = useRef(executeQuery);
    useEffect(() => {
        executeQueryRef.current = executeQuery;
    });


    if (loading) {
        return (
            <div className="flex justify-center items-center h-64">
                <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-600 dark:border-blue-400"></div>
            </div>
        );
    }

    if (error && !db) {
        return (
            <div className="flex flex-col space-y-4">
                <div className="p-4 bg-red-50 dark:bg-red-900/20 rounded-lg flex items-center">
                    <AlertCircle className="w-5 h-5 text-red-600 dark:text-red-400 mr-2" />
                    <p className="text-red-600 dark:text-red-400">{error}</p>
                </div>

                {/* Show file analysis to help with debugging */}
                {renderFileAnalysis()}

                {/* Add options to download and try another tool */}
                <div className="flex space-x-4 mt-4">
                    <button
                        onClick={() => {
                            // Both are set whenever FileViewer renders this viewer (after the file loaded)
                            if (!fileBuffer) return;
                            downloadBlob(new Blob([fileBuffer], { type: 'application/octet-stream' }), fileName ?? '');
                        }}
                        className="inline-flex items-center px-4 py-2 bg-blue-600 text-white rounded-md hover:bg-blue-700"
                    >
                        <Download className="w-4 h-4 mr-2" />
                        Download Raw File
                    </button>
                </div>
            </div>
        );
    }


    // Rest of your component (UI rendering for tabs, tables, etc.)
    // One table/view in the left list: the name opens its data (its schema while in the Schema view); the icon
    // opens its schema
    /** @param {string} name */
    const openSchema = (name) => { setSchemaFocus(name); setActiveTab('schema'); };
    /** @param {string} name */
    const renderSidebarItem = (name) => {
        const current = activeTab === 'schema' ? schemaFocus === name : selectedTable === name;
        return (
            <div key={name} className={`group flex items-center text-sm hover:bg-gray-100 dark:hover:bg-gray-700 ${
                current ? 'bg-blue-50 dark:bg-blue-900/30 text-blue-700 dark:text-blue-300' : 'text-gray-700 dark:text-gray-300'}`}>
                <button
                    type="button"
                    className="flex min-w-0 flex-1 items-center px-3 py-2 text-left"
                    onClick={() => (activeTab === 'schema' ? openSchema(name) : selectTable(name))}
                >
                    <Table className="w-4 h-4 mr-2 shrink-0 text-gray-500 dark:text-gray-400" />
                    <span className="truncate">{name}</span>
                </button>
                <button
                    type="button"
                    onClick={() => openSchema(name)}
                    aria-label={`Schema of ${name}`}
                    title="View schema"
                    className="mr-1 shrink-0 rounded p-1 text-gray-400 hover:text-blue-600 dark:hover:text-blue-400 opacity-60 group-hover:opacity-100 focus-visible:opacity-100"
                >
                    <ListTree className="w-4 h-4" />
                </button>
            </div>
        );
    };

    return (
        <div className="flex flex-col h-full border dark:border-gray-700 rounded-lg overflow-hidden">
            <div className="text-sm font-medium text-gray-800 dark:text-gray-200 px-4 py-2 bg-gray-100 dark:bg-gray-800 border-b dark:border-gray-700 flex justify-between items-center">
                <span className="min-w-0 truncate">
                    {activeTab === 'query'
                        ? 'Query'
                        : activeTab === 'schema'
                            ? (schemaFocus ? `Schema: ${schemaFocus}` : 'Schema')
                            : selectedTable
                            ? `Table: ${selectedTable} (${(tableInfo?.rowCount ?? 0).toLocaleString()} ${tableInfo?.rowCount === 1 ? 'row' : 'rows'})`
                            : 'Tables'}
                </span>
                <div className="flex gap-2">
                    <button
                        onClick={() => setActiveTab('tables')}
                        className={`px-3 py-1 rounded-md text-sm flex items-center gap-1 ${activeTab === 'tables'
                            ? 'bg-blue-100 dark:bg-blue-900 text-blue-700 dark:text-blue-300'
                            : 'bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-300 hover:bg-gray-300 dark:hover:bg-gray-600'
                            }`}
                    >
                        <Table className="w-4 h-4" />
                        Tables
                    </button>
                    <button
                        onClick={() => { setSchemaFocus(null); setActiveTab('schema'); }}
                        className={`px-3 py-1 rounded-md text-sm flex items-center gap-1 ${activeTab === 'schema'
                            ? 'bg-blue-100 dark:bg-blue-900 text-blue-700 dark:text-blue-300'
                            : 'bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-300 hover:bg-gray-300 dark:hover:bg-gray-600'
                            }`}
                    >
                        <ListTree className="w-4 h-4" />
                        Schema
                    </button>
                    <button
                        onClick={() => setActiveTab('query')}
                        className={`px-3 py-1 rounded-md text-sm flex items-center gap-1 ${activeTab === 'query'
                            ? 'bg-blue-100 dark:bg-blue-900 text-blue-700 dark:text-blue-300'
                            : 'bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-300 hover:bg-gray-300 dark:hover:bg-gray-600'
                            }`}
                    >
                        <Play className="w-4 h-4" />
                        Query
                    </button>
                </div>
            </div>

            <div className="flex flex-1 overflow-hidden">
                {/* Left sidebar: Table list */}
                <div className="w-64 border-r dark:border-gray-700 bg-white dark:bg-gray-800 overflow-y-auto">
                    <div className="p-3 border-b dark:border-gray-700">
                        <div className="flex items-center space-x-2 text-sm font-medium text-gray-600 dark:text-gray-300">
                            <Database className="w-4 h-4" />
                            <span>{tables.length} Tables, {views.length} Views</span>
                        </div>
                    </div>

                    {/* Tables */}
                    <div className="py-1">
                        <div className="px-3 py-1 text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">
                            Tables
                        </div>
                    {tables.map(table => (
                        renderSidebarItem(table)
                    ))}
                    </div>

                    {/* Views */}
                    {views.length > 0 && (
                    <div className="py-1">
                        <div className="px-3 py-1 text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">
                        Views
                        </div>
                        {views.map(view => (
                        renderSidebarItem(view)
                        ))}
                    </div>
                    )}
                </div>

                {/* Content area */}
                <div className="flex-1 overflow-hidden">
                    {activeTab === 'schema' ? (
                        <SqliteSchema
                            db={db}
                            focus={schemaFocus}
                            onShowAll={() => setSchemaFocus(null)}
                            onOpenData={(name) => { selectTable(name); setActiveTab('tables'); }}
                        />
                    ) : activeTab === 'tables' ? (
                        // Table data view
                        <div className="h-full flex flex-col">
                            {selectedTable ? (
                                <>
                                    {/* Collapsible Table Structure */}
                                    {(tableInfo?.error || tableRows?.error) && (
                                        <div className="m-4 p-3 bg-red-50 dark:bg-red-900/20 rounded-lg flex items-center">
                                            <AlertCircle className="w-5 h-5 text-red-600 dark:text-red-400 mr-2 flex-shrink-0" />
                                            <p className="text-red-600 dark:text-red-400 text-sm">{tableInfo?.error || tableRows?.error}</p>
                                        </div>
                                    )}

                                    {/* Table data */}
                                    {tableRows && (
                                        <div className="flex-1 min-h-0 flex flex-col bg-white dark:bg-gray-800">
                                            <DataTable
                                                key={selectedTable}
                                                className="flex-1"
                                                columns={tableColumns}
                                                rows={tableRows.values}
                                                label={`Table ${selectedTable}`}
                                                stickyHeader
                                                manual={tableManual}
                                                note={matchingCount > MAX_ROWS ? `showing the first ${MAX_ROWS.toLocaleString()}` : undefined}
                                            />
                                        </div>
                                    )}
                                </>
                            ) : (
                                <div className="flex items-center justify-center h-full bg-gray-50 dark:bg-gray-900 text-gray-500 dark:text-gray-400">
                                    <p>Select a table from the sidebar to view its data</p>
                                </div>
                            )}
                        </div>
                    ) : (
                        // SQL query view
                        <div className="h-full flex flex-col">
                            <div className="border-b dark:border-gray-700 p-4 bg-white dark:bg-gray-800">
                                <div className="flex justify-between items-center mb-2">
                                    <h3 className="text-lg font-medium text-gray-900 dark:text-gray-100">SQL Query Editor</h3>
                                    <button
                                        onClick={executeQuery}
                                        disabled={queryLoading}
                                        className="px-3 py-1.5 bg-blue-600 hover:bg-blue-700 text-white rounded-md text-sm flex items-center gap-1 disabled:bg-blue-400 disabled:cursor-not-allowed"
                                    >
                                        {queryLoading ? (
                                            <RefreshCw className="w-4 h-4 animate-spin" />
                                        ) : (
                                            <Play className="w-4 h-4" />
                                        )}
                                        Run Query
                                    </button>
                                </div>
                                <p className="text-sm text-gray-500 dark:text-gray-400 mb-3">
                                    Press Ctrl+Enter (or Cmd+Enter on Mac) to execute the query
                                </p>
                                <div className="h-48 border dark:border-gray-700 rounded-md overflow-hidden">
                                    <EditableMonacoViewer
                                        content={sqlQuery}
                                        language="sql"
                                        readOnly={false}
                                        onChange={setSqlQuery}
                                        editorRef={setEditorRef}
                                        onRun={(text) => executeQueryRef.current(text)}
                                    />
                                </div>
                            </div>

                            {error && (
                                <div className="m-4 p-3 bg-red-50 dark:bg-red-900/20 rounded-lg flex items-center">
                                    <AlertCircle className="w-5 h-5 text-red-600 dark:text-red-400 mr-2 flex-shrink-0" />
                                    <p className="text-red-600 dark:text-red-400 text-sm">{error}</p>
                                </div>
                            )}

                            {/* Query results */}
                            {queryResult && (
                                <div className="flex-1 min-h-0 flex flex-col bg-white dark:bg-gray-800 p-4">
                                    <h4 className="text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">
                                        Query Results {queryResult.values.length > 0 && (queryResult.truncated
                                            ? `(showing first ${MAX_ROWS} rows; add a LIMIT/WHERE to narrow results)`
                                            : `(${queryResult.values.length} rows)`)}
                                    </h4>

                                    <div className="flex-1 min-h-0 flex flex-col border dark:border-gray-700 rounded-md">
                                        <DataTable
                                            className="flex-1"
                                            columns={queryResult.columns}
                                            rows={queryResult.values}
                                            note={queryResult.truncated ? `only the first ${MAX_ROWS.toLocaleString()} rows were fetched` : undefined}
                                            emptyMessage={queryResult.columns.length === 0 ? 'Query executed successfully. No results to display.' : 'No data available'}
                                        />
                                    </div>
                                </div>
                            )}

                            {!queryResult && !error && (
                                <div className="flex items-center justify-center flex-1 bg-gray-50 dark:bg-gray-900 text-gray-500 dark:text-gray-400">
                                    <p>Run a query to see results</p>
                                </div>
                            )}
                        </div>
                    )}
                </div>
            </div>
        </div>
    );
};

/**
 * Editable Monaco editor for the SQL query. Ctrl/Cmd+Enter calls `onRun` with the editor's text: it's registered
 * as an editor command because Monaco handles that key itself (insert line below) before any page listener.
 * @param {{content: string, language: string, readOnly?: boolean, onChange?: (v: string) => void,
 *   editorRef?: (editor: MonacoEditor) => void, onRun?: (text: string) => void}} props
 */
const EditableMonacoViewer = ({ content, language, readOnly = true, onChange, editorRef, onRun }) => {
    const { isDark } = useTheme();
    const [value, setValue] = useState(content);
    // The command is registered once at mount; it calls the latest onRun
    const onRunRef = useRef(onRun);
    useEffect(() => {
        onRunRef.current = onRun;
    });

    // Follow external content changes
    const [prevContent, setPrevContent] = useState(content);
    if (content !== prevContent) {
        setPrevContent(content);
        setValue(content);
    }

    /** @param {string | undefined} newValue undefined only without a model, which this editor always has */
    const handleEditorChange = (newValue) => {
        setValue(newValue ?? '');
        if (onChange) {
            onChange(newValue ?? '');
        }
    };

    return (
        <div className="h-full">
            <Editor
                height="100%"
                language={language}
                value={value}
                theme={isDark ? "vs-dark" : "light"}
                onChange={handleEditorChange}
                options={{
                    readOnly: readOnly,
                    minimap: { enabled: true },
                    scrollBeyondLastLine: false,
                    wordWrap: 'on',
                    lineNumbers: 'on',
                    folding: true,
                    fontSize: 14,
                }}
                onMount={(editor, monaco) => {
                    if (editorRef) {
                        editorRef(editor);
                    }
                    editor.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.Enter, () => onRunRef.current?.(editor.getValue()));
                    // Initial layout
                    setTimeout(() => editor.layout(), 100);
                }}
            />
        </div>
    );
};

export default SQLiteViewer;
