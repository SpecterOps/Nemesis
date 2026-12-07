import { copyText } from '@/utils/clipboard';
import { AlertCircle, Check, Copy, Download, Filter, Server } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { downloadBlob } from './blobUrl';
import DataTable from './DataTable';

// Long tokens (paths, URLs, GUID lists) wrap anywhere instead of widening the table
const WRAP_ANYWHERE = '[overflow-wrap:anywhere]';

/** Copies the selected entry's full message, with brief feedback. @param {{text: string}} props */
const CopyMessageButton = ({ text }) => {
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
      {copied ? 'Copied' : 'Copy message'}
    </button>
  );
};

/**
 * One parsed log entry.
 * @typedef {{message: string, time: string, date: string, component: string, context: string, type: number,
 *   thread: string, file: string, raw: string, index: number}} LogEntry
 * @typedef {{error: boolean, warning: boolean, info: boolean}} SeverityFilters
 */

/**
 * Parse the log content into structured data.
 * @param {string | null | undefined} content
 * @returns {LogEntry[]}
 */
const parseLogContent = (content) => {
  if (!content) return [];

  const logRegex = /<!\[LOG\[(.*?)\]LOG\]!><time="(.*?)" date="(.*?)" component="(.*?)" context="(.*?)" type="(.*?)" thread="(.*?)" file="(.*?)">/g;
  /** @type {LogEntry[]} */
  const parsedLogs = [];
  let match;

  while ((match = logRegex.exec(content)) !== null) {
    const logEntry = {
      message: match[1],
      time: match[2],
      date: match[3],
      component: match[4],
      context: match[5],
      type: parseInt(match[6]), // Type is numeric: 1=info, 2=warning, 3=error
      thread: match[7],
      file: match[8],
      raw: match[0], // Store the full raw log entry
      index: parsedLogs.length // Add index for key
    };

    parsedLogs.push(logEntry);
  }

  return parsedLogs;
};

// Apply the severity and component filters (search, sorting and column filters are the table's)
/**
 * @param {LogEntry[]} allLogs
 * @param {SeverityFilters} severityFilters
 * @param {string[]} components
 */
const filterLogs = (allLogs, severityFilters, components) => {
  if (!allLogs) return [];
  const componentSet = new Set(components);
  return allLogs.filter(log => {
    if (log.type === 3 && !severityFilters.error) return false;
    if (log.type === 2 && !severityFilters.warning) return false;
    if (log.type === 1 && !severityFilters.info) return false;
    return componentSet.has(log.component);
  });
};

/** @type {Record<number, string>} */
const SEVERITY = { 3: 'Error', 2: 'Warning', 1: 'Information' };
const COLUMNS = ['Time', 'Severity', 'Component', 'Message', 'Thread', 'Source file', 'Context'];
// Thread, source file and context start hidden (Columns menu); they're also in the details panel
const DEFAULT_HIDDEN = [4, 5, 6];

// Format the log's date/time for display (MM-DD-YYYY and HH:MM:SS.mmm±TZ in the file)
/** @param {string} date @param {string} time */
const formatDateTime = (date, time) => {
  if (!date || !time) return '';
  const [month, day, year] = date.split('-');
  return `${month}/${day}/${year} ${time.split('-')[0]}`;
};

/**
 * Parse a whole log file; returns the entries and their sorted unique component names.
 * @param {string | null | undefined} fileContent
 * @returns {{logs: LogEntry[], components: string[], error: string | null}}
 */
const parseLogFile = (fileContent) => {
  if (!fileContent) return { logs: [], components: [], error: null };
  try {
    const parsedLogs = parseLogContent(fileContent);
    const components = [...new Set(parsedLogs.map(log => log.component))].sort();
    return { logs: parsedLogs, components, error: null };
  } catch (err) {
    console.error('Error parsing log file:', err);
    return { logs: [], components: [], error: `Failed to parse log file: ${err instanceof Error ? err.message : String(err)}` };
  }
};

/** @param {{fileContent: string | null, fileName?: string}} props */
const SCCMLogViewer = ({ fileContent, fileName }) => {
  const { logs, components: availableComponents, error } = useMemo(() => parseLogFile(fileContent), [fileContent]);
  const [selectedSeverityFilters, setSelectedSeverityFilters] = useState(/** @type {SeverityFilters} */ ({
    error: true,
    warning: true,
    info: true
  }));

  // Default to showing all components (reset whenever a new file is parsed)
  const [selectedComponents, setSelectedComponents] = useState(availableComponents);
  const [prevAvailableComponents, setPrevAvailableComponents] = useState(availableComponents);
  if (availableComponents !== prevAvailableComponents) {
    setPrevAvailableComponents(availableComponents);
    setSelectedComponents(availableComponents);
  }

  const [selectedLogEntry, setSelectedLogEntry] = useState(/** @type {LogEntry | null} */ (null));

  const filteredLogs = useMemo(
    () => filterLogs(logs, selectedSeverityFilters, selectedComponents),
    [logs, selectedSeverityFilters, selectedComponents]
  );
  // Table rows, in COLUMNS order; row ids are indexes into filteredLogs
  const rows = useMemo(() => filteredLogs.map(log => [
    formatDateTime(log.date, log.time), SEVERITY[log.type] ?? String(log.type), log.component, log.message,
    log.thread, log.file, log.context,
  ]), [filteredLogs]);

  // Toggle a severity filter
  /** @param {keyof SeverityFilters} severity */
  const toggleSeverityFilter = (severity) => {
    setSelectedSeverityFilters(prev => ({
      ...prev,
      [severity]: !prev[severity]
    }));
  };

  // Toggle a component filter
  /** @param {string} component */
  const toggleComponent = (component) => {
    setSelectedComponents(prev => {
      if (prev.includes(component)) {
        return prev.filter(c => c !== component);
      } else {
        return [...prev, component];
      }
    });
  };

  // Select all components
  const selectAllComponents = () => {
    setSelectedComponents([...availableComponents]);
  };

  // Clear all component selections
  const clearAllComponents = () => {
    setSelectedComponents([]);
  };

  // Get CSS class for severity level
  /** @param {number} type */
  const getSeverityClass = (type) => {
    switch (type) {
      case 3: return 'text-red-600 dark:text-red-400';
      case 2: return 'text-yellow-600 dark:text-yellow-400';
      default: return 'text-gray-800 dark:text-gray-200';
    }
  };

  // Severity tint per row; the entry shown in the details panel is highlighted
  /** @param {string} rowId */
  const rowClassName = (rowId) => {
    const log = filteredLogs[Number(rowId)];
    if (!log) return '';
    if (selectedLogEntry && log.index === selectedLogEntry.index) return '!bg-blue-100 dark:!bg-blue-900/40';
    if (log.type === 3) return 'bg-red-50 dark:bg-red-900/20';
    if (log.type === 2) return 'bg-yellow-50 dark:bg-yellow-900/20';
    return '';
  };

  if (error) {
    return (
      <div className="p-4 bg-red-50 dark:bg-red-900/20 rounded-lg flex items-center">
        <AlertCircle className="w-5 h-5 text-red-600 dark:text-red-400 mr-2" />
        <p className="text-red-600 dark:text-red-400">{error}</p>
      </div>
    );
  }

  return (
    <div className="flex flex-col h-full border dark:border-gray-700 rounded-lg overflow-hidden">
      <div className="text-sm font-medium px-4 py-2 bg-gray-100 dark:bg-gray-800 border-b dark:border-gray-700 flex justify-between items-center">
        <span className="text-gray-900 dark:text-gray-200">SCCM Log Viewer: {fileName}</span>
        <div className="flex items-center space-x-2">
          <button
            onClick={() => {
              downloadBlob(new Blob([fileContent ?? ''], { type: 'text/plain' }), fileName ?? '');
            }}
            className="p-1 rounded-md bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-300 hover:bg-gray-300 dark:hover:bg-gray-600"
            title="Download log file"
          >
            <Download className="w-4 h-4" />
          </button>
        </div>
      </div>

      <div className="flex flex-1 overflow-hidden">
        {/* Left panel: Filters */}
        <div className="w-64 border-r dark:border-gray-700 bg-white dark:bg-gray-900 overflow-y-auto p-4">
          <h3 className="font-medium text-gray-900 dark:text-gray-100 mb-3">Filters</h3>

          {/* Severity filters */}
          <div className="mb-4">
            <h4 className="text-sm font-medium text-gray-700 dark:text-gray-300 mb-2 flex items-center">
              <Filter className="w-4 h-4 mr-1" />
              Severity
            </h4>
            <div className="space-y-1">
              <label className="flex items-center cursor-pointer">
                <input
                  type="checkbox"
                  checked={selectedSeverityFilters.error}
                  onChange={() => toggleSeverityFilter('error')}
                  className="rounded border-gray-300 dark:border-gray-600 text-red-600 focus:ring-red-500"
                />
                <span className="ml-2 text-sm text-red-600 dark:text-red-400">Errors</span>
              </label>
              <label className="flex items-center cursor-pointer">
                <input
                  type="checkbox"
                  checked={selectedSeverityFilters.warning}
                  onChange={() => toggleSeverityFilter('warning')}
                  className="rounded border-gray-300 dark:border-gray-600 text-yellow-600 focus:ring-yellow-500"
                />
                <span className="ml-2 text-sm text-yellow-600 dark:text-yellow-400">Warnings</span>
              </label>
              <label className="flex items-center cursor-pointer">
                <input
                  type="checkbox"
                  checked={selectedSeverityFilters.info}
                  onChange={() => toggleSeverityFilter('info')}
                  className="rounded border-gray-300 dark:border-gray-600 text-blue-600 focus:ring-blue-500"
                />
                <span className="ml-2 text-sm text-gray-600 dark:text-gray-400">Information</span>
              </label>
            </div>
          </div>

          {/* Component filters */}
          <div>
            <div className="flex justify-between items-center mb-2">
              <h4 className="text-sm font-medium text-gray-700 dark:text-gray-300 flex items-center">
                <Server className="w-4 h-4 mr-1" />
                Components
              </h4>
              <div className="flex space-x-1">
                <button
                  onClick={selectAllComponents}
                  className="text-xs text-blue-600 dark:text-blue-400 hover:underline"
                >
                  All
                </button>
                <span className="text-gray-400">|</span>
                <button
                  onClick={clearAllComponents}
                  className="text-xs text-blue-600 dark:text-blue-400 hover:underline"
                >
                  None
                </button>
              </div>
            </div>
            <div className="max-h-48 overflow-y-auto space-y-1 border dark:border-gray-700 p-2 rounded-md">
              {availableComponents.map(component => (
                <label key={component} className="flex items-center cursor-pointer">
                  <input
                    type="checkbox"
                    checked={selectedComponents.includes(component)}
                    onChange={() => toggleComponent(component)}
                    className="rounded border-gray-300 dark:border-gray-600 text-blue-600 focus:ring-blue-500"
                  />
                  <span className="ml-2 text-sm text-gray-700 dark:text-gray-300 truncate">{component}</span>
                </label>
              ))}
            </div>
          </div>

          {/* Filter stats */}
          <div className="mt-4 text-xs text-gray-500 dark:text-gray-400">
            {filteredLogs.length.toLocaleString()} of {logs.length.toLocaleString()} entries match the severity and component filters
          </div>
        </div>

        {/* Right panel: Log entries */}
        <div className="flex-1 flex flex-col overflow-hidden">
          <DataTable
            className="flex-1"
            columns={COLUMNS}
            rows={rows}
            label="SCCM log entries"
            stickyHeader
            defaultHidden={DEFAULT_HIDDEN}
            rowClassName={rowClassName}
            onRowClick={(rowId) => setSelectedLogEntry(filteredLogs[Number(rowId)] ?? null)}
            emptyMessage="No log entries match your filters"
          />

          {/* Details panel for selected log */}
          {selectedLogEntry && (
            <div className="h-64 shrink-0 border-t dark:border-gray-700 p-4 bg-gray-50 dark:bg-gray-900 overflow-auto">
              <h3 className="text-sm font-medium text-gray-900 dark:text-gray-100 mb-2">Log Entry Details</h3>
              <div className="grid grid-cols-2 gap-4 mb-4">
                <div>
                  <p className="text-xs text-gray-500 dark:text-gray-400 mb-1">Date/Time</p>
                  <p className="text-sm text-gray-900 dark:text-gray-100">
                    {formatDateTime(selectedLogEntry.date, selectedLogEntry.time)}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-gray-500 dark:text-gray-400 mb-1">Severity</p>
                  <p className={`text-sm ${getSeverityClass(selectedLogEntry.type)}`}>
                    {selectedLogEntry.type === 3 ? 'Error' :
                     selectedLogEntry.type === 2 ? 'Warning' :
                     'Information'}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-gray-500 dark:text-gray-400 mb-1">Component</p>
                  <p className="text-sm text-gray-900 dark:text-gray-100">{selectedLogEntry.component}</p>
                </div>
                <div>
                  <p className="text-xs text-gray-500 dark:text-gray-400 mb-1">Thread</p>
                  <p className="text-sm text-gray-900 dark:text-gray-100">{selectedLogEntry.thread}</p>
                </div>
                <div>
                  <p className="text-xs text-gray-500 dark:text-gray-400 mb-1">Source File</p>
                  <p className={`text-sm text-gray-900 dark:text-gray-100 ${WRAP_ANYWHERE}`}>{selectedLogEntry.file}</p>
                </div>
                <div>
                  <p className="text-xs text-gray-500 dark:text-gray-400 mb-1">Context</p>
                  <p className={`text-sm text-gray-900 dark:text-gray-100 ${WRAP_ANYWHERE}`}>
                    {selectedLogEntry.context || '<empty>'}
                  </p>
                </div>
              </div>
              <div>
                <div className="flex items-center justify-between mb-1">
                  <p className="text-xs text-gray-500 dark:text-gray-400">Message</p>
                  <CopyMessageButton text={selectedLogEntry.message} />
                </div>
                <p className={`text-sm whitespace-pre-wrap select-text ${WRAP_ANYWHERE} ${getSeverityClass(selectedLogEntry.type)}`}>
                  {selectedLogEntry.message}
                </p>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default SCCMLogViewer;
