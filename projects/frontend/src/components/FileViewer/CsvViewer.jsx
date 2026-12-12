import { Download } from 'lucide-react';
import Papa from 'papaparse';
import { useMemo } from 'react';
import { csvColumns, padRow } from './csvTable';
import DataTable from './DataTable';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { reportFailure } from '@/utils/failure';

// Only the first rows are parsed (the table sorts, filters and summarizes these); the full file stays downloadable
const MAX_PARSED_ROWS = 50000;

/** @param {unknown} content */
const parseCsv = (content) => {
    if (typeof content !== 'string' || content.trim() === '') {
        return { data: [], error: null };
    }
    try {
        // Use PapaParse for robust CSV parsing; without header: true each row is an array of strings
        /** @type {import('papaparse').ParseResult<string[]>} */
        const result = Papa.parse(content, {
            delimiter: ',',          // Auto-detect delimiter
            newline: undefined,      // Auto-detect newline
            quoteChar: '"',          // Set quote character
            escapeChar: '"',         // Set escape character
            header: false,           // We'll handle headers manually
            skipEmptyLines: true,    // Skip empty lines
            preview: MAX_PARSED_ROWS, // Bound parse time/memory on huge files
            transformHeader: undefined // Don't transform header
        });

        if (result.errors && result.errors.length > 0) {
            console.warn('CSV parsing warnings:', result.errors);
        }
        return { data: result.data, error: null };
    } catch (e) {
        return { data: [], error: reportFailure(e, "Couldn't read this file as CSV") };
    }
};

/**
 * @param {{content: string, fileName?: string, toolbarExtra?: import('react').ReactNode}} props
 *   fileName: given, the table offers a download under it (pass it only to who may save files: files:Download)
 */
const CsvViewer = ({ content, fileName = '', toolbarExtra = null }) => {
    const { data, error } = useMemo(() => parseCsv(content), [content]);
    // Every row as wide as the widest one (ragged CSVs): extra columns get a generated name
    const columns = useMemo(() => csvColumns(data), [data]);
    const rows = useMemo(() => data.slice(1).map(row => padRow(row, columns.length)), [data, columns.length]);

    if (error) {
        return (
            <ErrorNotice className="m-4" message={error.message} details={error.details} />
        );
    }

    if (data.length === 0) {
        return (
            <div className="text-gray-500 p-4">
                No CSV data to display
            </div>
        );
    }

    const handleDownload = () => {
        const blob = new Blob([content], { type: 'text/csv' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = fileName || 'download.csv';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    };

    return (
        <div className="bg-white dark:bg-gray-900 rounded-lg flex flex-col h-full">
            {fileName && (
                <div className="flex justify-end px-4 pt-3 pb-1">
                    <button
                        onClick={handleDownload}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-gray-600 dark:text-gray-400 bg-gray-100 dark:bg-gray-800 hover:bg-gray-200 dark:hover:bg-gray-700 rounded transition-colors"
                    >
                        <Download className="w-3.5 h-3.5" />
                        Download CSV
                    </button>
                </div>
            )}
            <div className="p-4 flex-1 min-h-0 flex flex-col">
                <div className="flex-1 min-h-0 flex flex-col border dark:border-gray-700 rounded">
                    <DataTable
                        className="flex-1"
                        columns={columns}
                        rows={rows}
                        label="CSV data"
                        toolbarExtra={toolbarExtra}
                        uppercaseHeaders={false}
                        stickyHeader
                        note={data.length >= MAX_PARSED_ROWS ? `only the first ${MAX_PARSED_ROWS.toLocaleString()} lines are loaded` : undefined}
                    />
                </div>
            </div>
        </div>
    );
};

export default CsvViewer;
