import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { BarChart2, FileText, TrendingUp, AlertCircle, ArrowUpRight } from 'lucide-react';
import LoadingSpinner from '@/components/shared/LoadingSpinner';
import DataTable from '@/components/FileViewer/DataTable';
import { formatTimestamp } from '@/components/Chromium/hasuraTableQuery';

/** The sources table's columns (the row values are in this order: SOURCE_ROW) */
const SOURCE_COLUMNS = ['Source', 'Files', 'Findings', 'Verified', 'Last Activity (UTC)'];
// The source column is sized from the sources themselves
const SOURCE_WIDTHS = [undefined, 110, 110, 110, 190];
const LAST_ACTIVITY = 4;
// Most recently active first, as the report lists them
const DEFAULT_SORTING = [{ id: String(LAST_ACTIVITY), desc: true }];
const INITIAL_QUERY = { sorting: DEFAULT_SORTING };

/**
 * One row of GET /api/reports/system's sources
 * @typedef {{ source: string, file_count: number, finding_count: number, verified_findings: number, last_activity: string | null }} SourceSummary
 */

/** @typedef {import('./SystemReportPage').SystemReport} SystemReport */

const ReportingPage = () => {
  const [sources, setSources] = useState(/** @type {SourceSummary[]} */ ([]));
  const [systemStats, setSystemStats] = useState(/** @type {SystemReport | null} */ (null));
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));
  const navigate = useNavigate();

  useEffect(() => {
    const fetchData = async () => {
      try {
        // One request: the system report computes the per-source stats anyway, so ask it for all
        // sources instead of running the same aggregation twice (/reports/sources + /reports/system).
        /** @type {SystemReport} */
        const systemData = await apiJson('/api/reports/system?sources_limit=0');

        setSources(systemData.sources);
        setSystemStats(systemData);
      } catch (err) {
        setError(reportFailure(err, "Couldn't load the reporting data"));
      } finally {
        setLoading(false);
      }
    };
    void fetchData();
  }, []);

  const rows = useMemo(
    () => sources.map((s) => [s.source, s.file_count, s.finding_count, s.verified_findings, formatTimestamp(s.last_activity)]),
    [sources],
  );

  /** @type {import('@/components/FileViewer/DataTable').CellRenderer} */
  const renderCell = (value, col) => {
    if (col === 0) {
      return (
        <Link to={`/reporting/source/${encodeURIComponent(String(value))}`} className="text-blue-600 dark:text-blue-400 hover:underline">
          {String(value)}
        </Link>
      );
    }
    if (col === 3 && Number(value) > 0) return <span className="font-medium text-red-600 dark:text-red-400">{Number(value).toLocaleString()}</span>;
    if (col > 0 && col < LAST_ACTIVITY) return Number(value).toLocaleString();
    return undefined;
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-screen">
        <LoadingSpinner size="large" />
      </div>
    );
  }

  if (error) {
    return (
      <ErrorNotice message={error.message} details={error.details} />
    );
  }

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="flex flex-wrap gap-3 justify-between items-center">
        <div>
          <h1 className="text-3xl font-bold text-gray-800 dark:text-white">Reporting & Risk Assessment</h1>
          <p className="text-gray-600 dark:text-gray-400 mt-1">
            Generate comprehensive reports and AI-powered risk assessments
          </p>
        </div>
        <button
          onClick={() => void navigate('/reporting/system')}
          className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg flex items-center space-x-2 transition-colors"
        >
          <BarChart2 className="w-5 h-5" />
          <span>System-Wide Report</span>
          <ArrowUpRight className="w-4 h-4" />
        </button>
      </div>

      {/* System Overview Stats */}
      {systemStats && (
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div className="bg-white dark:bg-dark-secondary p-4 rounded-lg shadow">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-gray-600 dark:text-gray-400">Total Sources</p>
                <p className="text-2xl font-bold text-blue-600 dark:text-blue-400">
                  {systemStats.summary.total_sources.toLocaleString()}
                </p>
              </div>
              <TrendingUp className="w-8 h-8 text-blue-500 dark:text-blue-400" />
            </div>
          </div>

          <div className="bg-white dark:bg-dark-secondary p-4 rounded-lg shadow">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-gray-600 dark:text-gray-400">Total Files</p>
                <p className="text-2xl font-bold text-blue-600 dark:text-blue-400">
                  {systemStats.summary.total_files.toLocaleString()}
                </p>
              </div>
              <FileText className="w-8 h-8 text-blue-500 dark:text-blue-400" />
            </div>
          </div>

          <div className="bg-white dark:bg-dark-secondary p-4 rounded-lg shadow">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-gray-600 dark:text-gray-400">Total Findings</p>
                <p className="text-2xl font-bold text-blue-600 dark:text-blue-400">
                  {systemStats.summary.total_findings.toLocaleString()}
                </p>
              </div>
              <AlertCircle className="w-8 h-8 text-blue-500 dark:text-blue-400" />
            </div>
          </div>

          <div className="bg-white dark:bg-dark-secondary p-4 rounded-lg shadow">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-gray-600 dark:text-gray-400">Verified Findings</p>
                <p className="text-2xl font-bold text-blue-600 dark:text-blue-400">
                  {systemStats.summary.verified_true_positives.toLocaleString()}
                </p>
              </div>
              <BarChart2 className="w-8 h-8 text-blue-500 dark:text-blue-400" />
            </div>
          </div>
        </div>
      )}

      {/* Sources: each opens its report */}
      <div className="bg-white dark:bg-dark-secondary rounded-lg shadow overflow-hidden">
        <h2 className="px-4 py-3 border-b dark:border-gray-700 text-xl font-semibold text-gray-800 dark:text-gray-200">Sources</h2>
        <DataTable
          className="max-h-[70vh]"
          columns={SOURCE_COLUMNS}
          rows={rows}
          label="Sources"
          initialQuery={INITIAL_QUERY}
          defaultSorting={DEFAULT_SORTING}
          initialWidths={SOURCE_WIDTHS}
          renderCell={renderCell}
          emptyMessage="No sources available"
          stickyHeader
          uppercaseHeaders={false}
        />
      </div>
    </div>
  );
};

export default ReportingPage;
