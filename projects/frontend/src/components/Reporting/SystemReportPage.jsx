import { useFeatures } from '@/hooks/useFeatures';
import { useUser } from '@/contexts/UserContext';
import { apiFetch, apiJson, isAssistantsOff, readError } from '@/utils/api';
import { reportFailure } from '@/utils/failure';
import { useAssistantsOff } from './useAssistantsOff';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { useEffect, useId, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  ArrowLeft,
  Download,
  Sparkles,
  ArrowUpRight
} from 'lucide-react';
import {
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip as RechartsTooltip,
  ResponsiveContainer
} from 'recharts';
import LoadingSpinner from '@/components/shared/LoadingSpinner';
import MarkdownRenderer from '@/components/shared/MarkdownRenderer';

const COLORS = ['#3B82F6', '#10B981', '#F59E0B', '#EF4444', '#8B5CF6', '#EC4899'];

/**
 * GET /api/reports/system (only the fields read by the reporting pages)
 * @typedef {object} SystemReport
 * @property {{ total_sources: number, total_files: number, total_findings: number, verified_true_positives: number }} summary
 * @property {import('./ReportingPage').SourceSummary[]} sources
 * @property {Record<string, number>} findings_by_category
 * @property {Record<string, number>} findings_by_severity
 */

/**
 * POST /api/reports/{source,system}/synthesize once `success` is true
 * @typedef {object} LlmSynthesis
 * @property {boolean} success
 * @property {string | null} [report_markdown]
 * @property {string | null} [risk_level] 'high' | 'medium' | 'low'
 * @property {number | null} [token_usage]
 * @property {string | null} [error]
 */

/** @param {{ title: string, children: React.ReactNode, action?: React.ReactNode }} props */
const DashboardSection = ({ title, children, action = null }) => (
  <div className="bg-gray-50 dark:bg-gray-900 p-4 rounded-lg shadow border border-gray-200 dark:border-gray-800">
    <div className="flex justify-between items-center mb-4">
      <h2 className="text-lg font-semibold text-gray-800 dark:text-gray-200">{title}</h2>
      {action}
    </div>
    {children}
  </div>
);

const SystemReportPage = () => {
  const navigate = useNavigate();
  const [report, setReport] = useState(/** @type {SystemReport | null} */ (null));
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));
  const [features] = useFeatures();
  // AI assessments and PDFs are generated with reports:Generate
  const { can } = useUser();
  const canGenerate = can('reports:Generate');
  // The assessment is offered only while the assistants are known to be on (the project's tools are readable)
  const { on: assistantsOn, offReason: assistantsOff } = useAssistantsOff(features.llm && canGenerate);
  const assistantsOffId = useId();
  const [llmReport, setLlmReport] = useState(/** @type {LlmSynthesis | null} */ (null));
  const [llmLoading, setLlmLoading] = useState(false);
  const [llmError, setLlmError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));
  const [pdfError, setPdfError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));

  useEffect(() => {
    const fetchReport = async () => {
      try {
        /** @type {SystemReport} */
        const data = await apiJson('/api/reports/system');
        setReport(data);
      } catch (err) {
        setError(reportFailure(err, "Couldn't load the system report"));
      } finally {
        setLoading(false);
      }
    };
    void fetchReport();
  }, []);

  const handleGenerateAIReport = async () => {
    try {
      setLlmError(null);
      setLlmLoading(true);

      /** @type {LlmSynthesis} */
      const data = await apiJson('/api/reports/system/synthesize', { method: 'POST' });

      if (!data.success) {
        throw new Error(data.error || 'AI synthesis failed');
      }

      setLlmReport(data);
    } catch (err) {
      setLlmError(isAssistantsOff(err) ? { message: err instanceof Error ? err.message : '' } : reportFailure(err, 'AI risk assessment failed'));
    } finally {
      setLlmLoading(false);
    }
  };

  const handleDownloadPDF = async () => {
    setPdfError(null);
    try {
      const response = await apiFetch('/api/reports/system/pdf');

      if (!response.ok) {
        const { message, details } = await readError(response);
        throw Object.assign(new Error(message), { status: response.status, details });
      }

      // Get filename from Content-Disposition header or use default
      const contentDisposition = response.headers.get('Content-Disposition');
      let filename = 'nemesis_system_report.pdf';
      if (contentDisposition) {
        const filenameMatch = contentDisposition.match(/filename="([^"]+)"/i) || contentDisposition.match(/filename=([^;]+)/i);
        if (filenameMatch) {
          filename = filenameMatch[1].trim();
        }
      }

      // Download the PDF
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    } catch (err) {
      setPdfError(reportFailure(err, "Couldn't download the PDF"));
    }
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
      <div className="p-6">
        <ErrorNotice message={error.message} details={error.details} />
      </div>
    );
  }

  if (!report) {
    return null;
  }

  // Prepare chart data
  const findingsByCategoryData = Object.entries(report.findings_by_category || {}).map(([name, value]) => ({
    name,
    value
  }));

  const findingsBySeverityData = Object.entries(report.findings_by_severity || {}).map(([name, value]) => ({
    name: name.charAt(0).toUpperCase() + name.slice(1),
    value
  }));

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="flex flex-wrap gap-3 items-center justify-between">
        <div className="flex items-center space-x-4">
          <button
            onClick={() => void navigate('/reporting')}
            className="p-2 hover:bg-gray-100 dark:hover:bg-gray-800 rounded-lg transition-colors"
          >
            <ArrowLeft className="w-5 h-5 text-gray-600 dark:text-gray-400" />
          </button>
          <div>
            <h1 className="text-3xl font-bold text-gray-800 dark:text-white">System-Wide Report</h1>
            <p className="text-gray-600 dark:text-gray-400 mt-1">Comprehensive analysis across all sources</p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {/* The risk assessment needs the LLM services (--llm) and the AI assistants on in the project: while they are
              known to be off it is shown disabled, saying why */}
          {features.llm && canGenerate && (assistantsOn || assistantsOff) && (
            <button
              onClick={() => void handleGenerateAIReport()}
              disabled={llmLoading || !assistantsOn}
              title={assistantsOff ?? undefined}
              aria-describedby={assistantsOff ? assistantsOffId : undefined}
              className="px-4 py-2 bg-purple-600 hover:bg-purple-700 disabled:bg-gray-400 text-white rounded-lg flex items-center space-x-2 transition-colors"
            >
              {llmLoading ? (
                <>
                  <LoadingSpinner size="small" />
                  <span>Generating...</span>
                </>
              ) : (
                <>
                  <Sparkles className="w-5 h-5" />
                  <span>Generate AI Risk Assessment</span>
                </>
              )}
            </button>
          )}
          {canGenerate && <button
            onClick={() => void handleDownloadPDF()}
            className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg flex items-center space-x-2 transition-colors"
          >
            <Download className="w-5 h-5" />
            <span>Download PDF</span>
          </button>}
        </div>
      </div>

      {pdfError && <ErrorNotice message={pdfError.message} details={pdfError.details} />}

      {/* Summary Stats */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-dark-secondary p-6 rounded-lg shadow">
          <h3 className="text-sm font-medium text-gray-600 dark:text-gray-400 mb-2">Total Sources</h3>
          <p className="text-3xl font-bold text-blue-600 dark:text-blue-400">
            {report.summary.total_sources.toLocaleString()}
          </p>
        </div>
        <div className="bg-white dark:bg-dark-secondary p-6 rounded-lg shadow">
          <h3 className="text-sm font-medium text-gray-600 dark:text-gray-400 mb-2">Total Files</h3>
          <p className="text-3xl font-bold text-blue-600 dark:text-blue-400">
            {report.summary.total_files.toLocaleString()}
          </p>
        </div>
        <div className="bg-white dark:bg-dark-secondary p-6 rounded-lg shadow">
          <h3 className="text-sm font-medium text-gray-600 dark:text-gray-400 mb-2">Total Findings</h3>
          <p className="text-3xl font-bold text-blue-600 dark:text-blue-400">
            {report.summary.total_findings.toLocaleString()}
          </p>
        </div>
        <div className="bg-white dark:bg-dark-secondary p-6 rounded-lg shadow border-2 border-red-500">
          <h3 className="text-sm font-medium text-gray-600 dark:text-gray-400 mb-2">Verified True Positives</h3>
          <p className="text-3xl font-bold text-red-600 dark:text-red-400">
            {report.summary.verified_true_positives.toLocaleString()}
          </p>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {findingsByCategoryData.length > 0 && (
          <DashboardSection title="Findings by Category">
            <div className="h-80">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={findingsByCategoryData}
                    cx="50%"
                    cy="50%"
                    labelLine={false}
                    label={({ name, percent }) => `${name} (${(percent * 100).toFixed(0)}%)`}
                    outerRadius={100}
                    fill="#8884d8"
                    dataKey="value"
                  >
                    {findingsByCategoryData.map((entry, index) => (
                      <Cell key={entry.name} fill={COLORS[index % COLORS.length]} />
                    ))}
                  </Pie>
                  <RechartsTooltip />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </DashboardSection>
        )}

        {findingsBySeverityData.length > 0 && (
          <DashboardSection title="Findings by Severity">
            <div className="h-80">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={findingsBySeverityData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                  <XAxis dataKey="name" tick={{ fontSize: 12 }} stroke="#6B7280" />
                  <YAxis tick={{ fontSize: 12 }} stroke="#6B7280" />
                  <RechartsTooltip />
                  <Bar dataKey="value" fill="#3B82F6" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </DashboardSection>
        )}
      </div>

      {/* Top Sources */}
      {report.sources && report.sources.length > 0 && (
        <DashboardSection title="Top Sources by Activity">
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead className="bg-gray-100 dark:bg-gray-800">
                <tr>
                  <th className="px-4 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Source</th>
                  <th className="px-4 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Files</th>
                  <th className="px-4 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Findings</th>
                  <th className="px-4 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Verified</th>
                  <th className="px-4 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y dark:divide-gray-700">
                {report.sources.slice(0, 20).map((source) => (
                  <tr key={source.source} className="hover:bg-gray-50 dark:hover:bg-gray-800">
                    <td className="px-4 py-2 text-sm font-medium text-gray-800 dark:text-gray-200">{source.source}</td>
                    <td className="px-4 py-2 text-sm text-gray-600 dark:text-gray-400">{source.file_count.toLocaleString()}</td>
                    <td className="px-4 py-2 text-sm text-gray-600 dark:text-gray-400">{source.finding_count.toLocaleString()}</td>
                    <td className="px-4 py-2 text-sm">
                      <span className={source.verified_findings > 0 ? 'font-medium text-red-600 dark:text-red-400' : 'text-gray-600 dark:text-gray-400'}>
                        {source.verified_findings.toLocaleString()}
                      </span>
                    </td>
                    <td className="px-4 py-2 text-sm">
                      <button
                        onClick={() => void navigate(`/reporting/source/${encodeURIComponent(source.source)}`)}
                        className="text-blue-600 dark:text-blue-400 hover:text-blue-800 dark:hover:text-blue-300 flex items-center space-x-1"
                      >
                        <span>View Report</span>
                        <ArrowUpRight className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </DashboardSection>
      )}

      {/* AI Risk Assessment Section */}
      {assistantsOff && (
        <p id={assistantsOffId} className="text-sm text-gray-600 dark:text-gray-400">{assistantsOff}</p>
      )}
      {llmError && (
        <ErrorNotice message={llmError.message} details={llmError.details} />
      )}

      {llmReport && (
        <DashboardSection
          title="AI-Generated System Risk Assessment"
          action={
            <div className="flex items-center space-x-2">
              <span className="text-xs text-gray-500 dark:text-gray-400">
                Tokens: {llmReport.token_usage?.toLocaleString()}
              </span>
              <span className={`px-2 py-1 rounded text-xs font-medium ${
                llmReport.risk_level === 'high' ? 'bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-400' :
                llmReport.risk_level === 'medium' ? 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-400' :
                'bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-400'
              }`}>
                Risk: {llmReport.risk_level?.toUpperCase()}
              </span>
            </div>
          }
        >
          <div className="bg-yellow-50 dark:bg-yellow-900/20 border border-yellow-200 dark:border-yellow-800 rounded-lg p-3 mb-4">
            <div className="flex items-start space-x-2">
              <AlertCircle className="w-5 h-5 text-yellow-600 dark:text-yellow-400 flex-shrink-0 mt-0.5" />
              <div className="text-sm text-yellow-800 dark:text-yellow-200">
                <strong>Note:</strong> AI reports are regenerated each time (not cached). Token limit: 150k tokens.
              </div>
            </div>
          </div>

          <div className="prose dark:prose-invert max-w-none">
            <MarkdownRenderer content={llmReport.report_markdown} />
          </div>
        </DashboardSection>
      )}
    </div>
  );
};

export default SystemReportPage;
