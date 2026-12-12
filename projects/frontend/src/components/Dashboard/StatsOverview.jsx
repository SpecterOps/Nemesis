import { apiFetch, apiJson, httpError } from '@/utils/api';
import { reportFailure } from '@/utils/failure';
import { useWaitingActionCount } from '@/components/McpActions/useWaitingActionCount';
import ErrorNotice from '@/components/shared/ErrorNotice';
import Tooltip from '@/components/shared/Tooltip';
import { endText, formatDay, phaseHint, phaseLabel } from '@/utils/projectLifecycle';
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  ArrowUpRight,
  CheckCircle,
  ClipboardCheck,
  Clock,
  Eye,
  FileArchive,
  FileText,
  Layers,
  Search,
  Server,
  X
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  Tooltip as RechartsTooltip,
  ResponsiveContainer,
  XAxis,
  YAxis
} from 'recharts';
import { ActiveProjectSelect } from '@/components/shared/ProjectSelect';
import { useAuth } from '@/contexts/AuthContext';
import { useUser } from '@/contexts/UserContext';

import { buildQueueRows } from './queueRows';

// Custom tooltip component with dynamic positioning
/** @param {{ children: React.ReactNode, content: React.ReactNode }} props */
const CustomTooltip = ({ children, content }) => {
  const [isVisible, setIsVisible] = useState(false);
  const [position, setPosition] = useState('right');
  const tooltipRef = useRef(/** @type {HTMLDivElement | null} */ (null));
  const containerRef = useRef(/** @type {HTMLDivElement | null} */ (null));

  const updatePosition = useCallback(() => {
    if (containerRef.current && tooltipRef.current) {
      const containerRect = containerRef.current.getBoundingClientRect();
      const viewportWidth = window.innerWidth;

      // Check if there's enough space on the right side
      const spaceOnRight = viewportWidth - containerRect.right;
      const tooltipWidth = 384; // max-w-md is 28rem (448px), but we use 384 for better fit

      if (spaceOnRight < tooltipWidth) {
        setPosition('left');
      } else {
        setPosition('right');
      }
    }
  }, []);

  const handleMouseEnter = useCallback(() => {
    setIsVisible(true);
    // Small delay to ensure the tooltip is rendered before positioning
    setTimeout(updatePosition, 0);
  }, [updatePosition]);

  const handleMouseLeave = useCallback(() => {
    setIsVisible(false);
  }, []);

  return (
    <div
      ref={containerRef}
      className="relative"
      onMouseEnter={handleMouseEnter}
      onMouseLeave={handleMouseLeave}
    >
      {children}
      {isVisible && (
        <div
          ref={tooltipRef}
          className={`absolute z-10 p-3 text-sm bg-gray-900 text-white rounded shadow-xl whitespace-normal -mt-2 border-2 border-blue-600 ${position === 'right'
            ? 'left-4'
            : 'right-4'
            }`}
          style={{ minWidth: '200px', maxWidth: '300px' }}
        >
          {content}
        </div>
      )}
    </div>
  );
};

/**
 * @typedef {object} StatCardProps
 * @property {string} title
 * @property {React.ReactNode} value
 * @property {React.ElementType} [icon]
 * @property {boolean} isLoading
 * @property {(() => void) | null} [onClick]
 * @property {React.ReactNode} [tooltip]
 */

// Enhanced stat card with icon and value - modified for consistent number alignment
/** @param {StatCardProps} props */
const StatCard = ({ title, value, icon: Icon, isLoading, onClick = null, tooltip = null }) => {
  const content = (
    <div
      className={`group relative bg-white dark:bg-dark-secondary p-4 rounded-lg shadow-md transition-colors h-full ${onClick ? 'cursor-pointer hover:bg-gray-50 dark:hover:bg-gray-800' : ''}`}
      onClick={onClick ?? undefined}
      role={onClick ? 'button' : undefined}
      tabIndex={onClick ? 0 : undefined}
      onKeyDown={onClick ? (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onClick();
        }
      } : undefined}
    >
      {/* Use flex column with justify-between to push content to top and bottom */}
      <div className="flex flex-col justify-between h-full">
        {/* Top content area */}
        <div>
          <div className="flex items-start justify-between mb-2">
            <h3 className="text-sm font-medium text-gray-600 dark:text-gray-400 transition-colors">{title}</h3>
            {Icon && <Icon className="h-5 w-5 text-blue-500 dark:text-blue-400" />}
          </div>
        </div>

        {/* Bottom content area - always at the bottom */}
        <div className="mt-auto">
          {isLoading ? (
            <div className="animate-spin h-6 w-6 border-2 border-blue-500 dark:border-blue-400 rounded-full border-t-transparent transition-colors" />
          ) : (
            <p className="text-2xl font-bold text-blue-600 dark:text-blue-400 transition-colors">
              {typeof value === 'number' ? value.toLocaleString() : value}
            </p>
          )}
        </div>
      </div>

      {onClick && (
        <div className="absolute bottom-2 right-2 opacity-0 group-hover:opacity-100 transition-opacity">
          <ArrowUpRight className="h-4 w-4 text-blue-500" />
        </div>
      )}
    </div>
  );

  return tooltip ? (
    <CustomTooltip content={tooltip}>
      {content}
    </CustomTooltip>
  ) : content;
};

// Section with title and optional action
/** @param {{ title: string, children: React.ReactNode, action?: React.ReactNode }} props */
const DashboardSection = ({ title, children, action = null }) => (
  <div className="bg-gray-50 dark:bg-gray-900 p-4 rounded-lg shadow border border-gray-200 dark:border-gray-800">
    <div className="flex justify-between items-center mb-4">
      <h2 className="text-lg font-semibold text-gray-800 dark:text-gray-200 transition-colors">{title}</h2>
      {action}
    </div>
    {children}
  </div>
);

const POLL_INTERVAL = 5000; // Poll cheap endpoints (queues/workflows) every 5 seconds
// Aggregate counts over millions of files/findings are not free: poll them less often.
const STATS_POLL_INTERVAL = 15000;
const TIME_SERIES_POLL_INTERVAL = 60000;

// File counts and findings-by-latest-triage-value counts, aggregated server-side by web_api in
// single table scans (separate Hasura aggregates scanned millions of files four times, and the
// triage breakdown used to download every finding's latest triage row).
const fetchDashboardStats = () => apiJson('/api/reports/dashboard-stats');

// Poll `fn` every `intervalMs` while the tab is visible, never overlapping requests
// (a slow aggregate must not pile up concurrent copies of itself), and refresh
// immediately when the tab becomes visible again.
/** @param {() => Promise<void>} fn @param {number} intervalMs @param {boolean} [enabled] */
const usePolling = (fn, intervalMs, enabled = true) => {
  useEffect(() => {
    if (!enabled) return undefined;
    let inFlight = false;
    const tick = async () => {
      if (inFlight || document.hidden) return;
      inFlight = true;
      try {
        await fn();
      } finally {
        inFlight = false;
      }
    };
    void tick();
    const intervalId = setInterval(() => void tick(), intervalMs);
    const handleVisibilityChange = () => {
      if (!document.hidden) void tick();
    };
    document.addEventListener('visibilitychange', handleVisibilityChange);
    return () => {
      clearInterval(intervalId);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [fn, intervalMs, enabled]);
};

/**
 * @typedef {object} DashboardStats
 * @property {number} totalFiles
 * @property {number} processedFiles
 * @property {number} containersProcessed
 * @property {number} unviewedFiles
 * @property {number} totalFindings
 * @property {number} titusMatches
 * @property {number} yaraMatches
 * @property {number} enabledYaraRules
 * @property {number} untriagedFindings
 * @property {number} truePositiveFindings
 * @property {number} falsePositiveFindings
 * @property {number} needsReviewFindings
 */

/** @typedef {{ id: string, object_id?: string | null, runtime_seconds?: number | null, timestamp?: string | null, error?: string | null }} WorkflowDetail */

/**
 * GET /api/workflows/status (only the fields read here)
 * @typedef {object} EnrichmentStatus
 * @property {number} [active_workflows]
 * @property {WorkflowDetail[]} [active_details]
 * @property {{ completed_count?: number, processing_times?: { avg_seconds: number | null, p50_seconds: number | null, p90_seconds: number | null, max_seconds: number | null } | null } | null} [metrics]
 */

/** GET /api/workflows/failed @typedef {{ failed_count?: number, workflows?: WorkflowDetail[] }} FailedWorkflows */
/** GET /api/queues @typedef {{ queue_details?: Record<string, any> | null }} QueueStats */
/** @typedef {{ date: string, count: number }} FilesOverTimePoint */

// The landing page of every signed-in user. Each part is shown only to who holds the permission behind its data in
// the active project, and only those parts are asked of the server; the project's own line is shown to all.
const StatsOverview = () => {
  const { canSystem } = useAuth();
  const canReadQueues = canSystem('system:Read');
  // Each tool is its own: someone may see a project's files but not its findings, or the reverse
  const { can, canInSomeProject, projectId, activeProject } = useUser();
  const canListFiles = can('files:List');
  const canListFindings = can('findings:List');
  // The rules are the deployment's (as on their page)
  const canSeeYaraRules = canSystem('yara:Manage') || canInSomeProject('files:View');
  const canApproveActions = can('mcp:ApproveActions');
  const waitingActions = useWaitingActionCount(canApproveActions, projectId);
  const showsStats = canListFiles || canListFindings;
  const showsAnything = showsStats || canReadQueues || canApproveActions;
  const [stats, setStats] = useState(/** @type {DashboardStats | null} */ (null));
  const [enrichmentStats, setEnrichmentStats] = useState(/** @type {EnrichmentStatus | null} */ (null));
  const [failedWorkflows, setFailedWorkflows] = useState(/** @type {FailedWorkflows | null} */ (null));
  const [filesOverTime, setFilesOverTime] = useState(/** @type {FilesOverTimePoint[] | null} */ (null));
  const [isLoading, setIsLoading] = useState(true);
  const [isEnrichmentLoading, setIsEnrichmentLoading] = useState(true);
  const [isFailedWorkflowsLoading, setIsFailedWorkflowsLoading] = useState(true);
  const [isTimeSeriesLoading, setIsTimeSeriesLoading] = useState(true);
  const [error, setError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));
  const [enrichmentError, setEnrichmentError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));
  const [failedWorkflowsError, setFailedWorkflowsError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));
  const [timeSeriesError, setTimeSeriesError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));
  const [queueStats, setQueueStats] = useState(/** @type {QueueStats | null} */ (null));
  const [isQueueLoading, setIsQueueLoading] = useState(true);
  const [queueError, setQueueError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));
  const [lastUpdated, setLastUpdated] = useState(/** @type {Date | null} */ (null));




  const fetchStats = useCallback(async () => {
    // File/triage counts (web_api) are fetched in parallel with the (cheap) Hasura aggregates
    const dashboardStatsPromise = fetchDashboardStats();
    // Avoid an unhandled rejection if the Hasura request fails first; the await below rethrows
    dashboardStatsPromise.catch(() => {});
    try {
      const query = {
        query: `
          query GetStats {
            titus_findings: findings_aggregate(
              where: { origin_name: { _eq: "titus" } }
            ) {
              aggregate {
                count
              }
            }
            yara_findings: findings_aggregate(
              where: { origin_name: { _eq: "yara_scanner" } }
            ) {
              aggregate {
                count
              }
            }
            findings_aggregate {
              aggregate {
                count
              }
            }
            yara_rules_aggregate(
              where: { enabled: { _eq: true } }
            ) {
              aggregate {
                count
              }
            }
          }
        `,
        variables: {}
      };

      const response = await apiFetch('/hasura/v1/graphql', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(query)
      });

      if (!response.ok) {
        throw await httpError(response);
      }

      const result = await response.json();

      if (result.errors) {
        throw new Error(result.errors[0].message);
      }

      const titusCount = result.data.titus_findings.aggregate.count;
      const yaraCount = result.data.yara_findings.aggregate.count;

      const { files: fileCounts, triage: triageCounts } = await dashboardStatsPromise;

      setStats({
        totalFiles: fileCounts.total,
        processedFiles: fileCounts.submitted,
        containersProcessed: fileCounts.containers,
        unviewedFiles: fileCounts.unviewed,
        totalFindings: result.data.findings_aggregate.aggregate.count,
        titusMatches: titusCount,
        yaraMatches: yaraCount,
        enabledYaraRules: result.data.yara_rules_aggregate.aggregate.count,
        untriagedFindings: triageCounts.untriaged || 0,
        truePositiveFindings: triageCounts.true_positive || 0,
        falsePositiveFindings: triageCounts.false_positive || 0,
        needsReviewFindings: triageCounts.needs_review || 0
      });



      setLastUpdated(new Date());
      setError(null);
    } catch (err) {
      setError(reportFailure(err, "Couldn't load the statistics"));
    } finally {
      setIsLoading(false);
    }
  }, []);

  const fetchEnrichmentStatus = useCallback(async () => {
    try {
      const data = await apiJson('/api/workflows/status');
      setEnrichmentStats(data);
      setEnrichmentError(null);
    } catch (err) {
      setEnrichmentError(reportFailure(err, 'Enrichment metrics unavailable'));
    } finally {
      setIsEnrichmentLoading(false);
    }
  }, []);

  const fetchFailedWorkflows = useCallback(async () => {
    try {
      const data = await apiJson('/api/workflows/failed');
      setFailedWorkflows(data);
      setFailedWorkflowsError(null);
    } catch (err) {
      setFailedWorkflowsError(reportFailure(err, 'Failed workflows information unavailable'));
    } finally {
      setIsFailedWorkflowsLoading(false);
    }
  }, []);

  const fetchTimeSeriesData = useCallback(async () => {
    try {
      // First, get the timestamp of the first uploaded file
      const firstFileQuery = {
        query: `
          query GetFirstFile {
            files_enriched(
              where: { originating_object_id: { _is_null: true } }
              order_by: { created_at: asc }
              limit: 1
            ) {
              created_at
            }
          }
        `,
        variables: {}
      };

      const firstFileResponse = await apiFetch('/hasura/v1/graphql', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(firstFileQuery)
      });

      if (!firstFileResponse.ok) {
        throw await httpError(firstFileResponse);
      }

      const firstFileResult = await firstFileResponse.json();

      if (firstFileResult.errors) {
        throw new Error(firstFileResult.errors[0].message);
      }

      // Get current date and calculate start date
      const endDate = new Date();
      const startDate = new Date();

      // Default to 5 days ago
      startDate.setDate(startDate.getDate() - 5);

      // If we have a first file, use its date if it's more recent than 5 days ago
      if (firstFileResult.data.files_enriched && firstFileResult.data.files_enriched.length > 0) {
        const firstFileDate = new Date(firstFileResult.data.files_enriched[0].created_at);
        if (firstFileDate > startDate) {
          // Use the first file's date
          startDate.setTime(firstFileDate.getTime());
        }
      }

      // Calculate time difference in milliseconds
      const timeDiffMs = endDate.getTime() - startDate.getTime();
      const timeDiffHours = timeDiffMs / (1000 * 60 * 60);

      // Determine granularity based on time range
      let granularity, intervalMs, minIntervals;

      if (timeDiffHours < 2) {
        // Less than 2 hours: use minutes (5-minute intervals)
        granularity = 'minute';
        intervalMs = 5 * 60 * 1000; // 5 minutes
        minIntervals = 6; // At least 30 minutes
      } else if (timeDiffHours < 48) {
        // Less than 2 days: use hours
        granularity = 'hour';
        intervalMs = 60 * 60 * 1000; // 1 hour
        minIntervals = 6; // At least 6 hours
      } else {
        // 2+ days: use days
        granularity = 'day';
        intervalMs = 24 * 60 * 60 * 1000; // 1 day
        minIntervals = 2; // At least 2 days
      }

      // Ensure minimum number of intervals for visualization
      const actualIntervals = Math.ceil(timeDiffMs / intervalMs);
      if (actualIntervals < minIntervals) {
        startDate.setTime(endDate.getTime() - (minIntervals * intervalMs));
      }

      // Round start date to interval boundary
      if (granularity === 'day') {
        startDate.setHours(0, 0, 0, 0);
      } else if (granularity === 'hour') {
        startDate.setMinutes(0, 0, 0);
      } else if (granularity === 'minute') {
        const minutes = startDate.getMinutes();
        startDate.setMinutes(Math.floor(minutes / 5) * 5, 0, 0);
      }


      // Generate time intervals based on granularity
      const getIntervalsArray = () => {
        const intervals = [];
        const currentTime = new Date(startDate);
        const end = new Date(endDate);

        while (currentTime <= end) {
          intervals.push(new Date(currentTime));

          if (granularity === 'minute') {
            currentTime.setMinutes(currentTime.getMinutes() + 5);
          } else if (granularity === 'hour') {
            currentTime.setHours(currentTime.getHours() + 1);
          } else {
            currentTime.setDate(currentTime.getDate() + 1);
          }
        }

        return intervals;
      };

      const intervals = getIntervalsArray();

      // Create a batch query for all intervals
      let filesQueryParts = '';

      intervals.forEach((intervalStart, index) => {
        // Calculate end of this interval
        const intervalEnd = new Date(intervalStart);

        if (granularity === 'minute') {
          intervalEnd.setMinutes(intervalEnd.getMinutes() + 5);
        } else if (granularity === 'hour') {
          intervalEnd.setHours(intervalEnd.getHours() + 1);
        } else {
          intervalEnd.setDate(intervalEnd.getDate() + 1);
        }

        // Convert to ISO strings (which include timezone offset)
        const startTimestamp = intervalStart.toISOString();
        const endTimestamp = intervalEnd.toISOString();


        filesQueryParts += `
          files_day_${index}: files_enriched_aggregate(
            where: {
              created_at: { _gte: "${startTimestamp}", _lt: "${endTimestamp}" },
              originating_object_id: { _is_null: true }
            }
          ) {
            aggregate {
              count
            }
          }
        `;
      });

      const query = {
        query: `
          query GetTimeSeriesData {
            ${filesQueryParts}
          }
        `,
        variables: {}
      };

      const response = await apiFetch('/hasura/v1/graphql', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(query)
      });

      if (!response.ok) {
        throw await httpError(response);
      }

      const result = await response.json();

      if (result.errors) {
        throw new Error(result.errors[0].message);
      }


      // Process the response data into time series format
      /** @type {FilesOverTimePoint[]} */
      const filesData = [];
      let cumulativeFileCount = 0;

      intervals.forEach((intervalStart, index) => {
        // Format the label based on granularity
        let formattedLabel;
        if (granularity === 'minute') {
          formattedLabel = intervalStart.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
        } else if (granularity === 'hour') {
          formattedLabel = intervalStart.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
        } else {
          formattedLabel = intervalStart.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
        }

        // Get file count for this interval and add to cumulative total
        const fileCount = result.data[`files_day_${index}`]?.aggregate?.count || 0;
        cumulativeFileCount += fileCount;
        filesData.push({
          date: formattedLabel,
          count: cumulativeFileCount
        });
      });

      setFilesOverTime(filesData);
      setTimeSeriesError(null);
    } catch (err) {
      setTimeSeriesError(reportFailure(err, 'Time series data unavailable'));
    } finally {
      setIsTimeSeriesLoading(false);
    }
  }, []);

  const fetchQueueStats = useCallback(async () => {
    try {
      const data = await apiJson('/api/queues');
      setQueueStats(data);
      setQueueError(null);
    } catch (err) {
      setQueueError(reportFailure(err, 'Queue metrics unavailable'));
    } finally {
      setIsQueueLoading(false);
    }
  }, []);

  // The counts' route answers with either permission, and counts only what the caller may read
  usePolling(fetchStats, STATS_POLL_INTERVAL, showsStats);
  usePolling(fetchEnrichmentStatus, POLL_INTERVAL, canListFiles);
  usePolling(fetchFailedWorkflows, POLL_INTERVAL, canListFiles);
  usePolling(fetchTimeSeriesData, TIME_SERIES_POLL_INTERVAL, canListFiles);
  usePolling(fetchQueueStats, POLL_INTERVAL, canReadQueues);
  const queueRows = useMemo(() => buildQueueRows(queueStats?.queue_details), [queueStats]);
  const activeDetails = enrichmentStats?.active_details ?? [];
  const failedWorkflowList = failedWorkflows?.workflows ?? [];

  // Processing time breakdown data
  const processingTimeData = enrichmentStats?.metrics?.processing_times && [
    { name: 'Average', value: enrichmentStats.metrics.processing_times.avg_seconds },
    { name: 'Median (P50)', value: enrichmentStats.metrics.processing_times.p50_seconds },
    { name: '90th Percentile', value: enrichmentStats.metrics.processing_times.p90_seconds },
    { name: 'Maximum', value: enrichmentStats.metrics.processing_times.max_seconds }
  ];

  if (error) {
    return (
      <ErrorNotice message={error.message} details={error.details} />
    );
  }

  // Function to handle navigation
  /** @param {string} path */
  const handleNavigation = (path) => {
    window.location.href = path;
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap justify-between items-center gap-3">
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 mt-2 ml-2">
          <h1 className="text-2xl font-bold text-gray-800 dark:text-white">Nemesis Dashboard</h1>
          <div className="flex items-center gap-2">
            <label htmlFor="active-project" className="text-sm font-medium text-gray-700 dark:text-gray-300">Active Project:</label>
            <ActiveProjectSelect
              className="min-w-[12rem] px-3 py-1.5 text-sm border border-gray-300 dark:border-gray-600 rounded-md bg-white dark:bg-gray-800 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>
        </div>
        {showsStats && <div className="text-sm text-gray-500 dark:text-gray-400 flex items-center space-x-1">
          <Clock className="w-4 h-4" />
          <span>{lastUpdated ? `Last updated: ${lastUpdated.toLocaleTimeString()}` : 'Updating...'}</span>
        </div>}
      </div>

      {activeProject && (
        <div
          data-testid="project-summary"
          className="flex flex-wrap items-center gap-x-6 gap-y-1 rounded-lg border border-gray-200 dark:border-gray-800 bg-gray-50 dark:bg-gray-900 px-4 py-3 text-sm text-gray-700 dark:text-gray-300"
        >
          <span className="font-semibold text-gray-800 dark:text-gray-200">{activeProject.name}</span>
          <Tooltip content={<span className="block p-2">{phaseHint(activeProject.phase)}</span>}>
            <span className="cursor-default">{phaseLabel(activeProject.phase)}</span>
          </Tooltip>
          <span>{endText(activeProject)}</span>
          {activeProject.access_ends_at && <span>Your access ends {formatDay(activeProject.access_ends_at)}</span>}
        </div>
      )}

      {!showsAnything && (
        <div className="rounded-lg border border-gray-200 dark:border-gray-800 bg-white dark:bg-dark-secondary p-4 text-sm text-gray-600 dark:text-gray-400">
          {activeProject
            ? "Your access to this project doesn't include its files, findings or processing figures. The pages you can use are in the navigation."
            : 'You have no access to a project yet. Ask a project manager for access.'}
        </div>
      )}

      {canApproveActions && (
        <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-4">
          <StatCard
            title="MCP Actions Waiting"
            value={waitingActions}
            icon={ClipboardCheck}
            isLoading={false}
            onClick={() => handleNavigation('/mcp-actions')}
            tooltip="Writes asked for through the MCP server that wait for a person's decision"
          />
        </div>
      )}

      {showsStats && <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Files Overview Section */}
        {canListFiles && <DashboardSection
          title="Files Overview"
          action={
            <button
              className="text-sm text-blue-500 hover:text-blue-700 flex items-center"
              onClick={() => handleNavigation('/files')}
            >
              View all <ArrowUpRight className="w-4 h-4 ml-1" />
            </button>
          }
        >
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-4">
            <StatCard
              title="Total Submitted Files"
              value={stats?.processedFiles ?? 0}
              icon={FileText}
              isLoading={isLoading}
              onClick={() => handleNavigation('/files')}
              tooltip="Total files submitted from the queue for processing."
            />
            <StatCard
              title="Total Derived Files"
              value={stats ? (stats.totalFiles - stats.processedFiles) : 0}
              icon={Layers}
              isLoading={isLoading}
              tooltip="Files derived from processing submitted files."
            />
            <StatCard
              title="Unviewed Files"
              value={stats?.unviewedFiles ?? 0}
              icon={Eye}
              isLoading={isLoading}
              onClick={() => handleNavigation('/files?view_state=unviewed')}
              tooltip="Files that have not been viewed by anyone"
            />
            <StatCard
              title="Containers Processed"
              value={stats?.containersProcessed ?? 0}
              icon={FileArchive}
              isLoading={isLoading}
              tooltip="Archive files (.zip, .7z, etc.) processed"
            />
          </div>

          {!isTimeSeriesLoading && filesOverTime && filesOverTime.length > 0 && (
            <div className="mt-4">
              <p className="text-sm text-gray-500 mb-2">Files over time</p>
              <div className="h-24">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={filesOverTime}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#374151" vertical={false} />
                    <XAxis dataKey="date" tick={{ fontSize: 10 }} stroke="#6B7280" />
                    <YAxis tick={{ fontSize: 10 }} stroke="#6B7280" />
                    <RechartsTooltip
                      formatter={(value) => [`${String(value)} files`, 'Count']}
                      labelFormatter={(label) => `Date: ${label}`}
                    />
                    <Line type="monotone" dataKey="count" stroke="#3B82F6" strokeWidth={2} dot={{ r: 3 }} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}


        </DashboardSection>}

        {/* Findings Overview Section */}
        {canListFindings && <DashboardSection
          title="Findings Overview"
          action={
            <button
              className="text-sm text-blue-500 hover:text-blue-700 flex items-center"
              onClick={() => handleNavigation('/findings')}
            >
              View all <ArrowUpRight className="w-4 h-4 ml-1" />
            </button>
          }
        >
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-4">
            <StatCard
              title="Total Findings"
              value={stats?.totalFindings ?? 0}
              icon={Search}
              isLoading={isLoading}
              onClick={() => handleNavigation('/findings')}
              tooltip="Total findings across all categories"
            />
            <StatCard
              title="Titus Matches"
              value={stats?.titusMatches ?? 0}
              icon={Search}
              isLoading={isLoading}
              onClick={() => handleNavigation('/findings')}
              tooltip="Credentials and sensitive data found"
            />
            <StatCard
              title="Yara Matches"
              value={stats?.yaraMatches ?? 0}
              icon={Search}
              isLoading={isLoading}
              onClick={() => handleNavigation('/findings?category=yara_match')}
              tooltip="Files matching enabled Yara rules"
            />
            {canSeeYaraRules && <StatCard
              title="Enabled Yara Rules"
              value={stats?.enabledYaraRules ?? 0}
              icon={Server}
              isLoading={isLoading}
              onClick={() => handleNavigation('/yara-rules')}
              tooltip="Currently enabled Yara rules"
            />}
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mt-4">
            <StatCard
              title="Untriaged Findings"
              value={stats?.untriagedFindings ?? 0}
              icon={AlertTriangle}
              isLoading={isLoading}
              onClick={() => handleNavigation('/findings?triage_state=untriaged')}
              tooltip="Findings that have not been triaged yet"
            />
            <StatCard
              title="True Positives"
              value={stats?.truePositiveFindings ?? 0}
              icon={CheckCircle}
              isLoading={isLoading}
              onClick={() => handleNavigation('/findings?triage_state=true_positive')}
              tooltip="Findings marked as true positives"
            />
            <StatCard
              title="False Positives"
              value={stats?.falsePositiveFindings ?? 0}
              icon={X}
              isLoading={isLoading}
              onClick={() => handleNavigation('/findings?triage_state=false_positive')}
              tooltip="Findings marked as false positives"
            />
            <StatCard
              title="Needs Review"
              value={stats?.needsReviewFindings ?? 0}
              icon={Clock}
              isLoading={isLoading}
              onClick={() => handleNavigation('/findings?triage_state=needs_review')}
              tooltip="Findings that need further review"
            />
          </div>


        </DashboardSection>}
      </div>}

      {(canListFiles || canReadQueues) && <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Enrichment Overview Section */}
        <DashboardSection title="Enrichment Overview">
          {canListFiles && <div className="grid grid-cols-2 md:grid-cols-3 gap-4 mb-4">
            <StatCard
              title="Active Workflows"
              value={enrichmentStats?.active_workflows ?? 0}
              icon={Activity}
              isLoading={isEnrichmentLoading}
              tooltip="File enrichment workflows currently running."
            />
            <StatCard
              title="Completed Workflows"
              value={enrichmentStats?.metrics?.completed_count ?? 0}
              icon={FileText}
              isLoading={isEnrichmentLoading}
              tooltip="Enrichment workflows successfully processed by all enrichment services."
            />
            <StatCard
              title="Failed Workflows"
              value={failedWorkflows?.failed_count ?? 0}
              icon={X}
              isLoading={isFailedWorkflowsLoading}
              tooltip="Workflows that failed, errored, or timed out"
            />
          </div>}

          {/* Queued Files Breakdown */}
          {canReadQueues && <div className="mt-4">
            <h3 className="text-sm font-semibold text-gray-700 dark:text-gray-300 mb-2">Enrichment Queues</h3>
            <div className="space-y-1">
              {isQueueLoading ? (
                <div className="flex justify-center py-4">
                  <div className="animate-spin h-6 w-6 border-2 border-blue-500 rounded-full border-t-transparent" />
                </div>
              ) : queueRows.length > 0 ? (
                queueRows.map((row) => (
                  <div key={row.topic} className="flex items-center justify-between gap-3 px-3 py-1 bg-white dark:bg-gray-700 rounded shadow-sm">
                    <span className="min-w-0 truncate text-base font-medium text-gray-700 dark:text-gray-300" title={row.topic}>{row.label}</span>
                    {row.status === 'ok' ? (
                      <span
                        className="shrink-0 text-sm text-gray-600 dark:text-gray-300"
                        title={`${row.ready.toLocaleString()} waiting, ${row.inFlight.toLocaleString()} being processed, ${row.consumers} consumer${row.consumers === 1 ? '' : 's'}`}
                      >
                        <span className="text-base font-bold text-blue-600 dark:text-blue-400">{row.ready.toLocaleString()}</span> ready
                        <span className="mx-1 text-gray-400">·</span>
                        <span className="font-semibold">{row.inFlight.toLocaleString()}</span> in-flight
                      </span>
                    ) : (
                      <span className="shrink-0 text-sm font-medium text-amber-700 dark:text-amber-400" title={row.error ?? undefined}>
                        {row.status === 'missing' ? 'Queue not created yet' : 'Unavailable'}
                      </span>
                    )}
                  </div>
                ))
              ) : (
                <div className="text-center py-4 text-gray-500 dark:text-gray-400 text-sm">
                  No queue data available
                </div>
              )}
            </div>
          </div>}

          {!isEnrichmentLoading && processingTimeData && (
            <div className="h-48 mt-4">
              <p className="text-sm text-gray-500 mb-2">Processing times (seconds)</p>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={processingTimeData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                  <XAxis dataKey="name" tick={{ fontSize: 10 }} stroke="#6B7280" />
                  <YAxis tick={{ fontSize: 10 }} stroke="#6B7280" />
                  <RechartsTooltip />
                  <Bar dataKey="value" fill="#3B82F6" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </DashboardSection>

        {/* Running Enrichment Workflows */}
        {canListFiles && <DashboardSection title="Running Enrichment Workflows">
          {/* Remove the nested container div and put content directly in section */}
          <div className="space-y-1">
            {activeDetails.slice(0, 10).map((detail) => (
              <div key={detail.id} className="p-2 bg-white dark:bg-gray-700 rounded shadow-sm flex justify-between items-center">
                <div>
                  <div className="text-sm font-medium text-gray-800 dark:text-gray-200">
                    {detail.id.substring(0, 18)}
                    {detail.object_id && <span className="ml-2 font-normal text-gray-600 dark:text-gray-400">({detail.object_id})</span>}
                  </div>
                </div>
                <div className="text-sm font-medium text-blue-500">
                  {detail.runtime_seconds ? detail.runtime_seconds.toFixed(2) : '0.00'}s
                </div>
              </div>
            ))}

            {/* Show count of additional workflows if there are more than 10 */}
            {activeDetails.length > 10 && (
              <div className="text-center py-2 text-gray-500 dark:text-gray-400 text-sm">
                +{activeDetails.length - 10} more running workflows
              </div>
            )}

            {/* Show a message when there are no current workflows activities */}
            {activeDetails.length === 0 && (
              <div className="text-center py-10 text-gray-500 dark:text-gray-400">
                No current enrichment workflows running
              </div>
            )}
          </div>
        </DashboardSection>}
      </div>}

      {/* Failed Workflows Section */}
      {canListFiles && <DashboardSection title="Failed Workflows">
        <div className="space-y-3">
          {failedWorkflowList.slice(0, 5).map((workflow) => (
            <div key={workflow.id} className="p-3 bg-white dark:bg-gray-700 rounded shadow-sm flex justify-between items-center">
              <div className="flex-1">
                <div className="text-sm font-medium text-gray-800 dark:text-gray-200 flex items-center">
                  <AlertCircle className="h-4 w-4 text-red-500 mr-2" />
                  Workflow {workflow.id.substring(0, 8)}
                  {workflow.object_id && <span className="ml-2 font-normal text-gray-600 dark:text-gray-400">({workflow.object_id})</span>}
                </div>
                {workflow.error && (
                  <div className="text-xs text-red-500 dark:text-red-400 mt-1 line-clamp-2">
                    Error: {workflow.error}
                  </div>
                )}
              </div>
              <div className="text-right">
                <div className="text-sm font-medium text-red-500">
                  {workflow.runtime_seconds ? workflow.runtime_seconds.toFixed(2) : '0.00'}s
                </div>
                <div className="text-xs text-gray-500 dark:text-gray-400">
                  {workflow.timestamp ? new Date(workflow.timestamp).toLocaleTimeString() : ''}
                </div>
              </div>
            </div>
          ))}

          {/* Show count of additional failures if there are more than 5 */}
          {failedWorkflowList.length > 5 && (
            <div className="text-center py-2 text-gray-500 dark:text-gray-400 text-sm">
              +{failedWorkflowList.length - 5} more failed workflows
            </div>
          )}

          {/* Show a message when there are no failed workflows */}
          {failedWorkflowList.length === 0 && (
            <div className="text-center py-10 text-gray-500 dark:text-gray-400">
              No failed workflows
            </div>
          )}
        </div>
      </DashboardSection>}

      {enrichmentError && <ErrorNotice variant="warning" message={enrichmentError.message} details={enrichmentError.details} />}

      {failedWorkflowsError && <ErrorNotice variant="warning" className="mt-4" message={failedWorkflowsError.message} details={failedWorkflowsError.details} />}

      {timeSeriesError && <ErrorNotice variant="warning" className="mt-4" message={timeSeriesError.message} details={timeSeriesError.details} />}

      {canReadQueues && queueError && <ErrorNotice variant="warning" className="mt-4" message={queueError.message} details={queueError.details} />}
    </div>
  );
};

export default StatsOverview;
