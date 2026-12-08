import ErrorNotice from '@/components/shared/ErrorNotice';
import { apiFetch } from '@/utils/api';
import { reportFailure } from '@/utils/failure';
import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { CheckCircle, XCircle, Clock, AlertCircle } from 'lucide-react';
import Tooltip from '@/components/shared/Tooltip';

/**
 * A workflow row from Hasura.
 * @typedef {{wf_id: string, enrichments_success: string[] | null, enrichments_failure: string[] | null,
 *   status: string | null, runtime_seconds: number | null, start_time: string | null}} WorkflowRow
 */

/** @param {{objectId: string}} props */
const EnrichmentStatusSection = ({ objectId }) => {
  const [workflowData, setWorkflowData] = useState(/** @type {WorkflowRow[] | null} */ (null));
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));

  useEffect(() => {
    const fetchWorkflowData = async () => {
      try {
        const query = {
          query: `
            query GetWorkflowData($objectId: uuid!) {
              workflows(where: {object_id: {_eq: $objectId}}) {
                wf_id
                enrichments_success
                enrichments_failure
                status
                runtime_seconds
                start_time
              }
            }
          `,
          variables: { objectId }
        };

        const response = await apiFetch('/hasura/v1/graphql', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(query)
        });

        if (!response.ok) {
          throw new Error(`HTTP ${response.status}`);
        }

        const result = await response.json();
        if (result.errors) {
          throw new Error(result.errors[0].message);
        }

        setWorkflowData(result.data.workflows);
      } catch (err) {
        setError(reportFailure(err, "Couldn't load the enrichment status"));
      } finally {
        setLoading(false);
      }
    };

    if (objectId) {
      void fetchWorkflowData();
    }
  }, [objectId]);

  // Format the enrichment name to be more readable
  /** @param {string} name */
  const formatEnrichmentName = (name) => {
    return name
      .replace(/_/g, ' ')
      .split(' ')
      .map(word => word.charAt(0).toUpperCase() + word.slice(1))
      .join(' ');
  };

  // Workflow statuses are stored uppercase in the DB (SCHEDULED, RUNNING, COMPLETED, FAILED, TIMEOUT);
  // normalize so comparisons don't depend on casing.
  /** @param {unknown} status */
  const normalizeStatus = (status) => (typeof status === 'string' ? status.toLowerCase() : '');

  // Human-readable status label, e.g. "COMPLETED" -> "Completed"
  /** @param {string | null} status */
  const formatStatusLabel = (status) => {
    const normalized = normalizeStatus(status);
    if (!normalized) return 'Unknown';
    return normalized.charAt(0).toUpperCase() + normalized.slice(1);
  };

  // Get status color based on workflow status
  /** @param {string | null} status */
  const getStatusColor = (status) => {
    switch (normalizeStatus(status)) {
      case 'completed':
        return 'text-green-600 dark:text-green-400';
      case 'failed':
      case 'timeout':
        return 'text-red-600 dark:text-red-400';
      case 'running':
      case 'scheduled':
        return 'text-blue-600 dark:text-blue-400';
      default:
        return 'text-gray-600 dark:text-gray-400';
    }
  };

  // Get status icon based on workflow status
  /** @param {string | null} status */
  const getStatusIcon = (status) => {
    switch (normalizeStatus(status)) {
      case 'completed':
        return <CheckCircle className="w-5 h-5 text-green-600 dark:text-green-400" />;
      case 'failed':
      case 'timeout':
        return <XCircle className="w-5 h-5 text-red-600 dark:text-red-400" />;
      case 'running':
      case 'scheduled':
        return <Clock className="w-5 h-5 text-blue-600 dark:text-blue-400" />;
      default:
        return <AlertCircle className="w-5 h-5 text-gray-600 dark:text-gray-400" />;
    }
  };

  // Format runtime duration
  /** @param {number | null} seconds */
  const formatRuntime = (seconds) => {
    if (!seconds && seconds !== 0) return 'N/A';

    if (seconds < 60) {
      return `${seconds.toFixed(1)}s`;
    } else {
      const minutes = Math.floor(seconds / 60);
      const remainingSeconds = (seconds % 60).toFixed(1);
      return `${minutes}m ${remainingSeconds}s`;
    }
  };

  // Format date
  /** @param {string | null} dateString */
  const formatDate = (dateString) => {
    if (!dateString) return 'N/A';
    return new Date(dateString).toLocaleString();
  };

  // Extract error details for tooltips with improved formatting
  /** @param {string} errorString */
  const parseErrorMessage = (errorString) => {
    // Split on the first colon only; the error message itself may contain colons.
    // (String.split's limit truncates the result rather than splitting once.)
    const idx = errorString.indexOf(':');
    const moduleName = (idx === -1 ? errorString : errorString.slice(0, idx)).trim();
    const errorMessage = idx === -1 ? '' : errorString.slice(idx + 1).trim();

    return {
      moduleName,
      errorMessage
    };
  };

  if (loading) {
    return (
      <Card className="bg-white dark:bg-dark-secondary shadow-lg mb-1 transition-colors">
        <CardHeader className="border-b border-gray-200 dark:border-gray-700 py-4">
          <CardTitle className="text-gray-900 dark:text-gray-100">Enrichment Status</CardTitle>
        </CardHeader>
        <CardContent className="p-4">
          <div className="flex justify-center items-center h-12">
            <div className="animate-spin rounded-full h-5 w-5 border-b-2 border-blue-600 dark:border-blue-400"></div>
          </div>
        </CardContent>
      </Card>
    );
  }

  if (error) {
    return (
      <Card className="bg-white dark:bg-dark-secondary shadow-lg mb-1 transition-colors">
        <CardHeader className="border-b border-gray-200 dark:border-gray-700 py-4">
          <CardTitle className="text-gray-900 dark:text-gray-100">Enrichment Status</CardTitle>
        </CardHeader>
        <CardContent className="p-4">
          <ErrorNotice variant="banner" message={error.message} details={error.details} />
        </CardContent>
      </Card>
    );
  }

  if (!workflowData || workflowData.length === 0) {
    return (
      <Card className="bg-white dark:bg-dark-secondary shadow-lg mb-1 transition-colors">
        <CardHeader className="border-b border-gray-200 dark:border-gray-700 py-4">
          <CardTitle className="text-gray-900 dark:text-gray-100">Enrichment Status</CardTitle>
        </CardHeader>
        <CardContent className="p-4">
          <p className="text-gray-500 dark:text-gray-400">No enrichment data available for this file.</p>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className="bg-white dark:bg-dark-secondary shadow-lg mb-1 transition-colors">
      <CardHeader className="border-b border-gray-200 dark:border-gray-700 py-4">
        <div className="flex justify-between items-center">
          <CardTitle className="text-gray-900 dark:text-gray-100">Enrichment Status</CardTitle>
        </div>
      </CardHeader>
      <CardContent className="p-0">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead className="bg-gray-50 dark:bg-gray-800">
              <tr>
                <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Status</th>
                <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Runtime</th>
                <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Start Time</th>
                <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Successful Enrichments</th>
                <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Failed Enrichments</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
              {workflowData.map((workflow) => (
                <tr key={workflow.wf_id} className="bg-white dark:bg-gray-900">
                  <td className="px-4 py-4 text-sm">
                    <div className="flex items-center">
                      {getStatusIcon(workflow.status)}
                      <span className={`ml-2 ${getStatusColor(workflow.status)}`}>
                        {formatStatusLabel(workflow.status)}
                      </span>
                    </div>
                  </td>
                  <td className="px-4 py-4 text-sm text-gray-900 dark:text-gray-100">{formatRuntime(workflow.runtime_seconds)}</td>
                  <td className="px-4 py-4 text-sm text-gray-900 dark:text-gray-100">{formatDate(workflow.start_time)}</td>
                  <td className="px-4 py-4">
                    <div className="flex flex-wrap gap-1">
                      {workflow.enrichments_success && workflow.enrichments_success.length > 0 ? (
                        workflow.enrichments_success.map((enrichment) => (
                          <Tooltip key={enrichment} content={enrichment}>
                            <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-green-100 dark:bg-green-900 text-green-800 dark:text-green-200">
                              <CheckCircle className="w-3 h-3 mr-1" />
                              {formatEnrichmentName(enrichment)}
                            </span>
                          </Tooltip>
                        ))
                      ) : (
                        <span className="text-gray-500 dark:text-gray-400 text-sm">None</span>
                      )}
                    </div>
                  </td>
                  <td className="px-4 py-4">
                    <div className="flex flex-wrap gap-1">
                      {workflow.enrichments_failure && workflow.enrichments_failure.length > 0 ? (
                        workflow.enrichments_failure.map((enrichment) => {
                          const { moduleName, errorMessage } = parseErrorMessage(enrichment);

                          return (
                            <Tooltip
                              key={enrichment}
                              content={
                                <div className="max-w-md break-words">
                                  <p className="font-semibold">Error:</p>
                                  <p>{errorMessage || moduleName}</p>
                                </div>
                              }
                            >
                              <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-red-100 dark:bg-red-900 text-red-800 dark:text-red-200">
                                <XCircle className="w-3 h-3 mr-1" />
                                {formatEnrichmentName(moduleName)}
                              </span>
                            </Tooltip>
                          );
                        })
                      ) : (
                        <span className="text-gray-500 dark:text-gray-400 text-sm">None</span>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </CardContent>
    </Card>
  );
};

export default EnrichmentStatusSection;
