import { useFeatures } from '@/hooks/useFeatures';
import { AlertTriangle, Bell } from 'lucide-react';
import { useEffect, useState } from 'react';

import { Panel } from '@/components/Access/shared';
import { useAuth } from '@/contexts/AuthContext';
import { apiFetch } from '@/utils/api';

// Which findings are sent as alerts (settings:Manage), and the channels they go to (system:Read)
const AlertsSection = () => {
  const { can } = useAuth();
  const manage = can('settings:Manage');
  const canReadSystem = can('system:Read');

  // Alert information state
  // The alerting service's Slack channels (apprise-info); null until there is at least one
  const [alertInfo, setAlertInfo] = useState(/** @type {{ channels: Array<{ name: string, type: 'main', tag?: undefined } | { name: string, type: 'tagged', tag: string }> } | null} */ (null));
  const [alertInfoError, setAlertInfoError] = useState(false);

  // Alert settings state
  // minimum_severity holds the raw <input> string while editing; it is parsed to an int on save
  const [features] = useFeatures();
  const [alertSettings, setAlertSettings] = useState(/** @type {{alerting_enabled: boolean, minimum_severity: number | string, category_excluded: string[], category_included: string[], file_path_excluded_regex: string[], file_path_included_regex: string[], llm_triage_values_to_alert: string[]}} */ ({
    alerting_enabled: true,
    minimum_severity: 4,
    category_excluded: [],
    category_included: [],
    file_path_excluded_regex: [],
    file_path_included_regex: [],
    llm_triage_values_to_alert: ['true_positive']
  }));
  const [alertSettingsLoaded, setAlertSettingsLoaded] = useState(false);
  const [alertSettingsSaving, setAlertSettingsSaving] = useState(false);
  const [alertSettingsSaved, setAlertSettingsSaved] = useState(false);
  const [alertSettingsError, setAlertSettingsError] = useState('');

  // Fetch alert information on component mount
  useEffect(() => {
    if (!canReadSystem) return;
    const fetchAlertInfo = async () => {
      try {
        const response = await apiFetch('/api/system/apprise-info');
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const data = await response.json();
        if (data.channels && data.channels.length > 0) {
          setAlertInfo(data);
        }
      } catch (error) {
        console.error('Failed to fetch alert info:', error);
        setAlertInfoError(true);
      }
    };

    void fetchAlertInfo();
  }, [canReadSystem]);

  // Fetch alert settings on component mount
  useEffect(() => {
    if (!manage) return;
    const fetchAlertSettings = async () => {
      try {
        const response = await apiFetch('/hasura/v1/graphql', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            query: `
              query GetAlertSettings {
                alert_settings(limit: 1) {
                  alerting_enabled
                  minimum_severity
                  category_excluded
                  category_included
                  file_path_excluded_regex
                  file_path_included_regex
                  llm_triage_values_to_alert
                }
              }
            `
          })
        });

        if (response.ok) {
          const result = await response.json();
          if (result.data?.alert_settings?.[0]) {
            const settings = result.data.alert_settings[0];
            setAlertSettings({
              alerting_enabled: settings.alerting_enabled,
              minimum_severity: settings.minimum_severity,
              category_excluded: settings.category_excluded || [],
              category_included: settings.category_included || [],
              file_path_excluded_regex: settings.file_path_excluded_regex || [],
              file_path_included_regex: settings.file_path_included_regex || [],
              llm_triage_values_to_alert: settings.llm_triage_values_to_alert || ['true_positive']
            });
          }
          // Always mark as loaded, even if no settings exist (will use defaults)
          setAlertSettingsLoaded(true);
        }
      } catch (error) {
        console.error('Failed to fetch alert settings:', error);
        setAlertSettingsError('Failed to load alert settings');
        // Still mark as loaded so user can save default values
        setAlertSettingsLoaded(true);
      }
    };

    void fetchAlertSettings();
  }, [manage]);

  // Handler for toggling alerting enabled (auto-saves)
  const handleAlertingEnabledToggle = async () => {
    const newValue = !alertSettings.alerting_enabled;

    // Update local state immediately
    setAlertSettings({ ...alertSettings, alerting_enabled: newValue });

    try {
      const response = await apiFetch('/hasura/v1/graphql', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          query: `
            mutation UpdateAlertingEnabled($alerting_enabled: Boolean!) {
              insert_alert_settings_one(
                object: {
                  id: 1,
                  alerting_enabled: $alerting_enabled
                },
                on_conflict: {
                  constraint: alert_settings_pkey,
                  update_columns: [alerting_enabled]
                }
              ) {
                id
              }
            }
          `,
          variables: {
            alerting_enabled: newValue
          }
        })
      });

      if (!response.ok) {
        throw new Error(`HTTP error! Status: ${response.status}`);
      }

      const result = await response.json();
      if (result.errors) {
        throw new Error(result.errors[0].message);
      }
    } catch (error) {
      console.error('Error saving alerting enabled setting:', error);
      // Revert local state on error
      setAlertSettings({ ...alertSettings, alerting_enabled: !newValue });
      setAlertSettingsError('Failed to save alerting enabled setting');
    }
  };

  // Handler for saving alert settings
  const handleAlertSettingsSave = async () => {
    setAlertSettingsSaving(true);
    setAlertSettingsError('');

    try {
      const response = await apiFetch('/hasura/v1/graphql', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          query: `
            mutation UpdateAlertSettings(
              $alerting_enabled: Boolean!,
              $minimum_severity: Int!,
              $category_excluded: [String!]!,
              $category_included: [String!]!,
              $file_path_excluded_regex: [String!]!,
              $file_path_included_regex: [String!]!,
              $llm_triage_values_to_alert: [String!]!
            ) {
              insert_alert_settings_one(
                object: {
                  id: 1,
                  alerting_enabled: $alerting_enabled,
                  minimum_severity: $minimum_severity,
                  category_excluded: $category_excluded,
                  category_included: $category_included,
                  file_path_excluded_regex: $file_path_excluded_regex,
                  file_path_included_regex: $file_path_included_regex,
                  llm_triage_values_to_alert: $llm_triage_values_to_alert
                },
                on_conflict: {
                  constraint: alert_settings_pkey,
                  update_columns: [
                    alerting_enabled,
                    minimum_severity,
                    category_excluded,
                    category_included,
                    file_path_excluded_regex,
                    file_path_included_regex,
                    llm_triage_values_to_alert
                  ]
                }
              ) {
                id
              }
            }
          `,
          variables: {
            alerting_enabled: alertSettings.alerting_enabled,
            minimum_severity: parseInt(String(alertSettings.minimum_severity)),
            category_excluded: alertSettings.category_excluded,
            category_included: alertSettings.category_included,
            file_path_excluded_regex: alertSettings.file_path_excluded_regex,
            file_path_included_regex: alertSettings.file_path_included_regex,
            llm_triage_values_to_alert: alertSettings.llm_triage_values_to_alert
          }
        })
      });

      if (!response.ok) {
        throw new Error(`HTTP error! Status: ${response.status}`);
      }

      const result = await response.json();
      if (result.errors) {
        throw new Error(result.errors[0].message);
      }

      setAlertSettingsSaved(true);
      setTimeout(() => setAlertSettingsSaved(false), 3000);
    } catch (error) {
      console.error('Error saving alert settings:', error);
      setAlertSettingsError('Failed to save alert settings');
    } finally {
      setAlertSettingsSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      {manage && (
        <div className="bg-white dark:bg-dark-secondary rounded-lg shadow-sm border border-gray-200 dark:border-gray-700">
          <div className="p-6">
            {/* Header Row with Title and Enable Toggle */}
            <div className="flex items-center justify-between mb-1">
              <div className="flex items-center gap-2">
                <Bell className="w-5 h-5 text-gray-500 dark:text-gray-400" />
                <h3 className="text-lg font-semibold text-gray-900 dark:text-gray-100">
                  Alert Settings
                </h3>
              </div>
              <button
                type="button"
                onClick={() => void handleAlertingEnabledToggle()}
                className={`px-4 py-2 rounded-md font-medium transition-colors focus:outline-none focus:ring-2 focus:ring-offset-2 ${alertSettings.alerting_enabled
                  ? 'bg-green-600 hover:bg-green-700 dark:bg-green-600 dark:hover:bg-green-700 text-white focus:ring-green-500'
                  : 'bg-red-600 hover:bg-red-700 dark:bg-red-600 dark:hover:bg-red-700 text-white focus:ring-red-500'
                  }`}
              >
                {alertSettings.alerting_enabled ? 'Enabled' : 'Disabled'}
              </button>
            </div>
            <p className="text-sm text-gray-500 dark:text-gray-400 mb-4">
              Configure alert filtering and notification preferences
            </p>

            <div className="space-y-4">
              {/* Row 1: Minimum Severity and (with the LLM services) LLM Triage Values */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-end">
                {/* Minimum Severity */}
                <div>
                  <label htmlFor="minimum_severity" className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                    Minimum Severity (0-10)
                  </label>
                  <p className="text-xs text-gray-500 dark:text-gray-400 mb-2">
                    Only send alerts for findings with severity at or above this threshold
                  </p>
                  <input
                    id="minimum_severity"
                    type="number"
                    min="0"
                    max="10"
                    value={alertSettings.minimum_severity}
                    onChange={(e) => setAlertSettings({ ...alertSettings, minimum_severity: e.target.value })}
                    className="w-full px-3 py-2 border rounded-md dark:bg-gray-800 dark:border-gray-600 dark:text-gray-200 focus:outline-none focus:ring-2 focus:ring-blue-500"
                  />
                </div>

                {/* LLM Triage Values to Alert: only with the LLM services (--llm), which do the triage */}
                {features.llm && (
                  <div>
                    <div id="llm_triage_values_label" className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                      LLM Triage Values to Alert On
                    </div>
                    <p className="text-xs text-gray-500 dark:text-gray-400 mb-2">
                      Only alert on findings the LLM triaged as one of these
                    </p>
                    <div className="flex flex-wrap gap-x-4 gap-y-2" role="group" aria-labelledby="llm_triage_values_label">
                      <label className="flex items-center space-x-2">
                        <input
                          type="checkbox"
                          checked={alertSettings.llm_triage_values_to_alert.includes('true_positive')}
                          onChange={(e) => {
                            const newValues = e.target.checked
                              ? [...alertSettings.llm_triage_values_to_alert, 'true_positive']
                              : alertSettings.llm_triage_values_to_alert.filter(v => v !== 'true_positive');
                            setAlertSettings({ ...alertSettings, llm_triage_values_to_alert: newValues });
                          }}
                          className="h-4 w-4 text-blue-600 focus:ring-blue-500 border-gray-300 rounded"
                        />
                        <span className="text-sm text-gray-700 dark:text-gray-300">True Positive</span>
                      </label>
                      <label className="flex items-center space-x-2">
                        <input
                          type="checkbox"
                          checked={alertSettings.llm_triage_values_to_alert.includes('needs_review')}
                          onChange={(e) => {
                            const newValues = e.target.checked
                              ? [...alertSettings.llm_triage_values_to_alert, 'needs_review']
                              : alertSettings.llm_triage_values_to_alert.filter(v => v !== 'needs_review');
                            setAlertSettings({ ...alertSettings, llm_triage_values_to_alert: newValues });
                          }}
                          className="h-4 w-4 text-blue-600 focus:ring-blue-500 border-gray-300 rounded"
                        />
                        <span className="text-sm text-gray-700 dark:text-gray-300">Needs Review</span>
                      </label>
                      <label className="flex items-center space-x-2">
                        <input
                          type="checkbox"
                          checked={alertSettings.llm_triage_values_to_alert.includes('false_positive')}
                          onChange={(e) => {
                            const newValues = e.target.checked
                              ? [...alertSettings.llm_triage_values_to_alert, 'false_positive']
                              : alertSettings.llm_triage_values_to_alert.filter(v => v !== 'false_positive');
                            setAlertSettings({ ...alertSettings, llm_triage_values_to_alert: newValues });
                          }}
                          className="h-4 w-4 text-blue-600 focus:ring-blue-500 border-gray-300 rounded"
                        />
                        <span className="text-sm text-gray-700 dark:text-gray-300">False Positive</span>
                      </label>
                    </div>
                  </div>
                )}
              </div>

              {/* Row 2: Category Included and Excluded */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-end">
                {/* Category Included */}
                <div>
                  <label htmlFor="category_included" className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                    Included Categories
                  </label>
                  <p className="text-xs text-gray-500 dark:text-gray-400 mb-2">
                    Comma-separated list of categories to include (empty = all allowed). Example: credential,pii
                  </p>
                  <input
                    id="category_included"
                    type="text"
                    value={alertSettings.category_included.join(',')}
                    onChange={(e) => setAlertSettings({
                      ...alertSettings,
                      category_included: e.target.value ? e.target.value.split(',').map(s => s.trim()) : []
                    })}
                    className="w-full px-3 py-2 border rounded-md dark:bg-gray-800 dark:border-gray-600 dark:text-gray-200 focus:outline-none focus:ring-2 focus:ring-blue-500"
                    placeholder="credential,pii,vulnerability"
                  />
                </div>

                {/* Category Excluded */}
                <div>
                  <label htmlFor="category_excluded" className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                    Excluded Categories
                  </label>
                  <p className="text-xs text-gray-500 dark:text-gray-400 mb-2">
                    Comma-separated list of categories to exclude. Example: informational,misc
                  </p>
                  <input
                    id="category_excluded"
                    type="text"
                    value={alertSettings.category_excluded.join(',')}
                    onChange={(e) => setAlertSettings({
                      ...alertSettings,
                      category_excluded: e.target.value ? e.target.value.split(',').map(s => s.trim()) : []
                    })}
                    className="w-full px-3 py-2 border rounded-md dark:bg-gray-800 dark:border-gray-600 dark:text-gray-200 focus:outline-none focus:ring-2 focus:ring-blue-500"
                    placeholder="informational,misc"
                  />
                </div>
              </div>

              {/* Row 3: File Path Regex Included and Excluded */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-end">
                {/* File Path Included Regex */}
                <div>
                  <label htmlFor="file_path_included_regex" className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                    Included File Path Regex
                  </label>
                  <p className="text-xs text-gray-500 dark:text-gray-400 mb-2">
                    Only alert on files matching these regex patterns (one per line, empty = all paths allowed)
                  </p>
                  <textarea
                    id="file_path_included_regex"
                    rows={3}
                    value={alertSettings.file_path_included_regex.join('\n')}
                    onChange={(e) => setAlertSettings({
                      ...alertSettings,
                      file_path_included_regex: e.target.value.split('\n').filter(line => line.trim())
                    })}
                    className="w-full px-3 py-2 border rounded-md dark:bg-gray-800 dark:border-gray-600 dark:text-gray-200 focus:outline-none focus:ring-2 focus:ring-blue-500 font-mono text-sm"
                    placeholder=".*\.(config|ini|yaml)$&#10;/etc/.*"
                  />
                </div>

                {/* File Path Excluded Regex */}
                <div>
                  <label htmlFor="file_path_excluded_regex" className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                    Excluded File Path Regex
                  </label>
                  <p className="text-xs text-gray-500 dark:text-gray-400 mb-2">
                    Exclude alerts for files matching these regex patterns (one per line)
                  </p>
                  <textarea
                    id="file_path_excluded_regex"
                    rows={3}
                    value={alertSettings.file_path_excluded_regex.join('\n')}
                    onChange={(e) => setAlertSettings({
                      ...alertSettings,
                      file_path_excluded_regex: e.target.value.split('\n').filter(line => line.trim())
                    })}
                    className="w-full px-3 py-2 border rounded-md dark:bg-gray-800 dark:border-gray-600 dark:text-gray-200 focus:outline-none focus:ring-2 focus:ring-blue-500 font-mono text-sm"
                    placeholder=".*(test|sample|example).*&#10;.*\.(tmp|bak)$"
                  />
                </div>
              </div>

              {/* Status Messages */}
              {alertSettingsError && (
                <div className="flex items-center gap-2 text-red-600 dark:text-red-400">
                  <AlertTriangle className="w-4 h-4" />
                  <span className="text-sm">{alertSettingsError}</span>
                </div>
              )}

              {alertSettingsSaved && (
                <div className="text-sm text-green-600 dark:text-green-400">
                  Alert settings saved successfully!
                </div>
              )}

              {/* Save Button */}
              <button
                onClick={() => void handleAlertSettingsSave()}
                disabled={alertSettingsSaving || !alertSettingsLoaded}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-700 dark:bg-blue-500 dark:hover:bg-blue-600 text-white rounded-md transition-colors focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-blue-500 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {alertSettingsSaving ? 'Saving...' : 'Save Alert Settings'}
              </button>
            </div>
          </div>
        </div>
      )}
        {/* Alert Information section - shown when alert channels are configured, or when they couldn't be read */}
        {alertInfoError && (
          <Panel icon={Bell} title="Alert Information">
            <p role="status" className="text-sm text-amber-700 dark:text-amber-400">
              Alert channel information is unavailable (the request to the API failed).
            </p>
          </Panel>
        )}
        {alertInfo && alertInfo.channels && alertInfo.channels.length > 0 && (
          <Panel
            icon={Bell}
            title="Alert Information"
          >
            <div className="space-y-2 text-sm">
              {alertInfo.channels.map((channel) => (
                <div key={`${channel.type}:${channel.tag ?? ''}:${channel.name}`} className="flex justify-between">
                  <span className="text-gray-500 dark:text-gray-400">
                    {channel.type === 'main' ? 'Main Alert Channel' : `${channel.tag.charAt(0).toUpperCase() + channel.tag.slice(1)} Channel`}
                  </span>
                  <span className="text-gray-900 dark:text-gray-100">
                    #{channel.name}
                  </span>
                </div>
              ))}
            </div>
          </Panel>
        )}
    </div>
  );
};

export default AlertsSection;
