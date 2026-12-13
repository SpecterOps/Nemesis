import { Info } from 'lucide-react';
import { useEffect, useState } from 'react';

import { Panel } from '@/components/Access/shared';
import { apiFetch } from '@/utils/api';

/**
 * version.json as tools/generate-version.sh writes it (tag: '' when untagged)
 * @typedef {{
 *   git: { shaShort: string, branch: string, tag: string, dirty: boolean, commitMessage: string },
 *   build: { timestamp: string, source: string },
 * }} VersionInfo
 */

// The version of Nemesis this frontend was built from
const AboutSection = () => {
  // Version information state
  const [versionInfo, setVersionInfo] = useState(/** @type {VersionInfo | null} */ (null));
  // Set once the fetch finished without usable version info (e.g. a dev server without a generated version.json)
  const [versionUnavailable, setVersionUnavailable] = useState(false);

  // Fetch version information on component mount
  useEffect(() => {
    const fetchVersionInfo = async () => {
      try {
        const response = await apiFetch('/version.json', { cache: 'no-store' });
        if (!response.ok || !(response.headers.get('content-type') || '').includes('json')) {
          setVersionUnavailable(true);
          return;
        }
        const data = await response.json();
        // Only show it when it has the expected shape (a hand-made or partial file is ignored)
        if (data?.git && data?.build) setVersionInfo(data);
        else setVersionUnavailable(true);
      } catch {
        // Version info is optional (e.g. a dev server without a generated version.json)
        setVersionUnavailable(true);
      }
    };

    void fetchVersionInfo();
  }, []);

  return (
        <Panel icon={Info} title="Version" description="The Nemesis build this page was served from.">
          <div className="space-y-2 text-sm">
            {versionInfo ? (
              <>
                <div className="flex justify-between">
                  <span className="text-gray-500 dark:text-gray-400">Git SHA</span>
                  <span className="text-gray-900 dark:text-gray-100 font-mono">
                    {versionInfo.git.shaShort}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-gray-500 dark:text-gray-400">Branch</span>
                  <span className="text-gray-900 dark:text-gray-100">
                    {versionInfo.git.branch}
                  </span>
                </div>
                {versionInfo.git.tag && (
                  <div className="flex justify-between">
                    <span className="text-gray-500 dark:text-gray-400">Release</span>
                    <span className="text-gray-900 dark:text-gray-100">
                      {versionInfo.git.tag}
                    </span>
                  </div>
                )}
                <div className="flex justify-between">
                  <span className="text-gray-500 dark:text-gray-400">Build Date</span>
                  <span className="text-gray-900 dark:text-gray-100">
                    {new Date(versionInfo.build.timestamp).toLocaleString()}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-gray-500 dark:text-gray-400">Build Source</span>
                  <span className="text-gray-900 dark:text-gray-100">
                    {versionInfo.build.source}
                  </span>
                </div>
                {versionInfo.git.dirty && (
                  <div className="flex justify-between">
                    <span className="text-gray-500 dark:text-gray-400">Status</span>
                    <span className="text-yellow-600 dark:text-yellow-400">
                      Uncommitted changes
                    </span>
                  </div>
                )}
                <div className="flex justify-between items-start">
                  <span className="text-gray-500 dark:text-gray-400">Last Commit</span>
                  <span className="text-gray-900 dark:text-gray-100 text-right max-w-xs">
                    {versionInfo.git.commitMessage}
                  </span>
                </div>
              </>
            ) : (
              <div className="text-gray-500 dark:text-gray-400">
                {versionUnavailable
                  ? 'Version information is unavailable (this build has no version.json).'
                  : 'Loading version information...'}
              </div>
            )}
          </div>
        </Panel>
  );
};

export default AboutSection;
