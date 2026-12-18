import { lazy } from 'react';
import { Link, Navigate } from 'react-router-dom';
import { useUser } from '@/contexts/UserContext';
import { LoadingState } from '@/components/shared/LoadingSpinner';
import Tooltip from '@/components/shared/Tooltip2';
import { useFeatures } from '@/hooks/useFeatures';
import { ACTIVE_CONTAINERS_BADGE, activeContainersLabel, useActiveContainers } from '@/hooks/useActiveContainers';

const Containers = lazy(() => import('@/components/Containers/Containers'));
const FileUpload = lazy(() => import('./FileUpload'));

// What each tab needs in the active project (the page as a whole needs files:Upload: App.jsx), and the deployment
// feature it needs (container uploads: the mounted folder or the API, either one)
/** @type {{ id: 'files' | 'containers', label: string, path: string, needs: string[], feature?: 'containerUploads' }[]} */
const TABS = [
  { id: 'files', label: 'Upload Files', path: '/upload', needs: ['files:Upload'] },
  { id: 'containers', label: 'Container Upload', path: '/upload/containers', needs: ['files:Upload', 'files:List'], feature: 'containerUploads' },
];

// The upload form and the container uploads, one page with a switch between them; TAB is the one shown
/** @param {{ tab: 'files' | 'containers' }} props */
const UploadPage = ({ tab }) => {
  const { can } = useUser();
  const [features, loaded] = useFeatures();
  const activeContainers = useActiveContainers(features.containerUploads);
  const tabs = TABS.filter((t) => can(...t.needs) && (!t.feature || features[t.feature]));
  const current = tabs.find((t) => t.id === tab);
  // Until the features are known, a tab that needs one isn't sent elsewhere
  if (!current && !loaded && TABS.find((t) => t.id === tab)?.feature) return <LoadingState message="Loading..." />;
  if (!current) {
    const other = tabs[0];
    if (other) return <Navigate to={other.path} replace />;
    return (
      <p role="alert" className="max-w-2xl mx-auto m-2 rounded-md bg-amber-50 dark:bg-amber-900/30 p-3 text-sm text-amber-800 dark:text-amber-200">
        You can&apos;t upload files to this project. Ask its project manager.
      </p>
    );
  }

  return (
    <div>
      {tabs.length > 1 && (
        <nav aria-label="Upload" className="flex justify-center mb-4">
          <div className="inline-flex rounded-lg border border-gray-200 dark:border-gray-700 bg-gray-100 dark:bg-gray-800 p-1">
            {tabs.map((t) => {
              const busy = t.id === 'containers' ? activeContainers : 0;
              const link = (
                <Link
                  key={t.id}
                  to={t.path}
                  aria-current={t.id === tab ? 'page' : undefined}
                  aria-label={busy > 0 ? `${t.label} - ${activeContainersLabel(busy)}` : undefined}
                  className={`flex items-center px-4 py-1.5 text-sm font-medium rounded-md transition-colors ${
                    t.id === tab
                      ? 'bg-white dark:bg-dark-secondary text-blue-600 dark:text-blue-300 shadow-sm'
                      : 'text-gray-600 dark:text-gray-400 hover:text-gray-900 dark:hover:text-gray-200'
                  }`}
                >
                  {t.label}
                  {busy > 0 && (
                    <span className={`ml-2 px-2 py-0.5 text-xs font-medium rounded-full ${ACTIVE_CONTAINERS_BADGE}`}>
                      {busy >= 1000 ? '999+' : busy}
                    </span>
                  )}
                </Link>
              );
              return busy > 0 ? (
                <Tooltip key={t.id} content={activeContainersLabel(busy)} side="bottom">
                  {link}
                </Tooltip>
              ) : link;
            })}
          </div>
        </nav>
      )}
      {tab === 'containers' ? <Containers /> : <FileUpload />}
    </div>
  );
};

export default UploadPage;
