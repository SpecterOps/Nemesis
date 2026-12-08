import { AlertTriangle, Trash2 } from 'lucide-react';
import { useState } from 'react';

import { Button, Panel, successClass } from '@/components/Access/shared';
import ErrorNotice from '@/components/shared/ErrorNotice';
import Dialog from '@/components/ui/dialog';
import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';

// Deleting every file and result (system:Cleanup). How long new uploads are kept is each user's own preference.
const DataSection = () => {
  // New state variables for delete functionality
  const [showDeleteConfirmation, setShowDeleteConfirmation] = useState(false);
  const [deleteStatus, setDeleteStatus] = useState('');
  const [deleteError, setDeleteError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));
  const [isDeleting, setIsDeleting] = useState(false);

  // New handler for delete data button
  const handleDeleteData = async () => {
    setIsDeleting(true);
    setDeleteStatus('');
    setDeleteError(null);

    try {
      // Call the trigger-cleanup endpoint with "all" option
      await apiJson('/api/system/cleanup', { method: 'POST', body: { expiration: 'all' } });

      setDeleteStatus('success');
      setShowDeleteConfirmation(false);
      setTimeout(() => setDeleteStatus(''), 5000);
    } catch (error) {
      setDeleteError(reportFailure(error, "Couldn't start deleting the data"));
    } finally {
      setIsDeleting(false);
    }
  };

  return (
    <Panel
      icon={Trash2}
      title="Delete data"
      description="Deletes every file from the datalake and every result from the database, in all projects. Projects, accounts and settings are kept."
    >
      <div>
        <Button kind="danger" icon={Trash2} onClick={() => setShowDeleteConfirmation(true)}>Delete Nemesis data</Button>
      </div>
      {deleteStatus === 'success' && <p role="status" className={successClass}>Data deletion started.</p>}
      {deleteError && !showDeleteConfirmation && (
        <ErrorNotice variant="banner" message={deleteError.message} details={deleteError.details} />
      )}


      {/* Delete confirmation dialog */}
      <Dialog open={showDeleteConfirmation} onOpenChange={setShowDeleteConfirmation}>
        <div className="space-y-6 p-2">
          <div className="flex flex-col items-center text-center">
            <AlertTriangle className="w-12 h-12 text-red-500 mb-2" />
            <h2 className="text-xl font-semibold text-gray-900 dark:text-gray-100">
              Delete Nemesis Data
            </h2>
            <p className="text-gray-600 dark:text-gray-400 mt-2">
              Do you really want to delete data from the Nemesis database and files from the Nemesis datalake?
            </p>
          </div>

          {deleteError && <ErrorNotice message={deleteError.message} details={deleteError.details} />}

          <div className="flex justify-center gap-4 mt-4">
            <button
              onClick={() => setShowDeleteConfirmation(false)}
              className="px-4 py-2 bg-gray-200 hover:bg-gray-300 dark:bg-gray-700 dark:hover:bg-gray-600 text-gray-800 dark:text-gray-200 rounded-md transition-colors"
              disabled={isDeleting}
            >
              No, Cancel
            </button>
            <button
              onClick={() => void handleDeleteData()}
              className="px-4 py-2 bg-red-600 hover:bg-red-700 dark:bg-red-700 dark:hover:bg-red-800 text-white rounded-md transition-colors"
              disabled={isDeleting}
            >
              {isDeleting ? 'Deleting...' : 'Yes, Delete All Data'}
            </button>
          </div>
        </div>
      </Dialog>
    </Panel>
  );
};

export default DataSection;
