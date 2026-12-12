import { AlertTriangle, Trash2 } from 'lucide-react';
import { useState } from 'react';

import { Button, Panel, successClass } from '@/components/Access/shared';
import ErrorNotice from '@/components/shared/ErrorNotice';
import Dialog from '@/components/ui/dialog';
import { apiJson } from '@/utils/api';
import { reportFailure } from '@/utils/failure';

// Deleting every file and result (system:Reset). Each project's own data is deleted from its page in Settings.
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
      await apiJson('/api/system/cleanup', { method: 'POST' });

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
        <ErrorNotice message={deleteError.message} details={deleteError.details} />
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
            <Button onClick={() => setShowDeleteConfirmation(false)} disabled={isDeleting}>No, Cancel</Button>
            <Button kind="danger" onClick={() => void handleDeleteData()} disabled={isDeleting}>
              {isDeleting ? 'Deleting...' : 'Yes, Delete All Data'}
            </Button>
          </div>
        </div>
      </Dialog>
    </Panel>
  );
};

export default DataSection;
