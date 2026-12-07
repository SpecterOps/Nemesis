import { AlertTriangle, Trash2 } from 'lucide-react';
import { useState } from 'react';

import { Button, ErrorNote, Panel, successClass } from '@/components/Access/shared';
import Dialog from '@/components/ui/dialog';
import { apiFetch } from '@/utils/api';

// Deleting every file and result (system:Cleanup). How long new uploads are kept is each user's own preference.
const DataSection = () => {
  // New state variables for delete functionality
  const [showDeleteConfirmation, setShowDeleteConfirmation] = useState(false);
  const [deleteStatus, setDeleteStatus] = useState('');
  const [deleteError, setDeleteError] = useState('');
  const [isDeleting, setIsDeleting] = useState(false);

  // New handler for delete data button
  const handleDeleteData = async () => {
    setIsDeleting(true);
    setDeleteStatus('');
    setDeleteError('');

    try {
      // Call the trigger-cleanup endpoint with "all" option
      const response = await apiFetch('/api/system/cleanup', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          expiration: 'all'
        }),
      });

      if (!response.ok) {
        // The API answers failures with an ErrorResponse body ({detail}); 422s carry a list of validation errors
        let detail = '';
        try {
          const body = await response.json();
          detail = typeof body?.detail === 'string' ? body.detail : '';
        } catch {
          // Non-JSON error body (e.g. from the proxy); fall back to the status code
        }
        throw new Error(detail || `HTTP error! Status: ${response.status}`);
      }

      setDeleteStatus('success');
      setShowDeleteConfirmation(false);
      setTimeout(() => setDeleteStatus(''), 5000);
    } catch (error) {
      console.error('Error deleting data:', error);
      setDeleteError(error instanceof Error ? error.message : String(error));
      setDeleteStatus('error');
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
      {deleteStatus === 'error' && !showDeleteConfirmation && (
        <ErrorNote>Failed to start data deletion{deleteError ? `: ${deleteError}` : '.'}</ErrorNote>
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

          {deleteStatus === 'error' && (
            <div className="flex items-start gap-2 text-red-600 dark:text-red-400 text-sm">
              <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0" />
              <span>Failed to trigger data deletion{deleteError ? `: ${deleteError}` : '.'}</span>
            </div>
          )}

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
