// src/components/FileUpload/FileUpload.tsx
import { apiFetch } from '@/utils/api';
import { useActiveProjectOpen } from '@/components/shared/ProjectSelect';
import { useUser } from '@/contexts/UserContext';
import { closedReason } from '@/utils/projectLifecycle';
import { AlertTriangle, FileText, Loader2, X, MapPin, FolderArchive, Upload } from 'lucide-react';
import { Link } from 'react-router-dom';
import React, { useCallback, useRef, useState } from 'react';
import { folderCompressor, CompressionProgress } from '@/utils/FolderCompressor';

interface UploadResponse {
  object_id: string;
}

interface FileUploadStatus {
  file: File;
  status: 'pending' | 'compressing' | 'uploading' | 'success' | 'error';
  progress: number;
  error?: string;
  objectId?: string;
  containerId?: string;
  isFolder?: boolean;
  folderName?: string;
  compressionProgress?: CompressionProgress;
}

const InputField: React.FC<{
  icon: React.FC<any>;
  label: string;
  value: string;
  onChange: (e: React.ChangeEvent<HTMLInputElement>) => void;
  placeholder?: string;
}> = ({ icon: Icon, label, value, onChange, placeholder }) => (
  <div>
    <div className="flex items-center gap-2 mb-1">
      <label className="block text-sm font-medium text-gray-700 dark:text-gray-300">
        {label}
      </label>
    </div>
    <div className="relative">
      <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
        <Icon className="h-5 w-5 text-gray-400" />
      </div>
      <input
        type="text"
        value={value}
        onChange={onChange}
        className="w-full pl-10 pr-3 py-2 border rounded-md dark:bg-gray-800 dark:border-gray-600 dark:text-gray-200 focus:outline-none focus:ring-2 focus:ring-blue-500"
        placeholder={placeholder}
      />
    </div>
  </div>
);

const FileListItem: React.FC<{
  fileStatus: FileUploadStatus;
  onRemove: () => void;
  // Whether the user can open the uploaded file (files:List)
  canOpen: boolean;
}> = ({ fileStatus, onRemove, canOpen }) => {
  const { file, status, progress, error, isFolder, folderName, compressionProgress, objectId } = fileStatus;

  const getStatusIcon = () => {
    if (isFolder) {
      switch (status) {
        case 'compressing':
          return <Loader2 className="h-4 w-4 animate-spin text-orange-500" />;
        case 'uploading':
          return <Loader2 className="h-4 w-4 animate-spin text-blue-500" />;
        case 'success':
          return <FolderArchive className="h-4 w-4 text-green-500" />;
        case 'error':
          return <AlertTriangle className="h-4 w-4 text-red-500" />;
        default:
          return <FolderArchive className="h-4 w-4 text-gray-500" />;
      }
    }

    switch (status) {
      case 'uploading':
        return <Loader2 className="h-4 w-4 animate-spin text-blue-500" />;
      case 'success':
        return (
          <svg className="h-4 w-4 text-green-500" fill="none" strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" viewBox="0 0 24 24" stroke="currentColor">
            <path d="M5 13l4 4L19 7" />
          </svg>
        );
      case 'error':
        return <AlertTriangle className="h-4 w-4 text-red-500" />;
      default:
        return <FileText className="h-4 w-4 text-gray-500" />;
    }
  };

  const getStatusColor = () => {
    switch (status) {
      case 'compressing':
        return 'bg-orange-50 dark:bg-orange-900/20 border-orange-200 dark:border-orange-800';
      case 'uploading':
        return 'bg-blue-50 dark:bg-blue-900/20 border-blue-200 dark:border-blue-800';
      case 'success':
        return 'bg-green-50 dark:bg-green-900/20 border-green-200 dark:border-green-800';
      case 'error':
        return 'bg-red-50 dark:bg-red-900/20 border-red-200 dark:border-red-800';
      default:
        return 'bg-gray-50 dark:bg-gray-700 border-gray-200 dark:border-gray-600';
    }
  };

  const getDisplayName = () => {
    if (isFolder && folderName) {
      return `${folderName} (folder)`;
    }
    return file.name;
  };

  const getStatusText = () => {
    if (status === 'compressing' && compressionProgress) {
      const { filesProcessed, totalFiles, uncompressedSize } = compressionProgress;
      const sizeInMB = (uncompressedSize / 1024 / 1024).toFixed(1);
      return `Compressing: ${filesProcessed}/${totalFiles} files (${sizeInMB} MB)`;
    }
    return null;
  };

  return (
    <div className={`flex items-center justify-between p-3 rounded-md border ${getStatusColor()}`}>
      <div className="flex items-center space-x-3 flex-1 min-w-0">
        {getStatusIcon()}
        <div className="flex-1 min-w-0">
          <div className="flex items-center space-x-2">
            <span className="text-sm text-gray-700 dark:text-gray-300 truncate">{getDisplayName()}</span>
            <span className="text-xs text-gray-500 whitespace-nowrap">
              ({(file.size / 1024 / 1024).toFixed(2)} MB)
            </span>
          </div>
          {status === 'compressing' && compressionProgress && (
            <div className="mt-1">
              <div className="text-xs text-orange-600 dark:text-orange-400 mb-1">
                {getStatusText()}
              </div>
              <div className="w-full bg-gray-200 dark:bg-gray-600 rounded-full h-1.5">
                <div
                  className="bg-orange-500 h-1.5 rounded-full transition-all duration-300"
                  style={{ width: `${compressionProgress.percentage}%` }}
                ></div>
              </div>
            </div>
          )}
          {status === 'uploading' && (
            <div className="mt-1">
              <div className="w-full bg-gray-200 dark:bg-gray-600 rounded-full h-1.5">
                <div
                  className="bg-blue-500 h-1.5 rounded-full transition-all duration-300"
                  style={{ width: `${progress}%` }}
                ></div>
              </div>
            </div>
          )}
          {error && (
            <div className="text-xs text-red-600 dark:text-red-400 mt-1">{error}</div>
          )}
        </div>
      </div>
      {status === 'success' && objectId && canOpen && (
        <Link
          to={`/files/${objectId}`}
          className="ml-2 text-sm text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
        >
          View file
        </Link>
      )}
      {status !== 'uploading' && status !== 'compressing' && (
        <button
          type="button"
          onClick={onRemove}
          className="text-gray-400 hover:text-red-500 p-1 ml-2"
          title="Remove"
        >
          <X className="h-4 w-4" />
        </button>
      )}
    </div>
  );
};

const FileUpload: React.FC = () => {
  const { username, projectId: activeProjectId, activeProject, projectsLoaded, can } = useUser();
  // New files go to the active project; nothing can be uploaded once it has ended
  const projectId = useActiveProjectOpen() ? activeProjectId : '';
  const closed = projectId ? undefined : activeProject;
  // With no project that takes data the form isn't shown at all, only why
  const noProject = projectsLoaded && !projectId;
  const [fileStatuses, setFileStatuses] = useState<FileUploadStatus[]>([]);
  const [filePath, setFilePath] = useState('');
  const [source, setSource] = useState('');
  const [sourceType, setSourceType] = useState('Host');
  const [isDragging, setIsDragging] = useState(false);
  const [isUploading, setIsUploading] = useState(false);
  // For the drop handler, which is created once: files dropped while uploading are ignored (as the browse button is
  // disabled), since the uploads find their rows by position in the list
  const uploadingRef = useRef(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [error, setError] = useState<string | null>(null);
  const [successCount, setSuccessCount] = useState(0);

  const getFormattedPath = (basePath: string, fileName: string): string => {
    if (!basePath) return fileName;

    // Determine if we're using forward or backward slashes
    const isForwardSlash = basePath.includes('/');
    const separator = isForwardSlash ? '/' : '\\';

    // Remove trailing separator if it exists
    const cleanPath = basePath.replace(/[/\\]$/, '');

    // Combine path and filename with the appropriate separator
    return `${cleanPath}${separator}${fileName}`;
  };

  const validateFiles = (newFiles: File[]): File[] => {
    const maxSize = 100 * 1024 * 1024; // 100MB per file
    const validFiles: File[] = [];
    const errors: string[] = [];

    newFiles.forEach(file => {
      if (file.size > maxSize) {
        errors.push(`${file.name} is too large (max 100MB)`);
      } else {
        validFiles.push(file);
      }
    });

    if (errors.length > 0) {
      setError(errors.join(', '));
    }

    return validFiles;
  };

  const addFiles = (newFiles: File[]) => {
    const validFiles = validateFiles(newFiles);
    const newFileStatuses: FileUploadStatus[] = validFiles.map(file => ({
      file,
      status: 'pending',
      progress: 0
    }));

    setFileStatuses(prev => [...prev, ...newFileStatuses]);
    setError(null);
  };

  // Files added after an upload start a new list: the finished (or failed) rows and the outcome go
  const startNewSelection = () => {
    setFileStatuses(prev => (prev.some(fs => fs.status !== 'pending') ? [] : prev));
    setSuccessCount(0);
    setError(null);
  };

  const handleDragOver = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(true);
  }, []);

  const handleDragLeave = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
  }, []);

  const handleDrop = useCallback(async (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    if (uploadingRef.current) return;

    startNewSelection();

    const items = Array.from(e.dataTransfer.items);
    const regularFiles: File[] = [];
    const folders: FileSystemDirectoryEntry[] = [];

    // Separate files and folders
    for (const item of items) {
      if (item.kind === 'file') {
        const entry = item.webkitGetAsEntry?.();
        if (entry) {
          if (entry.isDirectory) {
            folders.push(entry as FileSystemDirectoryEntry);
          } else {
            const file = item.getAsFile();
            if (file) {
              regularFiles.push(file);
            }
          }
        }
      }
    }

    // Add regular files
    if (regularFiles.length > 0) {
      addFiles(regularFiles);
    }

    // Process folders
    for (const folder of folders) {
      try {
        // Create a placeholder file for the folder compression
        const placeholderFile = new File([], `${folder.name}.zip`, { type: 'application/zip' });

        const folderStatus: FileUploadStatus = {
          file: placeholderFile,
          status: 'pending',
          progress: 0,
          isFolder: true,
          folderName: folder.name
        };

        setFileStatuses(prev => [...prev, folderStatus]);

        // Store the folder entry for later compression
        (folderStatus as any).folderEntry = folder;
      } catch (err) {
        setError(`Failed to prepare folder ${folder.name}: ${err instanceof Error ? err.message : 'Unknown error'}`);
      }
    }
  }, []);

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const selectedFiles = Array.from(e.target.files || []);
    if (selectedFiles.length > 0) {
      startNewSelection();
      addFiles(selectedFiles);
    }
    // Reset the input so the same files can be selected again if needed
    e.target.value = '';
  };

  const removeFile = (index: number) => {
    setFileStatuses(prev => prev.filter((_, i) => i !== index));
  };

  const clearAllFiles = () => {
    setFileStatuses([]);
    setSuccessCount(0);
    setError(null);
  };

  const uploadContainer = async (fileStatus: FileUploadStatus, index: number): Promise<void> => {
    const { folderName } = fileStatus;
    const folderEntry = (fileStatus as any).folderEntry as FileSystemDirectoryEntry;

    if (!folderEntry || !folderName) {
      throw new Error('Invalid folder data');
    }

    // Update status to compressing
    setFileStatuses(prev => prev.map((fs, i) =>
      i === index ? { ...fs, status: 'compressing', progress: 0 } : fs
    ));

    try {
      // Compress the folder
      const compressionResult = await folderCompressor.compressFolder(folderEntry, {
        maxUncompressedSize: 500 * 1024 * 1024, // 500MB uncompressed
        maxCompressedSize: 100 * 1024 * 1024,   // 100MB compressed
        onProgress: (progress) => {
          setFileStatuses(prev => prev.map((fs, i) =>
            i === index ? { ...fs, compressionProgress: progress, progress: progress.percentage } : fs
          ));
        }
      });

      // Update the file status with the compressed blob
      const compressedFile = new File([compressionResult.blob], `${folderName}.zip`, {
        type: 'application/zip'
      });

      setFileStatuses(prev => prev.map((fs, i) =>
        i === index ? { ...fs, file: compressedFile, status: 'uploading', progress: 0 } : fs
      ));

      // Prepare form data for regular file upload
      const formData = new FormData();
      formData.append('file', compressedFile);

      const finalSource = source ? (sourceType === 'Host' ? `host://${source}` : source) : undefined;
      const metadata = {
        agent_id: username,
        source: finalSource,
        project_id: projectId,
        timestamp: new Date().toISOString(),
        path: getFormattedPath(filePath, `${folderName}.zip`)
      };

      formData.append('metadata', JSON.stringify(metadata));

      // Simulate progress (since fetch doesn't provide upload progress by default)
      const progressInterval = setInterval(() => {
        setFileStatuses(prev => prev.map((fs, i) => {
          if (i === index && fs.status === 'uploading' && fs.progress < 90) {
            return { ...fs, progress: fs.progress + 10 };
          }
          return fs;
        }));
      }, 200);

      // Upload to regular files endpoint
      const response = await apiFetch('/api/files', {
        method: 'POST',
        body: formData,
      });

      clearInterval(progressInterval);

      if (!response.ok) {
        throw new Error(`Upload failed: ${response.statusText}`);
      }

      const result = await response.json() as UploadResponse;

      // Update status to success
      setFileStatuses(prev => prev.map((fs, i) =>
        i === index ? {
          ...fs,
          status: 'success',
          progress: 100,
          objectId: result.object_id
        } : fs
      ));

      setSuccessCount(prev => prev + 1);

    } catch (err) {
      const errorMessage = err instanceof Error ? err.message : 'Upload failed';

      // Update status to error
      setFileStatuses(prev => prev.map((fs, i) =>
        i === index ? {
          ...fs,
          status: 'error',
          progress: 0,
          error: errorMessage
        } : fs
      ));
    }
  };

  const uploadFile = async (fileStatus: FileUploadStatus, index: number): Promise<void> => {
    const { file, isFolder } = fileStatus;

    // If it's a folder, use the container upload
    if (isFolder) {
      return uploadContainer(fileStatus, index);
    }

    // Update status to uploading
    setFileStatuses(prev => prev.map((fs, i) =>
      i === index ? { ...fs, status: 'uploading', progress: 0 } : fs
    ));

    try {
      const formData = new FormData();
      formData.append('file', file);

      const finalSource = source ? (sourceType === 'Host' ? `host://${source}` : source) : undefined;
      const metadata = {
        agent_id: username,
        source: finalSource,
        project_id: projectId,
        timestamp: new Date().toISOString(),
        path: getFormattedPath(filePath, file.name)
      };

      formData.append('metadata', JSON.stringify(metadata));

      // Simulate progress (since fetch doesn't provide upload progress by default)
      const progressInterval = setInterval(() => {
        setFileStatuses(prev => prev.map((fs, i) => {
          if (i === index && fs.status === 'uploading' && fs.progress < 90) {
            return { ...fs, progress: fs.progress + 10 };
          }
          return fs;
        }));
      }, 200);

      const response = await apiFetch('/api/files', {
        method: 'POST',
        body: formData,
      });

      clearInterval(progressInterval);

      if (!response.ok) {
        throw new Error(`Upload failed: ${response.statusText}`);
      }

      const result = await response.json() as UploadResponse;

      // Update status to success
      setFileStatuses(prev => prev.map((fs, i) =>
        i === index ? {
          ...fs,
          status: 'success',
          progress: 100,
          objectId: result.object_id
        } : fs
      ));

      setSuccessCount(prev => prev + 1);

    } catch (err) {
      const errorMessage = err instanceof Error ? err.message : 'Upload failed';

      // Update status to error
      setFileStatuses(prev => prev.map((fs, i) =>
        i === index ? {
          ...fs,
          status: 'error',
          progress: 0,
          error: errorMessage
        } : fs
      ));
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();

    if (fileStatuses.length === 0 || !projectId) {
      setError('Please select files and fill in all required fields');
      return;
    }

    setIsUploading(true);
    uploadingRef.current = true;
    setError(null);
    setSuccessCount(0);

    try {
      // Upload files sequentially to avoid overwhelming the server
      for (let i = 0; i < fileStatuses.length; i++) {
        const fileStatus = fileStatuses[i];
        if (fileStatus.status === 'pending') {
          await uploadFile(fileStatus, i);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'An unknown error occurred');
    } finally {
      setIsUploading(false);
      uploadingRef.current = false;
    }
  };

  const pendingFiles = fileStatuses.filter(fs => fs.status === 'pending');
  // Everything in the list has been uploaded (or failed): the button then offers to pick the next files
  const uploadDone = !isUploading && fileStatuses.length > 0 && pendingFiles.length === 0;

  return (
    <div className="max-w-2xl mx-auto">
      <div className="bg-white dark:bg-dark-secondary rounded-lg shadow-sm border border-gray-200 dark:border-gray-700 p-6">
        <div className="mb-6">
          <h2 className="text-2xl font-semibold text-gray-900 dark:text-gray-100">
            Upload Files
          </h2>
          <p className="text-sm text-gray-600 dark:text-gray-400 mt-1">
            Upload data into Nemesis here or using its CLI, C2 connectors, or its API (see{' '}
            <a
              href="https://specterops.github.io/Nemesis/usage_guide/#data-ingestion"
              target="_blank"
              rel="noopener noreferrer"
              className="text-blue-600 dark:text-blue-400 hover:underline"
            >
              Data Ingestion
            </a>).
          </p>
          <p className="text-sm text-gray-600 dark:text-gray-400 mt-2">
            <strong>Note:</strong> <em>ZIPs/containers are not auto-extracted, but this can be triggered when analyzing the file.</em>
          </p>
        </div>

        {/* Files go to the active project; say why nothing can be uploaded when it takes no data or there is none */}
        {noProject ? (
          <p role="status" className="text-sm text-amber-700 dark:text-amber-400">
            {closed ? closedReason(closed) : 'You have no project to upload to.'}
          </p>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-6">
            <div
              onDragOver={handleDragOver}
              onDragLeave={handleDragLeave}
              onDrop={handleDrop}
              className={`border-2 border-dashed rounded-lg p-8 text-center transition-colors ${
                isDragging
                  ? 'border-blue-500 bg-blue-50 dark:bg-blue-900/20'
                  : 'border-gray-300 dark:border-gray-600'
              }`}
            >
              <div className="flex justify-center space-x-4 mb-4">
                <FileText className="w-12 h-12 text-gray-400 dark:text-gray-500" />
                <FolderArchive className="w-12 h-12 text-gray-400 dark:text-gray-500" />
              </div>
              <div className="text-gray-600 dark:text-gray-400">
                <p className="mb-3">Drag and drop files or folders here, or</p>
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="inline-flex items-center gap-2 px-6 py-3 rounded-md text-base font-medium bg-blue-600 hover:bg-blue-700 text-white disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  <Upload className="w-5 h-5" aria-hidden="true" />
                  Browse for files
                </button>
                <input
                  ref={fileInputRef}
                  type="file"
                  multiple
                  onChange={handleFileSelect}
                  className="hidden"
                  aria-hidden="true"
                  tabIndex={-1}
                />
                <div className="mt-3 text-xs text-gray-500 dark:text-gray-500">
                  <p>• Files: Max 100MB each</p>
                  <p>• Folders: Max 500MB uncompressed, 100MB compressed</p>
                  <p>• Folders will be automatically compressed as ZIP containers</p>
                </div>
              </div>
            </div>

            {fileStatuses.length > 0 && (
              <div className="space-y-4">
                <div className="flex items-center justify-between">
                  <h3 className="text-lg font-medium text-gray-900 dark:text-gray-100">
                    Selected Files ({fileStatuses.length})
                  </h3>
                  <button
                    type="button"
                    onClick={clearAllFiles}
                    className="text-sm text-gray-500 hover:text-red-500 dark:text-gray-400 dark:hover:text-red-400"
                    disabled={isUploading}
                  >
                    Clear All
                  </button>
                </div>

                <div className="space-y-2 max-h-60 overflow-y-auto">
                  {fileStatuses.map((fileStatus, index) => (
                    <FileListItem
                      key={`${fileStatus.file.name}-${index}`}
                      fileStatus={fileStatus}
                      onRemove={() => removeFile(index)}
                      canOpen={can('files:List')}
                    />
                  ))}
                </div>
              </div>
            )}

            <div className="grid gap-6">
              <InputField
                icon={FileText}
                label="Originating Folder Path"
                value={filePath}
                onChange={(e) => setFilePath(e.target.value)}
                placeholder="C:\Folder\ or /folder/"
              />

              <div>
                <div className="flex items-center gap-2 mb-1">
                  <label className="block text-sm font-medium text-gray-700 dark:text-gray-300">
                    Source
                  </label>
                </div>
                <div className="flex gap-2">
                  <div className="relative">
                    <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                      <MapPin className="h-5 w-5 text-gray-400" />
                    </div>
                    <select
                      value={sourceType}
                      onChange={(e) => setSourceType(e.target.value)}
                      className="pl-10 pr-3 py-2 border rounded-md dark:bg-gray-800 dark:border-gray-600 dark:text-gray-200 focus:outline-none focus:ring-2 focus:ring-blue-500 appearance-none bg-white min-w-[120px]"
                    >
                      <option value="Host">Host</option>
                      <option value="URL">URL</option>
                      <option value="Other">Other</option>
                    </select>
                    <div className="absolute inset-y-0 right-0 pr-2 flex items-center pointer-events-none">
                      <svg className="h-4 w-4 text-gray-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M19 9l-7 7-7-7" />
                      </svg>
                    </div>
                  </div>
                  <div className="flex-1">
                    <input
                      type="text"
                      value={source}
                      onChange={(e) => setSource(e.target.value)}
                      className="w-full px-3 py-2 border rounded-md dark:bg-gray-800 dark:border-gray-600 dark:text-gray-200 focus:outline-none focus:ring-2 focus:ring-blue-500"
                      placeholder={sourceType === 'Host' ? 'Hostname/IP address' : sourceType === 'URL' ? 'https://example.com' : `${sourceType.toLowerCase()}://value`}
                    />
                  </div>
                </div>
              </div>
            </div>

            {error && (
              <div className="p-4 bg-red-50 dark:bg-red-900/20 rounded-lg flex items-center space-x-2">
                <AlertTriangle className="w-5 h-5 text-red-500 dark:text-red-400" />
                <span className="text-red-600 dark:text-red-400">{error}</span>
              </div>
            )}

            {uploadDone ? (
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="w-full py-2 px-4 rounded-md text-white font-medium transition-colors bg-blue-600 hover:bg-blue-700 dark:bg-blue-500 dark:hover:bg-blue-600"
              >
                Upload More Files
              </button>
            ) : (
              <button
                type="submit"
                disabled={isUploading || pendingFiles.length === 0 || !projectId}
                className={`w-full py-2 px-4 rounded-md text-white font-medium transition-colors ${
                  isUploading || pendingFiles.length === 0 || !projectId
                    ? 'bg-gray-400 dark:bg-gray-600 cursor-not-allowed'
                    : 'bg-blue-600 hover:bg-blue-700 dark:bg-blue-500 dark:hover:bg-blue-600'
                }`}
              >
                {isUploading ? (
                  <div className="flex items-center justify-center">
                    <Loader2 className="w-5 h-5 animate-spin mr-2" />
                    Uploading {pendingFiles.length} file{pendingFiles.length !== 1 ? 's' : ''}...
                  </div>
                ) : (
                  `Upload ${pendingFiles.length} File${pendingFiles.length !== 1 ? 's' : ''}`
                )}
              </button>
            )}

            {successCount > 0 && (
              <div className="p-4 bg-green-50 dark:bg-green-900/20 rounded-lg flex items-center space-x-2">
                <svg
                  className="w-5 h-5 text-green-500 dark:text-green-400"
                  fill="none"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  strokeWidth="2"
                  viewBox="0 0 24 24"
                  stroke="currentColor"
                >
                  <path d="M5 13l4 4L19 7" />
                </svg>
                <span className="text-green-800 dark:text-green-400">
                  {successCount} file{successCount > 1 ? 's' : ''} uploaded successfully!
                  {pendingFiles.length > 0 && ` ${pendingFiles.length} remaining...`}
                </span>
              </div>
            )}
          </form>
        )}
      </div>
    </div>
  );
};

export default FileUpload;
