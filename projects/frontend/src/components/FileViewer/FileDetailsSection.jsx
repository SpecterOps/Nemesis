import { apiFetch } from '@/utils/api';
import '@/utils/monacoSetup';
import { EDITOR_SCROLLBAR, editorTheme } from '@/utils/editorTheme';
import ErrorNotice from '@/components/shared/ErrorNotice';
import Tooltip from '@/components/shared/Tooltip';
import { reportFailure } from '@/utils/failure';
import { useTheme } from '@/components/ThemeProvider';
import { Card, CardContent } from "@/components/ui/card";
import { useUser } from '@/contexts/UserContext';
import { useFeatures } from '@/hooks/useFeatures';
import Editor from "@monaco-editor/react";
import { ChevronDown, Plus, Tag, X } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';

// Times and ownership the file had on its original system (absent when the producer didn't report them)
/** @typedef {import('./FileViewer.jsx').FileRecord} FileRecord */

/** @param {string | null | undefined} value */
const formatOriginalTime = (value) => (value ? new Date(value).toLocaleString() : null);

/** @param {unknown} mode */
const formatMode = (mode) => (typeof mode === 'number' && Number.isInteger(mode) ? `0${(mode & 0o7777).toString(8).padStart(3, '0')}` : null);

/** @param {FileRecord | null} fileData */
const originalSystemRows = (fileData) => {
  const security = fileData?.security_info || {};
  const owner = [security.owner, security.group].filter(Boolean).join(' : ');
  return [
    ['Created', formatOriginalTime(fileData?.file_creation_time)],
    ['Modified', formatOriginalTime(fileData?.file_modification_time)],
    ['Accessed', formatOriginalTime(fileData?.file_access_time)],
    ['Owner : Group', owner || null],
    ['Mode', formatMode(security.mode)],
    ['Security Details', security.extra ? JSON.stringify(security.extra) : null],
  ].filter(([, value]) => value);
};

/**
 * @param {{fileData: FileRecord,
 *   setFileData: import('react').Dispatch<import('react').SetStateAction<FileRecord | null>>}} props
 */
const FileDetailsSection = ({ fileData, setFileData }) => {
  const navigate = useNavigate();
  const { isDark } = useTheme();
  const { username, can } = useUser();
  // Tags and feedback are changed with files:Tag; without it the tags are only shown
  const canTag = can('files:Tag');
  // The originating container links to the container uploads, which the deployment may not have and which take
  // files:Upload and files:List
  const [{ containerUploads }] = useFeatures();
  const canOpenContainer = containerUploads && can('files:Upload', 'files:List');
  const editorRef = useRef(/** @type {import('monaco-editor').editor.IStandaloneCodeEditor | null} */ (null));
  const [feedback, setFeedback] = useState({
    missing_parser: false,
    missing_file_viewer: false,
    sensitive_info_not_detected: false,
    comments: ''
  });

  const [isFirstInteraction, setIsFirstInteraction] = useState(true);
  const [isLoading, setIsLoading] = useState(true);
  // Saving the tags or the feedback failed: shown above the card's content
  const [saveError, setSaveError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));
  const [editorValue, setEditorValue] = useState('');
  const placeholderText = "Add any additional comments here...";

  // New state for tags
  const [availableTags, setAvailableTags] = useState(/** @type {string[]} */ ([]));
  const [newTagInput, setNewTagInput] = useState('');
  const [isTagDropdownOpen, setIsTagDropdownOpen] = useState(false);
  const [fileTags, setFileTags] = useState(/** @returns {string[]} */ () => fileData?.file_tags || []);
  const newTagInputRef = useRef(/** @type {HTMLInputElement | null} */ (null));
  const tagDropdownRef = useRef(/** @type {HTMLDivElement | null} */ (null));
  const [showMetadata, setShowMetadata] = useState(false);

  // Load the tags of a newly viewed file
  const [tagsObjectId, setTagsObjectId] = useState(fileData?.object_id);
  if (fileData?.object_id !== tagsObjectId) {
    setTagsObjectId(fileData?.object_id);
    if (fileData?.file_tags) {
      setFileTags(fileData.file_tags);
    }
  }

  useEffect(() => {
    // Fetch existing feedback and available tags
    const fetchInitialData = async () => {
      try {
        await Promise.all([
          fetchExistingFeedback(),
          fetchAvailableTags()
        ]);
      } finally {
        setIsLoading(false);
      }
    };

    if (fileData?.object_id) {
      void fetchInitialData();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- reload only when the viewed file changes; the fetchers read the current fileData
  }, [fileData?.object_id]);

  // Click outside to close dropdown
  useEffect(() => {
    /** @param {MouseEvent} event */
    const handleClickOutside = (event) => {
      if (tagDropdownRef.current && !tagDropdownRef.current.contains(/** @type {Node | null} */ (event.target))) {
        setIsTagDropdownOpen(false);
      }
    };

    document.addEventListener('mousedown', handleClickOutside);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
    };
  }, []);

  const fetchExistingFeedback = async () => {
    const query = {
      query: `
        query GetFileFeedback($object_id: uuid!) {
          files_feedback(where: {object_id: {_eq: $object_id}}) {
            missing_parser
            missing_file_viewer
            sensitive_info_not_detected
            comments
            timestamp
            username
          }
        }
      `,
      variables: {
        object_id: fileData.object_id
      }
    };

    try {
      const response = await apiFetch('/hasura/v1/graphql', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(query)
      });

      if (!response.ok) throw new Error(`HTTP ${response.status}`);

      const result = await response.json();
      if (result.errors) throw new Error(result.errors[0].message);

      if (result.data.files_feedback.length > 0) {
        const existingFeedback = result.data.files_feedback[0];
        const newFeedback = {
          missing_parser: existingFeedback.missing_parser || false,
          missing_file_viewer: existingFeedback.missing_file_viewer || false,
          sensitive_info_not_detected: existingFeedback.sensitive_info_not_detected || false,
          comments: existingFeedback.comments || ''
        };
        setFeedback(newFeedback);
        setEditorValue(existingFeedback.comments || placeholderText);
        setIsFirstInteraction(!existingFeedback.comments);
      } else {
        setEditorValue(placeholderText);
      }
    } catch (err) {
      console.error('Failed to fetch existing feedback:', err);
      setEditorValue(placeholderText);
    }
  };

  const fetchAvailableTags = async () => {
    const query = {
      query: `
        query GetAllTags {
          file_tags {
            tag_name
          }
        }
      `
    };

    try {
      const response = await apiFetch('/hasura/v1/graphql', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(query)
      });

      if (!response.ok) throw new Error(`HTTP ${response.status}`);

      const result = await response.json();
      if (result.errors) throw new Error(result.errors[0].message);

      const tags = result.data.file_tags.map((/** @type {{tag_name: string}} */ tag) => tag.tag_name);
      setAvailableTags(tags);
    } catch (err) {
      console.error('Failed to fetch available tags:', err);
    }
  };

  /** @param {string} tagName */
  const handleAddTag = async (tagName) => {
    if (!tagName.trim() || fileTags.includes(tagName)) return;

    const newTags = [...fileTags, tagName];

    // Update local state immediately for responsive UI
    setFileTags(newTags);

    // If tag doesn't exist in available tags, add it
    if (!availableTags.includes(tagName)) {
      try {
        await createNewTag(tagName);
        setAvailableTags([...availableTags, tagName]);
      } catch (err) {
        setSaveError(reportFailure(err, `Couldn't create the tag "${tagName}"`));
      }
    }

    // Update file record with new tags
    await updateFileTags(newTags);
    setNewTagInput('');
    setIsTagDropdownOpen(false);
  };

  /** @param {string} tagToRemove */
  const handleRemoveTag = async (tagToRemove) => {
    const newTags = fileTags.filter(tag => tag !== tagToRemove);
    setFileTags(newTags);
    await updateFileTags(newTags);
  };

  /** @param {string} tagName */
  const createNewTag = async (tagName) => {
    const mutation = {
      query: `
        mutation CreateNewTag($tag_name: String!) {
          insert_file_tags_one(object: {tag_name: $tag_name}) {
            tag_name
          }
        }
      `,
      variables: {
        tag_name: tagName
      }
    };

    const response = await apiFetch('/hasura/v1/graphql', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(mutation)
    });

    if (!response.ok) throw new Error(`HTTP ${response.status}`);

    const result = await response.json();
    if (result.errors) throw new Error(result.errors[0].message);

    return result.data.insert_file_tags_one;
  };

  /** @param {string[]} tags */
  const updateFileTags = async (tags) => {
    // In Hasura, array types often need specific handling
    const mutation = {
      query: `
        mutation UpdateFileTags($object_id: uuid!, $file_tags: [String!]) {
          update_files_enriched_by_pk(
            pk_columns: {object_id: $object_id},
            _set: {file_tags: $file_tags}
          ) {
            object_id
            file_tags
          }
        }
      `,
      variables: {
        object_id: fileData.object_id,
        file_tags: tags
      }
    };

    try {
      const response = await apiFetch('/hasura/v1/graphql', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(mutation)
      });

      if (!response.ok) throw new Error(`HTTP ${response.status}`);

      const result = await response.json();
      if (result.errors) throw new Error(result.errors[0].message);
      setSaveError(null);

      // Update parent state
      setFileData(prevData => (prevData ? {
        ...prevData,
        file_tags: tags
      } : prevData));
    } catch (err) {
      setSaveError(reportFailure(err, "Couldn't save the file's tags"));
      // Revert to previous tags on error
      setFileTags(fileData.file_tags || []);
    }
  };

  /** @param {import('monaco-editor').editor.IStandaloneCodeEditor} editor */
  const handleEditorDidMount = (editor) => {
    editorRef.current = editor;

    editor.onDidFocusEditorWidget(() => {
      if (isFirstInteraction && editor.getValue() === placeholderText) {
        editor.setValue('');
        setEditorValue('');
        setIsFirstInteraction(false);
      }
    });

    editor.onDidBlurEditorWidget(() => {
      if (editor.getValue().trim() === '') {
        editor.setValue(placeholderText);
        setEditorValue(placeholderText);
        setIsFirstInteraction(true);
      }
    });

    editor.onDidChangeModelContent(() => {
      const value = editor.getValue();
      if (value !== placeholderText) {
        setFeedback(prev => ({ ...prev, comments: value }));
        setEditorValue(value);
      }
    });
  };

  const handleFeedback = async () => {
    const commentsToSave = editorValue === placeholderText ? '' : editorValue.trim();

    const mutation = {
      query: `
        mutation InsertFileFeedback($object_id: uuid!, $missing_parser: Boolean!, $missing_file_viewer: Boolean!, $sensitive_info_not_detected: Boolean!, $comments: String) {
          insert_files_feedback_one(
            object: {
              object_id: $object_id,
              missing_parser: $missing_parser,
              missing_file_viewer: $missing_file_viewer,
              sensitive_info_not_detected: $sensitive_info_not_detected,
              comments: $comments
            },
            on_conflict: {
              constraint: files_feedback_pkey,
              update_columns: [missing_parser, missing_file_viewer, sensitive_info_not_detected, comments]
            }
          ) {
            object_id
            timestamp
          }
        }
      `,
      variables: {
        object_id: fileData.object_id,
        missing_parser: feedback.missing_parser,
        missing_file_viewer: feedback.missing_file_viewer,
        sensitive_info_not_detected: feedback.sensitive_info_not_detected,
        comments: commentsToSave
      }
    };

    try {
      const response = await apiFetch('/hasura/v1/graphql', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(mutation)
      });

      if (!response.ok) throw new Error(`HTTP ${response.status}`);

      const result = await response.json();
      if (result.errors) throw new Error(result.errors[0].message);
      setSaveError(null);

      // Update local state
      setFileData(prevData => (prevData ? {
        ...prevData,
        files_feedback: {
          ...feedback,
          username,
          timestamp: new Date().toISOString()
        }
      } : prevData));
    } catch (err) {
      setSaveError(reportFailure(err, "Couldn't save your feedback"));
    }
  };

  if (isLoading) {
    return <div>Loading...</div>;
  }

  return (
    <Card className="bg-white dark:bg-dark-secondary shadow-lg mb-1 transition-colors">
      {/* <CardHeader className="border-b border-gray-200 dark:border-gray-700 py-4">
        <div className="flex justify-between items-center">
          <div className="flex items-center space-x-4">
            <CardTitle className="text-gray-900 dark:text-gray-100">File Details</CardTitle>
          </div>
        </div>
      </CardHeader> */}
      <CardContent className="p-0 pb-0">
        {saveError && (
          <ErrorNotice className="m-4 mb-0" message={saveError.message} details={saveError.details} onDismiss={() => setSaveError(null)} />
        )}
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          <div className="p-4">
            <div className="flex justify-between items-center mb-2">
              <button
                onClick={() => setShowMetadata(!showMetadata)}
                className="text-sm text-blue-600 dark:text-blue-400 hover:underline"
              >
                {showMetadata ? '− Hide' : '+ Show'} Submission Metadata
              </button>
            </div>
            <table className="w-full">
              <tbody>
                <tr>
                  <td className="py-0.5 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap w-40">Magic Type</td>
                  <td className="py-0.5 font-mono text-sm text-gray-900 dark:text-gray-100  text-ellipsis">{fileData?.magic_type || 'Unknown'}</td>
                </tr>
                <tr>
                  <td className="py-0.5 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap w-40">MIME Type</td>
                  <td className="py-0.5 font-mono text-sm text-gray-900 dark:text-gray-100 whitespace-nowrap">{fileData?.mime_type || 'Unknown'}</td>
                </tr>
                <tr>
                  <td className="py-0.5 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap w-40">Source</td>
                  <td className="py-0.5 font-mono text-sm text-gray-900 dark:text-gray-100 whitespace-nowrap">{fileData?.source || 'Unknown'}</td>
                </tr>
                <tr>
                  <td className="py-0.5 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap w-40">Size</td>
                  <td className="py-0.5 font-mono text-sm text-gray-900 dark:text-gray-100 whitespace-nowrap">
                    {(() => {
                      const bytes = fileData?.size || 0;
                      if (bytes >= 1073741824) {
                        return `${(bytes / 1073741824).toFixed(2)} GB`;
                      } else if (bytes >= 1048576) {
                        return `${(bytes / 1048576).toFixed(2)} MB`;
                      } else {
                        return `${(bytes / 1024).toFixed(2)} KB`;
                      }
                    })()}
                  </td>
                </tr>

                <tr>
                  <td className="py-0.5 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap w-40">Is Plaintext</td>
                  <td className="py-0.5 font-mono text-sm text-gray-900 dark:text-gray-100 whitespace-nowrap">{fileData?.is_plaintext ? 'Yes' : 'No'}</td>
                </tr>
                <tr>
                  <td className="py-0.5 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap w-40">Is Container</td>
                  <td className="py-0.5 font-mono text-sm text-gray-900 dark:text-gray-100 whitespace-nowrap">{fileData?.is_container ? 'Yes' : 'No'}</td>
                </tr>
                {showMetadata && (
                  <>
                    <tr>
                      <td className="py-0.5 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap w-40">Object ID</td>
                      <td className="py-0.5 font-mono text-sm text-gray-900 dark:text-gray-100 whitespace-nowrap">{fileData?.object_id}</td>
                    </tr>
                    <tr>
                      <td className="py-0.5 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap w-40">Agent ID</td>
                      <td className="py-0.5 font-mono text-sm text-gray-900 dark:text-gray-100 whitespace-nowrap">{fileData?.agent_id}</td>
                    </tr>
                    <tr>
                      <td className="py-0.5 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap w-40">Project</td>
                      <td className="py-0.5 font-mono text-sm text-gray-900 dark:text-gray-100 whitespace-nowrap">{fileData?.project?.name ?? fileData?.project_id}</td>
                    </tr>
                    <tr>
                      <td className="py-0.5 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap w-40">Upload Time</td>
                      <td className="py-0.5 font-mono text-sm text-gray-900 dark:text-gray-100 whitespace-nowrap">{new Date(fileData?.timestamp).toLocaleString()}</td>
                    </tr>
                    <tr>
                      <td className="py-0.5 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap w-40">MD5</td>
                      <td className="py-0.5 font-mono text-sm text-gray-900 dark:text-gray-100 whitespace-nowrap overflow-hidden text-ellipsis">{fileData?.hashes?.md5}</td>
                    </tr>
                    <tr>
                      <td className="py-0.5 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap w-40">SHA1</td>
                      <td className="py-0.5 font-mono text-sm text-gray-900 dark:text-gray-100 whitespace-nowrap overflow-hidden text-ellipsis">{fileData?.hashes?.sha1}</td>
                    </tr>
                    {originalSystemRows(fileData).map(([label, value]) => (
                      <tr key={label}>
                        <td className="py-0.5 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap w-40">{label}</td>
                        <td className="py-0.5 font-mono text-sm text-gray-900 dark:text-gray-100 whitespace-nowrap overflow-hidden text-ellipsis">{value}</td>
                      </tr>
                    ))}
                  </>
                )}
                {/* <tr>
                  <td className="py-0.5 pr-4 text-gray-500 dark:text-gray-400 w-40">SHA256</td>
                  <td className="py-0.5 font-mono text-sm text-gray-900 dark:text-gray-100 break-all">{fileData?.hashes?.sha256}</td>
                </tr> */}
                {fileData?.originating_object_id && (
                  <tr>
                    <td className="py-0.5 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap w-40">Originating File</td>
                    <td className="py-0.5 font-mono text-sm">
                      <button
                        onClick={() => void navigate(`/files/${fileData.originating_object_id}`)}
                        className="text-blue-600 dark:text-blue-400 hover:underline"
                      >
                        {fileData.originating_object_id}
                      </button>
                    </td>
                  </tr>
                )}
                {fileData?.originating_container_id && (
                  <tr>
                    <td className="py-0.5 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap w-40">Originating Container</td>
                    <td className="py-0.5 font-mono text-sm">
                      {canOpenContainer ? (
                        <button
                          onClick={() => void navigate(`/upload/containers?container_id=${fileData.originating_container_id}`)}
                          className="text-blue-600 dark:text-blue-400 hover:underline"
                        >
                          {fileData.originating_container_id}
                        </button>
                      ) : (
                        fileData.originating_container_id
                      )}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <div className="p-4">
            {/* Tag management section (where hashes were previously) */}
            <div className="bg-gray-100 dark:bg-gray-800 p-3 rounded-lg mb-1">
              <div className="flex justify-between items-center mb-1">
                <h3 className="text-md font-medium text-gray-900 dark:text-gray-100 flex items-center">
                  <Tag className="w-4 h-4 mr-2" />
                  File Tags
                </h3>
                {canTag && <div className="relative" ref={tagDropdownRef}>
                  <button
                    onClick={() => setIsTagDropdownOpen(!isTagDropdownOpen)}
                    className="flex items-center gap-1 px-3 h-8 bg-blue-600 dark:bg-blue-500 text-white text-sm rounded hover:bg-blue-700 dark:hover:bg-blue-600"
                  >
                    <Plus className="w-4 h-4" />
                    <span>Add Tag</span>
                    <ChevronDown className="w-3 h-3 ml-1 opacity-80" />
                  </button>
                  {isTagDropdownOpen && (
                    <div className="absolute z-30 mt-1 right-0 bg-white dark:bg-gray-800 border border-gray-200 dark:border-gray-700 rounded-md shadow-lg w-64">
                      <div className="p-2">
                        <input
                          ref={newTagInputRef}
                          type="text"
                          value={newTagInput}
                          onChange={(e) => setNewTagInput(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') {
                              void handleAddTag(newTagInput);
                            }
                          }}
                          placeholder="Type to create or filter tags..."
                          className="w-full p-2 text-sm border border-gray-300 dark:border-gray-600 rounded mb-2 bg-white dark:bg-gray-700 text-gray-900 dark:text-white"
                          // eslint-disable-next-line jsx-a11y/no-autofocus -- the dropdown opens on the user's click; typing a tag is its primary action
                          autoFocus
                        />
                        <div className="max-h-48 overflow-y-auto">
                          {newTagInput && !availableTags.includes(newTagInput) && (
                            <button
                              onClick={() => void handleAddTag(newTagInput)}
                              className="w-full text-left p-2 text-sm hover:bg-gray-100 dark:hover:bg-gray-700 rounded flex items-center text-blue-600 dark:text-blue-400"
                            >
                              <Plus className="w-3 h-3 mr-2" />
                              Create &quot;{newTagInput}&quot;
                            </button>
                          )}
                          {availableTags
                            .filter(tag =>
                              !fileTags.includes(tag) &&
                              tag.toLowerCase().includes(newTagInput.toLowerCase())
                            )
                            .map(tag => (
                              <button
                                key={tag}
                                onClick={() => void handleAddTag(tag)}
                                className="w-full text-left p-2 text-sm hover:bg-gray-100 dark:hover:bg-gray-700 rounded text-gray-900 dark:text-white"
                              >
                                {tag}
                              </button>
                            ))}
                        </div>
                      </div>
                    </div>
                  )}
                </div>}
              </div>
              <div className="flex flex-wrap gap-2">
                {fileTags && fileTags.length > 0 ? (
                  fileTags.map(tag => {
                    // Generate a consistent color for each tag based on its name
                    const tagHash = tag.split('').reduce((acc, char) => char.charCodeAt(0) + acc, 0);

                    // Define an array of color classes (bg and text)
                    const colorClasses = [
                      { bg: "bg-blue-100 dark:bg-blue-900", text: "text-blue-800 dark:text-white", hover: "text-blue-600 dark:text-blue-300 hover:text-blue-800 dark:hover:text-white" },
                      { bg: "bg-green-100 dark:bg-green-900", text: "text-green-800 dark:text-white", hover: "text-green-600 dark:text-green-300 hover:text-green-800 dark:hover:text-white" },
                      { bg: "bg-purple-100 dark:bg-purple-900", text: "text-purple-800 dark:text-white", hover: "text-purple-600 dark:text-purple-300 hover:text-purple-800 dark:hover:text-white" },
                      { bg: "bg-red-100 dark:bg-red-900", text: "text-red-800 dark:text-white", hover: "text-red-600 dark:text-red-300 hover:text-red-800 dark:hover:text-white" },
                      { bg: "bg-amber-100 dark:bg-amber-900", text: "text-amber-800 dark:text-white", hover: "text-amber-600 dark:text-amber-300 hover:text-amber-800 dark:hover:text-white" },
                      { bg: "bg-indigo-100 dark:bg-indigo-900", text: "text-indigo-800 dark:text-white", hover: "text-indigo-600 dark:text-indigo-300 hover:text-indigo-800 dark:hover:text-white" },
                      { bg: "bg-teal-100 dark:bg-teal-900", text: "text-teal-800 dark:text-white", hover: "text-teal-600 dark:text-teal-300 hover:text-teal-800 dark:hover:text-white" },
                      { bg: "bg-pink-100 dark:bg-pink-900", text: "text-pink-800 dark:text-white", hover: "text-pink-600 dark:text-pink-300 hover:text-pink-800 dark:hover:text-white" }
                    ];

                    // Select a color class based on the tag hash
                    const colorIndex = tagHash % colorClasses.length;
                    const colorClass = colorClasses[colorIndex];

                    return (
                      <div
                        key={tag}
                        className={`flex items-center ${colorClass.bg} ${colorClass.text} px-3 py-1 rounded-full text-sm`}
                      >
                        <span>{tag}</span>
                        {canTag && <button
                          onClick={() => void handleRemoveTag(tag)}
                          className={`ml-1 ${colorClass.hover}`}
                          aria-label={`Remove the tag ${tag}`}
                        >
                          <X className="w-3 h-3" />
                        </button>}
                      </div>
                    );
                  })
                ) : (
                  <p className="text-gray-500 dark:text-gray-400 text-sm italic">No tags added yet</p>
                )}
              </div>
            </div>

            {canTag && <div className="bg-gray-100 dark:bg-gray-800 p-4 rounded-lg">
              <div className="flex flex-col space-y-4">

                <div className="grid grid-cols-3 gap-3">
                  <Tooltip content="Report that we need a structured parser for this particular file type.">
                    <button
                      onClick={() => setFeedback(prev => ({ ...prev, missing_parser: !prev.missing_parser }))}
                      className={`w-full p-3 rounded-lg transition-colors text-sm text-center ${feedback.missing_parser
                        ? 'bg-blue-100 dark:bg-blue-900 border-2 border-blue-500 dark:border-blue-400'
                        : 'bg-white dark:bg-gray-700 border border-gray-200 dark:border-gray-600 hover:bg-gray-50 dark:hover:bg-gray-600'
                        }`}
                    >
                      <div className="font-medium text-gray-900 dark:text-gray-100">Missing Parser</div>
                      <div className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                        {feedback.missing_parser}
                      </div>
                    </button>
                  </Tooltip>

                  <Tooltip content="Report that we need a new type of file viewer (please provide details!)">
                    <button
                      onClick={() => setFeedback(prev => ({ ...prev, missing_file_viewer: !prev.missing_file_viewer }))}
                      className={`w-full p-3 rounded-lg transition-colors text-sm text-center ${feedback.missing_file_viewer
                        ? 'bg-blue-100 dark:bg-blue-900 border-2 border-blue-500 dark:border-blue-400'
                        : 'bg-white dark:bg-gray-700 border border-gray-200 dark:border-gray-600 hover:bg-gray-50 dark:hover:bg-gray-600'
                        }`}
                    >
                      <div className="font-medium text-gray-900 dark:text-gray-100">Missing File Viewer</div>
                      <div className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                        {feedback.missing_file_viewer}
                      </div>
                    </button>
                  </Tooltip>

                  <Tooltip content="Report that this file had sensitive information in it that Nemesis didn't detect">
                    <button
                      onClick={() => setFeedback(prev => ({ ...prev, sensitive_info_not_detected: !prev.sensitive_info_not_detected }))}
                      className={`p-3 rounded-lg transition-colors text-sm text-center ${feedback.sensitive_info_not_detected
                        ? 'bg-blue-100 dark:bg-blue-900 border-2 border-blue-500 dark:border-blue-400'
                        : 'bg-white dark:bg-gray-700 border border-gray-200 dark:border-gray-600 hover:bg-gray-50 dark:hover:bg-gray-600'
                        }`}
                    >
                      <div className="font-medium text-gray-900 dark:text-gray-100">Sensitive Info Not Detected</div>
                      <div className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                        {feedback.sensitive_info_not_detected}
                      </div>
                    </button>
                  </Tooltip>
                </div>

                <div className="h-16">
                  <div className="bg-gray-50 dark:bg-gray-800 rounded-lg transition-colors w-full h-full">
                    <div className="h-full">
                      <Editor
                        height="100%"
                        language="markdown"
                        value={editorValue}
                        onMount={handleEditorDidMount}
                        theme={editorTheme(isDark)}
                        options={{
                          minimap: { enabled: false },
                          scrollBeyondLastLine: false,
                          wordWrap: 'on',
                          lineNumbers: 'off',
                          folding: false,
                          fontSize: 14,
                          overviewRulerBorder: false,
                          padding: { top: 4, bottom: 4 },
                          scrollbar: {
                            ...EDITOR_SCROLLBAR,
                            vertical: 'auto',
                            horizontal: 'hidden'
                          },
                          ...(isDark && {
                            backgroundColor: { regular: '#1a1a1a' },
                            lineHighlightBackground: '#2a2a2a'
                          })
                        }}
                      />
                    </div>
                  </div>
                </div>

                <button
                  className="w-full py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors font-medium"
                  onClick={() => void handleFeedback()}
                >
                  Submit Feedback
                </button>
              </div>
            </div>}

          </div>
        </div>
      </CardContent>
    </Card>
  );
};

export default FileDetailsSection;
