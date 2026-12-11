import { useFeatures } from '@/hooks/useFeatures';
import { apiFetch, apiJson, downloadFile, fileSaveUrl, httpError, openTextInNewTab } from '@/utils/api';
import { getHasuraWsClient } from '@/utils/hasura';
import MarkdownRenderer from '@/components/shared/MarkdownRenderer';
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import Dialog from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useUser } from '@/contexts/UserContext';
import { cachedFetch } from '@/utils/fileCache';
import { Archive, ArrowLeft, Database, Download, Eye, File, FileText, Image } from 'lucide-react';
import { LoadingState } from '@/components/shared/LoadingSpinner';
import ErrorNotice, { noticeActionClass } from '@/components/shared/ErrorNotice';
import { reportFailure } from '@/utils/failure';
import { useDismissed } from '@/hooks/useDismissed';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useLocation, useNavigate, useParams } from 'react-router-dom';
import { BlobFrame } from './blobUrl';
import PreviewImage from './PreviewImage';
import { parseLossless, prettyJson, stringifyLossless } from '@/utils/losslessJson';
import CsvViewer from './CsvViewer';
import { useLazyFileContent } from './useLazyFileContent';
import EnrichmentStatusSection from './EnrichmentStatusSection';
import FileDetailsSection from './FileDetailsSection';
import { getMonacoLanguage } from './languageMap';
import DecompilePanel from './DecompilePanel';
import { mergeTransformMetadata } from './transformUpdates.js';
import LinkedFilesSection from './LinkedFilesSection';
import MonacoContentViewer from './MonacoViewer';
import SCCMLogViewer from './SCCMLogViewer';
import SQLiteViewer from './SQLiteViewer';
import ZipFileViewer from './ZipFileViewer';
import { createEnrichmentTabs, enrichmentIdFromTab } from './enrichmentTabs';
import { initialFileTab } from './initialFileTab';
import { NO_RUNS, agentButtonLabel, agentRunStatus, offersAgentRun, startAgentRun } from './agentRuns';
import AssistantsWarning from '@/components/shared/AssistantsWarning';
import { transformDisplayType } from './transformDisplay';
import { EncodingSelect } from './StatusBar';
import { searchReturnPath } from '@/utils/searchState';
import { keyboardFocusedElement } from '@/utils/inputModality';
import { clickedTabBack, fileViewerKeyAction, isDialogOpen } from './keyboardNavigation';
import FileInOtherProject from './FileInOtherProject';


const MAX_VIEW_SIZE = 10 * 1024 * 1024; // 10MB preview/display limit
const MAX_RENDERABLE_VIEW_SIZE = 100 * 1024 * 1024; // 100MB limit for sqlite/zip/etc.

// Transforms produced on files derived from this one (e.g. a summary of extracted_plaintext.txt).
// Queried from the transforms side so a container with 100k+ children doesn't return one row per child.
const DERIVED_TRANSFORM_TYPES = ['text_summary', 'text_translation', 'llm_extracted_credentials'];
const DERIVED_TRANSFORMS_SELECTION = `
  derived_transforms: transforms(where: {
    type: {_in: ${JSON.stringify(DERIVED_TRANSFORM_TYPES)}},
    files_enriched: {originating_object_id: {_eq: $objectId}}
  }) {
    metadata
    type
    transform_object_id
  }
`;

/**
 * A transform row (its metadata is free-form JSON written by the producing module).
 * @typedef {{display_type_in_dashboard?: string, display_title?: string, file_name?: string,
 *   offer_as_download?: boolean, default_display?: boolean, [key: string]: any}} TransformMetadata
 * @typedef {{transform_object_id: string, type: string, metadata: TransformMetadata}} Transform
 */

/**
 * The files_enriched row the viewer loads (with the derived files' transforms merged into `transforms`). Only the
 * fields read here are listed.
 * @typedef {{object_id: string, source: string, project_id: string, project?: {name: string} | null, path: string, file_name: string, size: number,
 *   magic_type: string | null, mime_type: string | null, is_plaintext: boolean, is_container: boolean,
 *   updated_at: string, transforms: Transform[],
 *   enrichments: Array<{enrichment_id: number, module_name: string, created_at?: string}>,
 *   findingsByObjectId_aggregate?: {aggregate?: {count: number} | null} | null,
 *   [key: string]: any}} FileRecord
 */

/**
 * A displayable transform's tab: its content (null until fetched) and how to show it.
 * @typedef {{content: ArrayBuffer | null, type: string | undefined, fileName: string | undefined,
 *   error?: import('@/utils/failure').Failure}} TransformTab
 */

/**
 * An enrichment's result_data, loaded on demand.
 * @typedef {{loading: true} | {json: string} | {error: import('@/utils/failure').Failure}} EnrichmentResult
 */

/**
 * Signature of the subscription payload, used to skip refetches when nothing relevant changed.
 * @param {string} updatedAt
 * @param {Transform[] | null | undefined} transforms
 */
const transformsSignature = (updatedAt, transforms) =>
  `${updatedAt}|${(transforms || []).map(t => `${t.transform_object_id}:${t.type}`).sort().join(',')}`;

const recordedViews = new Map();

/** @param {ArrayBuffer} data @param {number} [maxSize] */
const createHexView = (data, maxSize = MAX_VIEW_SIZE) => {
  const bytes = new Uint8Array(data.slice(0, maxSize));
  const hexRows = [];

  for (let i = 0; i < bytes.length; i += 16) {
    const chunk = bytes.slice(i, i + 16);
    const hexLine = Array.from(chunk)
      .map(byte => byte.toString(16).padStart(2, '0'))
      .join(' ');
    const asciiLine = Array.from(chunk)
      .map(byte => byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : '.')
      .join('');

    hexRows.push(`${i.toString(16).padStart(8, '0')}  ${hexLine.padEnd(48, ' ')}  ${asciiLine}`);
  }

  return hexRows.join('\n');
};

/** @param {string | null | undefined} fileName @param {string | null | undefined} mimeType */
const isZipFile = (fileName, mimeType) => {
  if (!fileName && !mimeType) return false;

  const zipExtensions = ['.zip', '.jar', '.war', '.ear', '.apk'];
  const zipMimeTypes = [
    'application/zip',
    'application/java-archive',
    'application/x-zip-compressed',
    'application/vnd.android.package-archive'
  ];

  const fileExt = fileName ? '.' + (fileName.split('.').pop() ?? '').toLowerCase() : '';

  return zipMimeTypes.includes(mimeType ?? '') || zipExtensions.includes(fileExt);
};

/** @param {string | null | undefined} fileName @param {string | null | undefined} mimeType */
const isSqliteFile = (fileName, mimeType) => {
  if (!fileName && !mimeType) return false;

  const sqliteExtensions = ['.db', '.sqlite', '.sqlite3', '.db3'];
  const sqliteMimeTypes = [
    'application/x-sqlite3',
    'application/vnd.sqlite3',
    'application/sqlite',
    'application/sqlite3'
  ];

  const fileExt = fileName ? '.' + (fileName.split('.').pop() ?? '').toLowerCase() : '';

  return sqliteMimeTypes.includes(mimeType ?? '') ||
    sqliteExtensions.includes(fileExt) ||
    fileName === 'database';
};

/** @param {string | null | undefined} fileName @param {string | null} content */
const isSCCMLogFile = (fileName, content) => {
  if (!content) return false;
  // Only look at the first line (content can be a 10MB preview; avoid splitting all of it)
  const newline = content.indexOf('\n');
  const firstLine = newline === -1 ? content : content.slice(0, newline);
  return firstLine.includes('<![LOG[') && firstLine.includes(']LOG]!>');
};

/**
 * The text encoding a UTF-8 or UTF-16 byte-order mark names, else UTF-8: always one TextDecoder supports.
 * (A UTF-8 validity scan used to follow, but it read `buffer.length`, which an ArrayBuffer doesn't have, so it never
 * ran; it also rejected 4-byte sequences, so it would have decoded emoji as ISO-8859-1.)
 * @param {ArrayBuffer} buffer
 * @returns {string}
 */
const detectEncodingFromBOM = (buffer) => {
  const bytes = new Uint8Array(buffer.slice(0, 4));

  // UTF-8 BOM: EF BB BF
  if (bytes[0] === 0xEF && bytes[1] === 0xBB && bytes[2] === 0xBF) {
    return 'utf-8';
  }

  // UTF-16 BE BOM: FE FF
  if (bytes[0] === 0xFE && bytes[1] === 0xFF) {
    return 'utf-16be';
  }

  // UTF-16 LE BOM: FF FE
  if (bytes[0] === 0xFF && bytes[1] === 0xFE) {
    return 'utf-16le';
  }

  // No UTF-32: browsers' TextDecoder has no UTF-32 decoder (new TextDecoder('utf-32be') throws), so such a file
  // decodes as UTF-8 (or, with an FF FE 00 00 mark, UTF-16 LE above) and shows its NUL bytes rather than failing.
  return 'utf-8';
};

// Height of every tab's content area (see the TabsContent below)
const VIEWER_FRAME = 'h-[75vh] min-h-[480px] overflow-auto';

/** Whether a transform has a tab of its own. @param {Transform} transform */
const isDisplayableTransform = (transform) => transformDisplayType(transform) !== null;

// Helper to determine if a transform should be offered as a download
/** @param {Transform} transform */
const isDownloadableTransform = (transform) => {
  return transform.metadata?.offer_as_download === true;
};

const displayableImageTypes = {
  extensions: new Set(['jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'avif']),
  mimeTypes: new Set([
    'image/jpeg',
    'image/png',
    'image/gif',
    'image/webp',
    'image/svg+xml',
    'image/avif'
  ])
};

/** @param {string} fileName @param {string | null} mimeType */
const isDisplayableImage = (fileName, mimeType) => {
  const ext = fileName.split('.').pop()?.toLowerCase() ?? '';
  return displayableImageTypes.extensions.has(ext) ||
    displayableImageTypes.mimeTypes.has(mimeType ?? '');
};

const FileViewer = () => {
  // main File viewing functionality
  // The route is /files/:objectId, so the parameter is always there
  const objectId = /** @type {string} */ (useParams().objectId);
  const navigate = useNavigate();
  const location = useLocation();
  const [fileData, setFileData] = useState(/** @type {FileRecord | null} */ (null));
  const [pdfContent, setPdfContent] = useState(/** @type {ArrayBuffer | null} */ (null));
  const [textContent, setTextContent] = useState(/** @type {string | null} */ (null));
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));
  const [currentLanguage, setCurrentLanguage] = useState('plaintext');
  const [isContentTruncated, setIsContentTruncated] = useState(false);
  const fileContentRef = useRef(/** @type {HTMLDivElement | null} */ (null));
  const [transformData, setTransformData] = useState(/** @type {Record<string, TransformTab>} */ ({}));
  const { username, can, activeProject } = useUser();
  // What the user may do with the file in the active project: each control shows only with its permission
  const canMarkViewed = can('files:MarkViewed');
  // Viewing the content (inline, with its transforms and previews) takes files:View; saving it to disk files:Download
  const canView = can('files:View');
  const canDownload = can('files:Download');
  const canRunEnrichment = can('files:RunEnrichment');
  const canListFindings = can('findings:List');
  const canRunAgents = can('assistants:RunAnalysis');
  // Container extraction request: idle → running → started, or error (the button comes back to retry)
  const [containerAnalysis, setContainerAnalysis] = useState(/** @type {{state: 'idle' | 'running' | 'started' | 'error', failure?: import('@/utils/failure').Failure}} */ ({ state: 'idle' }));
  const containerAbortRef = useRef(/** @type {AbortController | null} */ (null));
  useEffect(() => () => containerAbortRef.current?.abort(), []);
  // The LLM actions: a failed request offers its button again, to retry
  const [agentRuns, setAgentRuns] = useState(NO_RUNS);
  const { isDismissed, dismiss } = useDismissed();
  // Re-read each minute, so a run left marked running (the AI service restarted mid-job) is offered again
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 60 * 1000);
    return () => clearInterval(timer);
  }, []);
  /** @param {import('./agentRuns').AgentName} agent */
  const runOf = (agent) => agentRunStatus(agentRuns[agent], fileData?.transforms, agent, now, isDismissed);
  // Dismissing a failure: the page's own refusal goes; one recorded on the file stays hidden for this session
  /** @param {import('./agentRuns').AgentName} agent */
  const dismissRun = (agent) => {
    const run = runs[agent];
    if (run.state === 'error') dismiss(run.runId);
    setAgentRuns((current) => ({ ...current, [agent]: { state: 'idle' } }));
  };
  // Each action as the page shows it: this page's request, or the agents service's record of the job's run
  const runs = {
    text_summarizer: runOf('text_summarizer'),
    llm_credential_analysis: runOf('llm_credential_analysis'),
    dotnet_analysis: runOf('dotnet_analysis'),
    translate: runOf('translate'),
  };
  const [showConfirmDialog, setShowConfirmDialog] = useState(false);
  const [showSuccessDialog, setShowSuccessDialog] = useState(false);
  const [showTranslateDialog, setShowTranslateDialog] = useState(false);
  const [targetLanguage, setTargetLanguage] = useState('English');
  // The summarize, translate and analysis actions need the LLM services (--llm)
  const [{ llm: isLiteLLMAvailable }] = useFeatures();

  // Determine where we came from
  const isFromSearch = location.state?.from === 'search';
  const isFromFile = location.state?.from === 'file';
  const isFromFindings = location.state?.from === 'findings';

  const [detectedEncoding, setDetectedEncoding] = useState('utf-8');
  // Encoding picked in the Text view's status bar (null: the detected one)
  const [chosenEncoding, setChosenEncoding] = useState(/** @type {string | null} */ (null));
  const textEncoding = chosenEncoding ?? detectedEncoding;

  const {
    previewContent, fullFileContent, previewError, fullFileError,
    isPreviewLoading, isFullFileLoading, fetchPreviewContent, fetchFullFile,
    setPreviewContent, setFullFileContent
  } = useLazyFileContent(objectId, fileData);

  const initialTabSet = useRef(false);
  const [tabInitialized, setTabInitialized] = useState(false);
  const lastTransformsSignatureRef = useRef(/** @type {string | null} */ (null));


  // Record that the user viewed this file, once it has loaded in the active project: a file of another project
  // (FileInOtherProject offers to switch to it) can't be recorded there, Hasura refuses the insert
  const loadedObjectId = fileData?.object_id;
  useEffect(() => {
    if (!canMarkViewed || !username || !loadedObjectId || loadedObjectId !== objectId || recordedViews.has(objectId)) return;
    recordedViews.set(objectId, true);
    void (async () => {
      try {
        const response = await apiFetch('/hasura/v1/graphql', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            query: `
              mutation InsertFileView($object_id: uuid!) {
                insert_files_view_history_one(object: { object_id: $object_id }) {
                  id
                }
              }
            `,
            variables: { object_id: objectId },
          }),
        });
        if (!response.ok) throw new Error(`Request failed (${response.status})`);
        const result = await response.json();
        const failure = result.errors?.[0];
        if (!failure) return;
        recordedViews.delete(objectId);
        // Not recordable here (the file is gone, or the role may not record views in this project): nothing to report
        if (['permission-error', 'constraint-violation'].includes(failure.extensions?.code)) return;
        console.error('Failed to record file view:', failure.message);
      } catch (err) {
        // Retried the next time the file is opened
        recordedViews.delete(objectId);
        console.error('Failed to record file view:', err);
      }
    })();
  }, [loadedObjectId, objectId, username, canMarkViewed]);

  useEffect(() => {
    if (!objectId) return undefined;
    lastTransformsSignatureRef.current = null;

    const subscription = {
      query: `
        subscription WatchFileTransforms($objectId: uuid!) {
          files_enriched(where: {object_id: {_eq: $objectId}}) {
            object_id
            transforms {
              metadata
              type
              transform_object_id
            }
            updated_at
          }
        }
      `,
      variables: { objectId }
    };

    /** @type {(() => void) | undefined} */
    let unsubscribe;

    try {
      unsubscribe = getHasuraWsClient().subscribe(
        subscription,
        {
          next: (/** @type {{ data?: any }} */ { data }) => {
            if (data?.files_enriched && data.files_enriched.length > 0) {
              const updatedFile = data.files_enriched[0];

              // The first snapshot normally matches what the initial query already loaded;
              // only refetch when the file or its transforms actually changed.
              // Before the initial query finishes there is nothing to merge into (and that
              // query already includes these transforms).
              if (lastTransformsSignatureRef.current === null) return;
              const signature = transformsSignature(updatedFile.updated_at, updatedFile.transforms);
              if (signature === lastTransformsSignatureRef.current) {
                // Same transforms: only metadata may have changed (a decompilation's progress)
                setFileData(prev => {
                  if (!prev) return prev;
                  const merged = mergeTransformMetadata(prev.transforms, updatedFile.transforms);
                  return !merged || merged === prev.transforms ? prev : { ...prev, transforms: merged };
                });
                return;
              }
              lastTransformsSignatureRef.current = signature;

              // When main file updates, re-fetch everything including derived transforms
              // This is simpler than trying to maintain sync
              const refetchData = async () => {
                try {
                  const response = await apiFetch('/hasura/v1/graphql', {
                    method: 'POST',
                    headers: {
                      'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({
                      query: `
                        query GetDerivedFileTransforms($objectId: uuid!) {
                          ${DERIVED_TRANSFORMS_SELECTION}
                        }
                      `,
                      variables: { objectId }
                    })
                  });

                  if (response.ok) {
                    const result = await response.json();
                    /** @type {Transform[]} */
                    const derivedTransforms = result.data?.derived_transforms || [];
                    /** @type {Transform[]} */
                    const allTransforms = [...(updatedFile.transforms || []), ...derivedTransforms];

                    // Update fileData with merged transforms
                    setFileData(prev => (prev ? {
                      ...prev,
                      transforms: allTransforms
                    } : prev));

                    // Register tab metadata for new displayable transforms (content loads lazily);
                    // the functional update below skips entries whose content was already fetched
                    const newTransforms = allTransforms.filter(isDisplayableTransform);

                    newTransforms.forEach(transform => {
                      setTransformData(prev => {
                        const existing = prev[transform.transform_object_id];
                        if (existing?.content) return prev; // Don't overwrite fetched content
                        return {
                          ...prev,
                          [transform.transform_object_id]: {
                            content: null,
                            type: transformDisplayType(transform) ?? undefined,
                            fileName: transform.metadata.file_name
                          }
                        };
                      });
                    });
                  }
                } catch (err) {
                  console.error('Error fetching derived transforms:', err);
                }
              };

              void refetchData();
            }
          },
          error: (/** @type {unknown} */ err) => {
            setError(reportFailure(err, "Couldn't keep this file's details up to date"));
          },
          complete: () => {
            // console.log('Subscription completed');
          },
        },
      );
    } catch (err) {
      // eslint-disable-next-line react-hooks/set-state-in-effect -- only when subscribing throws at once
      setError(reportFailure(err, "Couldn't keep this file's details up to date"));
    }

    return () => {
      if (unsubscribe) {
        unsubscribe();
      }
    };
  }, [objectId]);


  const handleBackClick = () => {
    if (isFromFile) {
      // Opened from another file's linked-files list: return to that file
      void navigate(-1);
    } else if (isFromSearch) {
      void navigate(searchReturnPath(location.state?.returnTo));
    } else if (isFromFindings) {
      // Go back to the previous page
      window.history.back();

      // navigate('/findings', {
      //   state: {
      //     from: 'file',
      //     // filters: location.state?.filters
      //   }
      // });
    } else {
      // Preserve the URL search params when navigating back to files
      const searchParams = new URLSearchParams(location.search);
      void navigate(`/files${searchParams.toString() ? '?' + searchParams.toString() : ''}`, {
        state: {
          filters: location.state?.filters
        }
      });
    }
  };


  const hasPreviewableImage = Boolean(fileData && isDisplayableImage(fileData.file_name, fileData.mime_type));
  const hasPreviewableContent = Boolean(pdfContent || hasPreviewableImage || (fileData && fileData.mime_type === 'application/pdf'));

  // helper to get the file view tabs available
  /**
   * @returns {Array<{id: string, type: string, label: string, icon: import('react').ElementType,
   *   displayType?: string, enrichmentId?: string}>}
   */
  const getAvailableTabs = () => {
    /** @type {ReturnType<typeof getAvailableTabs>} */
    const tabs = [];

    // Add preview tab if content is previewable
    if (hasPreviewableContent) {
      tabs.push({ id: 'preview', type: 'preview', label: 'Preview', icon: Eye });
    }

    // Add ZIP explorer if file is a ZIP
    if (fileData && isZipFile(fileData.file_name, fileData.mime_type)) {
      tabs.push({ id: 'zip-explorer', type: 'zip', label: 'ZIP Explorer', icon: Archive });
    }

    // add SQLite explorer if it's a sqlite file
    if (fileData && isSqliteFile(fileData.file_name, fileData.mime_type)) {
      tabs.push({ id: 'sqlite-explorer', type: 'sqlite', label: 'SQLite Explorer', icon: Database });
    }

    // Also runs for keyboard shortcuts while the file is loading or failed to load (fileData null)
    if (isSCCMLogFile(fileData?.file_name, textContent)) {
      tabs.push({ id: 'sccm-log', type: 'sccm-log', label: 'SCCM Log', icon: FileText });
    }

    // Add base tabs
    if (fileData?.is_plaintext) {
      tabs.push({ id: 'text', type: 'text', label: 'Text', icon: FileText });
    }

    // Add transform tabs (keep your existing code here)
    if (fileData?.transforms) {
      fileData.transforms.forEach(transform => {
        if (isDisplayableTransform(transform)) {
          tabs.push({
            id: transform.transform_object_id,
            type: transform.type,
            label: transform.metadata.display_title || transform.type,
            displayType: transformDisplayType(transform) ?? undefined,
            icon: transformDisplayType(transform) === 'pdf' ? Eye :
              transformDisplayType(transform) === 'image' ? Image : FileText
          });
        }
      });
    }

    // Add enrichment tabs
    createEnrichmentTabs(fileData?.enrichments).forEach(tab => {
      tabs.push({ ...tab, icon: FileText });
    });

    // Always add hex view
    tabs.push({ id: 'hex', type: 'hex', label: 'Hex', icon: File });

    return tabs;
  };

  const getDownloadableTransforms = () => {
    if (!fileData?.transforms) return [];
    return fileData.transforms.filter(isDownloadableTransform);
  };

  const shouldShowContainerAnalysisButton = () => {
    if (!canRunEnrichment || !fileData?.is_container || containerAnalysis.state === 'started') return false;

    // Check if container_contents enrichment already exists
    return !fileData.enrichments?.some(enrichment =>
      enrichment.module_name === 'container_contents'
    );
  };

  const shouldShowSummarizationButton = () => {
    if (!isLiteLLMAvailable || !canRunAgents || !offersAgentRun(runs.text_summarizer)) return false;

    // Check if a text_summary transform already exists
    const hasTextSummaryTransform = fileData?.transforms?.some(transform =>
      transform.type === 'text_summary'
    );

    if (hasTextSummaryTransform) return false;

    // Check if file is plaintext OR has an extracted_text transform
    const hasExtractedTextTransform = fileData?.transforms?.some(transform =>
      transform.type === 'extracted_text'
    );

    return fileData?.is_plaintext || hasExtractedTextTransform;
  };

  const shouldShowCredentialAnalysisButton = () => {
    if (!isLiteLLMAvailable || !canRunAgents || !offersAgentRun(runs.llm_credential_analysis)) return false;

    // Check if a llm_extracted_credentials transform already exists
    const hasExtractedCredentialTransform = fileData?.transforms?.some(transform =>
      transform.type === 'llm_extracted_credentials'
    );

    if (hasExtractedCredentialTransform) return false;

    // Check if file is plaintext OR has an extracted_text transform
    const hasExtractedTextTransform = fileData?.transforms?.some(transform =>
      transform.type === 'extracted_text'
    );

    return fileData?.is_plaintext || hasExtractedTextTransform;
  };

  const shouldShowDotNetAnalysisButton = () => {
    if (!isLiteLLMAvailable || !canRunAgents || !offersAgentRun(runs.dotnet_analysis)) return false;

    // Check if a dotnet_analysis transform already exists
    const hasDotNetAnalysisTransform = fileData?.transforms?.some(transform =>
      transform.type === 'dotnet_analysis'
    );

    if (hasDotNetAnalysisTransform) return false;

    // Check if file is a .NET assembly based on magic_type
    return fileData?.magic_type && fileData.magic_type.toLowerCase().includes('mono/.net assembly');
  };

  const shouldShowTranslationButton = () => {
    if (!isLiteLLMAvailable || !canRunAgents || !offersAgentRun(runs.translate)) return false;

    // Check if a text_translation transform already exists
    const hasTranslationTransform = fileData?.transforms?.some(transform =>
      transform.type === 'text_translation'
    );

    if (hasTranslationTransform) return false;

    // Check if file is plaintext OR has an extracted_text transform
    const hasExtractedTextTransform = fileData?.transforms?.some(transform =>
      transform.type === 'extracted_text'
    );

    return fileData?.is_plaintext || hasExtractedTextTransform;
  };

  // Start with hex as fallback
  const [activeTab, setActiveTab] = useState('hex');

  const [transformsLoading, setTransformsLoading] = useState(/** @type {Record<string, boolean>} */ ({}));
  const transformFetchedRef = useRef(/** @type {Record<string, boolean>} */ ({}));
  const transformFullFetchedRef = useRef(/** @type {Record<string, boolean>} */ ({}));
  const [enrichmentExpanded, setEnrichmentExpanded] = useState(/** @type {Record<string, boolean>} */ ({}));
  // Enrichment result_data is loaded per tab on demand (can be many MB for containers);
  // cached as { [enrichment_id]: { json: string } | { error } | { loading: true } }
  const [enrichmentResults, setEnrichmentResults] = useState(/** @type {Record<string, EnrichmentResult>} */ ({}));
  const enrichmentFetchedRef = useRef(/** @type {Record<string, boolean>} */ ({}));
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- a per-file cache, emptied when another file opens
    setEnrichmentResults({});
    enrichmentFetchedRef.current = {};
  }, [objectId]);

  const fetchTransformContent = useCallback(async (/** @type {string} */ tabId) => {
    if (transformFetchedRef.current[tabId]) return;
    const transform = transformData[tabId];
    if (!transform || transform.content) return;

    transformFetchedRef.current[tabId] = true;
    setTransformsLoading(prev => ({ ...prev, [tabId]: true }));

    const textBasedTypes = ['monaco', 'markdown', 'csv'];
    const isTextBased = textBasedTypes.includes(transform.type ?? '') || transform.type === 'csv';
    const url = isTextBased
      ? `/api/files/${tabId}?length=${MAX_VIEW_SIZE}`
      : `/api/files/${tabId}`;

    try {
      const response = await cachedFetch(url);
      if (response.ok) {
        const content = await response.arrayBuffer();
        setTransformData(prev => ({
          ...prev,
          [tabId]: { ...prev[tabId], content, error: undefined }
        }));
      } else {
        throw await httpError(response);
      }
    } catch (err) {
      const error = reportFailure(err, "Couldn't load this tab's content");
      setTransformData(prev => ({ ...prev, [tabId]: { ...prev[tabId], error } }));
      transformFetchedRef.current[tabId] = false; // Allow retry
    } finally {
      setTransformsLoading(prev => ({ ...prev, [tabId]: false }));
    }
  }, [transformData]);

  const fetchFullTransformContent = useCallback(async (/** @type {string} */ tabId) => {
    if (transformFullFetchedRef.current[tabId]) return;
    transformFullFetchedRef.current[tabId] = true;
    setTransformsLoading(prev => ({ ...prev, [tabId]: true }));

    try {
      const response = await cachedFetch(`/api/files/${tabId}`);
      if (response.ok) {
        const content = await response.arrayBuffer();
        setTransformData(prev => ({
          ...prev,
          [tabId]: { ...prev[tabId], content, error: undefined }
        }));
      } else {
        throw await httpError(response);
      }
    } catch (err) {
      const error = reportFailure(err, "Couldn't load this tab's full content");
      setTransformData(prev => ({ ...prev, [tabId]: { ...prev[tabId], error } }));
      transformFullFetchedRef.current[tabId] = false;
    } finally {
      setTransformsLoading(prev => ({ ...prev, [tabId]: false }));
    }
  }, []);

  const fetchEnrichmentResult = useCallback(async (/** @type {string} */ enrichmentId) => {
    if (!objectId || !enrichmentId || enrichmentFetchedRef.current[enrichmentId]) return;
    enrichmentFetchedRef.current[enrichmentId] = true;
    setEnrichmentResults(prev => ({ ...prev, [enrichmentId]: { loading: true } }));
    try {
      const response = await apiFetch('/hasura/v1/graphql', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          query: `
            query GetEnrichmentResult($objectId: uuid!, $enrichmentId: bigint!) {
              enrichments(where: {object_id: {_eq: $objectId}, enrichment_id: {_eq: $enrichmentId}}, limit: 1) {
                result_data
              }
            }
          `,
          variables: { objectId, enrichmentId }
        })
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      // Parsed losslessly: response.json() would round integers above 2^53 (FILETIMEs, LUIDs, inode numbers)
      const result = parseLossless(await response.text());
      if (result.errors) throw new Error(result.errors[0].message);
      const resultData = result.data.enrichments[0]?.result_data ?? null;
      // Stringify once here instead of on every render
      setEnrichmentResults(prev => ({ ...prev, [enrichmentId]: { json: stringifyLossless(resultData, 2) } }));
    } catch (err) {
      enrichmentFetchedRef.current[enrichmentId] = false;
      const failure = reportFailure(err, "Couldn't load the enrichment's results");
      setEnrichmentResults(prev => ({ ...prev, [enrichmentId]: { error: failure } }));
    }
  }, [objectId]);

  const handleTabChange = useCallback((/** @type {string} */ tabId) => {
    setActiveTab(tabId);
    const enrichmentId = enrichmentIdFromTab(tabId);
    if (enrichmentId) void fetchEnrichmentResult(enrichmentId);
    if (['zip-explorer', 'sqlite-explorer'].includes(tabId) && !fullFileContent && !isFullFileLoading) {
      void fetchFullFile();
    }
    // Hex tab — fetch preview content (first 10MB) on activation
    if (tabId === 'hex' && !previewContent && !isPreviewLoading) {
      void fetchPreviewContent();
    }
    // Transform tabs — fetch content on activation
    if (transformData[tabId] && !transformData[tabId].content && !transformsLoading[tabId]) {
      void fetchTransformContent(tabId);
    }
  }, [fullFileContent, isFullFileLoading, fetchFullFile, previewContent, isPreviewLoading, fetchPreviewContent, transformData, transformsLoading, fetchTransformContent, fetchEnrichmentResult]);

  // Handler to disable truncation and show full file content in the text view
  const handleShowFullContent = useCallback(async () => {
    if (fullFileContent) {
      // Already have full content, just re-decode
      const decoder = new TextDecoder(textEncoding);
      setTextContent(decoder.decode(fullFileContent));
      setIsContentTruncated(false);
      return;
    }
    // Need to fetch full file first
    await fetchFullFile();
  }, [fullFileContent, textEncoding, fetchFullFile]);

  // When fullFileContent becomes available after handleShowFullContent triggered a fetch,
  // update textContent if it was truncated
  useEffect(() => {
    if (fullFileContent && isContentTruncated && fileData?.is_plaintext) {
      const decoder = new TextDecoder(textEncoding);
      // eslint-disable-next-line react-hooks/set-state-in-effect -- the full file arrived: show all of it
      setTextContent(decoder.decode(fullFileContent));
      setIsContentTruncated(false);
    }
  }, [fullFileContent, isContentTruncated, textEncoding, fileData]);

  // Re-decode the text (full file if loaded, else the 10 MB preview) with the encoding picked in the status bar
  const changeTextEncoding = useCallback((/** @type {string} */ encoding) => {
    setChosenEncoding(encoding);
    const source = !isContentTruncated && fullFileContent ? fullFileContent : previewContent?.slice(0, MAX_VIEW_SIZE);
    if (source) setTextContent(new TextDecoder(encoding).decode(source));
  }, [isContentTruncated, fullFileContent, previewContent]);

  // Set the initial tab based on transform metadata and fallback order
  useEffect(() => {
    if (initialTabSet.current) return;
    if (fileData || pdfContent) {
      const tabs = getAvailableTabs();

      // Only a tab that is actually rendered can be picked (a download-only .zip transform has none)
      const initialTab = initialFileTab(tabs, fileData);
      // eslint-disable-next-line react-hooks/set-state-in-effect -- one-shot pick once the file's tabs are known
      if (initialTab) setActiveTab(initialTab);
      initialTabSet.current = true;
      setTabInitialized(true);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- one-shot (guarded by initialTabSet); getAvailableTabs is derived from these same values
  }, [fileData, pdfContent, hasPreviewableContent]);

  // Trigger lazy fetch for auto-selected tabs (ZIP, SQLite, image preview, hex).
  // Only runs after initial tab selection to avoid eagerly fetching for the
  // default 'hex' tab before a better tab has been chosen.
  // (Keyed on state, not the ref: the ref flips during the same commit in which activeTab is
  // still the default 'hex', which used to trigger a wasted 10MB hex preview download.)
  useEffect(() => {
    if (!fileData || !tabInitialized) return;
    if (['zip-explorer', 'sqlite-explorer'].includes(activeTab) && !fullFileContent && !isFullFileLoading) {
      void fetchFullFile();
    }
    // Hex tab — fetch preview content (first 10MB) on activation
    if (activeTab === 'hex' && !previewContent && !isPreviewLoading) {
      void fetchPreviewContent();
    }
    // Auto-selected transform tabs (e.g. converted_pdf)
    if (transformData[activeTab] && !transformData[activeTab].content && !transformsLoading[activeTab]) {
      // eslint-disable-next-line react-hooks/set-state-in-effect -- starts the tab's fetch, which flags it as loading
      void fetchTransformContent(activeTab);
    }
    const enrichmentId = enrichmentIdFromTab(activeTab);
    if (enrichmentId) void fetchEnrichmentResult(enrichmentId);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- runs on tab/data changes only; keying on the loading flags would retry a failed fetch in a loop
  }, [activeTab, fileData, transformData, tabInitialized]);

  useEffect(() => {
    const fetchFileData = async () => {
      let context = "Couldn't load the file";
      try {
        // Fetch file metadata
        const query = {
          query: `
            query GetFileDetails($objectId: uuid!) {
              files_enriched(where: {object_id: {_eq: $objectId}}) {
                object_id
                agent_id
                source
                project_id
                project { name }
                timestamp
                path
                file_name
                size
                magic_type
                mime_type
                is_plaintext
                is_container
                originating_object_id
                originating_container_id
                nesting_level
                file_creation_time
                file_access_time
                file_modification_time
                security_info
                hashes
                file_tags
                created_at
                updated_at
                enrichments {
                  enrichment_id
                  module_name
                  created_at
                  updated_at
                }
                transforms {
                  metadata
                  type
                  transform_object_id
                }
                findingsByObjectId_aggregate {
                  aggregate {
                    count
                  }
                }
              }
              ${DERIVED_TRANSFORMS_SELECTION}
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

        /** @type {FileRecord | undefined} */
        const file = result.data.files_enriched[0];

        // Check if file exists
        if (!file) {
          context = "Couldn't find this file";
          throw new Error(`No file has the ID ${objectId}`);
        }

        // Merge transforms from derived files (like extracted_plaintext.txt)
        lastTransformsSignatureRef.current = transformsSignature(file.updated_at, file.transforms);
        /** @type {Transform[]} */
        const derivedTransforms = result.data.derived_transforms || [];
        file.transforms = [...(file.transforms || []), ...derivedTransforms];

        setFileData(file);
        setCurrentLanguage(getMonacoLanguage(file.file_name, file.mime_type));

        // Fetch file content conditionally based on file type (viewing its bytes takes files:View)
        if (canView && file.size <= MAX_RENDERABLE_VIEW_SIZE) {
          if (file.mime_type === 'application/pdf') {
            // PDF: fetch full file immediately for preview
            const contentResponse = await cachedFetch(`/api/files/${file.object_id}`);
            if (contentResponse.ok) {
              const buffer = await contentResponse.arrayBuffer();
              setPdfContent(buffer);
            }
          } else if (file.is_plaintext) {
            // Plaintext: fetch 1MB preview for text tab
            const previewUrl = file.size > MAX_VIEW_SIZE
              ? `/api/files/${file.object_id}?length=${MAX_VIEW_SIZE}`
              : `/api/files/${file.object_id}`;
            const contentResponse = await cachedFetch(previewUrl);
            if (contentResponse.ok) {
              const buffer = await contentResponse.arrayBuffer();
              setPreviewContent(buffer);

              // Detect encoding from BOM
              const detected = detectEncodingFromBOM(buffer);
              setDetectedEncoding(detected);

              // Decode content with detected encoding
              const decoder = new TextDecoder(detected);
              setTextContent(decoder.decode(buffer.slice(0, MAX_VIEW_SIZE)));
              setIsContentTruncated(file.size > MAX_VIEW_SIZE);

              // If file fits in 1MB, it's also the full content
              if (file.size <= MAX_VIEW_SIZE) {
                setFullFileContent(buffer);
              }
            }
          }
          // Binary files: hex tab will lazy-fetch preview on activation
        }

        // Store transform metadata without fetching content — content is
        // lazy-loaded when the user clicks the tab.
        if (file.transforms) {
          /** @type {Record<string, TransformTab>} */
          const newTransformData = {};
          file.transforms
            .filter(isDisplayableTransform)
            .forEach(transform => {
              newTransformData[transform.transform_object_id] = {
                content: null,
                type: transformDisplayType(transform) ?? undefined,
                fileName: transform.metadata.file_name
              };
            });
          setTransformData(newTransformData);
        }
      } catch (err) {
        setError(reportFailure(err, context));
      } finally {
        setLoading(false);
      }
    };

    void fetchFileData();
  }, [objectId, username, setPreviewContent, setFullFileContent, canView]);

  // Render transform content based on type
  /** @param {string} tabId */
  const renderTransformContent = (tabId) => {
    const transform = transformData[tabId];
    if (!transform) return null;

    if (!transform.content) {
      if (transformsLoading[tabId]) {
        return <LoadingState message="Loading content..." />;
      }
      // Loading finished but content is null — show why, with a retry
      return (
        <ErrorNotice
          className="m-4"
          message={transform.error?.message ?? "Couldn't load this tab's content."}
          details={transform.error?.details}
        >
          <button
            type="button"
            className={noticeActionClass}
            onClick={() => {
              transformFetchedRef.current[tabId] = false;
              void fetchTransformContent(tabId);
            }}
          >
            Retry
          </button>
        </ErrorNotice>
      );
    }

    if (transform.type === 'pdf') {
      return (
        <div className="h-full w-full bg-gray-100 dark:bg-gray-800 rounded-lg">
          <BlobFrame
            title={`${transform.fileName || 'Transform'} (PDF)`}
            data={transform.content}
            type="application/pdf"
            className="w-full h-full rounded-lg"
          />
        </div>
      );
    }

    if (transform.type === 'monaco') {
      const content = new TextDecoder().decode(transform.content.slice(0, MAX_VIEW_SIZE));
      const isTruncated = transform.content.byteLength >= MAX_VIEW_SIZE && !transformFullFetchedRef.current[tabId];
      return (
        <MonacoContentViewer
          content={content}
          language={getMonacoLanguage(transform.fileName || '')}
          onLanguageChange={setCurrentLanguage}
          isTruncated={isTruncated}
          onShowFullContent={() => void fetchFullTransformContent(tabId)}
          isLoadingFullContent={!!transformsLoading[tabId]}
        />
      );
    }

    if (transform.type === 'markdown') {
      const content = new TextDecoder().decode(transform.content.slice(0, MAX_VIEW_SIZE));
      return (
        <div className="border-t dark:border-gray-700 pt-6 dark:bg-dark-secondary p-4 rounded-lg">
          <div className="max-w-6xl mx-auto">
            <MarkdownRenderer content={content} />
          </div>
        </div>
      );
    }

    if (transform.type === 'image') {
      return (
        <div className="h-full flex justify-center items-center bg-gray-100 dark:bg-gray-800 rounded-lg p-4">
          <PreviewImage
            key={tabId}
            objectId={tabId}
            alt={transform.fileName ?? ''}
            className="max-w-full max-h-full object-contain"
          />
        </div>
      );
    }

    if (transform.type === 'json') {
      const content = new TextDecoder().decode(transform.content);
      const isTruncated = transform.content.byteLength >= MAX_VIEW_SIZE && !transformFullFetchedRef.current[tabId];
      const parsed = prettyJson(content); // keeps every digit of big integers
      return (
        <MonacoContentViewer
          content={parsed}
          language="json"
          onLanguageChange={() => { }}
          showLanguageSelect={false}
          isTruncated={isTruncated}
          onShowFullContent={() => void fetchFullTransformContent(tabId)}
          isLoadingFullContent={!!transformsLoading[tabId]}
        />
      );
    }

    if (transform.type === 'csv') {
      const content = new TextDecoder().decode(transform.content);
      return (
        <div className="h-full bg-gray-50 dark:bg-gray-900 rounded-lg">
          <CsvViewer content={content} fileName={canDownload ? transform.fileName : undefined} />
        </div>
      );
    }

    return null;
  };

  // Render enrichment content as JSON
  /** @param {string} tabId */
  const renderEnrichmentContent = (tabId) => {
    const enrichmentKey = enrichmentIdFromTab(tabId);
    if (!enrichmentKey) return null;
    const enrichment = fileData?.enrichments?.find(e => String(e.enrichment_id) === enrichmentKey);
    if (!enrichment) return null;

    const loaded = enrichmentResults[enrichmentKey];
    if (!loaded || 'loading' in loaded) return <LoadingState message="Loading enrichment results..." />;
    if ('error' in loaded) {
      return (
        <ErrorNotice className="m-4" message={loaded.error.message} details={loaded.error.details}>
          <button
            onClick={() => {
              enrichmentFetchedRef.current[enrichmentKey] = false;
              void fetchEnrichmentResult(enrichmentKey);
            }}
            type="button"
            className={noticeActionClass}
          >
            Retry
          </button>
        </ErrorNotice>
      );
    }

    const jsonContent = loaded.json;
    const isTruncated = jsonContent.length > MAX_VIEW_SIZE && !enrichmentExpanded[tabId];
    const displayContent = isTruncated ? jsonContent.slice(0, MAX_VIEW_SIZE) : jsonContent;
    return (
      <MonacoContentViewer
        content={displayContent}
        language="json"
        onLanguageChange={() => { }}
        showLanguageSelect={false}
        isTruncated={isTruncated}
        onShowFullContent={() => setEnrichmentExpanded(prev => ({ ...prev, [tabId]: true }))}
      />
    );
  };

  // Helper for the common loading → error → content pattern used by tabs that load full files
  /** @param {string} loadingMsg @param {() => import('react').ReactNode} renderContent */
  const renderFullFileContent = (loadingMsg, renderContent) => {
    if (isFullFileLoading) return <LoadingState message={loadingMsg} />;
    if (fullFileError) {
      return (
        <ErrorNotice className="m-4" message={fullFileError.message} details={fullFileError.details}>
          <button type="button" onClick={() => void fetchFullFile()} className={noticeActionClass}>Retry</button>
        </ErrorNotice>
      );
    }
    if (fullFileContent) return renderContent();
    return <LoadingState message={loadingMsg} />;
  };

  // Helper to get text content for text/csv tabs
  const getTextContent = (fallback = 'No text content available') => {
    return textContent || (fileData?.is_plaintext && previewContent
      ? new TextDecoder().decode(previewContent.slice(0, MAX_VIEW_SIZE))
      : fallback);
  };

  // Per-tab-type render functions — keeps the main render clean
  const renderPreviewTab = () => {
    // Tabs render only once the file has loaded
    if (!fileData) return null;
    if (hasPreviewableImage) {
      return (
        <div className="h-full w-full flex justify-center items-center bg-gray-100 dark:bg-gray-800 rounded-lg p-4">
          <PreviewImage
            key={fileData.object_id}
            objectId={fileData.object_id}
            alt={fileData.file_name}
            className="max-w-full max-h-full object-contain"
          />
        </div>
      );
    }
    return (
      <div className="h-full w-full bg-gray-100 dark:bg-gray-800 rounded-lg">
        <BlobFrame
          title={`${fileData.file_name} (PDF preview)`}
          data={pdfContent}
          type="application/pdf"
          className="w-full h-full rounded-lg"
        />
      </div>
    );
  };

  const renderZipTab = () => renderFullFileContent('Loading ZIP file...', () => (
    <div className="h-full">
      <ZipFileViewer fileBuffer={fullFileContent} fileName={fileData?.file_name} />
    </div>
  ));

  const renderSqliteTab = () => renderFullFileContent('Loading SQLite database...', () => (
    <div className="h-full">
      <SQLiteViewer fileBuffer={fullFileContent} fileName={fileData?.file_name} canDownload={canDownload} />
    </div>
  ));

  const encodingSelect = <EncodingSelect value={textEncoding} onChange={changeTextEncoding} />;

  const renderTextTab = () => {
    if (fileData?.mime_type === 'application/json') {
      // Pretty-printed without changing any number; text that isn't valid JSON is shown as it is
      const content = prettyJson(getTextContent('{}') || '{}');
      return (
        <MonacoContentViewer
          content={content}
          language="json"
          onLanguageChange={() => { }}
          showLanguageSelect={false}
          isTruncated={isContentTruncated}
          onShowFullContent={() => void handleShowFullContent()}
          isLoadingFullContent={isFullFileLoading}
          statusItems={encodingSelect}
        />
      );
    }
    if (fileData?.mime_type === 'text/csv' || fileData?.file_name.endsWith('.csv')) {
      return <CsvViewer content={getTextContent('No CSV content available')} toolbarExtra={encodingSelect} />;
    }
    return (
      <MonacoContentViewer
        content={getTextContent()}
        language={currentLanguage}
        onLanguageChange={setCurrentLanguage}
        isTruncated={isContentTruncated}
        onShowFullContent={() => void handleShowFullContent()}
        isLoadingFullContent={isFullFileLoading}
        statusItems={encodingSelect}
      />
    );
  };

  const renderHexTab = () => {
    if (isPreviewLoading) return <LoadingState message="Loading hex view..." />;
    if (previewError) {
      return (
        <ErrorNotice className="m-4" message={previewError.message} details={previewError.details}>
          <button type="button" onClick={() => void fetchPreviewContent()} className={noticeActionClass}>Retry</button>
        </ErrorNotice>
      );
    }
    const hexSource = fullFileContent || previewContent;
    if (hexSource) {
      return (
        <MonacoContentViewer
          content={createHexView(hexSource)}
          language="plaintext"
          onLanguageChange={() => { }}
          showLanguageSelect={false}
          isTruncated={(fileData?.size ?? 0) > MAX_VIEW_SIZE && !fullFileContent}
          onShowFullContent={() => void fetchFullFile()}
          isLoadingFullContent={isFullFileLoading}
        />
      );
    }
    return <LoadingState message="Loading hex view..." />;
  };

  /** @param {{id: string, type: string}} tab */
  const renderTabContent = (tab) => {
    switch (tab.id) {
      case 'preview': return renderPreviewTab();
      case 'zip-explorer': return renderZipTab();
      case 'sqlite-explorer': return renderSqliteTab();
      case 'sccm-log': return <SCCMLogViewer fileContent={textContent} fileName={fileData?.file_name} canDownload={canDownload} />;
      case 'csv-explorer': return <CsvViewer content={getTextContent('No CSV content available')} />;
      case 'text': return renderTextTab();
      case 'hex': return renderHexTab();
      default:
        if (tab.type === 'enrichment') return renderEnrichmentContent(tab.id);
        return renderTransformContent(tab.id);
    }
  };

  // ← to go back, ] / [ for the next / previous viewer tab, f to jump to findings
  /** @param {KeyboardEvent} e */
  const handleGlobalKeyDown = (e) => {
    const findingsCount = fileData?.findingsByObjectId_aggregate?.aggregate?.count || 0;
    let contentInView = false;
    if (fileContentRef.current) {
      // In view when its top is near the top of the viewport
      const rect = fileContentRef.current.getBoundingClientRect();
      contentInView = rect.top >= -50 && rect.top <= 100;
    }
    const action = fileViewerKeyAction(e, {
      activeElement: document.activeElement,
      keyboardFocused: keyboardFocusedElement(),
      dialogOpen: isDialogOpen(),
      contentInView,
      tabIds: getAvailableTabs().map(tab => tab.id),
      activeTab,
      hasFindings: canListFindings && findingsCount > 0,
    });
    if (!action) return;
    e.preventDefault();
    switch (action.type) {
      case 'back':
        handleBackClick();
        break;
      case 'findings':
        // Offered only when the loaded file has findings
        if (fileData) void navigate(`/findings?object_id=${fileData.object_id}`, { state: { fromFile: fileData.object_id } });
        break;
      case 'tab':
        handleTabChange(action.id);
        if (action.scroll) fileContentRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start', inline: 'nearest' });
        break;
      default:
        break;
    }
  };

  // Subscribe once and dispatch to the latest handler (it reads the current tab/file state)
  const globalKeyDownRef = useRef(handleGlobalKeyDown);
  useEffect(() => {
    globalKeyDownRef.current = handleGlobalKeyDown;
  });
  const handleBackRef = useRef(handleBackClick);
  useEffect(() => {
    handleBackRef.current = handleBackClick;
  });
  useEffect(() => {
    const listener = (/** @type {KeyboardEvent} */ e) => globalKeyDownRef.current(e);
    window.addEventListener('keydown', listener);
    return () => window.removeEventListener('keydown', listener);
  }, []);

  // ← on a clicked viewer tab goes back to the list; it has to run before Radix's own ← handling (capture phase)
  useEffect(() => {
    /** @param {KeyboardEvent} e */
    const onKeyDownCapture = (e) => {
      if (!clickedTabBack(e, { activeElement: document.activeElement, keyboardFocused: keyboardFocusedElement(), dialogOpen: isDialogOpen() })) return;
      e.preventDefault();
      e.stopPropagation();
      handleBackRef.current();
    };
    window.addEventListener('keydown', onKeyDownCapture, true);
    return () => window.removeEventListener('keydown', onKeyDownCapture, true);
  }, []);

  // Where the action buttons' failures show, under the buttons: the decompile panel puts its own there
  const [noticeSlot, setNoticeSlot] = useState(/** @type {HTMLDivElement | null} */ (null));
  const [downloadError, setDownloadError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));
  const handleDownload = async () => {
    if (!fileData) return;
    setDownloadError(null);
    try {
      // Saved under the file's own name (the server would suggest its object ID)
      const response = await apiFetch(fileSaveUrl(fileData.object_id));
      if (!response.ok) throw await httpError(response);
      const url = URL.createObjectURL(await response.blob());
      const a = document.createElement('a');
      a.href = url;
      a.download = fileData.file_name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60_000);
    } catch (e) {
      setDownloadError(reportFailure(e, "Couldn't download the file"));
    }
  };

  const handleContainerAnalysis = async () => {
    if (!fileData || containerAnalysis.state === 'running') return;
    const controller = new AbortController();
    containerAbortRef.current = controller;
    setContainerAnalysis({ state: 'running' });
    try {
      const response = await apiFetch(`/api/enrichments/container_contents`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ object_id: fileData.object_id }),
        signal: controller.signal,
      });
      if (!response.ok) throw await httpError(response);
      setContainerAnalysis({ state: 'started' });
    } catch (error) {
      if (controller.signal.aborted) return;
      setContainerAnalysis({ state: 'error', failure: reportFailure(error, "Couldn't start the container extraction") });
    }
  };

  /**
   * Ask the agents service to start AGENT's job; while asking, its button is disabled, and a refusal brings the
   * button back with the reason (clicking it again retries).
   * @param {import('./agentRuns').AgentName} agent
   * @param {Record<string, unknown>} body
   * @returns {Promise<boolean>} whether the job started
   */
  const runAgent = async (agent, body) => {
    if (agentRuns[agent].state === 'running') return false;
    setAgentRuns((runs) => ({ ...runs, [agent]: { state: 'running' } }));
    const run = await startAgentRun(agent, body, apiJson);
    if (run.state === 'error') console.error(`Starting ${agent} failed:`, run.message, run.details ?? '');
    setAgentRuns((runs) => ({ ...runs, [agent]: run }));
    return run.state === 'started';
  };

  /** The text the LLM reads: the extracted_text transform's object if there is one, else the (plaintext) file. */
  const textObjectId = () => {
    const extractedTextTransform = fileData?.transforms?.find(transform => transform.type === 'extracted_text');
    return extractedTextTransform ? extractedTextTransform.transform_object_id : fileData?.object_id;
  };

  const handleSummarization = async () => {
    if (!fileData) return;
    await runAgent('text_summarizer', { object_id: textObjectId() });
  };

  const handleCredentialAnalysis = async () => {
    if (!fileData) return;
    await runAgent('llm_credential_analysis', { object_id: textObjectId() });
  };

  const handleDotNetAnalysis = () => {
    // Show confirmation dialog
    setShowConfirmDialog(true);
  };

  const handleConfirmAnalysis = async () => {
    setShowConfirmDialog(false);
    if (!fileData) return;
    if (await runAgent('dotnet_analysis', { object_id: fileData.object_id })) setShowSuccessDialog(true);
  };

  const handleCancelAnalysis = () => {
    setShowConfirmDialog(false);
  };

  const handleTranslation = () => {
    // Show translation dialog
    setShowTranslateDialog(true);
  };

  const handleConfirmTranslation = async () => {
    setShowTranslateDialog(false);
    if (!fileData) return;
    // Always the original file's object_id: the backend finds the text to translate
    await runAgent('translate', { object_id: fileData.object_id, target_language: targetLanguage });
  };

  const handleCancelTranslation = () => {
    setShowTranslateDialog(false);
    setTargetLanguage('English'); // Reset to default
  };

  if (loading) {
    return (
      <div className="flex justify-center items-center h-64">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-600 dark:border-blue-400"></div>
      </div>
    );
  }

  if (error) {
    return (
      <FileInOtherProject objectId={objectId}>
        <ErrorNotice message={error.message} details={error.details} />
      </FileInOtherProject>
    );
  }

  if (!fileData) {
    return (
      <FileInOtherProject objectId={objectId}>
        <div className="text-gray-600 dark:text-gray-400">File not found</div>
      </FileInOtherProject>
    );
  }

  // Get the appropriate back button text
  const getBackButtonText = () => {
    if (isFromFile) {
      return 'Back to Previous File';
    } else if (isFromSearch) {
      return 'Back to Document Search';
    } else if (isFromFindings) {
      return 'Back to Findings';
    }
    return 'Back to Files';
  };

  return (
    <div className="space-y-1">
      {/* Keyboard shortcuts mean nothing on a phone */}
      <div className="hidden md:block rounded-lg bg-blue-50 dark:bg-blue-900/20 border dark:border-gray-700 p-1">
        <p className="text-sm text-blue-600 dark:text-blue-400">
          Use ← to return to file list, ] and [ to switch to the next or previous view, and &apos;f&apos; to jump to findings (if present)
        </p>
      </div>
      <div className="flex justify-between items-center min-w-0">
        <div className="flex flex-col items-start sm:flex-row sm:items-center gap-1 sm:gap-4 min-w-0">
          <button
            type="button"
            onClick={handleBackClick}
            className="shrink-0 flex items-center space-x-2 px-4 py-2 text-gray-600 dark:text-gray-400 hover:text-gray-900 dark:hover:text-gray-200 rounded-lg hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>{getBackButtonText()}</span>
          </button>
          {/* Long names and paths (no spaces to break at) wrap instead of widening the page */}
          <div className="min-w-0">
            <h1 className="text-2xl font-bold text-gray-900 dark:text-gray-100 break-all">{fileData?.file_name}</h1>
            <p className="text-gray-500 dark:text-gray-400 break-all">{fileData?.path}</p>
          </div>
        </div>
      </div>



      <FileDetailsSection
        fileData={fileData}
        setFileData={setFileData}
      />

      <div ref={fileContentRef} id="file-content-section">
        <Card className="bg-white dark:bg-dark-secondary shadow-lg transition-colors">
          <CardHeader className="pb-1 pt-1">
            <div className="flex flex-wrap items-center gap-3 py-3">
              <CardTitle className="text-gray-900 dark:text-gray-100">File Content</CardTitle>
              {canDownload && <button
                onClick={() => void handleDownload()}
                className="flex items-center space-x-2 px-2 py-1 bg-blue-600 dark:bg-blue-500 text-white rounded-lg hover:bg-blue-700 dark:hover:bg-blue-600 transition-colors"
              >
                <Download className="w-4 h-4" />
                <span>Download</span>
              </button>}
              {canListFindings && <button
                onClick={() => void navigate(`/findings?object_id=${fileData.object_id}`, { state: { fromFile: fileData.object_id } })}
                className={`${(fileData.findingsByObjectId_aggregate?.aggregate?.count || 0) > 0
                  ? 'bg-red-600 hover:bg-red-700'
                  : 'bg-gray-600 hover:bg-gray-700'
                  } text-white px-4 py-1.5 rounded-lg transition-colors text-sm font-medium`}
              >
                Findings: {fileData.findingsByObjectId_aggregate?.aggregate?.count || 0}
              </button>}
              {canRunEnrichment && <DecompilePanel fileData={fileData} noticeSlot={noticeSlot} onShowTab={handleTabChange} canDownload={canDownload} />}
              {shouldShowContainerAnalysisButton() && (
                <button
                  type="button"
                  onClick={() => void handleContainerAnalysis()}
                  disabled={containerAnalysis.state === 'running'}
                  aria-busy={containerAnalysis.state === 'running'}
                  className="bg-blue-600 hover:bg-blue-700 disabled:bg-blue-400 disabled:cursor-wait text-white px-4 py-1.5 rounded-lg transition-colors text-sm font-medium"
                >
                  {containerAnalysis.state === 'running' ? 'Starting container extraction…' : 'Extract/Process Container Contents'}
                </button>
              )}
              {containerAnalysis.state === 'started' && (
                <span role="status" className="text-sm text-green-700 dark:text-green-400">Container extraction started</span>
              )}
              {shouldShowSummarizationButton() && (
                <button
                  type="button"
                  onClick={() => void handleSummarization()}
                  disabled={runs.text_summarizer.state === 'running'}
                  aria-busy={runs.text_summarizer.state === 'running'}
                  className="bg-blue-600 hover:bg-blue-700 disabled:bg-blue-400 disabled:cursor-wait text-white px-4 py-1.5 rounded-lg transition-colors text-sm font-medium"
                >
                  {agentButtonLabel(runs.text_summarizer, 'Summarize Document Text (via LLM)')}
                </button>
              )}
              {shouldShowCredentialAnalysisButton() && (
                <button
                  type="button"
                  onClick={() => void handleCredentialAnalysis()}
                  disabled={runs.llm_credential_analysis.state === 'running'}
                  aria-busy={runs.llm_credential_analysis.state === 'running'}
                  className="bg-blue-600 hover:bg-blue-700 disabled:bg-blue-400 disabled:cursor-wait text-white px-4 py-1.5 rounded-lg transition-colors text-sm font-medium"
                >
                  {agentButtonLabel(runs.llm_credential_analysis, 'Extract Credentials (via LLM)')}
                </button>
              )}
              {shouldShowDotNetAnalysisButton() && (
                <button
                  type="button"
                  onClick={handleDotNetAnalysis}
                  disabled={runs.dotnet_analysis.state === 'running'}
                  aria-busy={runs.dotnet_analysis.state === 'running'}
                  className="bg-blue-600 hover:bg-blue-700 disabled:bg-blue-400 disabled:cursor-wait text-white px-4 py-1.5 rounded-lg transition-colors text-sm font-medium"
                >
                  {agentButtonLabel(runs.dotnet_analysis, 'Analyze .NET Assembly (via LLM)')}
                </button>
              )}
              {shouldShowTranslationButton() && (
                <button
                  type="button"
                  onClick={handleTranslation}
                  disabled={runs.translate.state === 'running'}
                  aria-busy={runs.translate.state === 'running'}
                  className="bg-blue-600 hover:bg-blue-700 disabled:bg-blue-400 disabled:cursor-wait text-white px-4 py-1.5 rounded-lg transition-colors text-sm font-medium"
                >
                  {agentButtonLabel(runs.translate, 'Translate Document (via LLM)')}
                </button>
              )}
              {runs.text_summarizer.state === 'started' && (
                <span role="status" className="text-sm text-green-700 dark:text-green-400">Summarization started: results appear here when done</span>
              )}
              {runs.llm_credential_analysis.state === 'started' && (
                <span role="status" className="text-sm text-green-700 dark:text-green-400">Credential extraction started: results appear here when done</span>
              )}
              {runs.translate.state === 'started' && (
                <span role="status" className="text-sm text-green-700 dark:text-green-400">Translation started: results appear here when done</span>
              )}
            </div>
            {/* The AI agents read only what the user may read: say what they will leave out */}
            {(shouldShowSummarizationButton() || shouldShowCredentialAnalysisButton() || shouldShowDotNetAnalysisButton() || shouldShowTranslationButton()) && (
              <AssistantsWarning missing={activeProject?.assistants_missing ?? []} what="The AI agents" className="mb-3" />
            )}
            {/* What failed among the actions above, each in its own box (the decompiler's are placed here too) */}
            <div ref={setNoticeSlot} className="flex flex-col gap-2 pb-3 empty:hidden">
              {downloadError && <ErrorNotice message={downloadError.message} details={downloadError.details} onDismiss={() => setDownloadError(null)} />}
              {containerAnalysis.failure && (
                <ErrorNotice message={containerAnalysis.failure.message} details={containerAnalysis.failure.details} onDismiss={() => setContainerAnalysis({ state: 'idle' })} />
              )}
              {runs.text_summarizer.state === 'error' && (
                <ErrorNotice message={runs.text_summarizer.message} details={runs.text_summarizer.details} onDismiss={() => dismissRun('text_summarizer')} />
              )}
              {runs.llm_credential_analysis.state === 'error' && (
                <ErrorNotice message={runs.llm_credential_analysis.message} details={runs.llm_credential_analysis.details} onDismiss={() => dismissRun('llm_credential_analysis')} />
              )}
              {runs.dotnet_analysis.state === 'error' && (
                <ErrorNotice message={runs.dotnet_analysis.message} details={runs.dotnet_analysis.details} onDismiss={() => dismissRun('dotnet_analysis')} />
              )}
              {runs.translate.state === 'error' && (
                <ErrorNotice message={runs.translate.message} details={runs.translate.details} onDismiss={() => dismissRun('translate')} />
              )}
            </div>
          </CardHeader>
          <CardContent className="pt-1">
            {!canView ? (
              <p role="status" className="text-sm text-gray-600 dark:text-gray-400 py-2">
                Your access to this project doesn&apos;t include file content (files:View).
              </p>
            ) : (
            <Tabs
              value={activeTab}
              onValueChange={handleTabChange}
              className="w-full"
            >
              {/* Wrap instead of widening the page: files can have dozens of enrichment/transform tabs */}
              <TabsList className="bg-white dark:bg-gray-800 border-b border-gray-200 dark:border-gray-700 h-auto min-h-[2.5rem] flex-wrap justify-start">
                {getAvailableTabs().map(tab => (
                  <TabsTrigger
                    key={tab.id}
                    value={tab.id}
                    className="data-[state=active]:bg-white data-[state=active]:text-gray-900 dark:data-[state=active]:bg-gray-800 dark:data-[state=active]:text-gray-100 text-gray-600 dark:text-gray-400 h-9"
                  >
                    <tab.icon className="w-4 h-4 mr-2" />
                    {tab.label}
                  </TabsTrigger>
                ))}

                <div className="ml-2 border-l border-gray-200 dark:border-gray-700 pl-2 flex flex-wrap gap-2">
                  <button
                    onClick={() => void openTextInNewTab(`/api/files/${fileData?.object_id}?raw=True`).catch((e) => setDownloadError(reportFailure(e, "Couldn't show the raw file")))}
                    className="inline-flex items-center justify-center whitespace-nowrap rounded-sm px-3 h-9 text-sm font-medium text-gray-600 dark:text-gray-400 hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors"
                  >
                    <Eye className="w-4 h-4 mr-2" />
                    View Raw
                  </button>

                  {getDownloadableTransforms().map(transform => {
                    const isZipTransform = transform.metadata.file_name && transform.metadata.file_name.endsWith('.zip');
                    // Saving a transform to disk takes files:Download; opening a zip's page doesn't
                    if (!isZipTransform && !canDownload) return null;
                    const buttonText = isZipTransform ? "View" : "Download";
                    const buttonIcon = isZipTransform ? <Eye className="w-4 h-4 mr-2" /> : <Download className="w-4 h-4 mr-2" />;

                    return (
                      <button
                        key={transform.transform_object_id}
                        onClick={() => {
                          if (isZipTransform) {
                            // Navigate to file view page for zip files
                            window.location.href = `/files/${transform.transform_object_id}`;
                          } else {
                            // Download other file types
                            const name = transform.metadata.file_name;
                            downloadFile(fileSaveUrl(transform.transform_object_id), name).catch((e) => setDownloadError(reportFailure(e, "Couldn't download the file")));
                          }
                        }}
                        className="inline-flex items-center justify-center whitespace-nowrap rounded-sm px-3 h-9 text-sm font-medium text-gray-600 dark:text-gray-400 hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors"
                      >
                        {buttonIcon}
                        {buttonText} {transform.metadata.display_title || transform.type}
                      </button>
                    );
                  })}
                </div>
              </TabsList>

              {/* Render tab content */}
              {/* eslint-disable-next-line react-hooks/refs -- the fetched-in-full flags only pick the truncation notice; each fetch also sets state, so this re-renders */}
              {getAvailableTabs().map(tab => (
                <TabsContent key={tab.id} value={tab.id} className="mt-2">
                  {/* Same height for every viewer so switching tabs doesn't make the page jump; each viewer
                      fills it (h-full) and scrolls inside, longer content (markdown) scrolls the frame */}
                  <div className={VIEWER_FRAME}>
                    {renderTabContent(tab)}
                  </div>
                </TabsContent>
              ))}
            </Tabs>
            )}
          </CardContent>
        </Card>
      </div>

      <LinkedFilesSection
        filePath={fileData?.path}
        source={fileData?.source}
        projectId={fileData?.project_id}
      />

      <EnrichmentStatusSection objectId={objectId} />

      {/* Confirmation Dialog */}
      <Dialog open={showConfirmDialog} onOpenChange={setShowConfirmDialog}>
        <div className="text-center">
          <h3 className="text-lg font-semibold mb-4 text-gray-900 dark:text-gray-100">
            Confirm .NET Analysis
          </h3>
          <p className="text-gray-600 dark:text-gray-300 mb-6">
            This could take a bit of time and tokens, continue?
          </p>
          <div className="flex gap-3 justify-center">
            <button
              onClick={handleCancelAnalysis}
              className="px-4 py-2 bg-gray-300 hover:bg-gray-400 text-gray-800 rounded-lg transition-colors"
            >
              No
            </button>
            <button
              onClick={() => void handleConfirmAnalysis()}
              className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg transition-colors"
            >
              Yes
            </button>
          </div>
        </div>
      </Dialog>

      {/* Success Dialog */}
      <Dialog open={showSuccessDialog} onOpenChange={setShowSuccessDialog}>
        <div className="text-center">
          <h3 className="text-lg font-semibold mb-4 text-gray-900 dark:text-gray-100">
            Analysis Started
          </h3>
          <p className="text-gray-600 dark:text-gray-300 mb-6">
            Analysis started, results will appear here when completed
          </p>
          <button
            onClick={() => setShowSuccessDialog(false)}
            className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg transition-colors"
          >
            OK
          </button>
        </div>
      </Dialog>

      {/* Translation Dialog */}
      <Dialog open={showTranslateDialog} onOpenChange={setShowTranslateDialog}>
        <div className="text-center">
          <h3 className="text-lg font-semibold mb-4 text-gray-900 dark:text-gray-100">
            Translate Document
          </h3>
          <p className="text-gray-600 dark:text-gray-300 mb-4">
            Enter the target language for translation:
          </p>
          <input
            type="text"
            value={targetLanguage}
            onChange={(e) => setTargetLanguage(e.target.value)}
            className="w-full px-4 py-2 mb-6 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-800 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
            placeholder="English"
          />
          <div className="flex gap-3 justify-center">
            <button
              onClick={handleCancelTranslation}
              className="px-4 py-2 bg-gray-300 hover:bg-gray-400 text-gray-800 rounded-lg transition-colors"
            >
              Cancel
            </button>
            <button
              onClick={() => void handleConfirmTranslation()}
              className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg transition-colors"
            >
              Translate
            </button>
          </div>
        </div>
      </Dialog>
    </div>
  );
};

export default FileViewer;
