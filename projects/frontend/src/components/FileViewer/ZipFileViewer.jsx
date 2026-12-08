import JSZip from 'jszip';
import { ChevronDown, ChevronRight, FileText, Folder, Search, X } from 'lucide-react';
// NEW: Import useCallback for memoizing the resizing function
import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { reportFailure } from '@/utils/failure';
import MonacoContentViewer from './MonacoViewer';
import { getMonacoLanguage } from './languageMap';
import { entryText } from './zipEntryText.js';
// Archives can hold 100k+ entries; render at most this many children per folder at a time
const CHILDREN_PAGE_SIZE = 500;

/**
 * The archive as a tree. Directories are keyed in their parent's `children` by name plus '/' and files by name, so
 * an entry "a" and a folder "a/" in the same archive don't overwrite each other.
 * @typedef {{name: string, type: 'directory', path: string, children: Record<string, ZipNode>, _sorted?: ZipNode[],
 *   _lname?: string}} ZipDir
 * @typedef {{name: string, type: 'file', path: string, size: number, compressedSize: number,
 *   zipObject: import('jszip').JSZipObject, _lname?: string}} ZipEntry
 * @typedef {ZipDir | ZipEntry} ZipNode
 */

/**
 * Sorted (directories first, then by name) children of a tree node, cached on the node.
 * @param {ZipDir} node
 */
const sortedChildren = (node) => {
    if (!node._sorted) {
        node._sorted = Object.values(node.children).sort((a, b) => {
            if (a.type === 'directory' && b.type !== 'directory') return -1;
            if (a.type !== 'directory' && b.type === 'directory') return 1;
            return a.name.localeCompare(b.name);
        });
    }
    return node._sorted;
};

// Memoized, short-circuiting matcher: does `node` match `term` or contain a match?
// Only nodes that are actually rendered get evaluated.
/** @param {string} term */
const makeMatcher = (term) => {
    /** @type {Map<string, boolean>} */
    const memo = new Map();
    /** @param {ZipNode} node @returns {boolean} */
    const test = (node) => {
        let result = memo.get(node.path);
        if (result !== undefined) return result;
        if (node._lname === undefined) node._lname = node.name.toLowerCase();
        result = node._lname.includes(term) ||
            (node.type === 'directory' && Object.values(node.children).some(test));
        memo.set(node.path, result);
        return result;
    };
    return test;
};

// The ZIP's entries as a folder tree
/** @param {import('jszip')} zipContent @returns {ZipDir} */
const buildZipStructure = (zipContent) => {
    /** @type {ZipDir} */
    const structure = { name: '/', type: 'directory', path: '/', children: {} };
    Object.keys(zipContent.files).forEach(filePath => {
        const file = zipContent.files[filePath];
        if (file.dir) return;
        const pathSegments = filePath.split('/');
        // split() always returns at least one element
        const fileName = /** @type {string} */ (pathSegments.pop());
        let currentFolder = structure;
        let currentPath = '/';
        pathSegments.forEach(segment => {
            if (!segment) return;
            currentPath += segment + '/';
            const key = `${segment}/`;
            let folder = currentFolder.children[key];
            if (folder?.type !== 'directory') {
                folder = {
                    name: segment,
                    type: 'directory',
                    path: currentPath,
                    children: {}
                };
                currentFolder.children[key] = folder;
            }
            currentFolder = folder;
        });
        // JSZip keeps the entry's sizes in an undocumented field
        const sizes = /** @type {{_data?: {uncompressedSize: number, compressedSize: number}}} */ (
            /** @type {unknown} */ (file))._data;
        currentFolder.children[fileName] = {
            name: fileName,
            type: 'file',
            path: filePath,
            size: sizes ? sizes.uncompressedSize : 0,
            compressedSize: sizes ? sizes.compressedSize : 0,
            zipObject: file
        };
    });
    return structure;
};

/** @param {{fileBuffer: ArrayBuffer | null, fileName?: string}} props */
const ZipFileViewer = ({ fileBuffer, fileName }) => {
    const [zipStructure, setZipStructure] = useState(/** @type {ZipDir | null} */ (null));
    const [expandedFolders, setExpandedFolders] = useState(/** @type {Record<string, boolean>} */ ({}));
    const [openFiles, setOpenFiles] = useState(/** @type {ZipEntry[]} */ ([]));
    const [activeTab, setActiveTab] = useState(/** @type {string | null} */ (null));
    const [fileContents, setFileContents] = useState(/** @type {Record<string, string>} */ ({}));
    // Entries shown on their first 10 MB: path -> {canLoadFull}
    // Entries that couldn't be extracted, by path
    const [entryErrors, setEntryErrors] = useState(/** @type {Record<string, import('@/utils/failure').Failure>} */ ({}));
    const [truncatedFiles, setTruncatedFiles] = useState(/** @type {Record<string, {canLoadFull: boolean}>} */ ({}));
    const [loadingFull, setLoadingFull] = useState(/** @type {string | null} */ (null));
    const [loading, setLoading] = useState(true);
    const [extracting, setExtracting] = useState(false);
    const [searchTerm, setSearchTerm] = useState('');
    const deferredSearchTerm = useDeferredValue(searchTerm);
    const [childLimits, setChildLimits] = useState(/** @type {Record<string, number>} */ ({}));
    const [error, setError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));

    const fileExplorerRef = useRef(/** @type {HTMLDivElement | null} */ (null));
    const searchInputRef = useRef(/** @type {HTMLInputElement | null} */ (null));

    // --- RESIZING LOGIC START ---
    const [sidebarWidth, setSidebarWidth] = useState(256); // Default width (w-64 is 16rem = 256px)
    const isResizing = useRef(false);
    const minSidebarWidth = 150; // Minimum width for the sidebar
    const maxSidebarWidth = 800; // Maximum width for the sidebar

    // This function handles the mouse down event on the resizer handle
    const startResizing = useCallback(() => {
        isResizing.current = true;

        /** @param {MouseEvent} mouseMoveEvent */
        const handleMouseMove = (mouseMoveEvent) => {
            // The sidebar is gone if the viewer unmounted mid-drag
            const sidebar = fileExplorerRef.current;
            if (isResizing.current && sidebar) {
                // Calculate the new width based on mouse movement
                let newWidth = mouseMoveEvent.clientX - sidebar.getBoundingClientRect().left;

                // Clamp the width between min and max values
                if (newWidth < minSidebarWidth) newWidth = minSidebarWidth;
                if (newWidth > maxSidebarWidth) newWidth = maxSidebarWidth;

                setSidebarWidth(newWidth);
            }
        };

        const stopResizing = () => {
            isResizing.current = false;
            // Clean up event listeners
            window.removeEventListener('mousemove', handleMouseMove);
            window.removeEventListener('mouseup', stopResizing);
            // Manually trigger a resize event for Monaco Editor to adjust its layout
            window.dispatchEvent(new Event('resize'));
        };

        // Attach listeners to the window to capture mouse movement anywhere on the page
        window.addEventListener('mousemove', handleMouseMove);
        window.addEventListener('mouseup', stopResizing);
    }, []);

    // Keyboard resizing for the sidebar handle
    /** @param {import('react').KeyboardEvent} e */
    const handleResizerKeyDown = (e) => {
        const step = e.shiftKey ? 50 : 10;
        if (e.key === 'ArrowLeft') {
            e.preventDefault();
            setSidebarWidth(w => Math.max(minSidebarWidth, w - step));
        } else if (e.key === 'ArrowRight') {
            e.preventDefault();
            setSidebarWidth(w => Math.min(maxSidebarWidth, w + step));
        }
    };
    // --- RESIZING LOGIC END ---


    // Force layout updates when active tab changes
    useEffect(() => {
        if (!activeTab) return undefined;
        const timer = setTimeout(() => {
            window.dispatchEvent(new Event('resize'));
        }, 50);

        return () => clearTimeout(timer);
    }, [activeTab]);

    // Force layout again, a few times, while a newly loaded file's content settles
    useEffect(() => {
        if (!activeTab || !fileContents[activeTab]) return undefined;
        const timers = [50, 100, 150, 250, 300, 400, 500].map(delay =>
            setTimeout(() => {
                window.dispatchEvent(new Event('resize'));
            }, delay)
        );

        return () => timers.forEach(timer => clearTimeout(timer));
    }, [activeTab, fileContents]);

    // Load and process the ZIP file
    useEffect(() => {
        const loadZipContents = async () => {
            try {
                setLoading(true);

                if (!fileBuffer) {
                    throw new Error('No file data available');
                }

                const zip = new JSZip();
                const content = await zip.loadAsync(fileBuffer);

                const structure = buildZipStructure(content);
                setZipStructure(structure);
                setExpandedFolders({ '/': true });

                setLoading(false);
            } catch (err) {
                setError(reportFailure(err, "Couldn't open the ZIP file"));
                setLoading(false);
            }
        };

        void loadZipContents();
    }, [fileBuffer]);

    // Make sure Monaco editor relayouts after the active file changes. (This used to also
    // re-dispatch 'resize' from inside a 'resize' listener, which recursed until the stack overflowed.)
    useEffect(() => {
        if (!activeTab) return undefined;
        const timer = setTimeout(() => window.dispatchEvent(new Event('resize')), 50);
        return () => clearTimeout(timer);
    }, [activeTab]);

    /** @param {string} path */
    const toggleFolder = (path) => {
        setExpandedFolders(prev => ({ ...prev, [path]: !prev[path] }));
    };
    /** @param {ZipEntry} file */
    const openFile = async (file) => {
        if (!openFiles.find(f => f.path === file.path)) {
            setOpenFiles([...openFiles, file]);
        }
        setActiveTab(file.path);
        if (!(file.path in fileContents) && !(file.path in entryErrors)) {
            try {
                setExtracting(true);
                const zipObject = file.zipObject;
                const isBinary = isLikelyBinaryFile(file.name);
                if (isBinary) {
                    setFileContents(prev => ({ ...prev, [file.path]: `Binary file content cannot be displayed. File size: ${formatFileSize(file.size)}` }));
                } else {
                    // Large entries open on their first 10 MB ("Load full file" in the status bar shows the rest)
                    const shown = entryText(await zipObject.async('uint8array'));
                    setFileContents(prev => ({ ...prev, [file.path]: shown.text }));
                    if (shown.truncated) {
                        setTruncatedFiles(prev => ({ ...prev, [file.path]: { canLoadFull: shown.canLoadFull } }));
                    }
                }
                setExtracting(false);
            } catch (err) {
                const failure = reportFailure(err, `Couldn't extract ${file.name} from the ZIP file`);
                setEntryErrors(prev => ({ ...prev, [file.path]: failure }));
                setExtracting(false);
            }
        }
    };
    /** @param {ZipEntry} file */
    const loadFullFile = async (file) => {
        if (loadingFull) return;
        setLoadingFull(file.path);
        try {
            const shown = entryText(await file.zipObject.async('uint8array'), true);
            setFileContents(prev => ({ ...prev, [file.path]: shown.text }));
            setTruncatedFiles(prev => {
                const next = { ...prev };
                delete next[file.path];
                return next;
            });
        } catch (err) {
            console.error('Error extracting file:', err);
        } finally {
            setLoadingFull(null);
        }
    };
    /** @param {string} path @param {import('react').MouseEvent} e */
    const closeTab = (path, e) => {
        e.stopPropagation();
        const newOpenFiles = openFiles.filter(f => f.path !== path);
        setOpenFiles(newOpenFiles);
        if (activeTab === path) {
            setActiveTab(newOpenFiles.length > 0 ? newOpenFiles[newOpenFiles.length - 1].path : null);
        }
    };
    /** @param {number} size */
    const formatFileSize = (size) => {
        if (size < 1024) return `${size} B`;
        if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
        return `${(size / (1024 * 1024)).toFixed(1)} MB`;
    };
    /** @param {string} fileName */
    const isLikelyBinaryFile = (fileName) => {
        const binaryExtensions = ['.pdf', '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.ico', '.svg', '.exe', '.dll', '.so', '.dylib', '.bin', '.dat', '.db', '.sqlite', '.mp3', '.mp4', '.avi', '.mov', '.wmv', '.flv', '.wav', '.ogg', '.zip', '.rar', '.7z', '.tar', '.gz', '.bz2', '.xz', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx'];
        const ext = '.' + (fileName.split('.').pop() ?? '').toLowerCase();
        return binaryExtensions.includes(ext);
    };
    /** @param {import('react').ChangeEvent<HTMLInputElement>} e */
    const handleSearchChange = (e) => {
        setSearchTerm(e.target.value);
    };
    useEffect(() => {
        /** @param {KeyboardEvent} e */
        const handleKeyDown = (e) => {
            if ((e.ctrlKey || e.metaKey) && e.key === 'f') {
                e.preventDefault();
                searchInputRef.current?.focus();
            }
        };
        window.addEventListener('keydown', handleKeyDown);
        return () => window.removeEventListener('keydown', handleKeyDown);
    }, []);
    const searchLower = deferredSearchTerm.toLowerCase();
    const searchMatcher = useMemo(
        () => (zipStructure && searchLower ? makeMatcher(searchLower) : null),
        [zipStructure, searchLower]
    );
    /** @param {ZipDir} node @param {number} level */
    const renderChildren = (node, level) => {
        const children = searchMatcher
            ? sortedChildren(node).filter(searchMatcher)
            : sortedChildren(node);
        const limit = childLimits[node.path] || CHILDREN_PAGE_SIZE;
        const shown = children.slice(0, limit).map(child => renderFileTree(child, level));
        if (children.length > limit) {
            shown.push(
                <button
                    type="button"
                    key={`${node.path}__more`}
                    className="block w-full text-left py-1 text-xs text-blue-600 dark:text-blue-400 cursor-pointer hover:underline"
                    style={{ paddingLeft: `${level * 12 + 8}px` }}
                    onClick={() => setChildLimits(prev => ({ ...prev, [node.path]: limit + CHILDREN_PAGE_SIZE * 2 }))}
                >
                    Show more ({(children.length - limit).toLocaleString()} more entries)
                </button>
            );
        }
        return shown;
    };
    /** @param {ZipNode} node @param {number} [level] @returns {import('react').ReactElement | null} */
    const renderFileTree = (node, level = 0) => {
        if (searchMatcher && !searchMatcher(node)) return null;
        if (node.type === 'directory') {
            const isExpanded = expandedFolders[node.path] || false;
            return (
                <div key={node.path} className="file-tree-node">
                    <button type="button" aria-expanded={isExpanded} className={`flex w-full text-left items-center cursor-pointer py-1 hover:bg-gray-100 dark:hover:bg-gray-700 pl-2 ${searchLower && node.name.toLowerCase().includes(searchLower) ? 'bg-yellow-100 dark:bg-yellow-900/30' : ''}`} style={{ paddingLeft: `${level * 12 + 4}px` }} onClick={() => toggleFolder(node.path)}>
                        {isExpanded ? <ChevronDown className="w-4 h-4 text-gray-500 dark:text-gray-400 mr-1" /> : <ChevronRight className="w-4 h-4 text-gray-500 dark:text-gray-400 mr-1" />}
                        <Folder className={`w-4 h-4 mr-2 ${isExpanded ? 'text-blue-500' : 'text-gray-500 dark:text-gray-400'}`} />
                        <span className="text-sm truncate text-gray-900 dark:text-gray-200">{node.name}</span>
                    </button>
                    {isExpanded && node.children && Object.keys(node.children).length > 0 && (
                        <div className="directory-contents">
                            {renderChildren(node, level + 1)}
                        </div>
                    )}
                </div>
            );
        } else {
            return (
                <button type="button" key={node.path} className={`flex w-full text-left items-center cursor-pointer py-1 hover:bg-gray-100 dark:hover:bg-gray-700 pl-2 ${activeTab === node.path ? 'bg-blue-100 dark:bg-blue-900/50' : searchLower && node.name.toLowerCase().includes(searchLower) ? 'bg-yellow-100 dark:bg-yellow-900/30' : ''}`} style={{ paddingLeft: `${level * 12 + 8}px` }} onClick={() => void openFile(node)}>
                    <FileText className="w-4 h-4 text-gray-500 dark:text-gray-400 mr-2" />
                    <span className="text-sm truncate text-gray-900 dark:text-gray-200">{node.name}</span>
                    <span className="text-xs text-gray-500 dark:text-gray-400 ml-2">{formatFileSize(node.size)}</span>
                </button>
            );
        }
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
            <ErrorNotice variant="banner" message={error.message} details={error.details} />
        );
    }

    return (
        <div className="flex flex-col h-full border dark:border-gray-700 rounded-lg overflow-hidden">
            <div className="text-sm font-medium px-4 py-2 bg-gray-100 dark:bg-gray-800 border-b dark:border-gray-700 flex justify-between items-center text-gray-900 dark:text-gray-200">
                <span>ZIP Explorer: {fileName}</span>
                <div className="relative">
                    <Search className="w-4 h-4 absolute left-2 top-1/2 transform -translate-y-1/2 text-gray-400" />
                    <input
                        ref={searchInputRef}
                        type="text"
                        placeholder="Search for files..."
                        value={searchTerm}
                        onChange={handleSearchChange}
                        className="pl-8 pr-4 py-1 text-sm bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-200 border border-gray-300 dark:border-gray-600 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500"
                    />
                </div>
            </div>

            <div className="flex flex-1 overflow-hidden">
                {/* File Explorer Sidebar */}
                {/* MODIFIED: Replaced w-64 with inline style for dynamic width. Added flex-shrink-0 */}
                <div
                    ref={fileExplorerRef}
                    style={{ width: `${sidebarWidth}px` }}
                    className="flex-shrink-0 bg-white dark:bg-gray-900 overflow-y-auto"
                >
                    {zipStructure && (
                        <div className="py-2">
                            {renderChildren(zipStructure, 0)}
                        </div>
                    )}
                </div>

                {/* NEW: Resizer Handle */}
                <button
                    type="button"
                    aria-label="Resize file explorer (Left/Right arrow keys)"
                    onMouseDown={startResizing}
                    onKeyDown={handleResizerKeyDown}
                    className="w-1.5 cursor-col-resize flex-shrink-0 bg-gray-200 dark:bg-gray-700 hover:bg-blue-500 focus:bg-blue-500 focus:outline-none transition-colors"
                />

                {/* Content Area */}
                {/* MODIFIED: Removed border-r as the resizer now provides the visual separation */}
                <div className="flex-1 flex flex-col overflow-hidden">
                    {/* Tabs */}
                    {openFiles.length > 0 ? (
                        <>
                            <div className="flex overflow-x-auto bg-white dark:bg-gray-800 border-b dark:border-gray-700">
                                {openFiles.map(file => (
                                    <div
                                        key={file.path}
                                        className={`flex items-center text-sm border-r dark:border-gray-700 max-w-xs ${activeTab === file.path
                                                ? 'bg-white dark:bg-gray-900 text-blue-600 dark:text-blue-400 border-b-2 border-b-blue-500'
                                                : 'bg-gray-100 dark:bg-gray-800 hover:bg-gray-200 dark:hover:bg-gray-700 text-gray-900 dark:text-gray-200'
                                            }`}
                                    >
                                        <button
                                            type="button"
                                            className="truncate pl-3 py-2 text-left cursor-pointer"
                                            onClick={() => setActiveTab(file.path)}
                                        >
                                            {file.name}
                                        </button>
                                        <button
                                            type="button"
                                            aria-label={`Close ${file.name}`}
                                            className="ml-2 pr-3 py-2 flex-shrink-0 text-gray-500 dark:text-gray-400 hover:text-gray-700 dark:hover:text-gray-300"
                                            onClick={(e) => closeTab(file.path, e)}
                                        >
                                            <X className="w-4 h-4" />
                                        </button>
                                    </div>
                                ))}
                            </div>

                            {/* File Content */}
                            <div className="flex-1 overflow-hidden">
                                {extracting ? (
                                    <div className="flex items-center justify-center h-full bg-gray-50 dark:bg-gray-900">
                                        <div className="flex flex-col items-center">
                                            <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-600 dark:border-blue-400 mb-2"></div>
                                            <p className="text-gray-600 dark:text-gray-400">Extracting file...</p>
                                        </div>
                                    </div>
                                ) : (
                                    <div className="h-full">
                                        {openFiles.map(file => (
                                            <div
                                                key={file.path}
                                                style={{
                                                    height: '100%',
                                                    display: activeTab === file.path ? 'block' : 'none'
                                                }}
                                            >
                                                {entryErrors[file.path] ? (
                                                    <ErrorNotice
                                                        variant="banner"
                                                        className="m-4"
                                                        message={entryErrors[file.path].message}
                                                        details={entryErrors[file.path].details}
                                                    />
                                                ) : (
                                                    <MonacoContentViewer
                                                        content={fileContents[file.path] ?? 'Loading file content...'}
                                                        language={getMonacoLanguage(file.name || '')}
                                                        onLanguageChange={() => { }}
                                                        showLanguageSelect={false}
                                                        isTruncated={!!truncatedFiles[file.path]}
                                                        onShowFullContent={truncatedFiles[file.path]?.canLoadFull ? () => void loadFullFile(file) : null}
                                                        isLoadingFullContent={loadingFull === file.path}
                                                        key={`${file.path}-${file.path in fileContents}`}
                                                    />
                                                )}
                                            </div>
                                        ))}
                                    </div>
                                )}
                            </div>
                        </>
                    ) : (
                        <div className="flex items-center justify-center h-full bg-gray-50 dark:bg-gray-900 text-gray-500 dark:text-gray-400">
                            <p>Select a file from the explorer to view its contents</p>
                        </div>
                    )}
                </div>
            </div>
        </div>
    );
};

export default ZipFileViewer;
