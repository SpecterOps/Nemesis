import { apiFetch } from '@/utils/api';
import { reportFailure } from '@/utils/failure';
import ErrorNotice from '@/components/shared/ErrorNotice';
import { ChevronDown, FileText, Filter, Loader2, Search } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { wildcardToLike } from '@/utils/likePattern';
import { useUser } from '@/contexts/UserContext';
import { hasSearchFilters, readSearchFilters, writeSearchParams } from '@/utils/searchState';

// Bounds on what one search result renders, whatever the size of the matched chunk
const MAX_SNIPPET_LINE_CHARS = 400;
const MAX_LISTED_LINE_NUMBERS = 20;

/**
 * One search hit as the results list renders it.
 * @typedef {{object_id: string, file_name: string, file_path: string, content_preview: string, file_type: string,
 *   agent_id: string | null, source: string | null, matched_lines: number[], total_matches: number,
 *   timestamp: string}} SearchResult
 */
/**
 * One search_documents row (a matched chunk) as Hasura returns it.
 * @typedef {{object_id: string, chunk_number: number, content: string | null, file_name: string, path: string,
 *   extension: string | null, agent_id: string | null, source: string | null, timestamp: string}} SearchDocumentRow
 */

const DocumentSearch = () => {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  // A result's file page reads the file with files:List: without it the name is plain text
  const { can } = useUser();
  const canOpenFile = can('files:List');
  // The inputs update immediately; the URL and the search follow 300ms later
  const [searchQuery, setSearchQuery] = useState(() => searchParams.get('q') || '');
  const [filters, setFilters] = useState(() => readSearchFilters(searchParams));
  const [debouncedQuery, setDebouncedQuery] = useState(searchQuery);
  const [debouncedFilters, setDebouncedFilters] = useState(filters);
  const [isAdvancedOpen, setIsAdvancedOpen] = useState(() => hasSearchFilters(filters));
  const [searchResults, setSearchResults] = useState(/** @type {SearchResult[]} */ ([]));
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(/** @type {import('@/utils/failure').Failure | null} */ (null));
  // The URL this page last wrote, to tell its own updates from back/forward navigation
  const writtenParams = useRef(searchParams.toString());

  // Debounce: run the search and record query + filters in the URL (replace, so typing adds no history)
  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedQuery(searchQuery);
      setDebouncedFilters(filters);
      const next = writeSearchParams(searchQuery, filters).toString();
      if (next !== writtenParams.current) {
        writtenParams.current = next;
        setSearchParams(new URLSearchParams(next), { replace: true });
      }
    }, 300);

    return () => clearTimeout(timer);
  }, [searchQuery, filters, setSearchParams]);

  // Back/forward (or a link) changed the URL: load its query and filters
  useEffect(() => {
    const current = searchParams.toString();
    if (current === writtenParams.current) return;
    writtenParams.current = current;
    const query = searchParams.get('q') || '';
    const nextFilters = readSearchFilters(searchParams);
    setSearchQuery(query);
    setDebouncedQuery(query);
    setFilters(nextFilters);
    setDebouncedFilters(nextFilters);
  }, [searchParams]);

  const convertWildcardToLike = (/** @type {string} */ pattern) => {
    if (!pattern) return '%';

    return wildcardToLike(pattern);
  };


  const getSearchTerms = (/** @type {string} */ query) => {
    /** @type {string[]} */
    const terms = [];
    let currentTerm = '';
    let inQuotes = false;

    for (let i = 0; i < query.length; i++) {
      const char = query[i];

      if (char === '"') {
        inQuotes = !inQuotes;
        if (!inQuotes && currentTerm) {
          terms.push(currentTerm.trim());
          currentTerm = '';
        }
      } else if (char === ' ' && !inQuotes) {
        if (currentTerm) {
          terms.push(currentTerm.trim());
          currentTerm = '';
        }
      } else {
        currentTerm += char;
      }
    }

    if (currentTerm) {
      terms.push(currentTerm.trim());
    }

    return terms.filter(term => term.length > 0);
  };

  const formatSearchQuery = (/** @type {string} */ query) => {
    return query.trim().replace(/\s+/g, ' ');
  };

  const getContextSnippet = (/** @type {string} */ content, /** @type {string[]} */ searchTerms) => {
    const lines = content.split('\n');
    /** @type {Set<number>} */
    const matchedLines = new Set();
    const contextLines = 2;
    const maxTotalLines = 10;

    lines.forEach((line, index) => {
      const lowerLine = line.toLowerCase();
      if (searchTerms.some(term => {
        if (term.includes(' ')) {
          return lowerLine.includes(term.toLowerCase());
        } else {
          return lowerLine.includes(term.toLowerCase());
        }
      })) {
        for (let i = Math.max(0, index - contextLines); i <= Math.min(lines.length - 1, index + contextLines); i++) {
          matchedLines.add(i);
        }
      }
    });

    let sortedLines = Array.from(matchedLines).sort((a, b) => a - b);
    let totalMatchGroups = Math.ceil(maxTotalLines / (2 * contextLines + 1));
    if (sortedLines.length > maxTotalLines) {
      /** @type {number[][]} */
      let groups = [];
      /** @type {number[]} */
      let currentGroup = [];

      for (let i = 0; i < sortedLines.length; i++) {
        if (i > 0 && sortedLines[i] > sortedLines[i - 1] + contextLines + 1) {
          groups.push(currentGroup);
          currentGroup = [];
        }
        currentGroup.push(sortedLines[i]);
      }
      if (currentGroup.length > 0) {
        groups.push(currentGroup);
      }

      sortedLines = groups.slice(0, totalMatchGroups)
        .flatMap(group => group);
    }
    // A single group can still span thousands of lines (e.g. a chunk where every line matches):
    // never render more than maxTotalLines lines per result.
    sortedLines = sortedLines.slice(0, maxTotalLines);

    // Very long lines (minified files, binary-ish text) are clipped around the first match
    const clipLine = (/** @type {string} */ line) => {
      if (line.length <= MAX_SNIPPET_LINE_CHARS) return line;
      const lower = line.toLowerCase();
      const hit = searchTerms
        .map(term => lower.indexOf(term.toLowerCase()))
        .filter(pos => pos >= 0)
        .reduce((min, pos) => Math.min(min, pos), Infinity);
      const start = Number.isFinite(hit) ? Math.max(0, hit - MAX_SNIPPET_LINE_CHARS / 2) : 0;
      const end = Math.min(line.length, start + MAX_SNIPPET_LINE_CHARS);
      return `${start > 0 ? '...' : ''}${line.slice(start, end)}${end < line.length ? '...' : ''}`;
    };

    let snippet = '';
    let lastLine = -1;
    sortedLines.forEach(lineNum => {
      if (lastLine !== -1 && lineNum > lastLine + 1) {
        snippet += '\n...\n';
      }
      snippet += clipLine(lines[lineNum]) + '\n';
      lastLine = lineNum;
    });

    if (matchedLines.size > sortedLines.length) {
      snippet += '\n... (additional matches truncated)';
    }

    return {
      snippet: snippet.trim(),
      matchedLineNumbers: sortedLines.map(i => i + 1),
      totalMatches: matchedLines.size
    };
  };

  // Effect to perform search when debouncedQuery changes
  useEffect(() => {
    const performSearch = async () => {
      if (!debouncedQuery.trim()) {
        setSearchResults([]);
        return;
      }

      setLoading(true);
      setError(null);

      try {
        const now = new Date();
        let startDate = null;
        let endDate = null;

        if (debouncedFilters.dateRange !== 'any') {
          endDate = now;
          startDate = new Date();
          switch (debouncedFilters.dateRange) {
            case 'day':
              startDate.setDate(now.getDate() - 1);
              break;
            case 'week':
              startDate.setDate(now.getDate() - 7);
              break;
            case 'month':
              startDate.setMonth(now.getMonth() - 1);
              break;
            default:
              break;
          }
        }

        const query = {
          query: `
            query SearchDocuments($searchQuery: String!, $pathPattern: String!, $sourcePattern: String!, $agentPattern: String!, $startDate: timestamptz, $endDate: timestamptz) {
              search_documents(
                args: {
                  search_query: $searchQuery,
                  path_pattern: $pathPattern,
                  source_pattern: $sourcePattern,
                  agent_pattern: $agentPattern,
                  start_date: $startDate,
                  end_date: $endDate,
                  max_results: 100
                }
              ) {
                object_id
                chunk_number
                content
                file_name
                path
                extension
                agent_id
                source
                timestamp
              }
            }
          `,
          variables: {
            searchQuery: formatSearchQuery(debouncedQuery),
            pathPattern: convertWildcardToLike(debouncedFilters.pathPattern),
            sourcePattern: convertWildcardToLike(debouncedFilters.sourcePattern),
            agentPattern: convertWildcardToLike(debouncedFilters.agentPattern),
            startDate: startDate?.toISOString() || null,
            endDate: endDate?.toISOString() || null
          }
        };

        const response = await apiFetch('/hasura/v1/graphql', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(query)
        });

        if (!response.ok) {
          throw new Error(`Network response error: ${response.status}`);
        }

        const data = await response.json();
        if (data.errors) {
          throw new Error(data.errors[0].message);
        }

        const searchTerms = getSearchTerms(debouncedQuery);
        const processedResults = data.data.search_documents.map((/** @type {SearchDocumentRow} */ result) => {
          const { snippet, matchedLineNumbers, totalMatches } = getContextSnippet(result.content ?? '', searchTerms);

          return {
            object_id: result.object_id,
            file_name: result.file_name,
            file_path: result.path,
            content_preview: snippet,
            file_type: (result.extension ?? '').toUpperCase(),
            agent_id: result.agent_id,
            source: result.source,
            matched_lines: matchedLineNumbers,
            total_matches: totalMatches,
            timestamp: result.timestamp
          };
        });

        setSearchResults(processedResults);
      } catch (err) {
        setError(reportFailure(err, 'Search failed'));
      } finally {
        setLoading(false);
      }
    };

    void performSearch();
  }, [debouncedQuery, debouncedFilters]);

  const highlightMatchedText = (/** @type {string} */ text, /** @type {string} */ query) => {
    if (!query.trim()) return text;

    const searchTerms = getSearchTerms(query);
    /** @type {import('react').ReactNode[]} */
    const parts = [];

    const patterns = searchTerms.map(term => {
      if (term.includes(' ')) {
        return term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      } else {
        return `\\b${term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`;
      }
    });

    const regex = new RegExp(`(${patterns.join('|')})`, 'gi');

    text.split(regex).forEach((part, i) => {
      if (searchTerms.some(term => part.toLowerCase() === term.toLowerCase())) {
        parts.push(
          // eslint-disable-next-line react/no-array-index-key -- pieces of one string, always rebuilt together: the position is their identity
          <span key={i} className="bg-teal-300 dark:bg-green-700 bg-opacity-70">{part}</span>

        );
      } else {
        parts.push(part);
      }
    });

    return <span>{parts}</span>;
  };

  return (
    <div className="max-w-8xl mx-auto">
      <div className="flex gap-2 mb-6">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400 dark:text-gray-500 w-5 h-5" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder='Search documents... (use quotes for exact phrases: "example phrase")'
            className="w-full pl-10 pr-4 py-2 bg-white dark:bg-dark-secondary border dark:border-gray-700 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-blue-500 dark:text-gray-200 transition-colors"
          />
        </div>
        <button
          type="button"
          onClick={() => setIsAdvancedOpen(!isAdvancedOpen)}
          aria-label="Advanced search filters"
          aria-expanded={isAdvancedOpen}
          className="flex items-center gap-1 px-4 py-2 border dark:border-gray-700 rounded-lg hover:bg-gray-50 dark:hover:bg-gray-800 dark:text-gray-300 transition-colors"
        >
          <Filter className="w-4 h-4" />
          <ChevronDown className="w-4 h-4" />
        </button>
      </div>

      {isAdvancedOpen && (
        <div className="mt-4 p-4 border dark:border-gray-700 rounded-lg bg-gray-50 dark:bg-gray-800 transition-colors mb-6">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div>
              <label htmlFor="search-filter-pathPattern" className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                Path Pattern
              </label>
              <input
                type="text"
                id="search-filter-pathPattern"
                value={filters.pathPattern}
                onChange={(e) => setFilters({ ...filters, pathPattern: e.target.value })}
                placeholder="e.g., *.py"
                className="w-full p-2 border dark:border-gray-700 rounded bg-white dark:bg-dark-secondary dark:text-gray-300 transition-colors"
              />
            </div>
            <div>
              <label htmlFor="search-filter-sourcePattern" className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                Source
              </label>
              <input
                type="text"
                id="search-filter-sourcePattern"
                value={filters.sourcePattern}
                onChange={(e) => setFilters({ ...filters, sourcePattern: e.target.value })}
                placeholder="e.g., host://* or https://*"
                className="w-full p-2 border dark:border-gray-700 rounded bg-white dark:bg-dark-secondary dark:text-gray-300 transition-colors"
              />
            </div>
            <div>
              <label htmlFor="search-filter-agentPattern" className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                Agent ID
              </label>
              <input
                type="text"
                id="search-filter-agentPattern"
                value={filters.agentPattern}
                onChange={(e) => setFilters({ ...filters, agentPattern: e.target.value })}
                placeholder="e.g., agent.*"
                className="w-full p-2 border dark:border-gray-700 rounded bg-white dark:bg-dark-secondary dark:text-gray-300 transition-colors"
              />
            </div>
            <div>
              <label htmlFor="search-filter-dateRange" className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                Date Range
              </label>
              <select
                id="search-filter-dateRange"
                value={filters.dateRange}
                onChange={(e) => setFilters({ ...filters, dateRange: e.target.value })}
                className="w-full p-2 border dark:border-gray-700 rounded bg-white dark:bg-dark-secondary dark:text-gray-300 transition-colors"
              >
                <option value="any">Any Time</option>
                <option value="day">Past 24 Hours</option>
                <option value="week">Past Week</option>
                <option value="month">Past Month</option>
              </select>
            </div>
          </div>
        </div>
      )}

      {error && (
        <ErrorNotice className="mb-6" message={error.message} details={error.details} />
      )}

      {loading && (
        <div className="flex justify-center py-8">
          <Loader2 className="h-8 w-8 animate-spin text-blue-600 dark:text-blue-400" />
        </div>
      )}

      {!loading && searchResults.length > 0 && (
        <div className="space-y-2">
          {searchResults.map((result) => (
            <div key={result.object_id} className="bg-white dark:bg-dark-secondary rounded-lg shadow p-4">
              <div className="flex items-start gap-3">
                <FileText className="w-4 h-5 text-gray-400 dark:text-gray-500 mt-1" />
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 mb-1">
                    {canOpenFile ? (
                      <h3 className="text-lg font-medium text-blue-600 dark:text-blue-400 min-w-0 break-all">
                        <button
                          type="button"
                          onClick={() => void navigate(`/files/${result.object_id}`, {
                            state: { from: 'search', returnTo: `/search${searchParams.toString() ? `?${searchParams}` : ''}` }
                          })}
                          className="text-left cursor-pointer hover:underline"
                        >
                          {result.file_name}
                        </button>
                      </h3>
                    ) : (
                      <h3 className="text-lg font-medium text-gray-900 dark:text-gray-100 min-w-0 break-all">{result.file_name}</h3>
                    )}
                    <span className="text-sm text-gray-500 dark:text-gray-400">
                      {result.file_type}
                    </span>
                  </div>
                  <p className="text-sm text-gray-600 dark:text-gray-400 mb-2 break-all">
                    {result.file_path}
                  </p>
                  <pre className="bg-gray-300 dark:bg-gray-800 p-3 rounded-lg text-sm font-mono whitespace-pre-wrap break-all text-gray-800 dark:text-gray-200 transition-colors">
                    {highlightMatchedText(result.content_preview, debouncedQuery)}
                  </pre>
                  <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-gray-500 dark:text-gray-400">
                    <span>Source: {result.source || 'Unknown'}</span>
                    <span>Agent ID: {result.agent_id}</span>
                    <span>
                      {new Date(result.timestamp).toLocaleDateString()}
                    </span>
                    <span>
                      Matches on lines: {result.matched_lines.slice(0, MAX_LISTED_LINE_NUMBERS).join(', ')}
                      {result.matched_lines.length > MAX_LISTED_LINE_NUMBERS ? ', ...' : ''}
                    </span>
                    <span>
                      Total matches: {result.total_matches}
                    </span>
                  </div>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {!loading && searchQuery && searchResults.length === 0 && (
        <div className="text-center py-8 text-gray-500 dark:text-gray-400">
          No results found for &quot;{searchQuery}&quot;
        </div>
      )}
    </div>
  );
};

export default DocumentSearch;
