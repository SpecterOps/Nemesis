package scanner

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/praetorian-inc/titus"
	"github.com/praetorian-inc/titus/pkg/enum"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/specterops/nemesis/titus-scanner/internal/logsafe"
	"github.com/specterops/nemesis/titus-scanner/internal/models"
)

// Options configures the scanning behavior.
type Options struct {
	SnippetLength         int
	MaxFileSizeMB         int
	MaxMatchesPerFile     int
	ExtractArchives       bool
	ExtractMaxFileSizeMB  int
	ExtractMaxTotalSizeMB int
	ExtractMaxDepth       int
	// Validator checks found secrets against their providers' APIs (outside Nemesis). Nil: validation is off for the
	// deployment. A scan validates only when it is asked to (the message's validate_secrets flag) and this is set.
	Validator MatchValidator
}

// MatchValidator checks one match against its provider (titus' validator.Engine).
type MatchValidator interface {
	ValidateAsync(ctx context.Context, match *types.Match) <-chan *types.ValidationResult
}

// Scanner applies secret-detection rules to file content using the Titus library.
type Scanner struct {
	titusScanner *titus.Scanner
	opts         Options
}

// New creates a Scanner with the given Titus scanner and options.
func New(ts *titus.Scanner, opts Options) *Scanner {
	if opts.SnippetLength <= 0 {
		opts.SnippetLength = 512
	}
	return &Scanner{
		titusScanner: ts,
		opts:         opts,
	}
}

// Close releases scanner resources.
func (s *Scanner) Close() error {
	if s.titusScanner != nil {
		return s.titusScanner.Close()
	}
	return nil
}

// RuleCount returns the number of loaded detection rules.
func (s *Scanner) RuleCount() int {
	if s.titusScanner != nil {
		return s.titusScanner.RuleCount()
	}
	return 0
}

// archiveExtensions maps file extensions to whether they are supported archive formats.
// Document formats (xlsx, docx, pptx, pdf, etc.) are intentionally excluded
// because Nemesis handles those via the document_conversion service.
var archiveExtensions = map[string]bool{
	".zip":    true,
	".jar":    true,
	".war":    true,
	".ear":    true,
	".apk":    true,
	".ipa":    true,
	".xpi":    true,
	".crx":    true,
	".tar":    true,
	".tar.gz": true,
	".tgz":    true,
	".7z":     true,
}

// getExtension returns the file extension, with special handling for .tar.gz.
func getExtension(path string) string {
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".tar.gz") {
		return ".tar.gz"
	}
	return strings.ToLower(filepath.Ext(path))
}

// isTarInGzip decompresses the beginning of a gzip stream and checks whether
// it contains a tar archive by looking for the "ustar" magic at offset 257.
func isTarInGzip(data []byte) bool {
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return false
	}
	defer r.Close()
	header := make([]byte, 263)
	n, _ := io.ReadFull(r, header)
	return n > 262 && string(header[257:262]) == "ustar"
}

// detectArchiveType determines if a file is a supported archive format.
// It checks the original path extension first, then falls back to magic byte detection.
// Returns the archive extension (e.g. ".zip", ".tar.gz") or empty string if not an archive.
func detectArchiveType(originalPath string, data []byte) string {
	// First try extension-based detection from the original path
	if originalPath != "" {
		ext := getExtension(originalPath)
		if archiveExtensions[ext] {
			return ext
		}
	}

	// Fall back to magic byte detection
	if len(data) < 4 {
		return ""
	}

	// ZIP magic: PK\x03\x04
	if data[0] == 0x50 && data[1] == 0x4B && data[2] == 0x03 && data[3] == 0x04 {
		return ".zip"
	}

	// 7z magic: 7z\xBC\xAF\x27\x1C
	if len(data) >= 6 && data[0] == 0x37 && data[1] == 0x7A && data[2] == 0xBC &&
		data[3] == 0xAF && data[4] == 0x27 && data[5] == 0x1C {
		return ".7z"
	}

	// Gzip magic: \x1F\x8B — only classify as .tar.gz if the gzip stream contains a tar archive
	if data[0] == 0x1F && data[1] == 0x8B {
		if isTarInGzip(data) {
			return ".tar.gz"
		}
		return ""
	}

	// TAR magic: "ustar" at offset 257
	if len(data) > 262 {
		if string(data[257:262]) == "ustar" {
			return ".tar"
		}
	}

	return ""
}

// isZipArchive checks if the data starts with a ZIP magic number.
func isZipArchive(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	return (data[0] == 0x50 && data[1] == 0x4B && data[2] == 0x03 && data[3] == 0x04) ||
		(data[0] == 0x50 && data[1] == 0x4B && data[2] == 0x05 && data[3] == 0x06) ||
		(data[0] == 0x50 && data[1] == 0x4B && data[2] == 0x07 && data[3] == 0x08)
}

// ScanFile scans the file at the given path, detecting whether it is a regular
// file, an archive, or contains a git repository.
// With VALIDATE (and a Validator configured), the secrets found are checked against their providers' APIs.
func (s *Scanner) ScanFile(ctx context.Context, filePath string, originalPath string, validate bool) (*models.ScanResult, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read the downloaded file: %w", err)
	}

	fileSize := int64(len(data))

	// Check size limit
	maxBytes := int64(s.opts.MaxFileSizeMB) * 1024 * 1024
	if fileSize > maxBytes {
		return nil, fmt.Errorf("file size %d exceeds limit %d bytes", fileSize, maxBytes)
	}

	// Check for archive extraction
	if s.opts.ExtractArchives {
		archiveExt := detectArchiveType(originalPath, data)
		if archiveExt != "" {
			slog.Info("Detected archive file, extracting for scanning", "archive_type", archiveExt)

			// For ZIP-based archives, first check for git-repo-in-ZIP
			if isZipArchive(data) {
				gitResult, err := s.tryGitRepoInZip(ctx, filePath, data, validate)
				if err == nil && gitResult != nil {
					return gitResult, nil
				}
				// Not a git repo or error checking — fall through to archive scan
			}

			return s.scanArchive(ctx, archiveExt, data, validate)
		}
	}

	// Regular file scan
	matches := s.scanBytes(ctx, data, nil, nil, validate)

	return &models.ScanResult{
		BytesScanned: fileSize,
		Matches:      matches,
		Stats: models.ScanStats{
			BlobsSeen:    1,
			BlobsScanned: 1,
			BytesSeen:    fileSize,
			BytesScanned: fileSize,
			MatchesFound: len(matches),
		},
		ScanType: "regular",
	}, nil
}

// tryGitRepoInZip extracts a ZIP to a temp directory and checks if it contains
// a git repository. Returns (result, nil) if a git repo was found and scanned,
// or (nil, nil) if no git repo was found.
func (s *Scanner) tryGitRepoInZip(ctx context.Context, filePath string, data []byte, validate bool) (*models.ScanResult, error) {
	tmpDir, err := os.MkdirTemp("", "titus-git-check-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp directory: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	if err := s.extractZipToDir(filePath, tmpDir); err != nil {
		return nil, fmt.Errorf("failed to extract zip for git check: %w", err)
	}

	gitDir := findGitDir(tmpDir)
	if gitDir == "" {
		return nil, nil // No git repo found
	}

	slog.Info("Found git repository in ZIP archive")
	return s.scanGitRepo(ctx, filepath.Dir(gitDir), validate)
}

// scanArchive uses the Titus library's enum.ExtractText to extract archive contents
// and scan each extracted file for secrets.
func (s *Scanner) scanArchive(ctx context.Context, archiveExt string, data []byte, validate bool) (*models.ScanResult, error) {
	limits := enum.ExtractionLimits{
		MaxSize:  int64(s.opts.ExtractMaxFileSizeMB) * 1024 * 1024,
		MaxTotal: int64(s.opts.ExtractMaxTotalSizeMB) * 1024 * 1024,
		MaxDepth: s.opts.ExtractMaxDepth,
	}

	// ExtractText dispatches by file extension, so we pass "archive<ext>"
	extracted, err := enum.ExtractText("archive"+archiveExt, data, limits)
	if err != nil {
		return nil, fmt.Errorf("failed to extract archive: %w", err)
	}

	var (
		totalBytesScanned int64
		blobsScanned      int64
	)
	allMatches := make([]models.MatchInfo, 0)

	for _, entry := range extracted {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		entryName := entry.Name
		matches := s.scanBytes(ctx, entry.Content, &entryName, nil, validate)
		allMatches = append(allMatches, matches...)
		totalBytesScanned += int64(len(entry.Content))
		blobsScanned++
	}

	return &models.ScanResult{
		BytesScanned: totalBytesScanned,
		Matches:      allMatches,
		Stats: models.ScanStats{
			BlobsSeen:    blobsScanned,
			BlobsScanned: blobsScanned,
			BytesSeen:    int64(len(data)),
			BytesScanned: totalBytesScanned,
			MatchesFound: len(allMatches),
		},
		ScanType: "archive",
	}, nil
}

// scanGitRepo scans a git repository by walking all files in the work tree,
// skipping the .git internals directory.
func (s *Scanner) scanGitRepo(ctx context.Context, repoPath string, validate bool) (*models.ScanResult, error) {
	var (
		totalBytesSeen    int64
		totalBytesScanned int64
		blobsSeen         int64
		blobsScanned      int64
	)
	allMatches := make([]models.MatchInfo, 0)

	maxBytes := int64(s.opts.ExtractMaxTotalSizeMB) * 1024 * 1024
	var totalScanned int64

	// Walk the work tree (all files, including untracked)
	err := filepath.Walk(repoPath, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if info.IsDir() {
			// Skip .git internals
			if info.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		fileSize := info.Size()
		blobsSeen++
		totalBytesSeen += fileSize

		if totalScanned+fileSize > maxBytes {
			return filepath.SkipAll
		}

		maxFileBytes := int64(s.opts.ExtractMaxFileSizeMB) * 1024 * 1024
		if fileSize > maxFileBytes {
			return nil
		}

		data, err := os.ReadFile(path)
		if err != nil {
			slog.Warn("Failed to read a file of the git repository", "error_class", logsafe.ErrorClass(err))
			return nil
		}

		relPath, _ := filepath.Rel(repoPath, path)
		matches := s.scanBytes(ctx, data, &relPath, nil, validate)

		allMatches = append(allMatches, matches...)
		totalBytesScanned += int64(len(data))
		totalScanned += int64(len(data))
		blobsScanned++

		return nil
	})

	if err != nil && err != filepath.SkipAll {
		return nil, fmt.Errorf("error walking the git repository: %w", err)
	}

	return &models.ScanResult{
		BytesScanned: totalBytesScanned,
		Matches:      allMatches,
		Stats: models.ScanStats{
			BlobsSeen:    blobsSeen,
			BlobsScanned: blobsScanned,
			BytesSeen:    totalBytesSeen,
			BytesScanned: totalBytesScanned,
			MatchesFound: len(allMatches),
		},
		ScanType: "git_repo",
	}, nil
}

// scanBytes runs the Titus scanner against the given byte slice and converts
// matches to our output format. filePath and gitCommit are optional metadata. With VALIDATE (and a Validator), the
// matches kept (deduplicated and capped) are checked against their providers' APIs.
func (s *Scanner) scanBytes(ctx context.Context, data []byte, filePath *string, gitCommit *models.GitCommitInfo, validate bool) []models.MatchInfo {
	scanStart := time.Now()
	titusMatches, err := s.titusScanner.ScanBytes(data)
	scanDuration := time.Since(scanStart)
	if err != nil {
		slog.Warn("Titus scan error", "error_class", logsafe.ErrorClass(err))
		return []models.MatchInfo{}
	}
	slog.Info("Titus ScanBytes completed",
		"raw_matches", len(titusMatches),
		"scan_ms", scanDuration.Milliseconds(),
	)

	// Content-based deduplication: the Vectorscan engine deduplicates by byte
	// offset (location), so the same secret value at different positions counts
	// as separate matches (~2000+ for dense files). The portable regexp2 engine
	// deduplicates by content (ruleID + matched value), matching NoseyParker's
	// behavior (~29 matches). We apply content-based dedup here so both engines
	// produce comparable output.
	rawCount := len(titusMatches)
	seen := make(map[string]bool, len(titusMatches))
	deduped := make([]*types.Match, 0, len(titusMatches))
	for _, tm := range titusMatches {
		// Use FindingID (content-based key computed by Titus library) for dedup.
		// Falls back to RuleID + matched content if FindingID is empty.
		key := tm.FindingID
		if key == "" {
			key = tm.RuleID + "\x00" + string(tm.Snippet.Matching)
		}
		if !seen[key] {
			seen[key] = true
			deduped = append(deduped, tm)
		}
	}
	titusMatches = deduped

	if rawCount != len(titusMatches) {
		slog.Info("Content-based deduplication reduced matches",
			"raw", rawCount,
			"unique", len(titusMatches),
		)
	}

	maxMatches := s.opts.MaxMatchesPerFile
	if maxMatches <= 0 {
		maxMatches = 100
	}

	if len(titusMatches) > maxMatches {
		slog.Warn("Match count exceeds limit, truncating",
			"total_matches", len(titusMatches),
			"limit", maxMatches,
		)
		titusMatches = titusMatches[:maxMatches]
	}

	if validate && s.opts.Validator != nil {
		s.validateMatches(ctx, titusMatches)
	}

	// Build line index once, then binary-search for each match (O(N + M*logN)
	// instead of O(N*M) where N=file size and M=match count).
	idx := buildLineIndex(data)

	matches := make([]models.MatchInfo, 0, len(titusMatches))

	for _, tm := range titusMatches {
		matchedContent, snippet := buildSnippet(tm.Snippet.Before, tm.Snippet.Matching, tm.Snippet.After, s.opts.SnippetLength)

		// Titus only populates Offset (byte positions), not Source (line/column).
		// Compute line/column from the byte offset in the original content.
		line, col := idx.lineColumn(int(tm.Location.Offset.Start))

		// Derive rule type from rule ID prefix
		ruleType := "secret"

		mi := models.MatchInfo{
			RuleName:       tm.RuleName,
			RuleID:         tm.RuleID,
			RuleType:       ruleType,
			MatchedContent: matchedContent,
			Location: models.MatchLocation{
				Line:   line,
				Column: col,
			},
			Snippet:  snippet,
			FilePath: filePath,
		}

		mi.ValidationResult = convertValidationResult(tm.ValidationResult)

		if gitCommit != nil {
			commitCopy := *gitCommit
			mi.GitCommit = &commitCopy
		}

		matches = append(matches, mi)
	}

	return matches
}

// validateMatches checks each match against its provider, in parallel, and attaches the results.
func (s *Scanner) validateMatches(ctx context.Context, matches []*types.Match) {
	results := make([]<-chan *types.ValidationResult, len(matches))
	for i := range matches {
		results[i] = s.opts.Validator.ValidateAsync(ctx, matches[i])
	}
	for i, ch := range results {
		matches[i].ValidationResult = <-ch
	}
}

// convertValidationResult converts a Titus library ValidationResult to our
// internal ValidationInfo model. Returns nil when the input is nil (validation
// disabled or no result available).
func convertValidationResult(vr *types.ValidationResult) *models.ValidationInfo {
	if vr == nil {
		return nil
	}
	return &models.ValidationInfo{
		Status:      models.ValidationStatus(vr.Status),
		Confidence:  vr.Confidence,
		Message:     vr.Message,
		ValidatedAt: vr.ValidatedAt.Format(time.RFC3339),
		Details:     vr.Details,
	}
}

// extractZipToDir safely extracts a ZIP archive to the destination directory.
// It enforces a maximum total extraction size and guards against zip-slip attacks.
// This is used only for the git-repo-in-ZIP detection path.
func (s *Scanner) extractZipToDir(zipPath, destDir string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("failed to open zip file: %w", err)
	}
	defer r.Close()

	maxBytes := int64(s.opts.ExtractMaxTotalSizeMB) * 1024 * 1024
	var totalExtracted int64

	for _, f := range r.File {
		// Guard against zip-slip
		destPath := filepath.Join(destDir, f.Name)
		cleanDest := filepath.Clean(destPath)
		cleanDir := filepath.Clean(destDir) + string(os.PathSeparator)
		if !strings.HasPrefix(cleanDest, cleanDir) && cleanDest != filepath.Clean(destDir) {
			slog.Warn("Skipping zip entry with path traversal")
			continue
		}

		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(destPath, 0o755); err != nil {
				return fmt.Errorf("failed to create a directory for a zip entry: %w", err)
			}
			continue
		}

		// Check total extraction size
		totalExtracted += int64(f.UncompressedSize64)
		if totalExtracted > maxBytes {
			return fmt.Errorf("total extracted size %d exceeds limit %d", totalExtracted, maxBytes)
		}

		// Ensure parent directory exists
		if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
			return fmt.Errorf("failed to create the parent directory of a zip entry: %w", err)
		}

		if err := extractZipEntry(f, destPath); err != nil {
			slog.Warn("Failed to extract zip entry", "error_class", logsafe.ErrorClass(err))
			continue
		}
	}

	return nil
}

// extractZipEntry extracts a single zip file entry to the given destination path.
func extractZipEntry(f *zip.File, destPath string) error {
	rc, err := f.Open()
	if err != nil {
		return fmt.Errorf("failed to open zip entry: %w", err)
	}
	defer rc.Close()

	outFile, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode())
	if err != nil {
		return fmt.Errorf("failed to create output file: %w", err)
	}
	defer outFile.Close()

	if _, err := io.Copy(outFile, rc); err != nil {
		return fmt.Errorf("failed to write zip entry: %w", err)
	}

	return nil
}

// findGitDir recursively searches for a .git directory within the given root.
// Returns the full path to the .git directory if found, or empty string.
func findGitDir(root string) string {
	var result string
	filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() && info.Name() == ".git" {
			result = path
			return filepath.SkipAll
		}
		return nil
	})
	return result
}

// lineIndex precomputes newline positions for fast offset-to-line lookups.
type lineIndex struct {
	// newlines[i] is the byte offset of the i-th newline character.
	newlines []int
}

// buildLineIndex scans data once and records all newline positions.
func buildLineIndex(data []byte) *lineIndex {
	idx := &lineIndex{}
	for i, b := range data {
		if b == '\n' {
			idx.newlines = append(idx.newlines, i)
		}
	}
	return idx
}

// lineColumn returns the 1-based line and column for a byte offset
// using binary search over the precomputed newline positions.
func (idx *lineIndex) lineColumn(offset int) (line, column int) {
	// Binary search: find how many newlines occur before offset.
	lo, hi := 0, len(idx.newlines)
	for lo < hi {
		mid := lo + (hi-lo)/2
		if idx.newlines[mid] < offset {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	line = lo + 1 // 1-based
	if lo == 0 {
		column = offset + 1 // no newline before this offset
	} else {
		column = offset - idx.newlines[lo-1]
	}
	return line, column
}

// buildSnippet returns the (truncated) matched text and a "before[match]after" snippet.
//
// Each part is limited to limit bytes on its own: Before keeps its last bytes (those next to the match), After its
// first bytes, and the match its first bytes. Hyperscan can report matches spanning large regions, and Titus' Before
// context can be several KB on long lines (minified JS, JSON, base64), so trimming the joined string instead could cut
// the match out of the snippet entirely. Cuts are moved to UTF-8 rune boundaries.
func buildSnippet(before, matching, after []byte, limit int) (string, string) {
	if len(matching) > limit {
		matching = matching[:runeBoundaryBefore(matching, limit)]
	}
	if len(before) > limit {
		before = before[runeBoundaryAfter(before, len(before)-limit):]
	}
	if len(after) > limit {
		after = after[:runeBoundaryBefore(after, limit)]
	}
	matched := string(matching)
	return matched, fmt.Sprintf("%s[%s]%s", before, matched, after)
}

// runeBoundaryBefore returns the largest index <= i that does not split a UTF-8 rune.
func runeBoundaryBefore(b []byte, i int) int {
	for j := i; j > 0 && j > i-utf8.UTFMax; j-- {
		if utf8.RuneStart(b[j]) {
			return j
		}
	}
	if i < utf8.UTFMax {
		return 0
	}
	return i // not UTF-8 text: cut at the byte limit
}

// runeBoundaryAfter returns the smallest index >= i that does not split a UTF-8 rune.
func runeBoundaryAfter(b []byte, i int) int {
	for j := i; j < len(b) && j < i+utf8.UTFMax; j++ {
		if utf8.RuneStart(b[j]) {
			return j
		}
	}
	if len(b)-i < utf8.UTFMax {
		return len(b)
	}
	return i
}
