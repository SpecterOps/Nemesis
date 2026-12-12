package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/specterops/nemesis/titus-scanner/internal/config"
	"github.com/specterops/nemesis/titus-scanner/internal/findings"
	"github.com/specterops/nemesis/titus-scanner/internal/logsafe"
	"github.com/specterops/nemesis/titus-scanner/internal/models"
	"github.com/specterops/nemesis/titus-scanner/internal/objectkeys"
	s3client "github.com/specterops/nemesis/titus-scanner/internal/s3client"
	"github.com/specterops/nemesis/titus-scanner/internal/scanner"
)

// fileDownloader abstracts file downloads for testing.
type fileDownloader interface {
	Download(ctx context.Context, key objectkeys.Key, objectID string, maxSizeBytes int64) (string, int64, error)
}

// keySource abstracts the project key lookup for testing.
type keySource interface {
	Get(ctx context.Context, projectID string, write bool) (objectkeys.Key, error)
}

// errDrop marks a message to acknowledge without a result: its project is closed or gone, so there is nothing to
// scan and nowhere to store a result.
var errDrop = errors.New("the project is closed")

// fileScanner abstracts file scanning for testing.
type fileScanner interface {
	ScanFile(ctx context.Context, filePath, originalPath string, validate bool) (*models.ScanResult, error)
	Size() int
}

// Compile-time interface checks.
var (
	_ fileDownloader = (*s3client.Client)(nil)
	_ fileScanner    = (*scanner.Pool)(nil)
	_ keySource      = (*objectkeys.Keyring)(nil)
)

// Handler processes incoming Dapr bulk pub/sub events for secret scanning.
type Handler struct {
	cfg         *config.Config
	scannerPool fileScanner
	storage     fileDownloader
	keys        keySource
}

// New creates a new Handler with the given configuration, scanner pool, S3 client and project keyring.
func New(cfg *config.Config, pool *scanner.Pool, mc *s3client.Client, keys *objectkeys.Keyring) *Handler {
	return &Handler{
		cfg:         cfg,
		scannerPool: pool,
		storage:     mc,
		keys:        keys,
	}
}

// newHandler creates a Handler with interface dependencies (used in tests).
func newHandler(cfg *config.Config, pool fileScanner, mc fileDownloader, keys keySource) *Handler {
	return &Handler{
		cfg:         cfg,
		scannerPool: pool,
		storage:     mc,
		keys:        keys,
	}
}

// HandleBulkEvent is the HTTP handler for POST /titus_input with Dapr bulk subscribe.
// It receives a batch of entries, processes them in parallel (bounded by the scanner
// pool size), and returns per-entry statuses so Dapr knows which succeeded/failed.
func (h *Handler) HandleBulkEvent(w http.ResponseWriter, r *http.Request) {
	var payload models.BulkMessagePayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		slog.Error("Failed to decode bulk event body", "error_class", logsafe.ErrorClass(err))
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(models.BulkResponse{Statuses: []models.BulkEntryStatus{}})
		return
	}

	entries := payload.Entries
	entryCount := len(entries)
	slog.Info("Received bulk event", "batch_id", payload.ID, "entry_count", entryCount)

	if entryCount == 0 {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(models.BulkResponse{Statuses: []models.BulkEntryStatus{}})
		return
	}

	statuses := make([]models.BulkEntryStatus, entryCount)
	seen := make(map[string]bool, entryCount)

	// Semaphore to bound concurrent goroutines to the scanner pool size.
	sem := make(chan struct{}, h.scannerPool.Size())
	var wg sync.WaitGroup

	for i, entry := range entries {
		// Validate entryId
		if entry.EntryID == "" {
			slog.Warn("Bulk entry has empty entryId, dropping", "index", i)
			statuses[i] = models.BulkEntryStatus{EntryID: "", Status: "DROP"}
			continue
		}

		// Deduplicate by entryId
		if seen[entry.EntryID] {
			slog.Warn("Duplicate entryId in batch, dropping",
				"entry_id", entry.EntryID,
			)
			statuses[i] = models.BulkEntryStatus{EntryID: entry.EntryID, Status: "DROP"}
			continue
		}
		seen[entry.EntryID] = true

		// Validate object_id
		if entry.Event.Data.ObjectID == "" {
			slog.Warn("Bulk entry has empty object_id, dropping",
				"entry_id", entry.EntryID,
			)
			statuses[i] = models.BulkEntryStatus{EntryID: entry.EntryID, Status: "DROP"}
			continue
		}

		// Every message carries its project's id: without it the object can't be read (its key) nor the result stored
		projectID, err := uuid.Parse(entry.Event.Data.ProjectID)
		if err != nil {
			slog.Warn("Bulk entry has no valid project_id, dropping",
				"entry_id", entry.EntryID,
				"object_id", entry.Event.Data.ObjectID,
			)
			statuses[i] = models.BulkEntryStatus{EntryID: entry.EntryID, Status: "DROP"}
			continue
		}
		entry.Event.Data.ProjectID = projectID.String()

		wg.Add(1)
		go func(idx int, e models.BulkMessageEntry) {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					slog.Error("Panic in processEvent, marking RETRY",
						"entry_id", e.EntryID,
						"object_id", e.Event.Data.ObjectID,
						"panic_class", fmt.Sprintf("%T", rec),
					)
					statuses[idx] = models.BulkEntryStatus{EntryID: e.EntryID, Status: "RETRY"}
				}
			}()

			sem <- struct{}{}        // Acquire semaphore slot (blocks if full)
			defer func() { <-sem }() // Release semaphore slot

			err := h.processEvent(r.Context(), e.Event.Data)
			if errors.Is(err, errDrop) {
				statuses[idx] = models.BulkEntryStatus{EntryID: e.EntryID, Status: "DROP"}
			} else if err != nil {
				statuses[idx] = models.BulkEntryStatus{EntryID: e.EntryID, Status: "RETRY"}
			} else {
				statuses[idx] = models.BulkEntryStatus{EntryID: e.EntryID, Status: "SUCCESS"}
			}
		}(i, entry)
	}

	wg.Wait()

	// Log batch summary
	var successes, retries, drops int
	for _, s := range statuses {
		switch s.Status {
		case "SUCCESS":
			successes++
		case "RETRY":
			retries++
		case "DROP":
			drops++
		}
	}
	slog.Info("Bulk batch complete",
		"batch_id", payload.ID,
		"total", entryCount,
		"successes", successes,
		"retries", retries,
		"drops", drops,
	)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(models.BulkResponse{Statuses: statuses}); err != nil {
		slog.Error("Failed to encode bulk response", "error_class", logsafe.ErrorClass(err))
	}
}

// processEvent handles the full lifecycle of scanning a single file:
// download, scan, and publish results. Returns an error for transient failures
// that should be retried (S3 download, Dapr publish). Scan failures are
// permanent — an empty result is published and nil is returned.
func (h *Handler) processEvent(ctx context.Context, input models.TitusInput) error {
	startTime := time.Now()

	slog.Info("Processing scan request",
		"object_id", input.ObjectID,
		"workflow_id", input.WorkflowID,
	)

	// The project's object key (from web-api, cached)
	key, err := h.keys.Get(ctx, input.ProjectID, false)
	if err != nil {
		if errors.Is(err, objectkeys.ErrNoKey) || errors.Is(err, objectkeys.ErrProjectClosed) {
			// The project is being expunged or is gone: nothing to scan, nowhere to store a result
			slog.Info("Project has no object key (closed or expunged); dropping the scan", "object_id", input.ObjectID)
			return errDrop
		}
		slog.Error("Failed to get the project's object key", "object_id", input.ObjectID,
			"error_class", logsafe.ErrorClass(err))
		return fmt.Errorf("object key lookup failed: %w", err)
	}

	// Download the file from S3 storage to a temporary location
	tmpPath, fileSize, err := h.storage.Download(ctx, key, input.ObjectID, int64(h.cfg.MaxFileSizeMB)*1024*1024)
	if err != nil {
		if errors.Is(err, s3client.ErrTooLarge) || errors.Is(err, s3client.ErrNotFound) {
			// Retrying can't help: report the failed scan once and finish the message
			slog.Warn("File cannot be scanned; reporting it and not retrying",
				"object_id", input.ObjectID,
				"too_large", errors.Is(err, s3client.ErrTooLarge),
				"not_found", errors.Is(err, s3client.ErrNotFound),
			)
			if pubErr := h.publishEmptyResult(input, startTime, err); pubErr != nil {
				return fmt.Errorf("publish failed: %w", pubErr)
			}
			return nil
		}
		// Transient (storage unavailable): retried by the pubsub policy, so no result is published for this attempt
		slog.Error("Failed to download file from storage",
			"object_id", input.ObjectID,
			"error_class", logsafe.ErrorClass(err),
		)
		return fmt.Errorf("s3 download failed: %w", err)
	}
	defer cleanupTempFile(tmpPath)

	slog.Info("Downloaded file from storage",
		"object_id", input.ObjectID,
		"project_id", key.ProjectID,
		"file_size", fileSize,
	)

	// Scan the file — Pool.ScanFile acquires a dedicated scanner instance,
	// blocking if all instances are busy, ensuring thread-safe scanning.
	// Found secrets are checked against their providers' APIs only where both the deployment (ENABLE_VALIDATION) and
	// the project (its secret validation switch, sent as the message's validate_secrets flag) allow it
	validate := h.cfg.EnableValidation && input.ValidateSecrets
	result, err := h.scannerPool.ScanFile(ctx, tmpPath, input.OriginalPath, validate)
	if err != nil {
		slog.Error("Failed to scan file",
			"object_id", input.ObjectID,
			"error_class", logsafe.ErrorClass(err),
		)
		// Scan errors are typically permanent (corrupt file, unsupported format).
		// Publish empty result so the workflow can proceed; don't retry unless that publish fails.
		if pubErr := h.publishEmptyResult(input, startTime, err); pubErr != nil {
			return fmt.Errorf("publish failed: %w", pubErr)
		}
		return nil
	}

	duration := time.Since(startTime)

	// Findings, summaries and severities are built here; file-enrichment stores the result as is
	output := findings.Build(input.ObjectID, input.ProjectID, input.WorkflowID, result.Matches, result.Stats, time.Now())

	slog.Info("Scan complete",
		"object_id", input.ObjectID,
		"duration_ms", duration.Milliseconds(),
		"matches_found", result.Stats.MatchesFound,
		"findings", len(output.Findings),
		"bytes_scanned", result.BytesScanned,
		"scan_type", result.ScanType,
		"validated", validate,
	)

	// Publish to output topic via Dapr HTTP API
	if err := h.publishResult(ctx, output); err != nil {
		slog.Error("Failed to publish scan result",
			"object_id", input.ObjectID,
			"error_class", logsafe.ErrorClass(err),
		)
		return fmt.Errorf("publish failed: %w", err)
	}

	slog.Info("Published scan result to output topic",
		"object_id", input.ObjectID,
		"topic", h.cfg.OutputTopic,
	)
	return nil
}

// publishResult sends the scan output to the Dapr pub/sub output topic.
func (h *Handler) publishResult(ctx context.Context, output models.TitusEnrichmentResult) error {
	data, err := json.Marshal(output)
	if err != nil {
		return fmt.Errorf("failed to marshal output: %w", err)
	}

	slog.Info("Publishing scan result",
		"object_id", output.ObjectID,
		"payload_bytes", len(data),
		"match_count", len(output.Results.Matches),
	)

	url := fmt.Sprintf("http://localhost:%s/v1.0/publish/%s/%s",
		h.cfg.DaprHTTPPort,
		h.cfg.PubsubName,
		h.cfg.OutputTopic,
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("failed to create publish request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if h.cfg.DaprAPIToken != "" {
		req.Header.Set("dapr-api-token", h.cfg.DaprAPIToken)
	}

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to publish to Dapr: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("Dapr publish returned status %d: %s", resp.StatusCode, string(body))
	}

	return nil
}

// publishEmptyResult sends an empty scan result when processing fails,
// so that downstream consumers know the scan was attempted but failed.
func (h *Handler) publishEmptyResult(input models.TitusInput, startTime time.Time, cause error) error {
	// No matches: file-enrichment records the scan as done without storing anything
	output := findings.Build(input.ObjectID, input.ProjectID, input.WorkflowID, nil, models.ScanStats{}, time.Now())
	slog.Debug("Scan attempt failed", "object_id", input.ObjectID, "elapsed_ms", time.Since(startTime).Milliseconds())

	slog.Warn("Publishing empty result due to error",
		"object_id", input.ObjectID,
		"error_class", logsafe.ErrorClass(cause),
	)

	if err := h.publishResult(context.Background(), output); err != nil {
		slog.Error("Failed to publish empty result",
			"object_id", input.ObjectID,
			"error_class", logsafe.ErrorClass(err),
		)
		return err
	}
	return nil
}

// cleanupTempFile removes a downloaded file (and its project's scratch directory once empty), logging any error.
func cleanupTempFile(path string) {
	if err := s3client.RemoveDownload(s3client.ScratchRoot, path); err != nil {
		slog.Warn("Failed to clean up temporary file", "error_class", logsafe.ErrorClass(err))
	}
}
