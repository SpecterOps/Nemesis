package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/specterops/nemesis/titus-scanner/internal/config"
	"github.com/specterops/nemesis/titus-scanner/internal/models"
	"github.com/specterops/nemesis/titus-scanner/internal/objectkeys"
	s3client "github.com/specterops/nemesis/titus-scanner/internal/s3client"
)

// --- mock implementations ---

type mockDownloader struct {
	fn func(ctx context.Context, objectID string, maxSizeBytes int64) (string, int64, error)
}

func (m *mockDownloader) Download(ctx context.Context, key objectkeys.Key, objectID string, maxSizeBytes int64) (string, int64, error) {
	if key.ProjectID != testProjectID {
		return "", 0, fmt.Errorf("download with the wrong key: %v", key)
	}
	return m.fn(ctx, objectID, maxSizeBytes)
}

const testProjectID = "0b9c1c7e-6a59-4c4b-9d4e-3a3f1d2b7c11"

// mockKeys answers every project with a key, or err.
type mockKeys struct {
	err   error
	calls atomic.Int32
}

func (m *mockKeys) Get(_ context.Context, projectID string, write bool) (objectkeys.Key, error) {
	m.calls.Add(1)
	if m.err != nil {
		return objectkeys.Key{}, m.err
	}
	if projectID != testProjectID || write {
		return objectkeys.Key{}, fmt.Errorf("unexpected key request %q write=%v", projectID, write)
	}
	return objectkeys.Key{ProjectID: testProjectID, Key: make([]byte, 32), Active: true}, nil
}

type mockScanner struct {
	fn   func(ctx context.Context, filePath, originalPath string) (*models.ScanResult, error)
	size int

	mu        sync.Mutex
	validates []bool // the validate argument of each scan
}

func (m *mockScanner) ScanFile(ctx context.Context, filePath, originalPath string, validate bool) (*models.ScanResult, error) {
	m.mu.Lock()
	m.validates = append(m.validates, validate)
	m.mu.Unlock()
	return m.fn(ctx, filePath, originalPath)
}

func (m *mockScanner) Size() int { return m.size }

// --- helpers ---

func okDownloader() *mockDownloader {
	return &mockDownloader{fn: func(_ context.Context, id string, _ int64) (string, int64, error) {
		return "/tmp/fake-" + id, 1024, nil
	}}
}

func okScanner(size int) *mockScanner {
	return &mockScanner{
		fn: func(_ context.Context, _, _ string) (*models.ScanResult, error) {
			return &models.ScanResult{
				BytesScanned: 1024,
				Matches:      []models.MatchInfo{},
				Stats:        models.ScanStats{},
				ScanType:     "regular",
			}, nil
		},
		size: size,
	}
}

func testHandler(t *testing.T, dl *mockDownloader, sc *mockScanner) *Handler {
	t.Helper()
	// Fake Dapr publish endpoint
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	cfg := &config.Config{
		MaxFileSizeMB:      200,
		DaprHTTPPort:       port,
		PubsubName:         "titus",
		OutputTopic:        "titus_output",
		MaxConcurrentFiles: sc.size,
		BulkMaxMessages:    100,
	}
	return newHandler(cfg, sc, dl, &mockKeys{})
}

func entry(id, objectID string) models.BulkMessageEntry {
	return models.BulkMessageEntry{
		EntryID:     id,
		Event:       models.DaprEvent{Data: models.TitusInput{ObjectID: objectID, ProjectID: testProjectID, WorkflowID: "wf", OriginalPath: "/" + objectID}},
		ContentType: "application/cloudevents+json",
	}
}

func bulkBody(entries ...models.BulkMessageEntry) string {
	p := models.BulkMessagePayload{ID: "batch-1", Entries: entries, Topic: "titus_input"}
	b, _ := json.Marshal(p)
	return string(b)
}

func doBulk(t *testing.T, h *Handler, body string) models.BulkResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/titus_input", strings.NewReader(body))
	h.HandleBulkEvent(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var resp models.BulkResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp
}

// --- tests ---

func TestBulk_HappyPath(t *testing.T) {
	h := testHandler(t, okDownloader(), okScanner(2))
	resp := doBulk(t, h, bulkBody(entry("e1", "a"), entry("e2", "b"), entry("e3", "c")))

	if len(resp.Statuses) != 3 {
		t.Fatalf("got %d statuses, want 3", len(resp.Statuses))
	}
	for i, s := range resp.Statuses {
		if s.Status != "SUCCESS" {
			t.Errorf("[%d] status = %s, want SUCCESS", i, s.Status)
		}
	}
}

func TestBulk_EmptyBatch(t *testing.T) {
	h := testHandler(t, okDownloader(), okScanner(2))
	resp := doBulk(t, h, bulkBody())
	if len(resp.Statuses) != 0 {
		t.Fatalf("got %d statuses, want 0", len(resp.Statuses))
	}
}

func TestBulk_MalformedJSON(t *testing.T) {
	h := testHandler(t, okDownloader(), okScanner(2))
	resp := doBulk(t, h, "{bad")
	if len(resp.Statuses) != 0 {
		t.Fatalf("got %d statuses, want 0", len(resp.Statuses))
	}
}

func TestBulk_EmptyObjectID_Drop(t *testing.T) {
	h := testHandler(t, okDownloader(), okScanner(2))
	resp := doBulk(t, h, bulkBody(entry("e1", "")))
	if resp.Statuses[0].Status != "DROP" {
		t.Errorf("status = %s, want DROP", resp.Statuses[0].Status)
	}
}

func TestBulk_EmptyEntryID_Drop(t *testing.T) {
	h := testHandler(t, okDownloader(), okScanner(2))
	resp := doBulk(t, h, bulkBody(entry("", "obj-1")))
	if resp.Statuses[0].Status != "DROP" {
		t.Errorf("status = %s, want DROP", resp.Statuses[0].Status)
	}
}

func TestBulk_DuplicateEntryID_Drop(t *testing.T) {
	h := testHandler(t, okDownloader(), okScanner(2))
	resp := doBulk(t, h, bulkBody(entry("e1", "a"), entry("e1", "b")))
	if resp.Statuses[0].Status != "SUCCESS" {
		t.Errorf("[0] status = %s, want SUCCESS", resp.Statuses[0].Status)
	}
	if resp.Statuses[1].Status != "DROP" {
		t.Errorf("[1] status = %s, want DROP", resp.Statuses[1].Status)
	}
}

func TestBulk_MinioFailure_Retry(t *testing.T) {
	dl := &mockDownloader{fn: func(_ context.Context, _ string, _ int64) (string, int64, error) {
		return "", 0, fmt.Errorf("minio down")
	}}
	h := testHandler(t, dl, okScanner(2))
	resp := doBulk(t, h, bulkBody(entry("e1", "obj-1")))
	if resp.Statuses[0].Status != "RETRY" {
		t.Errorf("status = %s, want RETRY", resp.Statuses[0].Status)
	}
}

func TestBulk_ScanFailure_Success(t *testing.T) {
	sc := &mockScanner{
		fn:   func(_ context.Context, _, _ string) (*models.ScanResult, error) { return nil, fmt.Errorf("corrupt") },
		size: 2,
	}
	h := testHandler(t, okDownloader(), sc)
	resp := doBulk(t, h, bulkBody(entry("e1", "obj-1")))
	// Scan errors are permanent; empty result published, entry marked SUCCESS
	if resp.Statuses[0].Status != "SUCCESS" {
		t.Errorf("status = %s, want SUCCESS (scan error is permanent)", resp.Statuses[0].Status)
	}
}

func TestBulk_PublishFailure_Retry(t *testing.T) {
	// Start a Dapr server that returns 500
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	cfg := &config.Config{
		MaxFileSizeMB:      200,
		DaprHTTPPort:       port,
		PubsubName:         "titus",
		OutputTopic:        "titus_output",
		MaxConcurrentFiles: 2,
		BulkMaxMessages:    100,
	}
	h := newHandler(cfg, okScanner(2), okDownloader(), &mockKeys{})
	resp := doBulk(t, h, bulkBody(entry("e1", "obj-1")))
	if resp.Statuses[0].Status != "RETRY" {
		t.Errorf("status = %s, want RETRY", resp.Statuses[0].Status)
	}
}

// publishCapture starts a fake Dapr publish endpoint that records the dapr-api-token header of each request.
func publishCapture(t *testing.T, token string) (*Handler, *[]string) {
	t.Helper()
	var (
		mu     sync.Mutex
		tokens []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tokens = append(tokens, r.Header.Get("dapr-api-token"))
		mu.Unlock()
		// Like daprd with an API token: refuse calls without it
		if token != "" && r.Header.Get("dapr-api-token") != token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	cfg := &config.Config{
		MaxFileSizeMB:      200,
		DaprHTTPPort:       port,
		DaprAPIToken:       token,
		PubsubName:         "titus",
		OutputTopic:        "titus_output",
		MaxConcurrentFiles: 2,
		BulkMaxMessages:    100,
	}
	return newHandler(cfg, okScanner(2), okDownloader(), &mockKeys{}), &tokens
}

func TestBulk_PublishSendsDaprAPIToken(t *testing.T) {
	h, tokens := publishCapture(t, "s3cret-token")
	resp := doBulk(t, h, bulkBody(entry("e1", "obj-1")))
	if resp.Statuses[0].Status != "SUCCESS" {
		t.Errorf("status = %s, want SUCCESS", resp.Statuses[0].Status)
	}
	if len(*tokens) != 1 || (*tokens)[0] != "s3cret-token" {
		t.Errorf("dapr-api-token headers = %q, want [s3cret-token]", *tokens)
	}
}

func TestBulk_PublishWithoutTokenSendsNoHeader(t *testing.T) {
	h, tokens := publishCapture(t, "")
	resp := doBulk(t, h, bulkBody(entry("e1", "obj-1")))
	if resp.Statuses[0].Status != "SUCCESS" {
		t.Errorf("status = %s, want SUCCESS", resp.Statuses[0].Status)
	}
	if len(*tokens) != 1 || (*tokens)[0] != "" {
		t.Errorf("dapr-api-token headers = %q, want none", *tokens)
	}
}

func TestBulk_PublishWithWrongTokenRetries(t *testing.T) {
	h, _ := publishCapture(t, "expected")
	h.cfg.DaprAPIToken = "wrong"
	resp := doBulk(t, h, bulkBody(entry("e1", "obj-1")))
	if resp.Statuses[0].Status != "RETRY" {
		t.Errorf("status = %s, want RETRY (sidecar refused the token)", resp.Statuses[0].Status)
	}
}

func TestBulk_MixedResults(t *testing.T) {
	dl := &mockDownloader{fn: func(_ context.Context, id string, _ int64) (string, int64, error) {
		if id == "fail-dl" {
			return "", 0, fmt.Errorf("minio error")
		}
		return "/tmp/" + id, 1024, nil
	}}
	h := testHandler(t, dl, okScanner(2))
	resp := doBulk(t, h, bulkBody(
		entry("e1", "ok"),
		entry("e2", "fail-dl"),
		entry("e3", ""),        // empty object_id
		entry("e1", "ok-dupe"), // duplicate entryId
	))

	want := []string{"SUCCESS", "RETRY", "DROP", "DROP"}
	for i, w := range want {
		if resp.Statuses[i].Status != w {
			t.Errorf("[%d] status = %s, want %s", i, resp.Statuses[i].Status, w)
		}
	}
}

func TestBulk_BoundedConcurrency(t *testing.T) {
	poolSize := 2
	var peak atomic.Int32
	var cur atomic.Int32

	dl := &mockDownloader{fn: func(_ context.Context, id string, _ int64) (string, int64, error) {
		c := cur.Add(1)
		for {
			old := peak.Load()
			if c <= old || peak.CompareAndSwap(old, c) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		cur.Add(-1)
		return "/tmp/" + id, 1024, nil
	}}
	h := testHandler(t, dl, okScanner(poolSize))

	var entries []models.BulkMessageEntry
	for i := 0; i < 8; i++ {
		entries = append(entries, entry(fmt.Sprintf("e%d", i), fmt.Sprintf("obj-%d", i)))
	}

	resp := doBulk(t, h, bulkBody(entries...))
	for i, s := range resp.Statuses {
		if s.Status != "SUCCESS" {
			t.Errorf("[%d] status = %s, want SUCCESS", i, s.Status)
		}
	}
	if p := peak.Load(); p > int32(poolSize) {
		t.Errorf("peak concurrency = %d, exceeds pool size %d", p, poolSize)
	}
}

func TestBulk_PreservesEntryOrder(t *testing.T) {
	h := testHandler(t, okDownloader(), okScanner(2))
	resp := doBulk(t, h, bulkBody(entry("alpha", "a"), entry("beta", "b"), entry("gamma", "c")))

	ids := []string{"alpha", "beta", "gamma"}
	for i, want := range ids {
		if resp.Statuses[i].EntryID != want {
			t.Errorf("[%d] entryId = %q, want %q", i, resp.Statuses[i].EntryID, want)
		}
	}
}

// testHandlerCounting is testHandler with a Dapr publish endpoint that answers `status` and counts publishes.
func testHandlerCounting(t *testing.T, dl *mockDownloader, sc *mockScanner, status int) (*Handler, *atomic.Int32) {
	t.Helper()
	var count atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		count.Add(1)
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	cfg := &config.Config{
		MaxFileSizeMB:      200,
		DaprHTTPPort:       srv.URL[strings.LastIndex(srv.URL, ":")+1:],
		PubsubName:         "titus",
		OutputTopic:        "titus_output",
		MaxConcurrentFiles: sc.size,
		BulkMaxMessages:    100,
	}
	return newHandler(cfg, sc, dl, &mockKeys{}), &count
}

func failingDownloader(err error) *mockDownloader {
	return &mockDownloader{fn: func(_ context.Context, _ string, _ int64) (string, int64, error) { return "", 0, err }}
}

func TestBulk_PermanentDownloadErrors_ReportOnceAndSucceed(t *testing.T) {
	for _, err := range []error{
		fmt.Errorf("stat: %w", s3client.ErrTooLarge),
		fmt.Errorf("stat: %w: NoSuchKey", s3client.ErrNotFound),
	} {
		h, published := testHandlerCounting(t, failingDownloader(err), okScanner(2), http.StatusNoContent)
		resp := doBulk(t, h, bulkBody(entry("e1", "obj-1")))
		if resp.Statuses[0].Status != "SUCCESS" {
			t.Errorf("%v: status = %s, want SUCCESS (retrying can't help)", err, resp.Statuses[0].Status)
		}
		if published.Load() != 1 {
			t.Errorf("%v: published %d results, want 1 error result", err, published.Load())
		}
	}
}

func TestBulk_PermanentDownloadError_RetriesWhenTheReportCantBePublished(t *testing.T) {
	h, _ := testHandlerCounting(t, failingDownloader(s3client.ErrTooLarge), okScanner(2), http.StatusInternalServerError)
	resp := doBulk(t, h, bulkBody(entry("e1", "obj-1")))
	if resp.Statuses[0].Status != "RETRY" {
		t.Errorf("status = %s, want RETRY", resp.Statuses[0].Status)
	}
}

func TestBulk_TransientDownloadError_RetriesWithoutPublishing(t *testing.T) {
	h, published := testHandlerCounting(t, failingDownloader(fmt.Errorf("minio down")), okScanner(2), http.StatusNoContent)
	resp := doBulk(t, h, bulkBody(entry("e1", "obj-1")))
	if resp.Statuses[0].Status != "RETRY" {
		t.Errorf("status = %s, want RETRY", resp.Statuses[0].Status)
	}
	if published.Load() != 0 {
		t.Errorf("published %d results on a transient error, want 0 (each retry used to flood titus_output)", published.Load())
	}
}

func TestBulk_ScanFailure_RetriesWhenTheReportCantBePublished(t *testing.T) {
	sc := &mockScanner{
		fn:   func(_ context.Context, _, _ string) (*models.ScanResult, error) { return nil, fmt.Errorf("corrupt") },
		size: 2,
	}
	h, _ := testHandlerCounting(t, okDownloader(), sc, http.StatusInternalServerError)
	resp := doBulk(t, h, bulkBody(entry("e1", "obj-1")))
	if resp.Statuses[0].Status != "RETRY" {
		t.Errorf("status = %s, want RETRY", resp.Statuses[0].Status)
	}
}

func TestBulk_MissingOrMalformedProjectID_Drop(t *testing.T) {
	for _, id := range []string{"", "alpha", "0b9c1c7e-6a59"} {
		h, published := testHandlerCounting(t, okDownloader(), okScanner(2), http.StatusNoContent)
		keys := &mockKeys{}
		h.keys = keys
		e := entry("e1", "obj-1")
		e.Event.Data.ProjectID = id
		resp := doBulk(t, h, bulkBody(e))
		if resp.Statuses[0].Status != "DROP" || keys.calls.Load() != 0 || published.Load() != 0 {
			t.Errorf("%q: status = %s key requests = %d published = %d, want DROP and nothing asked or published",
				id, resp.Statuses[0].Status, keys.calls.Load(), published.Load())
		}
	}
}

// An uppercase project id is read in its canonical form, for the key and the published result.
func TestBulk_UppercaseProjectID_IsCanonicalised(t *testing.T) {
	h := testHandler(t, okDownloader(), okScanner(2))
	e := entry("e1", "obj-1")
	e.Event.Data.ProjectID = strings.ToUpper(testProjectID)
	resp := doBulk(t, h, bulkBody(e))
	if resp.Statuses[0].Status != "SUCCESS" {
		t.Errorf("status = %s, want SUCCESS", resp.Statuses[0].Status)
	}
}

// A project that is closed or expunged has no key to read with: the message is dropped, nothing is published.
func TestBulk_ClosedProject_DropWithoutPublishing(t *testing.T) {
	for _, err := range []error{objectkeys.ErrNoKey, objectkeys.ErrProjectClosed} {
		h, published := testHandlerCounting(t, okDownloader(), okScanner(2), http.StatusNoContent)
		h.keys = &mockKeys{err: err}
		resp := doBulk(t, h, bulkBody(entry("e1", "obj-1")))
		if resp.Statuses[0].Status != "DROP" {
			t.Errorf("%v: status = %s, want DROP", err, resp.Statuses[0].Status)
		}
		if published.Load() != 0 {
			t.Errorf("%v: published %d results, want 0", err, published.Load())
		}
	}
}

func TestBulk_KeyServiceDown_Retry(t *testing.T) {
	h, published := testHandlerCounting(t, okDownloader(), okScanner(2), http.StatusNoContent)
	h.keys = &mockKeys{err: fmt.Errorf("sidecar down")}
	resp := doBulk(t, h, bulkBody(entry("e1", "obj-1")))
	if resp.Statuses[0].Status != "RETRY" || published.Load() != 0 {
		t.Errorf("status = %s published = %d, want RETRY and nothing published", resp.Statuses[0].Status, published.Load())
	}
}

// The published result carries the input's project id (every pub/sub message carries its project's id).
func TestBulk_ResultCarriesTheProject(t *testing.T) {
	var bodies []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b strings.Builder
		_, _ = io.Copy(&b, r.Body)
		mu.Lock()
		bodies = append(bodies, b.String())
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	h := testHandler(t, okDownloader(), okScanner(2))
	h.cfg.DaprHTTPPort = srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	resp := doBulk(t, h, bulkBody(entry("e1", "obj-1")))
	if resp.Statuses[0].Status != "SUCCESS" || len(bodies) != 1 {
		t.Fatalf("status = %s, %d publishes", resp.Statuses[0].Status, len(bodies))
	}
	var out models.TitusEnrichmentResult
	if err := json.Unmarshal([]byte(bodies[0]), &out); err != nil {
		t.Fatal(err)
	}
	if out.ProjectID != testProjectID || out.ObjectID != "obj-1" {
		t.Errorf("published project_id = %q object = %q", out.ProjectID, out.ObjectID)
	}
	if strings.Contains(bodies[0], `"project"`) {
		t.Errorf("published result has a project name field: %s", bodies[0])
	}
}

// --- secret validation: only where the deployment and the project allow it ---

func validateArgs(t *testing.T, enableValidation bool, body string) []bool {
	t.Helper()
	sc := okScanner(1)
	h := testHandler(t, okDownloader(), sc)
	h.cfg.EnableValidation = enableValidation
	resp := doBulk(t, h, body)
	for _, s := range resp.Statuses {
		if s.Status != "SUCCESS" {
			t.Fatalf("status = %s, want SUCCESS", s.Status)
		}
	}
	return sc.validates
}

func validatingEntry(id string, validate bool) models.BulkMessageEntry {
	e := entry(id, id)
	e.Event.Data.ValidateSecrets = validate
	return e
}

func TestValidate_DeploymentAndProjectAllowIt(t *testing.T) {
	got := validateArgs(t, true, bulkBody(validatingEntry("e1", true)))
	if len(got) != 1 || !got[0] {
		t.Fatalf("validate = %v, want [true]", got)
	}
}

func TestValidate_ProjectSwitchOff(t *testing.T) {
	got := validateArgs(t, true, bulkBody(validatingEntry("e1", false)))
	if len(got) != 1 || got[0] {
		t.Fatalf("validate = %v, want [false]", got)
	}
}

func TestValidate_FlagAbsentMeansOff(t *testing.T) {
	body := `{"id":"b","topic":"titus_input","entries":[{"entryId":"e1","contentType":"application/cloudevents+json",` +
		`"event":{"data":{"object_id":"a","project_id":"` + testProjectID + `","workflow_id":"wf"}}}]}`
	got := validateArgs(t, true, body)
	if len(got) != 1 || got[0] {
		t.Fatalf("validate = %v, want [false]", got)
	}
}

func TestValidate_DeploymentOff(t *testing.T) {
	got := validateArgs(t, false, bulkBody(validatingEntry("e1", true)))
	if len(got) != 1 || got[0] {
		t.Fatalf("validate = %v, want [false]", got)
	}
}
