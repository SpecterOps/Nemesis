package s3client

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/specterops/nemesis/titus-scanner/internal/objectkeys"
)

var testKey = objectkeys.Key{ProjectID: "0b9c1c7e-6a59-4c4b-9d4e-3a3f1d2b7c11", Key: []byte(strings.Repeat("k", 32)), Active: true}

// seen records what the fake store was asked: each request's path and SSE-C algorithm header.
type seen struct {
	paths   []string
	sseAlgs []string
}

// fakeS3 answers object HEAD/GET requests: status for HEAD, and size bytes of content.
func fakeS3(t *testing.T, headStatus int, size int64) *Client {
	c, _ := fakeS3Seen(t, headStatus, size)
	return c
}

func fakeS3Seen(t *testing.T, headStatus int, size int64) (*Client, *seen) {
	t.Helper()
	var got seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("location") {
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><LocationConstraint>us-east-1</LocationConstraint>`))
			return
		}
		if r.Method == http.MethodHead || r.Method == http.MethodGet {
			got.paths = append(got.paths, r.URL.Path)
			got.sseAlgs = append(got.sseAlgs, r.Header.Get("X-Amz-Server-Side-Encryption-Customer-Algorithm"))
			if headStatus != http.StatusOK {
				w.WriteHeader(headStatus)
				return
			}
			w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
			w.Header().Set("Last-Modified", "Mon, 01 Dec 2026 00:00:00 GMT")
			w.Header().Set("ETag", `"abc"`)
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write(make([]byte, size))
			}
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	t.Cleanup(srv.Close)
	c, err := New(Options{Endpoint: srv.URL, AccessKey: "a", SecretKey: "b", Bucket: "files"})
	if err != nil {
		t.Fatal(err)
	}
	c.scratchRoot = t.TempDir()
	return c, &got
}

func TestDownload_MissingObjectIsNotFound(t *testing.T) {
	_, _, err := fakeS3(t, http.StatusNotFound, 0).Download(context.Background(), testKey, "gone", 1<<20)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestDownload_OversizeObjectIsTooLarge(t *testing.T) {
	_, size, err := fakeS3(t, http.StatusOK, 2048).Download(context.Background(), testKey, "big", 1024)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if size != 2048 {
		t.Errorf("size = %d, want 2048", size)
	}
}

func TestDownload_ServerErrorIsTransient(t *testing.T) {
	_, _, err := fakeS3(t, http.StatusInternalServerError, 0).Download(context.Background(), testKey, "x", 1024)
	if err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want a transient (unclassified) error", err)
	}
}

func TestDownload_SmallObjectIsDownloaded(t *testing.T) {
	path, size, err := fakeS3(t, http.StatusOK, 100).Download(context.Background(), testKey, "ok", 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	if st, _ := os.Stat(path); size != 100 || st.Size() != 100 {
		t.Errorf("size = %d, file = %v", size, st)
	}
}

func TestNew_RejectsEndpointsWithoutAScheme(t *testing.T) {
	for _, endpoint := range []string{"seaweedfs:8333", "ftp://host", "https://host/bucket", ""} {
		if _, err := New(Options{Endpoint: endpoint, AccessKey: "a", SecretKey: "b", Bucket: "files"}); err == nil {
			t.Errorf("New(%q) succeeded, want an error", endpoint)
		}
	}
	if _, err := New(Options{Endpoint: "https://s3.us-east-1.amazonaws.com", AccessKey: "a", SecretKey: "b", Bucket: "files",
		Region: "us-east-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{Endpoint: "http://s3.example", AccessKey: "a", SecretKey: "b", Bucket: "files",
		ProxyURL: "socks5://p:1"}); err == nil {
		t.Fatal("a non-http proxy URL was accepted")
	}
}

// The storage proxy gets every request (absolute-form for http://), with the proxy credentials.
func TestDownload_GoesThroughTheProxy(t *testing.T) {
	var sawHost, sawAuth string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawHost, sawAuth = r.URL.Host, r.Header.Get("Proxy-Authorization")
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(proxy.Close)
	proxyURL := strings.Replace(proxy.URL, "http://", "http://storage:secret@", 1)
	c, err := New(Options{Endpoint: "http://minio.corp.example:9000", AccessKey: "a", SecretKey: "b", Bucket: "files",
		Region: "us-east-1", ProxyURL: proxyURL})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Download(context.Background(), testKey, "gone", 1<<20); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound from the proxy's answer", err)
	}
	if sawHost != "minio.corp.example:9000" {
		t.Fatalf("proxy saw host %q", sawHost)
	}
	if sawAuth != "Basic "+base64.StdEncoding.EncodeToString([]byte("storage:secret")) {
		t.Fatalf("proxy saw Proxy-Authorization %q", sawAuth)
	}
}

// The validation proxy in the environment (HTTP_PROXY) is never used for storage.
func TestDownload_IgnoresTheEnvironmentProxy(t *testing.T) {
	envProxyUsed := false
	envProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		envProxyUsed = true
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(envProxy.Close)
	t.Setenv("HTTP_PROXY", envProxy.URL)
	t.Setenv("http_proxy", envProxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	_, _, err := fakeS3(t, http.StatusNotFound, 0).Download(context.Background(), testKey, "gone", 1<<20)
	if !errors.Is(err, ErrNotFound) || envProxyUsed {
		t.Fatalf("err = %v, env proxy used = %v", err, envProxyUsed)
	}
}

// Every request names the object under its project's prefix and carries the project's key (SSE-C); the download lands
// in the project's scratch directory.
func TestDownload_UsesTheProjectPrefixKeyAndScratchDir(t *testing.T) {
	c, got := fakeS3Seen(t, http.StatusOK, 10)
	path, _, err := c.Download(context.Background(), testKey, "obj-1", 1024)
	if err != nil {
		t.Fatal(err)
	}
	if want := c.scratchRoot + "/" + testKey.ProjectID + "/"; !strings.HasPrefix(path, want) {
		t.Errorf("temp file %s not under %s", path, want)
	}
	if st, err := os.Stat(c.scratchRoot + "/" + testKey.ProjectID); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("scratch dir: %v %v", st, err)
	}
	if len(got.paths) != 2 {
		t.Fatalf("requests = %v, want a HEAD and a GET", got.paths)
	}
	for i, p := range got.paths {
		if p != "/files/"+testKey.ProjectID+"/obj-1" {
			t.Errorf("[%d] path = %s", i, p)
		}
		if got.sseAlgs[i] != "AES256" {
			t.Errorf("[%d] SSE-C algorithm header = %q, want AES256", i, got.sseAlgs[i])
		}
	}
}

func TestDownload_RejectsAKeyOfTheWrongSize(t *testing.T) {
	c := fakeS3(t, http.StatusOK, 10)
	bad := objectkeys.Key{ProjectID: testKey.ProjectID, Key: []byte("short")}
	if _, _, err := c.Download(context.Background(), bad, "obj-1", 1024); err == nil {
		t.Fatal("a short key was accepted")
	}
}

func TestRemoveScratch(t *testing.T) {
	root := t.TempDir() + "/nemesis"
	if err := os.MkdirAll(root+"/p/x", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RemoveScratch(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("scratch root still there: %v", err)
	}
}

func TestRemoveDownloadRemovesTheProjectDirectoryOnceEmpty(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "11111111-1111-1111-1111-111111111111")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	first, second := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, p := range []string{first, second} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Another download of the project is still there: the directory stays
	if err := RemoveDownload(root, first); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(second); err != nil {
		t.Fatalf("the other download was touched: %v", err)
	}

	// The last one: the directory goes with it, the root stays
	if err := RemoveDownload(root, second); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the project directory is still there: %v", err)
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatalf("the scratch root was removed: %v", err)
	}
}

func TestRemoveDownloadLeavesDirectoriesOutsideTheRoot(t *testing.T) {
	root, elsewhere := t.TempDir(), t.TempDir()
	dir := filepath.Join(elsewhere, "sub")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "a")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveDownload(root, file); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("a directory outside the scratch root was removed: %v", err)
	}
}
