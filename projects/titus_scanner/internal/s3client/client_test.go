package s3client

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
)

// fakeS3 answers object HEAD/GET requests: status for HEAD, and size bytes of content.
func fakeS3(t *testing.T, headStatus int, size int64) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("location") {
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><LocationConstraint>us-east-1</LocationConstraint>`))
			return
		}
		if r.Method == http.MethodHead || r.Method == http.MethodGet {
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
	return c
}

func TestDownload_MissingObjectIsNotFound(t *testing.T) {
	_, _, err := fakeS3(t, http.StatusNotFound, 0).Download(context.Background(), "gone", 1<<20)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestDownload_OversizeObjectIsTooLarge(t *testing.T) {
	_, size, err := fakeS3(t, http.StatusOK, 2048).Download(context.Background(), "big", 1024)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if size != 2048 {
		t.Errorf("size = %d, want 2048", size)
	}
}

func TestDownload_ServerErrorIsTransient(t *testing.T) {
	_, _, err := fakeS3(t, http.StatusInternalServerError, 0).Download(context.Background(), "x", 1024)
	if err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want a transient (unclassified) error", err)
	}
}

func TestDownload_SmallObjectIsDownloaded(t *testing.T) {
	path, size, err := fakeS3(t, http.StatusOK, 100).Download(context.Background(), "ok", 1024)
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
		if _, err := New(Options{Endpoint: endpoint, Bucket: "files"}); err == nil {
			t.Errorf("New(%q) succeeded, want an error", endpoint)
		}
	}
	if _, err := New(Options{Endpoint: "https://s3.us-east-1.amazonaws.com", Bucket: "files", Region: "us-east-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{Endpoint: "http://s3.example", Bucket: "files", ProxyURL: "socks5://p:1"}); err == nil {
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
	if _, _, err := c.Download(context.Background(), "gone", 1<<20); !errors.Is(err, ErrNotFound) {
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
	_, _, err := fakeS3(t, http.StatusNotFound, 0).Download(context.Background(), "gone", 1<<20)
	if !errors.Is(err, ErrNotFound) || envProxyUsed {
		t.Fatalf("err = %v, env proxy used = %v", err, envProxyUsed)
	}
}
