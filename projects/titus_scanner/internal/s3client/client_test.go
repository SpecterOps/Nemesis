package s3client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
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
