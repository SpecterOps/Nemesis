package objectkeys

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const projectID = "0b9c1c7e-6a59-4c4b-9d4e-3a3f1d2b7c11"

func keyServer(t *testing.T, status int, active bool) (*Keyring, *atomic.Int32, *[]keyRequest, *[]string) {
	t.Helper()
	var calls atomic.Int32
	var reqs []keyRequest
	var tokens []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var kr keyRequest
		_ = json.NewDecoder(r.Body).Decode(&kr)
		reqs = append(reqs, kr)
		tokens = append(tokens, r.Header.Get("dapr-api-token"))
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/v1.0/invoke/web-api/method/internal/object-keys") {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		_ = json.NewEncoder(w).Encode(keyResponse{ProjectID: projectID,
			Key: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32))), Active: active})
	}))
	t.Cleanup(srv.Close)
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	return New(port, "tok"), &calls, &reqs, &tokens
}

func TestGet_ReturnsAndCachesTheKey(t *testing.T) {
	k, calls, reqs, tokens := keyServer(t, http.StatusOK, true)
	key, err := k.Get(context.Background(), projectID, false)
	if err != nil {
		t.Fatal(err)
	}
	if key.ProjectID != projectID || len(key.Key) != 32 || !key.Active {
		t.Fatalf("key = %v", key)
	}
	if key.ObjectName("obj") != projectID+"/obj" {
		t.Fatalf("object name = %s", key.ObjectName("obj"))
	}
	if _, err := k.Get(context.Background(), projectID, true); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1 (cached)", calls.Load())
	}
	if (*reqs)[0].ProjectID != projectID || (*reqs)[0].Write || (*tokens)[0] != "tok" {
		t.Fatalf("request = %+v token %q", (*reqs)[0], (*tokens)[0])
	}
	if strings.Contains(key.String(), "kkkk") {
		t.Fatal("String shows the key")
	}
}

func TestGet_RefetchesAfterTheCacheExpires(t *testing.T) {
	k, calls, _, _ := keyServer(t, http.StatusOK, true)
	now := time.Now()
	k.now = func() time.Time { return now }
	_, _ = k.Get(context.Background(), projectID, false)
	now = now.Add(CacheDuration + time.Second)
	_, _ = k.Get(context.Background(), projectID, false)
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
}

func TestGet_WriteToAClosedProjectIsRefused(t *testing.T) {
	k, _, _, _ := keyServer(t, http.StatusOK, false)
	if _, err := k.Get(context.Background(), projectID, false); err != nil {
		t.Fatalf("read: %v", err)
	}
	if _, err := k.Get(context.Background(), projectID, true); !errors.Is(err, ErrProjectClosed) {
		t.Fatalf("write err = %v, want ErrProjectClosed", err)
	}
}

func TestGet_StatusesMapToErrors(t *testing.T) {
	for status, want := range map[int]error{http.StatusNotFound: ErrNoKey, http.StatusConflict: ErrProjectClosed} {
		k, _, _, _ := keyServer(t, status, true)
		if _, err := k.Get(context.Background(), projectID, false); !errors.Is(err, want) {
			t.Errorf("%d: err = %v, want %v", status, err, want)
		}
	}
	k, _, _, _ := keyServer(t, http.StatusInternalServerError, true)
	_, err := k.Get(context.Background(), projectID, false)
	if err == nil || errors.Is(err, ErrNoKey) || errors.Is(err, ErrProjectClosed) {
		t.Fatalf("err = %v, want a transient error", err)
	}
}

func TestGet_EmptyOrMalformedProjectIDHasNoKey(t *testing.T) {
	k, calls, _, _ := keyServer(t, http.StatusOK, true)
	for _, id := range []string{"", "alpha", "0b9c1c7e-6a59"} {
		if _, err := k.Get(context.Background(), id, false); !errors.Is(err, ErrNoKey) || calls.Load() != 0 {
			t.Fatalf("%q: err = %v calls = %d", id, err, calls.Load())
		}
	}
}

func TestGet_UppercaseProjectIDSharesTheCachedKey(t *testing.T) {
	k, calls, reqs, _ := keyServer(t, http.StatusOK, true)
	if _, err := k.Get(context.Background(), strings.ToUpper(projectID), false); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Get(context.Background(), projectID, false); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 || (*reqs)[0].ProjectID != projectID {
		t.Fatalf("calls = %d request = %+v", calls.Load(), (*reqs)[0])
	}
}

func TestGet_AnswerForAnotherProjectIsRefused(t *testing.T) {
	k, _, _, _ := keyServer(t, http.StatusOK, true)
	_, err := k.Get(context.Background(), "7d1f0f7a-2b1c-4f2e-8a8b-1c2d3e4f5a6b", false)
	if err == nil || errors.Is(err, ErrNoKey) || errors.Is(err, ErrProjectClosed) {
		t.Fatalf("err = %v, want a transient error", err)
	}
}

func TestGet_UnreachableIsTransient(t *testing.T) {
	k := New("1", "")
	_, err := k.Get(context.Background(), projectID, false)
	if err == nil || errors.Is(err, ErrNoKey) || errors.Is(err, ErrProjectClosed) {
		t.Fatalf("err = %v, want a transient error", err)
	}
}
