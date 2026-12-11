// Package objectkeys gets a project's object key from web-api, through the service's own Dapr sidecar.
//
// Every stored object is kept under <project id>/<object id> and encrypted by the object store with its project's
// own 256-bit key (S3 SSE-C). Only web-api can unwrap the keys; it hands them out on POST /internal/object-keys
// (common/object_keys.py in the Python services is the other side of this contract).
package objectkeys

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"
)

// CacheDuration is how long a key (and whether its project still takes uploads) is reused.
const CacheDuration = 60 * time.Second

// KeyBytes is the size of an object key (AES-256).
const KeyBytes = 32

var (
	// ErrNoKey: the project doesn't exist, never stored an object, or was expunged with its key. Permanent.
	ErrNoKey = errors.New("the project has no object key")
	// ErrProjectClosed: the project is being expunged and takes no new data. Permanent.
	ErrProjectClosed = errors.New("the project takes no new data")
)

// Key is a project's object key.
type Key struct {
	ProjectID string
	Key       []byte
	// Active: the project still takes uploads
	Active bool
}

// ObjectName is the bucket key of an object of the key's project.
func (k Key) ObjectName(objectID string) string {
	return k.ProjectID + "/" + objectID
}

// String never shows the key itself.
func (k Key) String() string { return "objectkeys.Key{ProjectID: " + k.ProjectID + "}" }

type cached struct {
	key     Key
	expires time.Time
}

// Keyring fetches keys from web-api through Dapr service invocation and caches them for CacheDuration.
type Keyring struct {
	url      string
	token    string
	client   *http.Client
	now      func() time.Time
	mu       sync.Mutex
	cache    map[string]cached
	cacheFor time.Duration
}

// New returns a Keyring that asks the sidecar on localhost:daprHTTPPort, sending daprAPIToken when it is set.
func New(daprHTTPPort, daprAPIToken string) *Keyring {
	return newKeyring(fmt.Sprintf("http://localhost:%s/v1.0/invoke/web-api/method/internal/object-keys", daprHTTPPort),
		daprAPIToken, &http.Client{Timeout: 30 * time.Second})
}

func newKeyring(url, token string, client *http.Client) *Keyring {
	// The sidecar is local: never through the environment's proxy (the Titus validation proxy)
	if t, ok := http.DefaultTransport.(*http.Transport); ok && client.Transport == nil {
		tr := t.Clone()
		tr.Proxy = nil
		client.Transport = tr
	}
	return &Keyring{url: url, token: token, client: client, now: time.Now, cache: map[string]cached{},
		cacheFor: CacheDuration}
}

// Get returns the key of the project projectID (its UUID). write: for an upload, which creates the project's key if
// it has none and is refused (ErrProjectClosed) once the project has been claimed for expunging.
func (k *Keyring) Get(ctx context.Context, projectID string, write bool) (Key, error) {
	parsed, err := uuid.Parse(projectID)
	if err != nil {
		return Key{}, ErrNoKey
	}
	projectID = parsed.String()
	k.mu.Lock()
	c, ok := k.cache[projectID]
	k.mu.Unlock()
	if !ok || !k.now().Before(c.expires) {
		key, err := k.fetch(ctx, projectID, write)
		if err != nil {
			return Key{}, err
		}
		c = cached{key: key, expires: k.now().Add(k.cacheFor)}
		k.mu.Lock()
		k.cache[projectID] = c
		k.mu.Unlock()
	}
	if write && !c.key.Active {
		return Key{}, ErrProjectClosed
	}
	return c.key, nil
}

type keyRequest struct {
	ProjectID string `json:"project_id"`
	Write     bool   `json:"write"`
}

type keyResponse struct {
	ProjectID string `json:"project_id"`
	Key       string `json:"key"`
	Active    bool   `json:"active"`
}

func (k *Keyring) fetch(ctx context.Context, projectID string, write bool) (Key, error) {
	body, _ := json.Marshal(keyRequest{ProjectID: projectID, Write: write})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, k.url, bytes.NewReader(body))
	if err != nil {
		return Key{}, fmt.Errorf("key request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if k.token != "" {
		req.Header.Set("dapr-api-token", k.token)
	}
	resp, err := k.client.Do(req)
	if err != nil {
		return Key{}, fmt.Errorf("the key service can't be reached: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return Key{}, ErrNoKey
	case http.StatusConflict:
		return Key{}, ErrProjectClosed
	default:
		return Key{}, fmt.Errorf("the key service answered %d", resp.StatusCode)
	}
	var kr keyResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&kr); err != nil {
		return Key{}, fmt.Errorf("the key service's answer can't be read: %w", err)
	}
	id, err := uuid.Parse(kr.ProjectID)
	if err != nil {
		return Key{}, fmt.Errorf("the key service's answer has no project id: %w", err)
	}
	if id.String() != projectID {
		return Key{}, errors.New("the key service answered for another project")
	}
	raw, err := base64.StdEncoding.DecodeString(kr.Key)
	if err != nil || len(raw) != KeyBytes {
		return Key{}, errors.New("the key service's answer has no 32-byte key")
	}
	return Key{ProjectID: id.String(), Key: raw, Active: kr.Active}, nil
}
