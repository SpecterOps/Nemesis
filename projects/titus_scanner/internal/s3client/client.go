package s3client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/encrypt"
	"github.com/specterops/nemesis/titus-scanner/internal/objectkeys"
)

// ScratchRoot holds downloads, one directory per project (<root>/<project id>/), so expunging a project can find
// what is left of it. Removed at startup (RemoveScratch): anything in it was left by a crash.
const ScratchRoot = "/tmp/nemesis"

// RemoveScratch deletes the scratch root and everything in it.
func RemoveScratch(root string) error {
	return os.RemoveAll(root)
}

// RemoveDownload deletes a downloaded file (or directory), then its project's scratch directory if that is now empty
// and sits directly under root: no directory named after a project outlives the project's last file.
func RemoveDownload(root, path string) error {
	if err := os.RemoveAll(path); err != nil {
		return err
	}
	if dir := filepath.Dir(path); filepath.Dir(dir) == filepath.Clean(root) {
		// Fails, as it should, while another download of the project is in the directory
		_ = os.Remove(dir)
	}
	return nil
}

// Errors that retrying can't fix: the object is gone, or bigger than the scan limit.
var (
	ErrNotFound = errors.New("object not found")
	ErrTooLarge = errors.New("object exceeds the size limit")
)

// Options holds configuration for connecting to S3-compatible storage.
type Options struct {
	// Endpoint is a URL: http:// or https://, a host and an optional port (no path)
	Endpoint string
	// Auth is AuthStatic (AccessKey and SecretKey; the default when empty) or AuthIAM (WebIdentityTokenFile,
	// RoleARN and STSRegion)
	Auth      string
	AccessKey string
	SecretKey string
	// AuthIAM: the role assumed with the token in WebIdentityTokenFile, through the STS endpoint of STSRegion
	WebIdentityTokenFile string
	RoleARN              string
	STSRegion            string
	Bucket               string
	// Region is the signing region (AWS: the bucket's region); empty lets the client ask the store
	Region string
	// ProxyURL (http://user:password@host:port) reaches an external store through the egress proxy's storage
	// listener; empty connects directly. The process-wide HTTP(S)_PROXY (the Titus validation proxy) is never
	// used for storage.
	ProxyURL string

	// stsEndpoint replaces the regional STS endpoint (tests)
	stsEndpoint string
}

// Client wraps an S3-compatible client with the configured bucket name.
type Client struct {
	client *minio.Client
	bucket string
	// scratchRoot: where downloads go (ScratchRoot unless a test sets another)
	scratchRoot string
}

// parseEndpoint splits an S3 endpoint URL into the host[:port] the client takes and whether it uses TLS.
func parseEndpoint(endpoint string) (host string, secure bool, err error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || (u.Path != "" && u.Path != "/") {
		return "", false, fmt.Errorf("S3_ENDPOINT %q must be an http:// or https:// URL with a host and optional port", endpoint)
	}
	return u.Host, u.Scheme == "https", nil
}

// New creates a new S3 client wrapper.
func New(opts Options) (*Client, error) {
	endpoint, useSSL, err := parseEndpoint(opts.Endpoint)
	if err != nil {
		return nil, err
	}
	creds, err := newCredentials(opts)
	if err != nil {
		return nil, err
	}
	transport, err := minio.DefaultTransport(useSSL)
	if err != nil {
		return nil, fmt.Errorf("failed to create S3 transport: %w", err)
	}
	transport.Proxy = nil // never the environment's proxy
	if opts.ProxyURL != "" {
		proxy, err := url.Parse(opts.ProxyURL)
		if err != nil || proxy.Scheme != "http" || proxy.Host == "" {
			return nil, errors.New("S3_PROXY_URL must be empty or an http:// proxy URL")
		}
		transport.Proxy = http.ProxyURL(proxy)
	}

	client, err := minio.New(endpoint, &minio.Options{
		Creds:     creds,
		Secure:    useSSL,
		Region:    opts.Region,
		Transport: transport,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create S3 client: %w", err)
	}

	return &Client{
		client:      client,
		bucket:      opts.Bucket,
		scratchRoot: ScratchRoot,
	}, nil
}

// Download retrieves the object objectID of the key's project (stored under <project id>/<object id>, encrypted
// with the project's key: SSE-C) and writes it to a temporary file in the project's scratch directory. It first checks
// the object size against maxSizeBytes. Returns the path to the temporary file, the object size in bytes, and any
// error. The caller is responsible for removing the temporary file when done.
func (c *Client) Download(ctx context.Context, key objectkeys.Key, objectID string, maxSizeBytes int64) (string, int64, error) {
	sse, err := encrypt.NewSSEC(key.Key)
	if err != nil {
		return "", 0, fmt.Errorf("object key: %w", err)
	}
	name := key.ObjectName(objectID)

	// Get object metadata to check size (an SSE-C object's metadata needs its key too)
	info, err := c.client.StatObject(ctx, c.bucket, name, minio.StatObjectOptions{ServerSideEncryption: sse})
	if err != nil {
		if minio.ToErrorResponse(err).Code == "NoSuchKey" {
			return "", 0, fmt.Errorf("failed to stat object %s: %w: %w", objectID, ErrNotFound, err)
		}
		return "", 0, fmt.Errorf("failed to stat object %s: %w", objectID, err)
	}

	objectSize := info.Size
	slog.Debug("Object metadata retrieved",
		"object_id", objectID,
		"project_id", key.ProjectID,
		"size_bytes", objectSize,
	)

	if maxSizeBytes > 0 && objectSize > maxSizeBytes {
		return "", objectSize, fmt.Errorf(
			"%w: object %s size %d bytes (%d MB) exceeds limit %d bytes (%d MB)",
			ErrTooLarge, objectID, objectSize, objectSize/(1024*1024),
			maxSizeBytes, maxSizeBytes/(1024*1024),
		)
	}

	// The project's scratch directory, then a temporary file in it
	dir := filepath.Join(c.scratchRoot, key.ProjectID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", objectSize, fmt.Errorf("failed to create the scratch directory: %w", err)
	}
	tmpFile, err := os.CreateTemp(dir, "titus-download-*")
	if errors.Is(err, os.ErrNotExist) {
		// Another scan of the project finished and removed the empty directory (RemoveDownload) in between
		if err = os.MkdirAll(dir, 0o700); err == nil {
			tmpFile, err = os.CreateTemp(dir, "titus-download-*")
		}
	}
	if err != nil {
		return "", objectSize, fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()

	// Download the object
	obj, err := c.client.GetObject(ctx, c.bucket, name, minio.GetObjectOptions{ServerSideEncryption: sse})
	if err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		return "", objectSize, fmt.Errorf("failed to get object %s: %w", objectID, err)
	}
	defer obj.Close()

	written, err := io.Copy(tmpFile, obj)
	if err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		return "", objectSize, fmt.Errorf("failed to write object %s to temp file: %w", objectID, err)
	}

	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpPath)
		return "", objectSize, fmt.Errorf("failed to close temp file: %w", err)
	}

	slog.Debug("Downloaded object to temp file",
		"object_id", objectID,
		"project_id", key.ProjectID,
		"bytes_written", written,
	)

	return tmpPath, objectSize, nil
}
