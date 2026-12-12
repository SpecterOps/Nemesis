package s3client

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/encrypt"
	"github.com/specterops/nemesis/titus-scanner/internal/objectkeys"
)

// Opt-in: against a real S3 store over plain HTTP (NEMESIS_TEST_S3_ENDPOINT, _ACCESS_KEY, _SECRET_KEY, _BUCKET), an
// object stored with SSE-C (multipart included) downloads with its project's key and is refused without it or with
// another key; range reads work with the key.
func TestSSECAgainstARealStore(t *testing.T) {
	endpoint := os.Getenv("NEMESIS_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("NEMESIS_TEST_S3_ENDPOINT not set")
	}
	access, secret, bucket := os.Getenv("NEMESIS_TEST_S3_ACCESS_KEY"), os.Getenv("NEMESIS_TEST_S3_SECRET_KEY"), os.Getenv("NEMESIS_TEST_S3_BUCKET")
	ctx := context.Background()
	c, err := New(Options{Endpoint: endpoint, AccessKey: access, SecretKey: secret, Bucket: bucket, Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	c.scratchRoot = t.TempDir()
	host, _, _ := parseEndpoint(endpoint)
	raw, err := minio.New(host, &minio.Options{Creds: credentials.NewStaticV4(access, secret, ""), Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := raw.BucketExists(ctx, bucket); !ok {
		if err := raw.MakeBucket(ctx, bucket, minio.MakeBucketOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	key := objectkeys.Key{ProjectID: uuid.NewString(), Key: make([]byte, 32), Active: true}
	_, _ = rand.Read(key.Key)
	sse, _ := encrypt.NewSSEC(key.Key)
	other := make([]byte, 32)
	otherSSE, _ := encrypt.NewSSEC(other)

	for _, size := range []int{7*1024*1024 + 3, 1000} {
		content := make([]byte, size)
		_, _ = rand.Read(content)
		objectID := uuid.NewString()
		// PartSize 5 MiB: the larger object goes up in two parts
		if _, err := raw.PutObject(ctx, bucket, key.ObjectName(objectID), bytes.NewReader(content), int64(size),
			minio.PutObjectOptions{ServerSideEncryption: sse, PartSize: 5 * 1024 * 1024}); err != nil {
			t.Fatalf("put %d: %v", size, err)
		}

		path, got, err := c.Download(ctx, key, objectID, 0)
		if err != nil {
			t.Fatalf("download %d: %v", size, err)
		}
		data, _ := os.ReadFile(path)
		if got != int64(size) || !bytes.Equal(data, content) {
			t.Fatalf("download %d: got %d bytes, content equal %v", size, got, bytes.Equal(data, content))
		}

		opts := minio.GetObjectOptions{ServerSideEncryption: sse}
		_ = opts.SetRange(10, 109)
		obj, err := raw.GetObject(ctx, bucket, key.ObjectName(objectID), opts)
		if err != nil {
			t.Fatal(err)
		}
		part, err := io.ReadAll(obj)
		if err != nil || !bytes.Equal(part, content[10:110]) {
			t.Fatalf("range read %d: %v equal %v", size, err, bytes.Equal(part, content[10:110]))
		}

		if obj, err := raw.GetObject(ctx, bucket, key.ObjectName(objectID), minio.GetObjectOptions{}); err == nil {
			if _, err := io.ReadAll(obj); err == nil {
				t.Fatalf("%d: read without the key succeeded", size)
			} else {
				t.Logf("%d: without the key: %v", size, err)
			}
		}
		if obj, err := raw.GetObject(ctx, bucket, key.ObjectName(objectID), minio.GetObjectOptions{ServerSideEncryption: otherSSE}); err == nil {
			if _, err := io.ReadAll(obj); err == nil {
				t.Fatalf("%d: read with another key succeeded", size)
			} else {
				t.Logf("%d: with another key: %v", size, err)
			}
		}
		wrong := objectkeys.Key{ProjectID: key.ProjectID, Key: other}
		if _, _, err := c.Download(ctx, wrong, objectID, 0); err == nil {
			t.Fatalf("%d: Download with another key succeeded", size)
		} else {
			t.Logf("%d: Download with another key: %v", size, err)
		}
	}
}
