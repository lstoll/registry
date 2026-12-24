package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

var (
	ErrNotFound      = errors.New("storage: not found")
	ErrUploadUnknown = errors.New("storage: upload unknown")
	ErrInvalidRange  = errors.New("storage: invalid upload range")
	ErrDigestInvalid = errors.New("storage: digest invalid")
)

// Manifest represents a stored OCI/Docker manifest.
type Manifest struct {
	Digest    string
	MediaType string
	Data      []byte
	Size      int64
}

// Store defines the stateless storage operations required by the OCI registry.
type Store interface {
	// Blobs (scoped per repository for isolation).
	BlobSize(ctx context.Context, repo, digest string) (int64, error)
	BlobDownloadURL(ctx context.Context, repo, digest string, expiry time.Duration) (string, error)
	// PublishBlob makes the blob publicly readable without credentials (idempotent)
	// and returns its public URL, e.g. on a CDN. It returns "" when the store has
	// no public serving configured. Callers must only use it for public repos.
	PublishBlob(ctx context.Context, repo, digest string) (string, error)
	GetBlob(ctx context.Context, repo, digest string) (io.ReadCloser, int64, error)
	MountBlob(ctx context.Context, fromRepo, toRepo, digest string) error
	DeleteBlob(ctx context.Context, repo, digest string) error

	// Uploads (stateless across requests/replicas).
	InitUpload(ctx context.Context, repo string) (uploadID string, err error)
	UploadStatus(ctx context.Context, repo, uploadID string) (offset int64, err error)
	UploadPart(ctx context.Context, repo, uploadID string, expectedOffset int64, body io.Reader) (newOffset int64, err error)
	CompleteUpload(ctx context.Context, repo, uploadID, expectedDigest string, finalChunk io.Reader) error
	CancelUpload(ctx context.Context, repo, uploadID string) error

	// Manifests & tags.
	HeadManifest(ctx context.Context, repo, reference string) (Manifest, error)
	GetManifest(ctx context.Context, repo, reference string) (Manifest, error)
	PutManifest(ctx context.Context, repo, reference, mediaType string, data []byte) (digest string, err error)
	DeleteManifest(ctx context.Context, repo, reference string) error
	ListTags(ctx context.Context, repo string, n int, last string) (tags []string, hasMore bool, err error)
}

// ParseSHA256Digest validates a "sha256:<64-hex>" digest and returns the lowercase hex part.
func ParseSHA256Digest(d string) (string, error) {
	hexPart, ok := strings.CutPrefix(d, "sha256:")
	if !ok || len(hexPart) != 64 {
		return "", fmt.Errorf("%w: %q", ErrDigestInvalid, d)
	}
	if _, err := hex.DecodeString(hexPart); err != nil {
		return "", fmt.Errorf("%w: %q", ErrDigestInvalid, d)
	}
	return strings.ToLower(hexPart), nil
}

// IsDigest reports whether ref is formatted as a sha256 digest.
func IsDigest(ref string) bool {
	_, err := ParseSHA256Digest(ref)
	return err == nil
}

// ComputeDigest returns "sha256:<hex>" for data.
func ComputeDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}
