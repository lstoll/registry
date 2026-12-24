package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
)

type memUpload struct {
	repo string
	buf  bytes.Buffer
}

// MemoryStore is an in-memory Store implementation for unit and integration tests.
type MemoryStore struct {
	mu        sync.RWMutex
	blobs     map[string][]byte              // digest -> bytes
	repoBlobs map[string]map[string]struct{} // repo -> set of digests
	manifests map[string]map[string]Manifest // repo -> digest -> Manifest
	tags      map[string]map[string]string   // repo -> tag -> digest
	uploads   map[string]*memUpload          // uploadID -> upload
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		blobs:     make(map[string][]byte),
		repoBlobs: make(map[string]map[string]struct{}),
		manifests: make(map[string]map[string]Manifest),
		tags:      make(map[string]map[string]string),
		uploads:   make(map[string]*memUpload),
	}
}

func (m *MemoryStore) BlobSize(_ context.Context, repo, digest string) (int64, error) {
	if _, err := ParseSHA256Digest(digest); err != nil {
		return 0, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.repoBlobs[repo][digest]; !ok {
		return 0, ErrNotFound
	}
	b, ok := m.blobs[digest]
	if !ok {
		return 0, ErrNotFound
	}
	return int64(len(b)), nil
}

func (m *MemoryStore) BlobDownloadURL(_ context.Context, _, _ string, _ time.Duration) (string, error) {
	// MemoryStore streams blobs directly rather than redirecting.
	return "", nil
}

func (m *MemoryStore) PublishBlob(_ context.Context, _, _ string) (string, error) {
	// MemoryStore has no public serving; callers fall back to streaming.
	return "", nil
}

func (m *MemoryStore) GetBlob(_ context.Context, repo, digest string) (io.ReadCloser, int64, error) {
	if _, err := ParseSHA256Digest(digest); err != nil {
		return nil, 0, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.repoBlobs[repo][digest]; !ok {
		return nil, 0, ErrNotFound
	}
	b, ok := m.blobs[digest]
	if !ok {
		return nil, 0, ErrNotFound
	}
	cp := bytes.Clone(b)
	return io.NopCloser(bytes.NewReader(cp)), int64(len(cp)), nil
}

func (m *MemoryStore) MountBlob(_ context.Context, fromRepo, toRepo, digest string) error {
	if _, err := ParseSHA256Digest(digest); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.repoBlobs[fromRepo][digest]; !ok {
		return ErrNotFound
	}
	if _, ok := m.blobs[digest]; !ok {
		return ErrNotFound
	}
	if m.repoBlobs[toRepo] == nil {
		m.repoBlobs[toRepo] = make(map[string]struct{})
	}
	m.repoBlobs[toRepo][digest] = struct{}{}
	return nil
}

func (m *MemoryStore) DeleteBlob(_ context.Context, repo, digest string) error {
	if _, err := ParseSHA256Digest(digest); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.repoBlobs[repo][digest]; !ok {
		return ErrNotFound
	}
	delete(m.repoBlobs[repo], digest)
	return nil
}

func (m *MemoryStore) InitUpload(_ context.Context, repo string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b[:])
	m.mu.Lock()
	defer m.mu.Unlock()
	m.uploads[id] = &memUpload{repo: repo}
	return id, nil
}

func (m *MemoryStore) UploadStatus(_ context.Context, repo, uploadID string) (int64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.uploads[uploadID]
	if !ok || u.repo != repo {
		return 0, ErrUploadUnknown
	}
	return int64(u.buf.Len()), nil
}

func (m *MemoryStore) UploadPart(_ context.Context, repo, uploadID string, expectedOffset int64, body io.Reader) (int64, error) {
	data, err := io.ReadAll(body)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.uploads[uploadID]
	if !ok || u.repo != repo {
		return 0, ErrUploadUnknown
	}
	if expectedOffset >= 0 && int64(u.buf.Len()) != expectedOffset {
		return 0, ErrInvalidRange
	}
	u.buf.Write(data)
	return int64(u.buf.Len()), nil
}

func (m *MemoryStore) CompleteUpload(_ context.Context, repo, uploadID, expectedDigest string, finalChunk io.Reader) error {
	if _, err := ParseSHA256Digest(expectedDigest); err != nil {
		return err
	}
	var tail []byte
	if finalChunk != nil {
		var err error
		tail, err = io.ReadAll(finalChunk)
		if err != nil {
			return err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.uploads[uploadID]
	if !ok || u.repo != repo {
		return ErrUploadUnknown
	}
	if len(tail) > 0 {
		u.buf.Write(tail)
	}
	data := bytes.Clone(u.buf.Bytes())
	actual := ComputeDigest(data)
	if actual != expectedDigest {
		return fmt.Errorf("%w: expected %s, got %s", ErrDigestInvalid, expectedDigest, actual)
	}
	m.blobs[expectedDigest] = data
	if m.repoBlobs[repo] == nil {
		m.repoBlobs[repo] = make(map[string]struct{})
	}
	m.repoBlobs[repo][expectedDigest] = struct{}{}
	delete(m.uploads, uploadID)
	return nil
}

func (m *MemoryStore) CancelUpload(_ context.Context, repo, uploadID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.uploads[uploadID]
	if !ok || u.repo != repo {
		return ErrUploadUnknown
	}
	delete(m.uploads, uploadID)
	return nil
}

func (m *MemoryStore) resolveManifestLocked(repo, reference string) (Manifest, error) {
	digest := reference
	if !IsDigest(reference) {
		var ok bool
		digest, ok = m.tags[repo][reference]
		if !ok {
			return Manifest{}, ErrNotFound
		}
	}
	man, ok := m.manifests[repo][digest]
	if !ok {
		return Manifest{}, ErrNotFound
	}
	return man, nil
}

func (m *MemoryStore) HeadManifest(_ context.Context, repo, reference string) (Manifest, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	man, err := m.resolveManifestLocked(repo, reference)
	if err != nil {
		return Manifest{}, err
	}
	man.Data = nil
	return man, nil
}

func (m *MemoryStore) GetManifest(_ context.Context, repo, reference string) (Manifest, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	man, err := m.resolveManifestLocked(repo, reference)
	if err != nil {
		return Manifest{}, err
	}
	man.Data = bytes.Clone(man.Data)
	return man, nil
}

func (m *MemoryStore) PutManifest(_ context.Context, repo, reference, mediaType string, data []byte) (string, error) {
	digest := ComputeDigest(data)
	if IsDigest(reference) && reference != digest {
		return "", fmt.Errorf("%w: reference %s != computed %s", ErrDigestInvalid, reference, digest)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.manifests[repo] == nil {
		m.manifests[repo] = make(map[string]Manifest)
	}
	m.manifests[repo][digest] = Manifest{
		Digest:    digest,
		MediaType: mediaType,
		Data:      bytes.Clone(data),
		Size:      int64(len(data)),
	}
	if !IsDigest(reference) {
		if m.tags[repo] == nil {
			m.tags[repo] = make(map[string]string)
		}
		m.tags[repo][reference] = digest
	}
	return digest, nil
}

func (m *MemoryStore) DeleteManifest(_ context.Context, repo, reference string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if IsDigest(reference) {
		if _, ok := m.manifests[repo][reference]; !ok {
			return ErrNotFound
		}
		delete(m.manifests[repo], reference)
		for tag, d := range m.tags[repo] {
			if d == reference {
				delete(m.tags[repo], tag)
			}
		}
		return nil
	}
	if _, ok := m.tags[repo][reference]; !ok {
		return ErrNotFound
	}
	delete(m.tags[repo], reference)
	return nil
}

func (m *MemoryStore) ListTags(_ context.Context, repo string, n int, last string) ([]string, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	repoTags := m.tags[repo]
	if len(repoTags) == 0 {
		return []string{}, false, nil
	}
	all := make([]string, 0, len(repoTags))
	for t := range repoTags {
		if last == "" || t > last {
			all = append(all, t)
		}
	}
	slices.Sort(all)
	hasMore := false
	if n > 0 && len(all) > n {
		all = all[:n]
		hasMore = true
	}
	return all, hasMore, nil
}
