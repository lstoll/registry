package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// blobCacheControl is set on every stored blob. Blobs are content-addressed and
// never change, so a CDN (or any cache) may keep them forever once public.
const blobCacheControl = "public, max-age=31536000, immutable"

// S3Store implements Store backed by S3 / DigitalOcean Spaces.
// It is completely stateless across requests and replicas.
type S3Store struct {
	client        *s3.Client
	presigner     *s3.PresignClient
	bucket        string
	prefix        string
	publicBaseURL string

	// Upload and copy sizes; fields so tests can exercise the large paths.
	partSize     int
	maxCopySize  int64
	copyPartSize int64
}

// S3Option configures an S3Store.
type S3Option func(*S3Store)

// WithPublicBaseURL enables public blob serving. baseURL is the unauthenticated
// URL of the bucket root, e.g. a DigitalOcean Spaces CDN endpoint
// (https://<bucket>.<region>.cdn.digitaloceanspaces.com). Blobs in public repos
// are given a public-read ACL in place and served from there.
func WithPublicBaseURL(baseURL string) S3Option {
	return func(s *S3Store) {
		s.publicBaseURL = strings.TrimRight(baseURL, "/")
	}
}

// NewS3Store creates a new S3/Spaces storage backend.
// prefix is an optional key prefix (e.g. "registry/") applied to all objects.
func NewS3Store(client *s3.Client, bucket, prefix string, opts ...S3Option) *S3Store {
	prefix = strings.Trim(prefix, "/")
	if prefix != "" {
		prefix += "/"
	}
	s := &S3Store{
		client:    client,
		presigner: s3.NewPresignClient(client),
		bucket:    bucket,
		prefix:    prefix,

		partSize:     defaultUploadPartSize,
		maxCopySize:  maxCopyObjectSize,
		copyPartSize: defaultCopyPartSize,
	}
	for _, o := range opts {
		o(s)
	}
	return s
}

func (s *S3Store) key(parts ...string) string {
	return s.prefix + strings.Join(parts, "/")
}

// escapeCopySource URL-encodes each path segment of bucket/key while preserving '/'.
func escapeCopySource(bucket, key string) string {
	segs := strings.Split(key, "/")
	for i, seg := range segs {
		segs[i] = url.PathEscape(seg)
	}
	return url.PathEscape(bucket) + "/" + strings.Join(segs, "/")
}

func (s *S3Store) blobKey(hexDigest string) string {
	return s.key("blobs", "sha256", hexDigest)
}

// publishedKey marks a blob whose object has been made public-read, so the ACL
// does not have to be fetched on every request.
func (s *S3Store) publishedKey(hexDigest string) string {
	return s.key("published", "sha256", hexDigest)
}

// refsKey is touched whenever a repo starts linking a blob, before the link is
// written. GC re-checks it right before deleting a blob it found unlinked, so a
// push reusing an old blob during GC keeps it.
func (s *S3Store) refsKey(hexDigest string) string {
	return s.key("refs", "sha256", hexDigest)
}

func (s *S3Store) publicBlobURL(hexDigest string) string {
	return s.publicBaseURL + "/" + s.blobKey(hexDigest)
}

func (s *S3Store) repoBlobLinkKey(repo, hexDigest string) string {
	return s.key("repos", repo, "blobs", "sha256", hexDigest)
}

func (s *S3Store) manifestKey(repo, hexDigest string) string {
	return s.key("repos", repo, "manifests", "sha256", hexDigest)
}

func (s *S3Store) tagKey(repo, tag string) string {
	return s.key("repos", repo, "tags", tag)
}

func isS3NotFound(err error) bool {
	if err == nil {
		return false
	}
	var noKey *types.NoSuchKey
	if errors.As(err, &noKey) {
		return true
	}
	var notFound *types.NotFound
	if errors.As(err, &notFound) {
		return true
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "NoSuchKey", "NotFound", "404":
			return true
		}
	}
	return false
}

func (s *S3Store) headExists(ctx context.Context, key string) (bool, int64, map[string]string, error) {
	out, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		if isS3NotFound(err) {
			return false, 0, nil, nil
		}
		return false, 0, nil, err
	}
	var size int64
	if out.ContentLength != nil {
		size = *out.ContentLength
	}
	return true, size, out.Metadata, nil
}

func (s *S3Store) BlobSize(ctx context.Context, repo, digest string) (int64, error) {
	hexDigest, err := ParseSHA256Digest(digest)
	if err != nil {
		return 0, err
	}
	linked, _, _, err := s.headExists(ctx, s.repoBlobLinkKey(repo, hexDigest))
	if err != nil {
		return 0, err
	}
	if !linked {
		return 0, ErrNotFound
	}
	exists, size, _, err := s.headExists(ctx, s.blobKey(hexDigest))
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, ErrNotFound
	}
	return size, nil
}

func (s *S3Store) BlobDownloadURL(ctx context.Context, repo, digest string, expiry time.Duration) (string, error) {
	hexDigest, err := ParseSHA256Digest(digest)
	if err != nil {
		return "", err
	}
	linked, _, _, err := s.headExists(ctx, s.repoBlobLinkKey(repo, hexDigest))
	if err != nil {
		return "", err
	}
	if !linked {
		return "", ErrNotFound
	}
	// A blob already published via some public repo is public anyway; serve it
	// from the CDN rather than the origin.
	if s.publicBaseURL != "" {
		published, _, _, err := s.headExists(ctx, s.publishedKey(hexDigest))
		if err != nil {
			return "", err
		}
		if published {
			return s.publicBlobURL(hexDigest), nil
		}
	}
	exists, _, _, err := s.headExists(ctx, s.blobKey(hexDigest))
	if err != nil {
		return "", err
	}
	if !exists {
		return "", ErrNotFound
	}
	if expiry <= 0 {
		expiry = 5 * time.Minute
	}
	req, err := s.presigner.PresignGetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.blobKey(hexDigest)),
	}, s3.WithPresignExpires(expiry))
	if err != nil {
		return "", fmt.Errorf("presigning blob url: %w", err)
	}
	return req.URL, nil
}

func (s *S3Store) PublishBlob(ctx context.Context, repo, digest string) (string, error) {
	if s.publicBaseURL == "" {
		return "", nil
	}
	hexDigest, err := ParseSHA256Digest(digest)
	if err != nil {
		return "", err
	}
	linked, _, _, err := s.headExists(ctx, s.repoBlobLinkKey(repo, hexDigest))
	if err != nil {
		return "", err
	}
	if !linked {
		return "", ErrNotFound
	}
	published, _, _, err := s.headExists(ctx, s.publishedKey(hexDigest))
	if err != nil {
		return "", err
	}
	if published {
		return s.publicBlobURL(hexDigest), nil
	}

	blobKey := s.blobKey(hexDigest)
	head, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(blobKey),
	})
	if err != nil {
		if isS3NotFound(err) {
			return "", ErrNotFound
		}
		return "", err
	}
	if aws.ToString(head.CacheControl) == blobCacheControl {
		// Flip the ACL in place; no data is copied.
		_, err = s.client.PutObjectAcl(ctx, &s3.PutObjectAclInput{
			Bucket: aws.String(s.bucket),
			Key:    aws.String(blobKey),
			ACL:    types.ObjectCannedACLPublicRead,
		})
		if err != nil {
			return "", fmt.Errorf("setting public-read acl: %w", err)
		}
	} else {
		// Blob predates cache headers: a server-side copy onto itself sets the
		// headers and the ACL in one request.
		if err := s.copyBlob(ctx, blobKey, blobKey, aws.ToInt64(head.ContentLength), types.ObjectCannedACLPublicRead); err != nil {
			return "", fmt.Errorf("publishing blob: %w", err)
		}
	}
	// Written only after the ACL change succeeds.
	if err := s.putEmpty(ctx, s.publishedKey(hexDigest)); err != nil {
		return "", err
	}
	return s.publicBlobURL(hexDigest), nil
}

func (s *S3Store) GetBlob(ctx context.Context, repo, digest string) (io.ReadCloser, int64, error) {
	hexDigest, err := ParseSHA256Digest(digest)
	if err != nil {
		return nil, 0, err
	}
	linked, _, _, err := s.headExists(ctx, s.repoBlobLinkKey(repo, hexDigest))
	if err != nil {
		return nil, 0, err
	}
	if !linked {
		return nil, 0, ErrNotFound
	}
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.blobKey(hexDigest)),
	})
	if err != nil {
		if isS3NotFound(err) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, err
	}
	var size int64
	if out.ContentLength != nil {
		size = *out.ContentLength
	}
	return out.Body, size, nil
}

func (s *S3Store) MountBlob(ctx context.Context, fromRepo, toRepo, digest string) error {
	hexDigest, err := ParseSHA256Digest(digest)
	if err != nil {
		return err
	}
	linked, _, _, err := s.headExists(ctx, s.repoBlobLinkKey(fromRepo, hexDigest))
	if err != nil {
		return err
	}
	if !linked {
		return ErrNotFound
	}
	if err := s.putEmpty(ctx, s.refsKey(hexDigest)); err != nil {
		return err
	}
	exists, _, _, err := s.headExists(ctx, s.blobKey(hexDigest))
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	return s.putEmpty(ctx, s.repoBlobLinkKey(toRepo, hexDigest))
}

func (s *S3Store) DeleteBlob(ctx context.Context, repo, digest string) error {
	hexDigest, err := ParseSHA256Digest(digest)
	if err != nil {
		return err
	}
	linked, _, _, err := s.headExists(ctx, s.repoBlobLinkKey(repo, hexDigest))
	if err != nil {
		return err
	}
	if !linked {
		return ErrNotFound
	}
	_, err = s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.repoBlobLinkKey(repo, hexDigest)),
	})
	return err
}

func (s *S3Store) putEmpty(ctx context.Context, key string) error {
	_, err := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(s.bucket),
		Key:           aws.String(key),
		Body:          bytes.NewReader(nil),
		ContentLength: aws.Int64(0),
	})
	return err
}

func (s *S3Store) resolveManifestHex(ctx context.Context, repo, reference string) (string, error) {
	if hexDigest, err := ParseSHA256Digest(reference); err == nil {
		return hexDigest, nil
	}
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.tagKey(repo, reference)),
	})
	if err != nil {
		if isS3NotFound(err) {
			return "", ErrNotFound
		}
		return "", err
	}
	defer func() { _ = out.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(out.Body, 1024))
	if err != nil {
		return "", err
	}
	return ParseSHA256Digest(strings.TrimSpace(string(data)))
}

func (s *S3Store) HeadManifest(ctx context.Context, repo, reference string) (Manifest, error) {
	hexDigest, err := s.resolveManifestHex(ctx, repo, reference)
	if err != nil {
		return Manifest{}, err
	}
	out, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.manifestKey(repo, hexDigest)),
	})
	if err != nil {
		if isS3NotFound(err) {
			return Manifest{}, ErrNotFound
		}
		return Manifest{}, err
	}
	return Manifest{
		Digest:    "sha256:" + hexDigest,
		MediaType: aws.ToString(out.ContentType),
		Size:      aws.ToInt64(out.ContentLength),
	}, nil
}

func (s *S3Store) GetManifest(ctx context.Context, repo, reference string) (Manifest, error) {
	hexDigest, err := s.resolveManifestHex(ctx, repo, reference)
	if err != nil {
		return Manifest{}, err
	}
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.manifestKey(repo, hexDigest)),
	})
	if err != nil {
		if isS3NotFound(err) {
			return Manifest{}, ErrNotFound
		}
		return Manifest{}, err
	}
	defer func() { _ = out.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(out.Body, 10<<20))
	if err != nil {
		return Manifest{}, err
	}
	return Manifest{
		Digest:    "sha256:" + hexDigest,
		MediaType: aws.ToString(out.ContentType),
		Data:      data,
		Size:      int64(len(data)),
	}, nil
}

func (s *S3Store) PutManifest(ctx context.Context, repo, reference, mediaType string, data []byte) (string, error) {
	digest := ComputeDigest(data)
	hexDigest, _ := ParseSHA256Digest(digest)
	if IsDigest(reference) && reference != digest {
		return "", fmt.Errorf("%w: reference %s != computed %s", ErrDigestInvalid, reference, digest)
	}
	if mediaType == "" {
		mediaType = "application/vnd.oci.image.manifest.v1+json"
	}
	_, err := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(s.bucket),
		Key:           aws.String(s.manifestKey(repo, hexDigest)),
		Body:          bytes.NewReader(data),
		ContentLength: aws.Int64(int64(len(data))),
		ContentType:   aws.String(mediaType),
	})
	if err != nil {
		return "", fmt.Errorf("storing manifest: %w", err)
	}
	if !IsDigest(reference) {
		_, err = s.client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:        aws.String(s.bucket),
			Key:           aws.String(s.tagKey(repo, reference)),
			Body:          strings.NewReader(digest),
			ContentLength: aws.Int64(int64(len(digest))),
			ContentType:   aws.String("text/plain"),
		})
		if err != nil {
			return "", fmt.Errorf("storing tag: %w", err)
		}
	}
	return digest, nil
}

func (s *S3Store) DeleteManifest(ctx context.Context, repo, reference string) error {
	if hexDigest, err := ParseSHA256Digest(reference); err == nil {
		exists, _, _, err := s.headExists(ctx, s.manifestKey(repo, hexDigest))
		if err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		_, err = s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: aws.String(s.bucket),
			Key:    aws.String(s.manifestKey(repo, hexDigest)),
		})
		return err
	}
	exists, _, _, err := s.headExists(ctx, s.tagKey(repo, reference))
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	_, err = s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.tagKey(repo, reference)),
	})
	return err
}

func (s *S3Store) ListTags(ctx context.Context, repo string, n int, last string) ([]string, bool, error) {
	prefix := s.key("repos", repo, "tags") + "/"
	in := &s3.ListObjectsV2Input{
		Bucket: aws.String(s.bucket),
		Prefix: aws.String(prefix),
	}
	if last != "" {
		in.StartAfter = aws.String(prefix + last)
	}
	if n > 0 {
		in.MaxKeys = aws.Int32(int32(n))
	}

	out, err := s.client.ListObjectsV2(ctx, in)
	if err != nil {
		return nil, false, err
	}
	tags := make([]string, 0, len(out.Contents))
	for _, obj := range out.Contents {
		tag := strings.TrimPrefix(aws.ToString(obj.Key), prefix)
		if tag != "" {
			tags = append(tags, tag)
		}
	}
	return tags, aws.ToBool(out.IsTruncated), nil
}
