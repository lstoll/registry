package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// GCOptions configures a garbage collection run.
type GCOptions struct {
	// GracePeriod protects objects modified more recently than this. Pushes
	// upload blobs before the manifest that references them, so this must be
	// longer than any push. Defaults to 24h.
	GracePeriod time.Duration
	// IsPublic reports whether repo is public under the current policy. Blobs
	// that are published but no longer linked from any public repo are made
	// private again. If nil, nothing is unpublished.
	IsPublic func(repo string) bool
	// DryRun logs what would change without changing anything.
	DryRun bool
	Logger *slog.Logger
	// Now overrides the clock (tests).
	Now func() time.Time
}

// GCReport summarizes a garbage collection run.
type GCReport struct {
	LinksDeleted     int
	BlobsDeleted     int
	BytesFreed       int64
	BlobsUnpublished int
	UploadsDeleted   int
	MultipartAborted int
}

// GC removes data no manifest references:
//
//   - repo blob links not referenced by any manifest in that repo,
//   - blobs no repo links to any more,
//   - abandoned uploads, including their S3 multipart uploads, which hold
//     storage without showing up as objects.
//
// It also makes blobs private again once no public repo links them. Manifests
// themselves, tagged or not, are never removed; delete them via the API to
// free their blobs.
//
// Every step is idempotent, so overlapping runs only duplicate work. Pushes
// racing GC are protected by GracePeriod and by the per-blob refs marker that
// uploads and mounts write before relying on an existing blob.
func (s *S3Store) GC(ctx context.Context, opts GCOptions) (GCReport, error) {
	var rep GCReport
	grace := opts.GracePeriod
	if grace <= 0 {
		grace = 24 * time.Hour
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logger = logger.With("component", "gc", "dry_run", opts.DryRun)
	logAction := func(msg string, args ...any) {
		if opts.DryRun {
			logger.Info(msg, args...)
		} else {
			logger.Debug(msg, args...)
		}
	}
	cutoff := now().Add(-grace)

	// 1. Inventory repos: blob links and manifests.
	type link struct {
		repo, hex string
		modified  time.Time
	}
	var links []link
	manifests := map[string][]string{} // repo -> manifest keys
	reposPrefix := s.key("repos") + "/"
	err := s.listAll(ctx, reposPrefix, func(obj types.Object) error {
		k := strings.TrimPrefix(aws.ToString(obj.Key), reposPrefix)
		kind, repo, hexDigest := parseRepoKey(k)
		switch kind {
		case repoKeyBlobLink:
			links = append(links, link{repo, hexDigest, aws.ToTime(obj.LastModified)})
		case repoKeyManifest:
			manifests[repo] = append(manifests[repo], aws.ToString(obj.Key))
		}
		return nil
	})
	if err != nil {
		return rep, fmt.Errorf("listing repos: %w", err)
	}

	// 2. Mark: blobs referenced by each repo's manifests. A repo with an
	// unreadable manifest is skipped entirely rather than risk deleting its blobs.
	referenced := map[string]map[string]bool{}
	unsafe := map[string]bool{}
	for repo, keys := range manifests {
		refs := map[string]bool{}
		for _, key := range keys {
			data, err := s.getSmall(ctx, key, maxManifestSize)
			if err != nil {
				if isS3NotFound(err) {
					continue // deleted since listing
				}
				return rep, fmt.Errorf("reading manifest %s: %w", key, err)
			}
			digests, err := manifestBlobRefs(data)
			if err != nil {
				logger.Warn("unparseable manifest, skipping repo", "repo", repo, "key", key, "error", err)
				unsafe[repo] = true
				break
			}
			for _, d := range digests {
				refs[d] = true
			}
		}
		referenced[repo] = refs
	}

	// 3. Sweep unreferenced links.
	linkedBy := map[string][]string{} // blob hex -> repos still linking it
	var deleteKeys []string
	for _, l := range links {
		if unsafe[l.repo] || referenced[l.repo][l.hex] || !l.modified.Before(cutoff) {
			linkedBy[l.hex] = append(linkedBy[l.hex], l.repo)
			continue
		}
		logAction("deleting unreferenced blob link", "repo", l.repo, "digest", "sha256:"+l.hex)
		deleteKeys = append(deleteKeys, s.repoBlobLinkKey(l.repo, l.hex))
		rep.LinksDeleted++
	}
	if err := s.deleteKeys(ctx, deleteKeys, opts.DryRun); err != nil {
		return rep, fmt.Errorf("deleting links: %w", err)
	}

	// 4. Sweep blobs no repo links to.
	deletedBlobs := map[string]bool{}
	deleteKeys = deleteKeys[:0]
	blobsPrefix := s.key("blobs", "sha256") + "/"
	err = s.listAll(ctx, blobsPrefix, func(obj types.Object) error {
		hexDigest := strings.TrimPrefix(aws.ToString(obj.Key), blobsPrefix)
		if len(linkedBy[hexDigest]) > 0 || !aws.ToTime(obj.LastModified).Before(cutoff) {
			return nil
		}
		// A push may have started reusing this blob since the listing.
		refExists, refModified, err := s.headModified(ctx, s.refsKey(hexDigest))
		if err != nil {
			return err
		}
		if refExists && !refModified.Before(cutoff) {
			return nil
		}
		logAction("deleting unlinked blob", "digest", "sha256:"+hexDigest, "size", aws.ToInt64(obj.Size))
		deleteKeys = append(deleteKeys, aws.ToString(obj.Key), s.refsKey(hexDigest), s.publishedKey(hexDigest))
		deletedBlobs[hexDigest] = true
		rep.BlobsDeleted++
		rep.BytesFreed += aws.ToInt64(obj.Size)
		return nil
	})
	if err != nil {
		return rep, fmt.Errorf("sweeping blobs: %w", err)
	}
	if err := s.deleteKeys(ctx, deleteKeys, opts.DryRun); err != nil {
		return rep, fmt.Errorf("deleting blobs: %w", err)
	}

	// 5. Unpublish blobs no public repo links to.
	if opts.IsPublic != nil {
		publishedPrefix := s.key("published", "sha256") + "/"
		err = s.listAll(ctx, publishedPrefix, func(obj types.Object) error {
			hexDigest := strings.TrimPrefix(aws.ToString(obj.Key), publishedPrefix)
			if deletedBlobs[hexDigest] {
				return nil
			}
			for _, repo := range linkedBy[hexDigest] {
				if opts.IsPublic(repo) {
					return nil
				}
			}
			logAction("unpublishing blob", "digest", "sha256:"+hexDigest)
			rep.BlobsUnpublished++
			if opts.DryRun {
				return nil
			}
			_, err := s.client.PutObjectAcl(ctx, &s3.PutObjectAclInput{
				Bucket: aws.String(s.bucket),
				Key:    aws.String(s.blobKey(hexDigest)),
				ACL:    types.ObjectCannedACLPrivate,
			})
			if err != nil && !isS3NotFound(err) {
				return fmt.Errorf("setting private acl on %s: %w", hexDigest, err)
			}
			return s.deleteKeys(ctx, []string{aws.ToString(obj.Key)}, false)
		})
		if err != nil {
			return rep, fmt.Errorf("unpublishing: %w", err)
		}
	}

	// 6. Abandoned uploads: every object of the upload is older than the cutoff.
	type upload struct {
		keys   []string
		newest time.Time
	}
	uploads := map[string]*upload{}
	uploadsPrefix := s.key("uploads") + "/"
	err = s.listAll(ctx, uploadsPrefix, func(obj types.Object) error {
		id, _, _ := strings.Cut(strings.TrimPrefix(aws.ToString(obj.Key), uploadsPrefix), "/")
		u := uploads[id]
		if u == nil {
			u = &upload{}
			uploads[id] = u
		}
		u.keys = append(u.keys, aws.ToString(obj.Key))
		if m := aws.ToTime(obj.LastModified); m.After(u.newest) {
			u.newest = m
		}
		return nil
	})
	if err != nil {
		return rep, fmt.Errorf("listing uploads: %w", err)
	}
	deleteKeys = deleteKeys[:0]
	abandoned := map[string]bool{}
	for id, u := range uploads {
		if !u.newest.Before(cutoff) {
			continue
		}
		logAction("deleting abandoned upload", "upload", id, "objects", len(u.keys))
		deleteKeys = append(deleteKeys, u.keys...)
		abandoned[id] = true
		rep.UploadsDeleted++
	}
	if err := s.deleteKeys(ctx, deleteKeys, opts.DryRun); err != nil {
		return rep, fmt.Errorf("deleting uploads: %w", err)
	}

	// 7. Multipart uploads of abandoned uploads, and any other stale ones
	// (e.g. a large blob copy interrupted by a restart).
	err = s.listMultipartUploads(ctx, func(mu types.MultipartUpload) error {
		key := aws.ToString(mu.Key)
		if rest, ok := strings.CutPrefix(key, uploadsPrefix); ok {
			id, _, _ := strings.Cut(rest, "/")
			if !abandoned[id] && (uploads[id] != nil || !aws.ToTime(mu.Initiated).Before(cutoff)) {
				return nil
			}
		} else if !aws.ToTime(mu.Initiated).Before(cutoff) {
			return nil
		}
		logAction("aborting stale multipart upload", "key", key)
		rep.MultipartAborted++
		if opts.DryRun {
			return nil
		}
		_, err := s.client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
			Bucket:   aws.String(s.bucket),
			Key:      mu.Key,
			UploadId: mu.UploadId,
		})
		if err != nil && !isS3NotFound(err) && !isNoSuchUpload(err) {
			return err
		}
		return nil
	})
	if err != nil {
		return rep, fmt.Errorf("aborting multipart uploads: %w", err)
	}

	return rep, nil
}

// RunGC runs GC in the background until ctx is done. It checks hourly (and
// shortly after start) whether the last completed run, recorded in the bucket
// so it survives restarts and deploys, is older than interval. A lock object in
// the bucket keeps replicas from running at the same time.
func (s *S3Store) RunGC(ctx context.Context, interval time.Duration, opts GCOptions) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	check := min(interval, time.Hour)
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if err := s.maybeRunGC(ctx, interval, opts, logger); err != nil && ctx.Err() == nil {
			logger.Error("gc failed", "error", err)
		}
		timer.Reset(check)
	}
}

const gcLockTTL = 2 * time.Hour

func (s *S3Store) maybeRunGC(ctx context.Context, interval time.Duration, opts GCOptions, logger *slog.Logger) error {
	lastKey := s.key("gc", "last-run")
	exists, last, err := s.headModified(ctx, lastKey)
	if err != nil {
		return err
	}
	if exists && time.Since(last) < interval {
		return nil
	}

	release, ok, err := s.acquireGCLock(ctx, logger)
	if err != nil {
		return fmt.Errorf("acquiring gc lock: %w", err)
	}
	if !ok {
		logger.Info("gc already running elsewhere")
		return nil
	}
	defer release()

	start := time.Now()
	rep, err := s.GC(ctx, opts)
	if err != nil {
		return err
	}
	logger.Info("gc finished",
		"duration", time.Since(start),
		"links_deleted", rep.LinksDeleted,
		"blobs_deleted", rep.BlobsDeleted,
		"bytes_freed", rep.BytesFreed,
		"blobs_unpublished", rep.BlobsUnpublished,
		"uploads_deleted", rep.UploadsDeleted,
		"multipart_aborted", rep.MultipartAborted,
	)
	return s.putEmpty(ctx, lastKey)
}

// acquireGCLock takes gc/lock with a conditional create, taking over a lock
// older than gcLockTTL. If the store rejects conditional writes, it logs and
// proceeds unlocked: GC is safe to overlap, just wasteful.
func (s *S3Store) acquireGCLock(ctx context.Context, logger *slog.Logger) (release func(), ok bool, err error) {
	if logger == nil {
		logger = slog.Default()
	}
	key := s.key("gc", "lock")
	put := func(ifNoneMatch, ifMatch *string) (string, error) {
		out, err := s.client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:        aws.String(s.bucket),
			Key:           aws.String(key),
			Body:          bytes.NewReader(nil),
			ContentLength: aws.Int64(0),
			IfNoneMatch:   ifNoneMatch,
			IfMatch:       ifMatch,
		})
		if err != nil {
			return "", err
		}
		return aws.ToString(out.ETag), nil
	}
	releaseFunc := func(etag string) func() {
		return func() {
			// Only delete the lock if it is still ours.
			out, err := s.client.HeadObject(context.WithoutCancel(ctx), &s3.HeadObjectInput{
				Bucket: aws.String(s.bucket),
				Key:    aws.String(key),
			})
			if err != nil || (etag != "" && aws.ToString(out.ETag) != etag) {
				return
			}
			_, _ = s.client.DeleteObject(context.WithoutCancel(ctx), &s3.DeleteObjectInput{
				Bucket: aws.String(s.bucket),
				Key:    aws.String(key),
			})
		}
	}

	etag, err := put(aws.String("*"), nil)
	switch {
	case err == nil:
		return releaseFunc(etag), true, nil
	case isPreconditionFailed(err):
		// Held: take it over if stale.
		out, herr := s.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key)})
		if herr != nil {
			if isS3NotFound(herr) {
				return nil, false, nil // released meanwhile; next check retries
			}
			return nil, false, herr
		}
		if time.Since(aws.ToTime(out.LastModified)) < gcLockTTL {
			return nil, false, nil
		}
		etag, err := put(nil, out.ETag)
		if err != nil {
			if isPreconditionFailed(err) {
				return nil, false, nil
			}
			return nil, false, err
		}
		return releaseFunc(etag), true, nil
	case isNotImplemented(err):
		logger.Warn("store rejects conditional writes; running gc without a lock", "error", err)
		return func() {}, true, nil
	default:
		return nil, false, err
	}
}

func isPreconditionFailed(err error) bool {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "PreconditionFailed", "ConditionalRequestConflict":
			return true
		}
	}
	var statusErr interface{ HTTPStatusCode() int }
	if errors.As(err, &statusErr) {
		return statusErr.HTTPStatusCode() == 412 || statusErr.HTTPStatusCode() == 409
	}
	return false
}

func isNotImplemented(err error) bool {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "NotImplemented", "InvalidArgument", "InvalidRequest":
			return true
		}
	}
	return false
}

type repoKeyKind int

const (
	repoKeyOther repoKeyKind = iota
	repoKeyBlobLink
	repoKeyManifest
)

// parseRepoKey parses a key relative to repos/. Repo names contain slashes,
// so it is parsed from the right: <repo>/blobs/sha256/<hex> or
// <repo>/manifests/sha256/<hex>.
func parseRepoKey(k string) (kind repoKeyKind, repo, hexDigest string) {
	segs := strings.Split(k, "/")
	n := len(segs)
	if n < 4 || segs[n-2] != "sha256" {
		return repoKeyOther, "", ""
	}
	repo = strings.Join(segs[:n-3], "/")
	switch segs[n-3] {
	case "blobs":
		return repoKeyBlobLink, repo, segs[n-1]
	case "manifests":
		return repoKeyManifest, repo, segs[n-1]
	}
	return repoKeyOther, "", ""
}

const maxManifestSize = 10 << 20

// manifestBlobRefs returns the hex digests of blobs a manifest references.
// Index children are manifests, stored and kept separately.
func manifestBlobRefs(data []byte) ([]string, error) {
	type desc struct {
		Digest string `json:"digest"`
	}
	var m struct {
		Config   *desc  `json:"config"`
		Layers   []desc `json:"layers"`
		Blobs    []desc `json:"blobs"` // OCI artifact manifest
		FSLayers []struct {
			BlobSum string `json:"blobSum"`
		} `json:"fsLayers"` // Docker schema 1
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	var digests []string
	add := func(d string) error {
		if d == "" {
			return nil
		}
		h, err := ParseSHA256Digest(d)
		if err != nil {
			return err
		}
		digests = append(digests, h)
		return nil
	}
	if m.Config != nil {
		if err := add(m.Config.Digest); err != nil {
			return nil, err
		}
	}
	for _, l := range m.Layers {
		if err := add(l.Digest); err != nil {
			return nil, err
		}
	}
	for _, b := range m.Blobs {
		if err := add(b.Digest); err != nil {
			return nil, err
		}
	}
	for _, l := range m.FSLayers {
		if err := add(l.BlobSum); err != nil {
			return nil, err
		}
	}
	return digests, nil
}

func (s *S3Store) listMultipartUploads(ctx context.Context, fn func(types.MultipartUpload) error) error {
	in := &s3.ListMultipartUploadsInput{
		Bucket: aws.String(s.bucket),
		Prefix: aws.String(s.prefix),
	}
	for {
		out, err := s.client.ListMultipartUploads(ctx, in)
		if err != nil {
			return err
		}
		for _, mu := range out.Uploads {
			if err := fn(mu); err != nil {
				return err
			}
		}
		if !aws.ToBool(out.IsTruncated) {
			return nil
		}
		in.KeyMarker, in.UploadIdMarker = out.NextKeyMarker, out.NextUploadIdMarker
	}
}

func (s *S3Store) listAll(ctx context.Context, prefix string, fn func(types.Object) error) error {
	p := s3.NewListObjectsV2Paginator(s.client, &s3.ListObjectsV2Input{
		Bucket: aws.String(s.bucket),
		Prefix: aws.String(prefix),
	})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, obj := range page.Contents {
			if err := fn(obj); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *S3Store) getSmall(ctx context.Context, key string, limit int64) ([]byte, error) {
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = out.Body.Close() }()
	return io.ReadAll(io.LimitReader(out.Body, limit))
}

func (s *S3Store) headModified(ctx context.Context, key string) (bool, time.Time, error) {
	out, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		if isS3NotFound(err) {
			return false, time.Time{}, nil
		}
		return false, time.Time{}, err
	}
	return true, aws.ToTime(out.LastModified), nil
}

func (s *S3Store) deleteKeys(ctx context.Context, keys []string, dryRun bool) error {
	if dryRun {
		return nil
	}
	for len(keys) > 0 {
		n := min(len(keys), 1000)
		objs := make([]types.ObjectIdentifier, n)
		for i, k := range keys[:n] {
			objs[i] = types.ObjectIdentifier{Key: aws.String(k)}
		}
		out, err := s.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: aws.String(s.bucket),
			Delete: &types.Delete{Objects: objs, Quiet: aws.Bool(true)},
		})
		if err != nil {
			return err
		}
		if len(out.Errors) > 0 {
			e := out.Errors[0]
			return fmt.Errorf("deleting %s: %s %s", aws.ToString(e.Key), aws.ToString(e.Code), aws.ToString(e.Message))
		}
		keys = keys[n:]
	}
	return nil
}
