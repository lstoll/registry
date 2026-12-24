package storage

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func TestParseRepoKey(t *testing.T) {
	h := strings.Repeat("a", 64)
	for _, tc := range []struct {
		key  string
		kind repoKeyKind
		repo string
	}{
		{"app/blobs/sha256/" + h, repoKeyBlobLink, "app"},
		{"org/app/manifests/sha256/" + h, repoKeyManifest, "org/app"},
		// Repo components may themselves be named like key segments.
		{"x/blobs/sha256/blobs/sha256/" + h, repoKeyBlobLink, "x/blobs/sha256"},
		{"x/tags/manifests/sha256/" + h, repoKeyManifest, "x/tags"},
		{"app/tags/latest", repoKeyOther, ""},
		{"app/tags/sha256", repoKeyOther, ""},
		{"blobs/sha256/" + h, repoKeyOther, ""},
	} {
		kind, repo, hexDigest := parseRepoKey(tc.key)
		if kind != tc.kind || repo != tc.repo || (kind != repoKeyOther && hexDigest != h) {
			t.Errorf("parseRepoKey(%q) = %v %q %q, want %v %q", tc.key, kind, repo, hexDigest, tc.kind, tc.repo)
		}
	}
}

func TestManifestBlobRefs(t *testing.T) {
	a, b, c := ComputeDigest([]byte("a")), ComputeDigest([]byte("b")), ComputeDigest([]byte("c"))
	hex := func(d string) string { h, _ := ParseSHA256Digest(d); return h }

	got, err := manifestBlobRefs([]byte(`{"schemaVersion":2,"config":{"digest":"` + a + `"},"layers":[{"digest":"` + b + `"},{"digest":"` + c + `"}]}`))
	if err != nil || !slices.Equal(got, []string{hex(a), hex(b), hex(c)}) {
		t.Errorf("image manifest refs = %v (err=%v)", got, err)
	}
	// Index children are manifests, not blobs.
	got, err = manifestBlobRefs([]byte(`{"schemaVersion":2,"manifests":[{"digest":"` + a + `"}]}`))
	if err != nil || len(got) != 0 {
		t.Errorf("index refs = %v (err=%v), want none", got, err)
	}
	got, err = manifestBlobRefs([]byte(`{"schemaVersion":1,"fsLayers":[{"blobSum":"` + a + `"}]}`))
	if err != nil || !slices.Equal(got, []string{hex(a)}) {
		t.Errorf("schema1 refs = %v (err=%v)", got, err)
	}
	if _, err := manifestBlobRefs([]byte(`{"layers":[{"digest":"md5:nope"}]}`)); err == nil {
		t.Error("expected error for bad digest")
	}
	if _, err := manifestBlobRefs([]byte(`not json`)); err == nil {
		t.Error("expected error for bad json")
	}
}

func TestS3GC(t *testing.T) {
	st, client := newS3TestStore(t)
	ctx := context.Background()

	push := func(repo, content string) string {
		t.Helper()
		d := ComputeDigest([]byte(content))
		uid, err := st.InitUpload(ctx, repo)
		if err != nil {
			t.Fatalf("InitUpload: %v", err)
		}
		if err := st.CompleteUpload(ctx, repo, uid, d, strings.NewReader(content)); err != nil {
			t.Fatalf("CompleteUpload: %v", err)
		}
		return d
	}
	putManifest := func(repo, tag string, config string, layers ...string) {
		t.Helper()
		var b strings.Builder
		b.WriteString(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"digest":"` + config + `"},"layers":[`)
		for i, l := range layers {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(`{"digest":"` + l + `"}`)
		}
		b.WriteString("]}")
		if _, err := st.PutManifest(ctx, repo, tag, "application/vnd.oci.image.manifest.v1+json", []byte(b.String())); err != nil {
			t.Fatalf("PutManifest: %v", err)
		}
	}
	blobExists := func(d string) bool {
		t.Helper()
		h, _ := ParseSHA256Digest(d)
		ok, _, _, err := st.headExists(ctx, st.blobKey(h))
		if err != nil {
			t.Fatalf("headExists: %v", err)
		}
		return ok
	}
	isPublishedACL := func(d string) bool {
		t.Helper()
		h, _ := ParseSHA256Digest(d)
		acl, err := client.GetObjectAcl(ctx, &s3.GetObjectAclInput{Bucket: aws.String(st.bucket), Key: aws.String(st.blobKey(h))})
		if err != nil {
			t.Fatalf("GetObjectAcl: %v", err)
		}
		for _, g := range acl.Grants {
			if g.Grantee != nil && strings.HasSuffix(aws.ToString(g.Grantee.URI), "/AllUsers") {
				return true
			}
		}
		return false
	}

	// app/a references A only; B is an orphaned layer.
	a := push("app/a", "config A")
	b := push("app/a", "layer B")
	putManifest("app/a", "v1", a)

	// C is published via pub/x but only referenced from private priv/y.
	c := push("pub/x", "shared C")
	if err := st.MountBlob(ctx, "pub/x", "priv/y", c); err != nil {
		t.Fatalf("MountBlob: %v", err)
	}
	putManifest("priv/y", "v1", c)
	if _, err := st.PublishBlob(ctx, "pub/x", c); err != nil {
		t.Fatalf("PublishBlob(C): %v", err)
	}

	// D is published and referenced from public pub/x: stays public.
	d := push("pub/x", "config D")
	putManifest("pub/x", "v1", d)
	if _, err := st.PublishBlob(ctx, "pub/x", d); err != nil {
		t.Fatalf("PublishBlob(D): %v", err)
	}

	// An abandoned upload, large enough to have started a multipart upload.
	uid, err := st.InitUpload(ctx, "app/a")
	if err != nil {
		t.Fatalf("InitUpload: %v", err)
	}
	if _, err := st.UploadPart(ctx, "app/a", uid, 0, bytes.NewReader(make([]byte, 6<<20))); err != nil {
		t.Fatalf("UploadPart: %v", err)
	}

	opts := GCOptions{
		GracePeriod: 24 * time.Hour,
		IsPublic:    func(repo string) bool { return strings.HasPrefix(repo, "pub/") },
	}

	// Within the grace period nothing is touched.
	rep, err := st.GC(ctx, opts)
	if err != nil {
		t.Fatalf("GC (fresh): %v", err)
	}
	if rep != (GCReport{}) {
		t.Fatalf("GC within grace period = %+v, want nothing", rep)
	}

	later := func() time.Time { return time.Now().Add(48 * time.Hour) }
	want := GCReport{
		LinksDeleted:     2, // app/a -> B, pub/x -> C
		BlobsDeleted:     1, // B
		BytesFreed:       int64(len("layer B")),
		BlobsUnpublished: 1, // C
		UploadsDeleted:   1,
		MultipartAborted: 1,
	}

	dry := opts
	dry.DryRun = true
	dry.Now = later
	rep, err = st.GC(ctx, dry)
	if err != nil {
		t.Fatalf("GC (dry run): %v", err)
	}
	if rep != want {
		t.Fatalf("dry run report = %+v, want %+v", rep, want)
	}
	if !blobExists(b) || !isPublishedACL(c) {
		t.Fatal("dry run changed data")
	}

	real := opts
	real.Now = later
	rep, err = st.GC(ctx, real)
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if rep != want {
		t.Fatalf("report = %+v, want %+v", rep, want)
	}

	if blobExists(b) {
		t.Error("orphaned blob B still exists")
	}
	if _, err := st.BlobSize(ctx, "app/a", b); !errors.Is(err, ErrNotFound) {
		t.Errorf("BlobSize(app/a, B) err = %v, want ErrNotFound", err)
	}
	if _, err := st.BlobSize(ctx, "app/a", a); err != nil {
		t.Errorf("referenced blob A: %v", err)
	}
	if _, err := st.BlobSize(ctx, "priv/y", c); err != nil {
		t.Errorf("referenced blob C: %v", err)
	}
	if _, err := st.BlobSize(ctx, "pub/x", c); !errors.Is(err, ErrNotFound) {
		t.Errorf("BlobSize(pub/x, C) err = %v, want ErrNotFound", err)
	}
	if isPublishedACL(c) {
		t.Error("C is still public-read")
	}
	if u, err := st.BlobDownloadURL(ctx, "priv/y", c, time.Minute); err != nil || !strings.Contains(u, "X-Amz-Signature") {
		t.Errorf("C download URL = %q (err=%v), want presigned", u, err)
	}
	if !isPublishedACL(d) {
		t.Error("D should still be public-read")
	}
	if _, err := st.UploadStatus(ctx, "app/a", uid); !errors.Is(err, ErrUploadUnknown) {
		t.Errorf("abandoned upload status err = %v, want ErrUploadUnknown", err)
	}

	// Idempotent.
	rep, err = st.GC(ctx, real)
	if err != nil {
		t.Fatalf("GC again: %v", err)
	}
	if rep != (GCReport{}) {
		t.Errorf("second GC = %+v, want nothing", rep)
	}
}

func TestS3GCLock(t *testing.T) {
	st, _ := newS3TestStore(t)
	ctx := context.Background()

	release, ok, err := st.acquireGCLock(ctx, nil)
	if err != nil || !ok {
		t.Fatalf("first acquire: ok=%v err=%v", ok, err)
	}
	if _, ok, err := st.acquireGCLock(ctx, nil); err != nil || ok {
		t.Fatalf("second acquire while held: ok=%v err=%v, want not acquired", ok, err)
	}
	release()
	release2, ok, err := st.acquireGCLock(ctx, nil)
	if err != nil || !ok {
		t.Fatalf("acquire after release: ok=%v err=%v", ok, err)
	}
	release2()
}
