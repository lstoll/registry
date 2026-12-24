package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

func runStoreSuite(t *testing.T, st Store, expectRedirect bool) {
	ctx := context.Background()

	// 1. Single-part upload + isolation check.
	payload := []byte("hello oci blob world")
	digest := ComputeDigest(payload)

	uid, err := st.InitUpload(ctx, "repo/a")
	if err != nil {
		t.Fatalf("InitUpload: %v", err)
	}
	off, err := st.UploadPart(ctx, "repo/a", uid, 0, bytes.NewReader(payload))
	if err != nil || off != int64(len(payload)) {
		t.Fatalf("UploadPart: off=%d err=%v", off, err)
	}
	if err := st.CompleteUpload(ctx, "repo/a", uid, digest, nil); err != nil {
		t.Fatalf("CompleteUpload: %v", err)
	}

	// Visible in repo/a, NOT visible in repo/b.
	sz, err := st.BlobSize(ctx, "repo/a", digest)
	if err != nil || sz != int64(len(payload)) {
		t.Fatalf("BlobSize(repo/a): sz=%d err=%v", sz, err)
	}
	if _, err := st.BlobSize(ctx, "repo/b", digest); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound for repo/b, got %v", err)
	}

	// Cross-repo mount makes it visible in repo/b.
	if err := st.MountBlob(ctx, "repo/a", "repo/b", digest); err != nil {
		t.Fatalf("MountBlob: %v", err)
	}
	rc, _, err := st.GetBlob(ctx, "repo/b", digest)
	if err != nil {
		t.Fatalf("GetBlob(repo/b): %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("GetBlob mismatch: got %q", got)
	}

	if expectRedirect {
		u, err := st.BlobDownloadURL(ctx, "repo/a", digest, time.Minute)
		if err != nil || u == "" {
			t.Fatalf("BlobDownloadURL: url=%q err=%v", u, err)
		}
	}

	// 2. Multi-part chunked upload.
	uid2, err := st.InitUpload(ctx, "repo/a")
	if err != nil {
		t.Fatalf("InitUpload 2: %v", err)
	}
	off, err = st.UploadPart(ctx, "repo/a", uid2, 0, bytes.NewReader([]byte("part1-")))
	if err != nil || off != 6 {
		t.Fatalf("UploadPart 1: off=%d err=%v", off, err)
	}
	if err := st.CompleteUpload(ctx, "repo/a", uid2, ComputeDigest([]byte("part1-part2")), bytes.NewReader([]byte("part2"))); err != nil {
		t.Fatalf("CompleteUpload 2: %v", err)
	}

	// 3. Manifests & tags.
	manBytes := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}`)
	manDigest, err := st.PutManifest(ctx, "repo/a", "v1", "application/vnd.oci.image.manifest.v1+json", manBytes)
	if err != nil {
		t.Fatalf("PutManifest: %v", err)
	}
	gotMan, err := st.GetManifest(ctx, "repo/a", "v1")
	if err != nil || gotMan.Digest != manDigest || !bytes.Equal(gotMan.Data, manBytes) {
		t.Fatalf("GetManifest: got=%+v err=%v", gotMan, err)
	}
	tags, _, err := st.ListTags(ctx, "repo/a", 10, "")
	if err != nil || !slices.Equal(tags, []string{"v1"}) {
		t.Fatalf("ListTags: tags=%v err=%v", tags, err)
	}
}

func TestMemoryStore(t *testing.T) {
	runStoreSuite(t, NewMemoryStore(), false)
}

// newS3TestStore returns a store on a fresh prefix of a live S3-compatible
// endpoint when S3_TEST_ENDPOINT and S3_TEST_BUCKET are set (e.g. via
// docker-compose), and skips the test otherwise.
func newS3TestStore(t *testing.T) (*S3Store, *s3.Client) {
	t.Helper()
	endpoint := os.Getenv("S3_TEST_ENDPOINT")
	bucket := os.Getenv("S3_TEST_BUCKET")
	if endpoint == "" || bucket == "" {
		t.Skip("set S3_TEST_ENDPOINT and S3_TEST_BUCKET to run S3 integration tests")
	}
	region := os.Getenv("S3_TEST_REGION")
	if region == "" {
		region = "us-east-1"
	}
	accessKey := os.Getenv("S3_TEST_ACCESS_KEY")
	if accessKey == "" {
		accessKey = "test"
	}
	secretKey := os.Getenv("S3_TEST_SECRET_KEY")
	if secretKey == "" {
		secretKey = "test"
	}

	client := s3.New(s3.Options{
		Region:       region,
		BaseEndpoint: aws.String(endpoint),
		Credentials:  credentials.NewStaticCredentialsProvider(accessKey, secretKey, ""),
		UsePathStyle: true,
	})
	publicBase := strings.TrimRight(endpoint, "/") + "/" + bucket
	prefix := fmt.Sprintf("test-%s-%d", t.Name(), time.Now().UnixNano())
	return NewS3Store(client, bucket, prefix, WithPublicBaseURL(publicBase)), client
}

func TestS3StoreIntegration(t *testing.T) {
	st, client := newS3TestStore(t)
	runStoreSuite(t, st, true)
	testS3PublishBlob(t, st, client)
}

func testS3PublishBlob(t *testing.T, st *S3Store, client *s3.Client) {
	ctx := context.Background()
	payload := []byte("public layer")
	digest := ComputeDigest(payload)
	hexDigest, _ := ParseSHA256Digest(digest)

	uid, err := st.InitUpload(ctx, "pub/a")
	if err != nil {
		t.Fatalf("InitUpload: %v", err)
	}
	if err := st.CompleteUpload(ctx, "pub/a", uid, digest, bytes.NewReader(payload)); err != nil {
		t.Fatalf("CompleteUpload: %v", err)
	}
	if err := st.MountBlob(ctx, "pub/a", "priv/b", digest); err != nil {
		t.Fatalf("MountBlob: %v", err)
	}

	// Blobs carry immutable cache headers from upload.
	head, err := client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(st.bucket), Key: aws.String(st.blobKey(hexDigest))})
	if err != nil {
		t.Fatalf("HeadObject: %v", err)
	}
	if got := aws.ToString(head.CacheControl); got != blobCacheControl {
		t.Errorf("Cache-Control = %q, want %q", got, blobCacheControl)
	}

	// Before publishing, private pulls are presigned origin URLs.
	u, err := st.BlobDownloadURL(ctx, "priv/b", digest, time.Minute)
	if err != nil || !strings.Contains(u, "X-Amz-Signature") {
		t.Fatalf("BlobDownloadURL before publish = %q (err=%v), want presigned", u, err)
	}

	// Unlinked repos cannot publish.
	if _, err := st.PublishBlob(ctx, "pub/other", digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("PublishBlob(unlinked) err = %v, want ErrNotFound", err)
	}

	pubURL, err := st.PublishBlob(ctx, "pub/a", digest)
	if err != nil {
		t.Fatalf("PublishBlob: %v", err)
	}
	if want := st.publicBaseURL + "/" + st.blobKey(hexDigest); pubURL != want {
		t.Fatalf("PublishBlob URL = %q, want %q", pubURL, want)
	}
	// Idempotent.
	if again, err := st.PublishBlob(ctx, "pub/a", digest); err != nil || again != pubURL {
		t.Fatalf("PublishBlob again = %q (err=%v)", again, err)
	}

	acl, err := client.GetObjectAcl(ctx, &s3.GetObjectAclInput{Bucket: aws.String(st.bucket), Key: aws.String(st.blobKey(hexDigest))})
	if err != nil {
		t.Fatalf("GetObjectAcl: %v", err)
	}
	publicRead := false
	for _, g := range acl.Grants {
		if g.Grantee != nil && aws.ToString(g.Grantee.URI) == "http://acs.amazonaws.com/groups/global/AllUsers" && g.Permission == types.PermissionRead {
			publicRead = true
		}
	}
	if !publicRead {
		t.Errorf("blob ACL has no AllUsers READ grant: %+v", acl.Grants)
	}

	resp, err := http.Get(pubURL)
	if err != nil {
		t.Fatalf("anonymous GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, payload) {
		t.Fatalf("anonymous GET = %d %q", resp.StatusCode, body)
	}

	// Once public, private-repo pulls of the same blob use the public URL too.
	if u, err := st.BlobDownloadURL(ctx, "priv/b", digest, time.Minute); err != nil || u != pubURL {
		t.Fatalf("BlobDownloadURL after publish = %q (err=%v), want %q", u, err, pubURL)
	}

	// A blob stored before cache headers existed is fixed up in place on publish.
	legacy := []byte("legacy layer without cache headers")
	legacyDigest := ComputeDigest(legacy)
	legacyHex, _ := ParseSHA256Digest(legacyDigest)
	if _, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(st.bucket),
		Key:    aws.String(st.blobKey(legacyHex)),
		Body:   bytes.NewReader(legacy),
	}); err != nil {
		t.Fatalf("PutObject(legacy): %v", err)
	}
	if err := st.putEmpty(ctx, st.repoBlobLinkKey("pub/a", legacyHex)); err != nil {
		t.Fatalf("link legacy: %v", err)
	}
	if _, err := st.PublishBlob(ctx, "pub/a", legacyDigest); err != nil {
		t.Fatalf("PublishBlob(legacy): %v", err)
	}
	head, err = client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(st.bucket), Key: aws.String(st.blobKey(legacyHex))})
	if err != nil {
		t.Fatalf("HeadObject(legacy): %v", err)
	}
	if got := aws.ToString(head.CacheControl); got != blobCacheControl || aws.ToInt64(head.ContentLength) != int64(len(legacy)) {
		t.Errorf("legacy after publish: Cache-Control=%q size=%d", got, aws.ToInt64(head.ContentLength))
	}
	rc, _, err := st.GetBlob(ctx, "pub/a", legacyDigest)
	if err != nil {
		t.Fatalf("GetBlob(legacy): %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, legacy) {
		t.Errorf("legacy content changed: %q", got)
	}
}
