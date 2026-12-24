package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

const mib = 1 << 20

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestS3StreamingUploads(t *testing.T) {
	st, client := newS3TestStore(t)
	ctx := context.Background()
	// Exercise the UploadPartCopy path without multi-GB blobs.
	st.maxCopySize = 10 * mib
	st.copyPartSize = 5 * mib
	// A second instance on the same prefix stands in for another replica.
	other := NewS3Store(client, st.bucket, st.prefix)
	other.maxCopySize, other.copyPartSize = st.maxCopySize, st.copyPartSize

	assertNoUploadLeftovers := func(t *testing.T, id string) {
		t.Helper()
		var keys []string
		if err := st.listAll(ctx, st.uploadPrefix(id), func(o types.Object) error {
			keys = append(keys, aws.ToString(o.Key))
			return nil
		}); err != nil {
			t.Fatalf("listing upload objects: %v", err)
		}
		if len(keys) > 0 {
			t.Errorf("upload objects left behind: %v", keys)
		}
		if err := st.listMultipartUploads(ctx, func(mu types.MultipartUpload) error {
			if strings.HasPrefix(aws.ToString(mu.Key), st.uploadPrefix(id)) {
				t.Errorf("multipart upload left behind: %s", aws.ToString(mu.Key))
			}
			return nil
		}); err != nil {
			t.Fatalf("listing multipart uploads: %v", err)
		}
	}
	assertBlob := func(t *testing.T, repo string, want []byte) {
		t.Helper()
		d := ComputeDigest(want)
		rc, size, err := st.GetBlob(ctx, repo, d)
		if err != nil {
			t.Fatalf("GetBlob: %v", err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if size != int64(len(want)) || !bytes.Equal(got, want) {
			t.Fatalf("blob content mismatch: size %d, want %d", size, len(want))
		}
		h, _ := ParseSHA256Digest(d)
		head, err := client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(st.bucket), Key: aws.String(st.blobKey(h))})
		if err != nil {
			t.Fatalf("HeadObject: %v", err)
		}
		if aws.ToString(head.CacheControl) != blobCacheControl {
			t.Errorf("Cache-Control = %q", aws.ToString(head.CacheControl))
		}
	}

	t.Run("chunked across replicas with part copy", func(t *testing.T) {
		// 6 MiB (part after EOF), 3 MiB (tail), 7 MiB (fills an 8 MiB part,
		// 2 MiB tail), final 1 MiB: 17 MiB, above the lowered copy limit.
		chunks := [][]byte{randomBytes(t, 6*mib), randomBytes(t, 3*mib), randomBytes(t, 7*mib)}
		final := randomBytes(t, mib)
		all := bytes.Join(append(chunks, final), nil)

		id, err := st.InitUpload(ctx, "stream/a")
		if err != nil {
			t.Fatalf("InitUpload: %v", err)
		}
		var off int64
		for i, c := range chunks {
			s := st
			if i%2 == 1 {
				s = other
			}
			got, err := s.UploadPart(ctx, "stream/a", id, off, bytes.NewReader(c))
			if err != nil {
				t.Fatalf("UploadPart %d: %v", i, err)
			}
			off += int64(len(c))
			if got != off {
				t.Fatalf("UploadPart %d offset = %d, want %d", i, got, off)
			}
			if status, err := st.UploadStatus(ctx, "stream/a", id); err != nil || status != off {
				t.Fatalf("UploadStatus = %d (err=%v), want %d", status, err, off)
			}
		}
		if _, err := st.UploadPart(ctx, "stream/a", id, 1, bytes.NewReader([]byte("x"))); !errors.Is(err, ErrInvalidRange) {
			t.Fatalf("UploadPart at wrong offset err = %v, want ErrInvalidRange", err)
		}
		if err := other.CompleteUpload(ctx, "stream/a", id, ComputeDigest(all), bytes.NewReader(final)); err != nil {
			t.Fatalf("CompleteUpload: %v", err)
		}
		assertBlob(t, "stream/a", all)
		assertNoUploadLeftovers(t, id)
	})

	t.Run("monolithic with multipart and plain copy", func(t *testing.T) {
		data := randomBytes(t, 9*mib)
		id, err := st.InitUpload(ctx, "stream/b")
		if err != nil {
			t.Fatalf("InitUpload: %v", err)
		}
		if err := st.CompleteUpload(ctx, "stream/b", id, ComputeDigest(data), bytes.NewReader(data)); err != nil {
			t.Fatalf("CompleteUpload: %v", err)
		}
		assertBlob(t, "stream/b", data)
		assertNoUploadLeftovers(t, id)
	})

	t.Run("small chunks never start a multipart upload", func(t *testing.T) {
		data := randomBytes(t, 3000)
		id, err := st.InitUpload(ctx, "stream/c")
		if err != nil {
			t.Fatalf("InitUpload: %v", err)
		}
		for i := 0; i < 3; i++ {
			if _, err := st.UploadPart(ctx, "stream/c", id, int64(i*1000), bytes.NewReader(data[i*1000:(i+1)*1000])); err != nil {
				t.Fatalf("UploadPart: %v", err)
			}
			state, err := st.loadUpload(ctx, "stream/c", id)
			if err != nil || state.MultipartID != "" {
				t.Fatalf("after small chunk: multipart=%q err=%v", state.MultipartID, err)
			}
		}
		if err := st.CompleteUpload(ctx, "stream/c", id, ComputeDigest(data), nil); err != nil {
			t.Fatalf("CompleteUpload: %v", err)
		}
		assertBlob(t, "stream/c", data)
		assertNoUploadLeftovers(t, id)
	})

	t.Run("empty blob", func(t *testing.T) {
		id, err := st.InitUpload(ctx, "stream/d")
		if err != nil {
			t.Fatalf("InitUpload: %v", err)
		}
		if err := st.CompleteUpload(ctx, "stream/d", id, ComputeDigest(nil), nil); err != nil {
			t.Fatalf("CompleteUpload: %v", err)
		}
		assertBlob(t, "stream/d", []byte{})
	})

	t.Run("digest mismatch", func(t *testing.T) {
		id, err := st.InitUpload(ctx, "stream/e")
		if err != nil {
			t.Fatalf("InitUpload: %v", err)
		}
		err = st.CompleteUpload(ctx, "stream/e", id, ComputeDigest([]byte("other")), bytes.NewReader([]byte("data")))
		if !errors.Is(err, ErrDigestInvalid) {
			t.Fatalf("CompleteUpload err = %v, want ErrDigestInvalid", err)
		}
	})

	t.Run("cancel aborts multipart", func(t *testing.T) {
		id, err := st.InitUpload(ctx, "stream/f")
		if err != nil {
			t.Fatalf("InitUpload: %v", err)
		}
		if _, err := st.UploadPart(ctx, "stream/f", id, 0, bytes.NewReader(randomBytes(t, 6*mib))); err != nil {
			t.Fatalf("UploadPart: %v", err)
		}
		if state, err := st.loadUpload(ctx, "stream/f", id); err != nil || state.MultipartID == "" {
			t.Fatalf("expected a multipart upload, got %q (err=%v)", state.MultipartID, err)
		}
		if _, err := st.UploadStatus(ctx, "stream/other", id); !errors.Is(err, ErrUploadUnknown) {
			t.Fatalf("UploadStatus from another repo err = %v, want ErrUploadUnknown", err)
		}
		if err := st.CancelUpload(ctx, "stream/f", id); err != nil {
			t.Fatalf("CancelUpload: %v", err)
		}
		assertNoUploadLeftovers(t, id)
		if _, err := st.UploadStatus(ctx, "stream/f", id); !errors.Is(err, ErrUploadUnknown) {
			t.Fatalf("UploadStatus after cancel err = %v, want ErrUploadUnknown", err)
		}
	})
}
