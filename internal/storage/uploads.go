package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// Uploads stream straight into an S3 multipart upload: no local disk, and at
// most one part buffered in memory per request. State lives in the bucket so
// any replica can continue an upload:
//
//	uploads/<id>/meta           JSON uploadState: offset, parts, sha256 state
//	uploads/<id>/tail-<offset>  bytes received but not yet uploaded (< min part size)
//	uploads/<id>/data           multipart upload target, copied to blobs/ on completion
//
// The multipart upload is only started once a full part is ready, so small
// blobs are written to their final key with a single PutObject.
const (
	defaultUploadPartSize = 8 << 20 // per-request memory, and 80 GB max blob at 10k parts
	minUploadPartSize     = 5 << 20 // S3 minimum for all but the last part
	maxUploadParts        = 10000
	maxCopyObjectSize     = 5 << 30 // S3 CopyObject limit; larger copies use UploadPartCopy
	defaultCopyPartSize   = 1 << 30
)

type uploadState struct {
	Repo        string         `json:"repo"`
	Offset      int64          `json:"offset"`
	MultipartID string         `json:"multipart_id,omitempty"`
	Parts       []uploadedPart `json:"parts,omitempty"`
	Hash        []byte         `json:"hash"` // marshaled sha256 state of all Offset bytes
	TailKey     string         `json:"tail_key,omitempty"`
	TailSize    int64          `json:"tail_size,omitempty"`

	h hash.Hash
}

type uploadedPart struct {
	Number int32  `json:"n"`
	ETag   string `json:"etag"`
	Size   int64  `json:"size"`
}

func (s *S3Store) uploadPrefix(uploadID string) string {
	return s.key("uploads", uploadID) + "/"
}

func (s *S3Store) uploadMetaKey(uploadID string) string {
	return s.key("uploads", uploadID, "meta")
}

func (s *S3Store) uploadDataKey(uploadID string) string {
	return s.key("uploads", uploadID, "data")
}

func (s *S3Store) uploadTailKey(uploadID string, offset int64) string {
	return s.key("uploads", uploadID, fmt.Sprintf("tail-%d", offset))
}

func validUploadID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func (s *S3Store) InitUpload(ctx context.Context, repo string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b[:])
	st := &uploadState{Repo: repo, h: sha256.New()}
	if err := s.saveUpload(ctx, id, st); err != nil {
		return "", fmt.Errorf("initializing upload: %w", err)
	}
	return id, nil
}

func (s *S3Store) loadUpload(ctx context.Context, repo, uploadID string) (*uploadState, error) {
	if !validUploadID(uploadID) {
		return nil, ErrUploadUnknown
	}
	data, err := s.getSmall(ctx, s.uploadMetaKey(uploadID), 1<<20)
	if err != nil {
		if isS3NotFound(err) {
			return nil, ErrUploadUnknown
		}
		return nil, err
	}
	var st uploadState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("decoding upload state: %w", err)
	}
	if st.Repo != repo {
		return nil, ErrUploadUnknown
	}
	st.h = sha256.New()
	if err := st.h.(encoding.BinaryUnmarshaler).UnmarshalBinary(st.Hash); err != nil {
		return nil, fmt.Errorf("restoring upload hash: %w", err)
	}
	return &st, nil
}

func (s *S3Store) saveUpload(ctx context.Context, uploadID string, st *uploadState) error {
	hs, err := st.h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		return err
	}
	st.Hash = hs
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	_, err = s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(s.bucket),
		Key:           aws.String(s.uploadMetaKey(uploadID)),
		Body:          bytes.NewReader(data),
		ContentLength: aws.Int64(int64(len(data))),
		ContentType:   aws.String("application/json"),
	})
	return err
}

func (s *S3Store) UploadStatus(ctx context.Context, repo, uploadID string) (int64, error) {
	st, err := s.loadUpload(ctx, repo, uploadID)
	if err != nil {
		return 0, err
	}
	return st.Offset, nil
}

func (s *S3Store) UploadPart(ctx context.Context, repo, uploadID string, expectedOffset int64, body io.Reader) (int64, error) {
	st, err := s.loadUpload(ctx, repo, uploadID)
	if err != nil {
		return 0, err
	}
	if expectedOffset >= 0 && expectedOffset != st.Offset {
		return 0, ErrInvalidRange
	}
	if _, err := s.appendUpload(ctx, uploadID, st, body, false); err != nil {
		return 0, err
	}
	return st.Offset, nil
}

// appendUpload streams body into the upload, uploading every full part. With
// final=false the leftover is saved as the tail and the state persisted. With
// final=true the leftover is returned for CompleteUpload and nothing is saved.
//
// State is only persisted at the end, so a failed request leaves the upload at
// its previous offset; a retry re-uploads the same part numbers.
func (s *S3Store) appendUpload(ctx context.Context, uploadID string, st *uploadState, body io.Reader, final bool) ([]byte, error) {
	buf := make([]byte, 0, s.partSize)
	prevTail := st.TailKey
	if st.TailSize > 0 {
		out, err := s.client.GetObject(ctx, &s3.GetObjectInput{
			Bucket: aws.String(s.bucket),
			Key:    aws.String(st.TailKey),
		})
		if err != nil {
			return nil, fmt.Errorf("reading upload tail: %w", err)
		}
		buf = buf[:st.TailSize]
		_, err = io.ReadFull(out.Body, buf)
		_ = out.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("reading upload tail: %w", err)
		}
	}

	if body != nil {
		for {
			n, err := io.ReadFull(body, buf[len(buf):cap(buf)])
			st.h.Write(buf[len(buf) : len(buf)+n])
			st.Offset += int64(n)
			buf = buf[:len(buf)+n]
			if len(buf) == cap(buf) {
				if err := s.uploadPart(ctx, uploadID, st, buf); err != nil {
					return nil, err
				}
				buf = buf[:0]
			}
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			if err != nil {
				return nil, err
			}
		}
	}
	if final {
		return buf, nil
	}

	if len(buf) >= minUploadPartSize {
		if err := s.uploadPart(ctx, uploadID, st, buf); err != nil {
			return nil, err
		}
		buf = buf[:0]
	}

	// Each tail gets its own key so the meta object never points at a tail
	// that a failed request half-replaced.
	st.TailKey, st.TailSize = "", int64(len(buf))
	if len(buf) > 0 {
		st.TailKey = s.uploadTailKey(uploadID, st.Offset)
		_, err := s.client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:        aws.String(s.bucket),
			Key:           aws.String(st.TailKey),
			Body:          bytes.NewReader(buf),
			ContentLength: aws.Int64(int64(len(buf))),
		})
		if err != nil {
			return nil, fmt.Errorf("storing upload tail: %w", err)
		}
	}
	if err := s.saveUpload(ctx, uploadID, st); err != nil {
		return nil, err
	}
	if prevTail != "" && prevTail != st.TailKey {
		_ = s.deleteKeys(ctx, []string{prevTail}, false)
	}
	return nil, nil
}

func (s *S3Store) uploadPart(ctx context.Context, uploadID string, st *uploadState, data []byte) error {
	if st.MultipartID == "" {
		out, err := s.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
			Bucket:       aws.String(s.bucket),
			Key:          aws.String(s.uploadDataKey(uploadID)),
			ContentType:  aws.String("application/octet-stream"),
			CacheControl: aws.String(blobCacheControl),
		})
		if err != nil {
			return fmt.Errorf("starting multipart upload: %w", err)
		}
		st.MultipartID = aws.ToString(out.UploadId)
	}
	if len(st.Parts) >= maxUploadParts {
		return fmt.Errorf("upload exceeds %d parts", maxUploadParts)
	}
	n := int32(len(st.Parts) + 1)
	out, err := s.client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:        aws.String(s.bucket),
		Key:           aws.String(s.uploadDataKey(uploadID)),
		UploadId:      aws.String(st.MultipartID),
		PartNumber:    aws.Int32(n),
		Body:          bytes.NewReader(data),
		ContentLength: aws.Int64(int64(len(data))),
	})
	if err != nil {
		return fmt.Errorf("uploading part %d: %w", n, err)
	}
	st.Parts = append(st.Parts, uploadedPart{Number: n, ETag: aws.ToString(out.ETag), Size: int64(len(data))})
	return nil
}

func (s *S3Store) CompleteUpload(ctx context.Context, repo, uploadID, expectedDigest string, finalChunk io.Reader) error {
	expectedHex, err := ParseSHA256Digest(expectedDigest)
	if err != nil {
		return err
	}
	st, err := s.loadUpload(ctx, repo, uploadID)
	if err != nil {
		return err
	}
	rest, err := s.appendUpload(ctx, uploadID, st, finalChunk, true)
	if err != nil {
		return err
	}
	if actual := hex.EncodeToString(st.h.Sum(nil)); actual != expectedHex {
		return fmt.Errorf("%w: expected %s, got sha256:%s", ErrDigestInvalid, expectedDigest, actual)
	}

	// Before checking whether the blob already exists; see refsKey.
	if err := s.putEmpty(ctx, s.refsKey(expectedHex)); err != nil {
		return err
	}
	dstKey := s.blobKey(expectedHex)
	exists, _, _, err := s.headExists(ctx, dstKey)
	if err != nil {
		return err
	}
	if !exists {
		if err := s.finishBlob(ctx, uploadID, st, dstKey, rest); err != nil {
			return err
		}
	}

	if err := s.putEmpty(ctx, s.repoBlobLinkKey(repo, expectedHex)); err != nil {
		return err
	}
	_ = s.cleanupUpload(ctx, uploadID, st)
	return nil
}

// finishBlob writes the completed upload to dstKey. tail holds the bytes
// received but not yet uploaded as a part.
func (s *S3Store) finishBlob(ctx context.Context, uploadID string, st *uploadState, dstKey string, tail []byte) error {
	if st.MultipartID == "" {
		// Everything fit in one buffer: write it directly.
		_, err := s.client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:        aws.String(s.bucket),
			Key:           aws.String(dstKey),
			Body:          bytes.NewReader(tail),
			ContentLength: aws.Int64(int64(len(tail))),
			ContentType:   aws.String("application/octet-stream"),
			CacheControl:  aws.String(blobCacheControl),
		})
		if err != nil {
			return fmt.Errorf("storing blob: %w", err)
		}
		return nil
	}

	if len(tail) > 0 {
		// The last part may be smaller than the minimum.
		if err := s.uploadPart(ctx, uploadID, st, tail); err != nil {
			return err
		}
	}
	parts := make([]types.CompletedPart, len(st.Parts))
	for i, p := range st.Parts {
		parts[i] = types.CompletedPart{PartNumber: aws.Int32(p.Number), ETag: aws.String(p.ETag)}
	}
	_, err := s.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:          aws.String(s.bucket),
		Key:             aws.String(s.uploadDataKey(uploadID)),
		UploadId:        aws.String(st.MultipartID),
		MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
	})
	if err != nil {
		return fmt.Errorf("completing multipart upload: %w", err)
	}
	st.MultipartID = ""
	return s.copyBlob(ctx, s.uploadDataKey(uploadID), dstKey, st.Offset, "")
}

// copyBlob server-side copies srcKey to dstKey (which may be the same key)
// with blob headers and an optional canned ACL, using part copies above the
// CopyObject size limit.
func (s *S3Store) copyBlob(ctx context.Context, srcKey, dstKey string, size int64, acl types.ObjectCannedACL) error {
	src := escapeCopySource(s.bucket, srcKey)
	if size <= s.maxCopySize {
		_, err := s.client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:            aws.String(s.bucket),
			Key:               aws.String(dstKey),
			CopySource:        aws.String(src),
			MetadataDirective: types.MetadataDirectiveReplace,
			ContentType:       aws.String("application/octet-stream"),
			CacheControl:      aws.String(blobCacheControl),
			ACL:               acl,
		})
		if err != nil {
			return fmt.Errorf("copying blob: %w", err)
		}
		return nil
	}

	mp, err := s.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket:       aws.String(s.bucket),
		Key:          aws.String(dstKey),
		ContentType:  aws.String("application/octet-stream"),
		CacheControl: aws.String(blobCacheControl),
		ACL:          acl,
	})
	if err != nil {
		return fmt.Errorf("starting multipart copy: %w", err)
	}
	abort := func() {
		_, _ = s.client.AbortMultipartUpload(context.WithoutCancel(ctx), &s3.AbortMultipartUploadInput{
			Bucket: aws.String(s.bucket), Key: aws.String(dstKey), UploadId: mp.UploadId,
		})
	}
	var parts []types.CompletedPart
	for start, n := int64(0), int32(1); start < size; start, n = start+s.copyPartSize, n+1 {
		end := min(start+s.copyPartSize, size) - 1
		out, err := s.client.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
			Bucket:          aws.String(s.bucket),
			Key:             aws.String(dstKey),
			UploadId:        mp.UploadId,
			PartNumber:      aws.Int32(n),
			CopySource:      aws.String(src),
			CopySourceRange: aws.String(fmt.Sprintf("bytes=%d-%d", start, end)),
		})
		if err != nil {
			abort()
			return fmt.Errorf("copying part %d: %w", n, err)
		}
		parts = append(parts, types.CompletedPart{PartNumber: aws.Int32(n), ETag: out.CopyPartResult.ETag})
	}
	_, err = s.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:          aws.String(s.bucket),
		Key:             aws.String(dstKey),
		UploadId:        mp.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
	})
	if err != nil {
		abort()
		return fmt.Errorf("completing multipart copy: %w", err)
	}
	return nil
}

func (s *S3Store) CancelUpload(ctx context.Context, repo, uploadID string) error {
	st, err := s.loadUpload(ctx, repo, uploadID)
	if err != nil {
		return err
	}
	return s.cleanupUpload(ctx, uploadID, st)
}

// cleanupUpload aborts any multipart upload and deletes the upload's objects.
func (s *S3Store) cleanupUpload(ctx context.Context, uploadID string, st *uploadState) error {
	if st != nil && st.MultipartID != "" {
		_, err := s.client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
			Bucket:   aws.String(s.bucket),
			Key:      aws.String(s.uploadDataKey(uploadID)),
			UploadId: aws.String(st.MultipartID),
		})
		if err != nil && !isS3NotFound(err) && !isNoSuchUpload(err) {
			return err
		}
	}
	var keys []string
	err := s.listAll(ctx, s.uploadPrefix(uploadID), func(obj types.Object) error {
		keys = append(keys, aws.ToString(obj.Key))
		return nil
	})
	if err != nil {
		return err
	}
	return s.deleteKeys(ctx, keys, false)
}

func isNoSuchUpload(err error) bool {
	return err != nil && strings.Contains(err.Error(), "NoSuchUpload")
}
