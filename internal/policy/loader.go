package policy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
)

// S3Getter is the minimal S3 client subset needed to load a policy from S3/Spaces.
type S3Getter interface {
	GetObject(ctx context.Context, params *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error)
}

// Loader loads and optionally reloads a Policy from either a local file path
// or an s3://bucket/key URI.
type Loader struct {
	source   string
	s3Client S3Getter
	logger   *slog.Logger

	current atomic.Pointer[Policy]
	lastTag atomic.Pointer[string]
}

// NewLoader creates a policy loader for source (local file path or s3://bucket/key).
func NewLoader(source string, s3Client S3Getter, logger *slog.Logger) (*Loader, error) {
	if source == "" {
		return nil, fmt.Errorf("policy source is required")
	}
	if strings.HasPrefix(source, "s3://") && s3Client == nil {
		return nil, fmt.Errorf("s3 client is required for s3:// policy source %q", source)
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Loader{
		source:   source,
		s3Client: s3Client,
		logger:   logger,
	}, nil
}

// Current returns the most recently loaded Policy snapshot.
func (l *Loader) Current() *Policy {
	return l.current.Load()
}

// Load fetches and parses the policy immediately.
func (l *Loader) Load(ctx context.Context) (*Policy, error) {
	var data []byte
	var err error
	if strings.HasPrefix(l.source, "s3://") {
		var changed bool
		data, changed, err = l.loadS3(ctx)
		if err != nil {
			return nil, err
		}
		if !changed {
			return l.current.Load(), nil
		}
	} else {
		path := strings.TrimPrefix(l.source, "file://")
		data, err = os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading policy file %q: %w", path, err)
		}
	}

	p, err := Parse(data)
	if err != nil {
		return nil, err
	}
	l.current.Store(p)
	return p, nil
}

func (l *Loader) loadS3(ctx context.Context) ([]byte, bool, error) {
	u, err := url.Parse(l.source)
	if err != nil {
		return nil, false, fmt.Errorf("parsing s3 policy url: %w", err)
	}
	bucket := u.Host
	key := strings.TrimPrefix(u.Path, "/")
	if bucket == "" || key == "" {
		return nil, false, fmt.Errorf("invalid s3 policy url %q: bucket and key required", l.source)
	}

	in := &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	}
	if prev := l.lastTag.Load(); prev != nil && *prev != "" {
		in.IfNoneMatch = prev
	}

	out, err := l.s3Client.GetObject(ctx, in)
	if err != nil {
		var apiErr smithy.APIError
		if errors.As(err, &apiErr) && apiErr.ErrorCode() == "NotModified" {
			return nil, false, nil
		}
		// Some S3-compatible servers return HTTP 304 wrapped differently.
		if strings.Contains(err.Error(), "304") || strings.Contains(err.Error(), "NotModified") {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("fetching policy from %s: %w", l.source, err)
	}
	defer func() { _ = out.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(out.Body, 4<<20))
	if err != nil {
		return nil, false, fmt.Errorf("reading policy body from %s: %w", l.source, err)
	}
	if out.ETag != nil {
		etag := *out.ETag
		l.lastTag.Store(&etag)
	}
	return data, true, nil
}

// RunRefresh periodically reloads the policy until ctx is cancelled.
// Reload errors are logged and the previous valid policy remains active.
func (l *Loader) RunRefresh(ctx context.Context, interval time.Duration, onUpdate func(*Policy)) {
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			prev := l.current.Load()
			next, err := l.Load(ctx)
			if err != nil {
				l.logger.Error("failed to reload policy, keeping previous version", "source", l.source, "error", err)
				continue
			}
			if next != prev && onUpdate != nil {
				onUpdate(next)
			}
		}
	}
}
