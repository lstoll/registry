package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"lds.li/registry/internal/auth"
	"lds.li/registry/internal/policy"
	"lds.li/registry/internal/registry"
	"lds.li/registry/internal/storage"
)

func main() {
	if err := run(); err != nil {
		slog.Error("registry exited with error", "error", err)
		os.Exit(1)
	}
}

func run() error {
	defaultListen := ":8080"
	if port := os.Getenv("PORT"); port != "" {
		defaultListen = ":" + port
	}

	var (
		listenAddr    = flag.String("listen", envOr("LISTEN_ADDR", defaultListen), "HTTP listen address")
		service       = flag.String("service", envOr("REGISTRY_SERVICE", "localhost"), "Registry service/audience name")
		publicURL     = flag.String("public-url", os.Getenv("REGISTRY_PUBLIC_URL"), "External base URL for WWW-Authenticate realm (optional)")
		policySource  = flag.String("policy", os.Getenv("POLICY_SOURCE"), "Policy YAML path or s3://bucket/key")
		policyRefresh = flag.Duration("policy-refresh", envDurationOr("POLICY_REFRESH", time.Minute), "Policy reload interval")
		s3Bucket      = flag.String("s3-bucket", os.Getenv("S3_BUCKET"), "S3/Spaces bucket name")
		s3Endpoint    = flag.String("s3-endpoint", os.Getenv("S3_ENDPOINT"), "S3/Spaces endpoint URL (e.g. https://nyc3.digitaloceanspaces.com)")
		s3Region      = flag.String("s3-region", envOr("S3_REGION", "us-east-1"), "S3/Spaces region")
		s3Prefix      = flag.String("s3-prefix", os.Getenv("S3_PREFIX"), "Optional S3 key prefix")
		publicBlobURL = flag.String("public-blob-url", os.Getenv("PUBLIC_BLOB_URL"), "Unauthenticated base URL of the bucket (e.g. Spaces CDN endpoint); blobs in public repos are made public-read and served from it")
		s3PathStyle   = flag.Bool("s3-path-style", envBoolOr("S3_PATH_STYLE", false), "Use path-style S3 URLs (true for local emulators)")
		gcInterval    = flag.Duration("gc-interval", envDurationOr("GC_INTERVAL", 24*time.Hour), "How often to garbage collect unreferenced blobs and unpublish blobs no public repo uses (0 disables)")
		gcGrace       = flag.Duration("gc-grace", envDurationOr("GC_GRACE", 24*time.Hour), "GC never touches objects modified more recently than this")
		gcDryRun      = flag.Bool("gc-dry-run", false, "Run GC once, log what it would change, and exit without serving")
		useMemory     = flag.Bool("memory", envBoolOr("USE_MEMORY_STORE", false), "Use in-memory storage (dev/testing only)")
	)
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var s3Client *s3.Client
	if *s3Bucket != "" || strings.HasPrefix(*policySource, "s3://") {
		awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(*s3Region))
		if err != nil {
			return fmt.Errorf("loading aws config: %w", err)
		}
		s3Client = s3.NewFromConfig(awsCfg, func(o *s3.Options) {
			if *s3Endpoint != "" {
				o.BaseEndpoint = aws.String(*s3Endpoint)
			}
			o.UsePathStyle = *s3PathStyle
		})
	}

	var store storage.Store
	var s3Store *storage.S3Store
	switch {
	case *useMemory:
		logger.Warn("using ephemeral in-memory storage")
		store = storage.NewMemoryStore()
	case *s3Bucket != "":
		var opts []storage.S3Option
		if *publicBlobURL != "" {
			opts = append(opts, storage.WithPublicBaseURL(*publicBlobURL))
		}
		s3Store = storage.NewS3Store(s3Client, *s3Bucket, *s3Prefix, opts...)
		store = s3Store
	default:
		return fmt.Errorf("either --s3-bucket (S3_BUCKET) or --memory must be set")
	}

	loader, err := policy.NewLoader(*policySource, s3Client, logger)
	if err != nil {
		return err
	}
	if _, err := loader.Load(ctx); err != nil {
		return fmt.Errorf("loading initial policy: %w", err)
	}
	gcOpts := storage.GCOptions{
		GracePeriod: *gcGrace,
		IsPublic:    func(repo string) bool { return loader.Current().IsPublic(repo) },
		Logger:      logger,
	}
	if *gcDryRun {
		if s3Store == nil {
			return fmt.Errorf("--gc-dry-run requires S3 storage")
		}
		gcOpts.DryRun = true
		rep, err := s3Store.GC(ctx, gcOpts)
		if err != nil {
			return fmt.Errorf("gc dry run: %w", err)
		}
		logger.Info("gc dry run finished",
			"links_deleted", rep.LinksDeleted,
			"blobs_deleted", rep.BlobsDeleted,
			"bytes_freed", rep.BytesFreed,
			"blobs_unpublished", rep.BlobsUnpublished,
			"uploads_deleted", rep.UploadsDeleted,
			"multipart_aborted", rep.MultipartAborted,
		)
		return nil
	}

	go loader.RunRefresh(ctx, *policyRefresh, func(_ *policy.Policy) {
		logger.Info("reloaded policy", "source", *policySource)
	})
	if s3Store != nil && *gcInterval > 0 {
		go s3Store.RunGC(ctx, *gcInterval, gcOpts)
	}

	authenticator, err := auth.New(auth.Config{
		Service:    *service,
		PolicyFunc: loader.Current,
		Logger:     logger,
	})
	if err != nil {
		return fmt.Errorf("initializing auth: %w", err)
	}

	srvHandler, err := registry.NewServer(registry.Config{
		Store:     store,
		Auth:      authenticator,
		PublicURL: *publicURL,
		Logger:    logger,
	})
	if err != nil {
		return fmt.Errorf("initializing server: %w", err)
	}

	httpServer := &http.Server{
		Addr:              *listenAddr,
		Handler:           srvHandler,
		ReadHeaderTimeout: 30 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	logger.Info("starting OCI registry", "addr", *listenAddr, "service", *service)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envBoolOr(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "1", "true", "yes":
		return true
	case "0", "false", "no":
		return false
	default:
		return fallback
	}
}

func envDurationOr(key string, fallback time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return fallback
}
