package registry

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"lds.li/registry/internal/auth"
	"lds.li/registry/internal/policy"
	"lds.li/registry/internal/storage"
)

const (
	apiVersionHeader     = "Docker-Distribution-Api-Version"
	apiVersionValue      = "registry/2.0"
	defaultPresignExpiry = 5 * time.Minute
	maxManifestBytes     = 10 << 20 // 10 MiB
)

var (
	repoNameRe = regexp.MustCompile(`^[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(\/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*$`)
	tagRe      = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
)

// Config configures the OCI registry HTTP handler.
type Config struct {
	Store         storage.Store
	Auth          *auth.Authenticator
	PublicURL     string
	PresignExpiry time.Duration
	Logger        *slog.Logger
}

// Server implements the OCI Distribution Spec v1.1 HTTP API and /token endpoint.
type Server struct {
	store         storage.Store
	auth          *auth.Authenticator
	publicURL     string
	presignExpiry time.Duration
	logger        *slog.Logger
}

func NewServer(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("storage store is required")
	}
	if cfg.Auth == nil {
		return nil, fmt.Errorf("authenticator is required")
	}
	exp := cfg.PresignExpiry
	if exp <= 0 {
		exp = defaultPresignExpiry
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		store:         cfg.Store,
		auth:          cfg.Auth,
		publicURL:     strings.TrimRight(cfg.PublicURL, "/"),
		presignExpiry: exp,
		logger:        logger,
	}, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
		return
	}

	start := time.Now()
	rw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	defer func() {
		s.logger.Info("http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rw.status,
			"duration", time.Since(start),
			"remote", r.RemoteAddr,
		)
	}()

	switch {
	case r.URL.Path == "/token" || r.URL.Path == "/v2/token":
		s.auth.TokenHandler(rw, r)
		return
	case r.URL.Path == "/v2" || r.URL.Path == "/v2/":
		s.handleV2Base(rw, r)
		return
	case strings.HasPrefix(r.URL.Path, "/v2/"):
		s.handleV2(rw, r)
		return
	default:
		http.NotFound(rw, r)
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (s *Server) handleV2Base(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(apiVersionHeader, apiVersionValue)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeOCIError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		return
	}
	if _, ok := s.authenticate(w, r, "", ""); !ok {
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleV2(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(apiVersionHeader, apiVersionValue)
	rest := strings.TrimPrefix(r.URL.Path, "/v2/")

	// Match routes from the right since repo names contain slashes.
	if repo, ok := strings.CutSuffix(rest, "/tags/list"); ok {
		s.handleTagsList(w, r, repo)
		return
	}
	if repo, ok := strings.CutSuffix(rest, "/blobs/uploads/"); ok {
		s.handleBlobUploadStart(w, r, repo)
		return
	}
	if repo, ok := strings.CutSuffix(rest, "/blobs/uploads"); ok {
		s.handleBlobUploadStart(w, r, repo)
		return
	}
	if idx := strings.LastIndex(rest, "/blobs/uploads/"); idx > 0 {
		repo := rest[:idx]
		uuid := rest[idx+len("/blobs/uploads/"):]
		if !strings.Contains(uuid, "/") && uuid != "" {
			s.handleBlobUpload(w, r, repo, uuid)
			return
		}
	}
	if idx := strings.LastIndex(rest, "/blobs/"); idx > 0 {
		repo := rest[:idx]
		digest := rest[idx+len("/blobs/"):]
		if !strings.Contains(digest, "/") && digest != "" {
			s.handleBlob(w, r, repo, digest)
			return
		}
	}
	if idx := strings.LastIndex(rest, "/manifests/"); idx > 0 {
		repo := rest[:idx]
		ref := rest[idx+len("/manifests/"):]
		if !strings.Contains(ref, "/") && ref != "" {
			s.handleManifest(w, r, repo, ref)
			return
		}
	}

	writeOCIError(w, http.StatusNotFound, "NAME_UNKNOWN", "route not found")
}

func (s *Server) handleTagsList(w http.ResponseWriter, r *http.Request, repo string) {
	if !repoNameRe.MatchString(repo) {
		writeOCIError(w, http.StatusBadRequest, "NAME_INVALID", "invalid repository name")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeOCIError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		return
	}
	if _, ok := s.authenticate(w, r, repo, policy.ActionPull); !ok {
		return
	}

	var n int
	if rawN := r.URL.Query().Get("n"); rawN != "" {
		parsed, err := strconv.Atoi(rawN)
		if err != nil || parsed < 0 {
			writeOCIError(w, http.StatusBadRequest, "UNSUPPORTED", "invalid n parameter")
			return
		}
		n = parsed
	}
	last := r.URL.Query().Get("last")

	tags, hasMore, err := s.store.ListTags(r.Context(), repo, n, last)
	if err != nil {
		s.logger.Error("listing tags", "repo", repo, "error", err)
		writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "internal error")
		return
	}
	if tags == nil {
		tags = []string{}
	}
	if hasMore && len(tags) > 0 {
		q := url.Values{}
		if n > 0 {
			q.Set("n", strconv.Itoa(n))
		}
		q.Set("last", tags[len(tags)-1])
		w.Header().Set("Link", fmt.Sprintf(`</v2/%s/tags/list?%s>; rel="next"`, repo, q.Encode()))
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name": repo,
			"tags": tags,
		})
	}
}

func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request, repo, ref string) {
	if !repoNameRe.MatchString(repo) {
		writeOCIError(w, http.StatusBadRequest, "NAME_INVALID", "invalid repository name")
		return
	}
	if !storage.IsDigest(ref) && !tagRe.MatchString(ref) {
		writeOCIError(w, http.StatusBadRequest, "TAG_INVALID", "invalid manifest reference")
		return
	}

	switch r.Method {
	case http.MethodHead:
		if _, ok := s.authenticate(w, r, repo, policy.ActionPull); !ok {
			return
		}
		man, err := s.store.HeadManifest(r.Context(), repo, ref)
		if err != nil {
			s.handleStorageErr(w, err, "MANIFEST_UNKNOWN")
			return
		}
		w.Header().Set("Content-Type", man.MediaType)
		w.Header().Set("Content-Length", strconv.FormatInt(man.Size, 10))
		w.Header().Set("Docker-Content-Digest", man.Digest)
		w.WriteHeader(http.StatusOK)

	case http.MethodGet:
		if _, ok := s.authenticate(w, r, repo, policy.ActionPull); !ok {
			return
		}
		man, err := s.store.GetManifest(r.Context(), repo, ref)
		if err != nil {
			s.handleStorageErr(w, err, "MANIFEST_UNKNOWN")
			return
		}
		w.Header().Set("Content-Type", man.MediaType)
		w.Header().Set("Content-Length", strconv.FormatInt(man.Size, 10))
		w.Header().Set("Docker-Content-Digest", man.Digest)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(man.Data)

	case http.MethodPut:
		if _, ok := s.authenticate(w, r, repo, policy.ActionPush); !ok {
			return
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, maxManifestBytes+1))
		if err != nil {
			writeOCIError(w, http.StatusBadRequest, "MANIFEST_INVALID", "failed to read manifest body")
			return
		}
		if len(data) > maxManifestBytes {
			writeOCIError(w, http.StatusRequestEntityTooLarge, "SIZE_INVALID", "manifest exceeds maximum size")
			return
		}
		mediaType := r.Header.Get("Content-Type")
		if mediaType == "" {
			mediaType = detectManifestMediaType(data)
		}
		digest, err := s.store.PutManifest(r.Context(), repo, ref, mediaType, data)
		if err != nil {
			s.handleStorageErr(w, err, "MANIFEST_INVALID")
			return
		}
		w.Header().Set("Location", fmt.Sprintf("/v2/%s/manifests/%s", repo, digest))
		w.Header().Set("Docker-Content-Digest", digest)
		w.WriteHeader(http.StatusCreated)

	case http.MethodDelete:
		if _, ok := s.authenticate(w, r, repo, policy.ActionDelete); !ok {
			return
		}
		if err := s.store.DeleteManifest(r.Context(), repo, ref); err != nil {
			s.handleStorageErr(w, err, "MANIFEST_UNKNOWN")
			return
		}
		w.WriteHeader(http.StatusAccepted)

	default:
		writeOCIError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
	}
}

func (s *Server) handleBlob(w http.ResponseWriter, r *http.Request, repo, digest string) {
	if !repoNameRe.MatchString(repo) {
		writeOCIError(w, http.StatusBadRequest, "NAME_INVALID", "invalid repository name")
		return
	}
	if _, err := storage.ParseSHA256Digest(digest); err != nil {
		writeOCIError(w, http.StatusBadRequest, "DIGEST_INVALID", "invalid digest")
		return
	}

	switch r.Method {
	case http.MethodHead:
		if _, ok := s.authenticate(w, r, repo, policy.ActionPull); !ok {
			return
		}
		sz, err := s.store.BlobSize(r.Context(), repo, digest)
		if err != nil {
			s.handleStorageErr(w, err, "BLOB_UNKNOWN")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(sz, 10))
		w.Header().Set("Docker-Content-Digest", digest)
		w.WriteHeader(http.StatusOK)

	case http.MethodGet:
		if _, ok := s.authenticate(w, r, repo, policy.ActionPull); !ok {
			return
		}
		// Public repos: make the blob public-read and redirect to the CDN, so
		// broadly used images are cached at the edge with no auth.
		if s.auth.Allows(nil, repo, policy.ActionPull) {
			publicURL, err := s.store.PublishBlob(r.Context(), repo, digest)
			if err != nil {
				s.handleStorageErr(w, err, "BLOB_UNKNOWN")
				return
			}
			if publicURL != "" {
				w.Header().Set("Docker-Content-Digest", digest)
				w.Header().Set("Location", publicURL)
				w.WriteHeader(http.StatusTemporaryRedirect)
				return
			}
		}
		// Otherwise 307 to a presigned S3/Spaces URL to keep the registry out of the data path.
		if redirectURL, err := s.store.BlobDownloadURL(r.Context(), repo, digest, s.presignExpiry); err == nil && redirectURL != "" {
			w.Header().Set("Docker-Content-Digest", digest)
			w.Header().Set("Location", redirectURL)
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		} else if err != nil {
			s.handleStorageErr(w, err, "BLOB_UNKNOWN")
			return
		}

		rc, sz, err := s.store.GetBlob(r.Context(), repo, digest)
		if err != nil {
			s.handleStorageErr(w, err, "BLOB_UNKNOWN")
			return
		}
		defer func() { _ = rc.Close() }()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(sz, 10))
		w.Header().Set("Docker-Content-Digest", digest)
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, rc)

	case http.MethodDelete:
		if _, ok := s.authenticate(w, r, repo, policy.ActionDelete); !ok {
			return
		}
		if err := s.store.DeleteBlob(r.Context(), repo, digest); err != nil {
			s.handleStorageErr(w, err, "BLOB_UNKNOWN")
			return
		}
		w.WriteHeader(http.StatusAccepted)

	default:
		writeOCIError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
	}
}

func (s *Server) handleBlobUploadStart(w http.ResponseWriter, r *http.Request, repo string) {
	if !repoNameRe.MatchString(repo) {
		writeOCIError(w, http.StatusBadRequest, "NAME_INVALID", "invalid repository name")
		return
	}
	if r.Method != http.MethodPost {
		writeOCIError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		return
	}
	id, ok := s.authenticate(w, r, repo, policy.ActionPush)
	if !ok {
		return
	}

	// Cross-repository blob mount (?mount=<digest>&from=<other>).
	if mountDigest := r.URL.Query().Get("mount"); mountDigest != "" {
		fromRepo := r.URL.Query().Get("from")
		if fromRepo != "" && s.auth.Allows(id, fromRepo, policy.ActionPull) {
			if err := s.store.MountBlob(r.Context(), fromRepo, repo, mountDigest); err == nil {
				w.Header().Set("Location", fmt.Sprintf("/v2/%s/blobs/%s", repo, mountDigest))
				w.Header().Set("Docker-Content-Digest", mountDigest)
				w.WriteHeader(http.StatusCreated)
				return
			}
		}
		// Per OCI spec, if mount fails or is unauthorized, fall through to start a normal upload.
	}

	// Single-request monolithic upload (?digest=<digest>).
	if digest := r.URL.Query().Get("digest"); digest != "" {
		uploadID, err := s.store.InitUpload(r.Context(), repo)
		if err != nil {
			s.handleStorageErr(w, err, "BLOB_UPLOAD_UNKNOWN")
			return
		}
		if err := s.store.CompleteUpload(r.Context(), repo, uploadID, digest, r.Body); err != nil {
			_ = s.store.CancelUpload(r.Context(), repo, uploadID)
			s.handleStorageErr(w, err, "DIGEST_INVALID")
			return
		}
		w.Header().Set("Location", fmt.Sprintf("/v2/%s/blobs/%s", repo, digest))
		w.Header().Set("Docker-Content-Digest", digest)
		w.WriteHeader(http.StatusCreated)
		return
	}

	uploadID, err := s.store.InitUpload(r.Context(), repo)
	if err != nil {
		s.logger.Error("initializing upload", "repo", repo, "error", err)
		writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "internal error")
		return
	}
	w.Header().Set("Location", fmt.Sprintf("/v2/%s/blobs/uploads/%s", repo, uploadID))
	w.Header().Set("Docker-Upload-UUID", uploadID)
	w.Header().Set("Range", "0-0")
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) handleBlobUpload(w http.ResponseWriter, r *http.Request, repo, uploadID string) {
	if !repoNameRe.MatchString(repo) {
		writeOCIError(w, http.StatusBadRequest, "NAME_INVALID", "invalid repository name")
		return
	}
	if _, ok := s.authenticate(w, r, repo, policy.ActionPush); !ok {
		return
	}

	switch r.Method {
	case http.MethodGet:
		offset, err := s.store.UploadStatus(r.Context(), repo, uploadID)
		if err != nil {
			s.handleStorageErr(w, err, "BLOB_UPLOAD_UNKNOWN")
			return
		}
		w.Header().Set("Location", fmt.Sprintf("/v2/%s/blobs/uploads/%s", repo, uploadID))
		w.Header().Set("Docker-Upload-UUID", uploadID)
		w.Header().Set("Range", formatRange(offset))
		w.WriteHeader(http.StatusNoContent)

	case http.MethodPatch:
		expectedOffset, err := parseContentRangeStart(r.Header.Get("Content-Range"))
		if err != nil {
			writeOCIError(w, http.StatusRequestedRangeNotSatisfiable, "BLOB_UPLOAD_INVALID", "invalid Content-Range")
			return
		}
		newOffset, err := s.store.UploadPart(r.Context(), repo, uploadID, expectedOffset, r.Body)
		if err != nil {
			s.handleStorageErr(w, err, "BLOB_UPLOAD_UNKNOWN")
			return
		}
		w.Header().Set("Location", fmt.Sprintf("/v2/%s/blobs/uploads/%s", repo, uploadID))
		w.Header().Set("Docker-Upload-UUID", uploadID)
		w.Header().Set("Range", formatRange(newOffset))
		w.WriteHeader(http.StatusAccepted)

	case http.MethodPut:
		digest := r.URL.Query().Get("digest")
		if digest == "" {
			writeOCIError(w, http.StatusBadRequest, "DIGEST_INVALID", "digest query parameter is required")
			return
		}
		if err := s.store.CompleteUpload(r.Context(), repo, uploadID, digest, r.Body); err != nil {
			s.handleStorageErr(w, err, "BLOB_UPLOAD_UNKNOWN")
			return
		}
		w.Header().Set("Location", fmt.Sprintf("/v2/%s/blobs/%s", repo, digest))
		w.Header().Set("Docker-Content-Digest", digest)
		w.WriteHeader(http.StatusCreated)

	case http.MethodDelete:
		if err := s.store.CancelUpload(r.Context(), repo, uploadID); err != nil {
			s.handleStorageErr(w, err, "BLOB_UPLOAD_UNKNOWN")
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		writeOCIError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
	}
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, repo string, action policy.Action) (*policy.Identity, bool) {
	authz := r.Header.Get("Authorization")
	if !strings.HasPrefix(authz, "Bearer ") {
		if repo != "" && action == policy.ActionPull && s.auth.Allows(nil, repo, action) {
			return nil, true
		}
		s.writeChallenge(w, r, repo, action)
		return nil, false
	}
	raw := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	id, err := s.auth.VerifyBearer(r.Context(), raw)
	if err != nil {
		s.writeChallenge(w, r, repo, action)
		return nil, false
	}
	if repo != "" && action != "" && !s.auth.Allows(id, repo, action) {
		s.writeChallenge(w, r, repo, action)
		return nil, false
	}
	return id, true
}

func (s *Server) writeChallenge(w http.ResponseWriter, r *http.Request, repo string, action policy.Action) {
	base := s.publicURL
	if base == "" {
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		base = scheme + "://" + r.Host
	}
	realm := base + "/token"
	header := fmt.Sprintf(`Bearer realm=%q,service=%q`, realm, s.auth.Service())
	if repo != "" && action != "" {
		header += fmt.Sprintf(`,scope="repository:%s:%s"`, repo, action)
	}
	w.Header().Set("WWW-Authenticate", header)
	writeOCIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
}

func (s *Server) handleStorageErr(w http.ResponseWriter, err error, notFoundCode string) {
	switch {
	case errors.Is(err, storage.ErrNotFound):
		writeOCIError(w, http.StatusNotFound, notFoundCode, "not found")
	case errors.Is(err, storage.ErrUploadUnknown):
		writeOCIError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "blob upload unknown")
	case errors.Is(err, storage.ErrInvalidRange):
		writeOCIError(w, http.StatusRequestedRangeNotSatisfiable, "BLOB_UPLOAD_INVALID", "invalid upload range")
	case errors.Is(err, storage.ErrDigestInvalid):
		writeOCIError(w, http.StatusBadRequest, "DIGEST_INVALID", err.Error())
	default:
		s.logger.Error("storage operation failed", "error", err)
		writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "internal error")
	}
}

func writeOCIError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"errors": []map[string]string{
			{"code": code, "message": message},
		},
	})
}

func formatRange(offset int64) string {
	if offset <= 0 {
		return "0-0"
	}
	return fmt.Sprintf("0-%d", offset-1)
}

func parseContentRangeStart(hdr string) (int64, error) {
	if hdr == "" {
		return -1, nil
	}
	parts := strings.SplitN(hdr, "-", 2)
	if len(parts) != 2 {
		return 0, fmt.Errorf("invalid range %q", hdr)
	}
	start, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || start < 0 {
		return 0, fmt.Errorf("invalid range start %q", hdr)
	}
	return start, nil
}

func detectManifestMediaType(data []byte) string {
	var peek struct {
		MediaType string `json:"mediaType"`
	}
	if err := json.Unmarshal(data, &peek); err == nil && peek.MediaType != "" {
		return peek.MediaType
	}
	return "application/vnd.oci.image.manifest.v1+json"
}
