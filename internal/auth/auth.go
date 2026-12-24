package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"lds.li/oauth2ext/jwt"
	"lds.li/oauth2ext/provider"
	"lds.li/registry/internal/policy"
)

// AnonymousToken is the sentinel bearer token issued by /token when no
// credentials are presented, allowing clients to pull from public repositories.
const AnonymousToken = "anonymous"

// Config configures an Authenticator.
type Config struct {
	// Service is the registry service name (typically the hostname, e.g. "registry.example.com").
	Service string
	// HTTPClient is optionally used for OIDC discovery / JWKS fetches.
	HTTPClient *http.Client
	// PolicyFunc returns the active Policy snapshot.
	PolicyFunc func() *policy.Policy
	// Logger is optional.
	Logger *slog.Logger
}

// Authenticator verifies external OIDC JWTs across multiple providers and
// evaluates the active authorization policy. No signing keys or server-side
// token state are required.
type Authenticator struct {
	service    string
	httpClient *http.Client
	policyFunc func() *policy.Policy
	logger     *slog.Logger

	mu        sync.RWMutex
	providers map[string]*provider.Provider // keyed by issuer URL
}

// New creates an Authenticator.
func New(cfg Config) (*Authenticator, error) {
	if cfg.Service == "" {
		return nil, fmt.Errorf("auth service name is required")
	}
	if cfg.PolicyFunc == nil {
		return nil, fmt.Errorf("policyFunc is required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Authenticator{
		service:    cfg.Service,
		httpClient: cfg.HTTPClient,
		policyFunc: cfg.PolicyFunc,
		logger:     logger,
		providers:  make(map[string]*provider.Provider),
	}, nil
}

// RegisterProvider injects a pre-configured *provider.Provider (useful for tests).
func (a *Authenticator) RegisterProvider(issuer string, p *provider.Provider) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.providers[issuer] = p
}

// Service returns the configured registry service identifier.
func (a *Authenticator) Service() string {
	return a.service
}

// Allows checks whether id (nil for anonymous) is permitted to perform action on repo.
func (a *Authenticator) Allows(id *policy.Identity, repo string, action policy.Action) bool {
	p := a.policyFunc()
	if p == nil {
		return false
	}
	return len(p.AllowedActions(repo, id, []policy.Action{action})) > 0
}

// VerifyBearer verifies a Bearer token presented on /v2/... endpoints.
// The sentinel AnonymousToken returns (nil, nil).
func (a *Authenticator) VerifyBearer(ctx context.Context, raw string) (*policy.Identity, error) {
	if raw == AnonymousToken {
		return nil, nil
	}
	id, _, err := a.verifyOIDCToken(ctx, raw)
	return id, err
}

// VerifyOIDCToken verifies an external OIDC JWT against the configured policy providers.
func (a *Authenticator) VerifyOIDCToken(ctx context.Context, rawJWT string) (*policy.Identity, error) {
	id, _, err := a.verifyOIDCToken(ctx, rawJWT)
	return id, err
}

func (a *Authenticator) verifyOIDCToken(ctx context.Context, rawJWT string) (*policy.Identity, time.Time, error) {
	iss, err := extractUnverifiedIssuer(rawJWT)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("extracting token issuer: %w", err)
	}

	p := a.policyFunc()
	if p == nil {
		return nil, time.Time{}, fmt.Errorf("no policy loaded")
	}
	provName, provCfg, ok := p.ProviderByIssuer(iss)
	if !ok {
		return nil, time.Time{}, fmt.Errorf("untrusted oidc issuer %q", iss)
	}

	prov, err := a.getOrDiscoverProvider(ctx, provCfg)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("loading oidc provider %q: %w", provName, err)
	}

	algs, err := allowedAlgorithms(ctx, prov, provCfg.AllowedAlgorithms)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("determining allowed algorithms for %q: %w", provName, err)
	}

	verifier, err := prov.Verifier(ctx, jwt.ValidationPolicy{
		ExpectedAudiences: provCfg.Audiences,
		AllowedAlgorithms: algs,
		Type:              jwt.TypeJWTOrAbsent,
		ClockSkew:         time.Minute,
	})
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("building verifier for %q: %w", provName, err)
	}

	verified, err := verifier.Verify(rawJWT)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("verifying oidc token from %q: %w", provName, err)
	}

	var allClaims map[string]any
	if err := verified.DecodeClaims(&allClaims); err != nil {
		return nil, time.Time{}, fmt.Errorf("decoding oidc claims: %w", err)
	}
	sub, _ := verified.Subject()
	exp, _ := verified.ExpiresAt()

	return &policy.Identity{
		Provider: provName,
		Subject:  sub,
		Claims:   allClaims,
	}, exp, nil
}

func (a *Authenticator) getOrDiscoverProvider(ctx context.Context, cfg policy.ProviderConfig) (*provider.Provider, error) {
	a.mu.RLock()
	p, ok := a.providers[cfg.Issuer]
	a.mu.RUnlock()
	if ok {
		return p, nil
	}

	var discCfg provider.DiscoveryConfig
	if a.httpClient != nil {
		discCfg.HTTPClient = a.httpClient
	}
	discovered, err := provider.DiscoverOIDCProvider(ctx, cfg.Issuer, discCfg)
	if err != nil {
		return nil, err
	}

	a.mu.Lock()
	if existing, exists := a.providers[cfg.Issuer]; exists {
		a.mu.Unlock()
		return existing, nil
	}
	a.providers[cfg.Issuer] = discovered
	a.mu.Unlock()
	return discovered, nil
}

func allowedAlgorithms(ctx context.Context, prov *provider.Provider, configured []string) ([]jwt.Algorithm, error) {
	if len(configured) > 0 {
		out := make([]jwt.Algorithm, 0, len(configured))
		for _, s := range configured {
			out = append(out, jwt.Algorithm(s))
		}
		return out, nil
	}
	algs, err := prov.IDTokenSigningAlgorithms(ctx)
	if err != nil {
		return nil, err
	}
	if len(algs) == 0 {
		return []jwt.Algorithm{jwt.RS256, jwt.ES256, jwt.EdDSA}, nil
	}
	return algs, nil
}

// TokenHandler implements the Docker/OCI Registry v2 Bearer Token endpoint
// (GET /token and POST /token). It verifies the caller's OIDC JWT and returns
// it directly as the bearer token, avoiding any server-side signing key.
func (a *Authenticator) TokenHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var rawCredential string
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			writeTokenError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
			return
		}
		if tok := r.FormValue("refresh_token"); tok != "" {
			rawCredential = tok
		} else if tok := r.FormValue("password"); tok != "" {
			rawCredential = tok
		}
	}

	// Standard Docker/containerd/crane flow: Basic Auth with OIDC JWT as password.
	if rawCredential == "" {
		if _, pass, ok := r.BasicAuth(); ok && pass != "" {
			rawCredential = pass
		}
	}
	// Also allow Authorization: Bearer <oidc-jwt> directly on /token.
	if rawCredential == "" {
		if authz := r.Header.Get("Authorization"); strings.HasPrefix(authz, "Bearer ") {
			rawCredential = strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		}
	}

	now := time.Now().UTC()
	outToken := AnonymousToken
	expiresIn := 300

	if rawCredential != "" {
		_, exp, err := a.verifyOIDCToken(r.Context(), rawCredential)
		if err != nil {
			a.logger.Warn("oidc token verification failed", "error", err)
			writeTokenError(w, http.StatusUnauthorized, "unauthorized", "invalid credentials")
			return
		}
		outToken = rawCredential
		if !exp.IsZero() {
			if rem := int(time.Until(exp).Seconds()); rem > 0 {
				expiresIn = rem
			}
		}
	}

	resp := struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		IssuedAt    string `json:"issued_at"`
	}{
		Token:       outToken,
		AccessToken: outToken,
		ExpiresIn:   expiresIn,
		IssuedAt:    now.Format(time.RFC3339),
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}

func writeTokenError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"errors": []map[string]string{
			{"code": code, "message": desc},
		},
	})
}

func extractUnverifiedIssuer(compact string) (string, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("malformed jwt")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("decoding jwt payload: %w", err)
	}
	var c struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &c); err != nil {
		return "", fmt.Errorf("unmarshaling jwt payload: %w", err)
	}
	if c.Iss == "" {
		return "", fmt.Errorf("jwt missing iss claim")
	}
	return c.Iss, nil
}
