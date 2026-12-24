package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"
	"golang.org/x/oauth2"
	"lds.li/oauth2ext/clitoken"
	"lds.li/oauth2ext/oauth2client"
	"lds.li/oauth2ext/oidc"
	"lds.li/oauth2ext/provider"
	"lds.li/oauth2ext/tokencache"

	// Register the platform credential stores (macOS keychain, Linux TPM), so
	// tokens and DPoP keys persist between the helper's invocations. Without
	// them clitoken falls back to memory and every docker call logs in again.
	_ "lds.li/oauth2ext/keychainsecrets/auto"
	_ "lds.li/oauth2ext/tpmsecrets/auto"
)

var version = "dev"

// Config is stored at ~/.config/docker-credential-oidc/config.yaml
// (or $DOCKER_CREDENTIAL_OIDC_CONFIG).
type Config struct {
	Registries map[string]RegistryOIDCConfig `yaml:"registries"`
}

type RegistryOIDCConfig struct {
	Issuer       string   `yaml:"issuer"`
	ClientID     string   `yaml:"client_id"`
	ClientSecret string   `yaml:"client_secret,omitempty"`
	Scopes       []string `yaml:"scopes,omitempty"`
	// DPoP binds tokens to a key in the platform store (Secure Enclave or
	// TPM). Some issuers only allow refresh with DPoP-bound tokens.
	DPoP bool `yaml:"dpop,omitempty"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 1 {
		return usageError()
	}
	switch args[0] {
	case "get":
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
		serverURL := strings.TrimSpace(string(raw))
		if serverURL == "" {
			return fmt.Errorf("empty server URL on stdin")
		}
		idToken, err := fetchIDToken(context.Background(), serverURL)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{
			"ServerURL": serverURL,
			"Username":  "oidc",
			"Secret":    idToken,
		})
	case "store", "erase":
		// Tokens are managed via OIDC + platform token cache; store/erase are no-ops.
		return nil
	case "list":
		cfg, err := loadConfig()
		if err != nil {
			return json.NewEncoder(os.Stdout).Encode(map[string]string{})
		}
		out := make(map[string]string, len(cfg.Registries))
		for host := range cfg.Registries {
			out[host] = "oidc"
		}
		return json.NewEncoder(os.Stdout).Encode(out)
	case "login":
		if len(args) < 2 {
			return fmt.Errorf("usage: docker-credential-oidc login <registry-host>")
		}
		tok, err := fetchIDToken(context.Background(), args[1])
		if err != nil {
			return err
		}
		fmt.Printf("Logged in to %s (token length %d bytes)\n", normalizeHost(args[1]), len(tok))
		return nil
	case "version", "--version", "-v":
		fmt.Println(version)
		return nil
	default:
		return usageError()
	}
}

func usageError() error {
	return fmt.Errorf(`usage: docker-credential-oidc <command>

Commands:
  get                     Docker credential helper get (reads registry URL from stdin)
  store                   Docker credential helper store (no-op)
  erase                   Docker credential helper erase (no-op)
  list                    Docker credential helper list
  login <registry-host>   Run interactive OIDC login and cache token
  version                 Print version`)
}

func fetchIDToken(ctx context.Context, serverURL string) (string, error) {
	cfg, err := loadConfig()
	if err != nil {
		return "", err
	}
	host := normalizeHost(serverURL)
	rc, ok := cfg.Registries[host]
	if !ok {
		return "", fmt.Errorf("no OIDC configuration found for registry %q", host)
	}

	prov, err := provider.DiscoverOIDCProvider(ctx, rc.Issuer)
	if err != nil {
		return "", fmt.Errorf("discovering OIDC provider %q: %w", rc.Issuer, err)
	}

	scopes := rc.Scopes
	if len(scopes) == 0 {
		// offline_access for a refresh token, so the helper can renew the ID
		// token without a browser.
		scopes = []string{oidc.ScopeOpenID, oidc.ScopeOfflineAccess}
	}

	oauthCfg := &oauth2.Config{
		ClientID:     rc.ClientID,
		ClientSecret: rc.ClientSecret,
		Endpoint:     prov.Endpoint(),
		Scopes:       scopes,
	}

	clientType := oauth2client.PublicClient
	if rc.ClientSecret != "" {
		clientType = oauth2client.ConfidentialClient
	}

	cliTS, err := (&clitoken.Config{
		OAuth2Client: oauthCfg,
		ClientType:   clientType,
	}).TokenSource(ctx)
	if err != nil {
		return "", fmt.Errorf("creating CLI token source: %w", err)
	}

	cacheKey := tokencache.IDTokenCacheKey{
		ClientID: rc.ClientID,
		Scopes:   scopes,
	}.Key()

	// As oidccli does: the platform store holds both the token cache and the
	// DPoP keys.
	store := clitoken.PlatformStore()
	if store == nil {
		if rc.DPoP {
			return "", fmt.Errorf("dpop is set for %q, but no platform credential store (keychain or TPM) is available", host)
		}
		fmt.Fprintln(os.Stderr, "docker-credential-oidc: no platform credential store; tokens are not cached between calls")
		store = &clitoken.MemCredentialCache{}
	}
	ccfg := &tokencache.Config{
		Issuer:              rc.Issuer,
		CacheKey:            cacheKey,
		WrappedSource:       cliTS,
		TokenSourceProvider: oauthCfg,
		Cache:               store,
	}
	if rc.DPoP {
		ccfg.DPoPKeys = store
	}
	cachedTS, err := ccfg.TokenSource(ctx)
	if err != nil {
		return "", fmt.Errorf("creating token cache source: %w", err)
	}

	tok, err := cachedTS.Token()
	if err != nil {
		return "", fmt.Errorf("obtaining OIDC token: %w", err)
	}
	if idTok, ok := oidc.GetIDToken(tok); ok && idTok != "" {
		return idTok, nil
	}
	if tok.AccessToken != "" {
		return tok.AccessToken, nil
	}
	return "", fmt.Errorf("OIDC provider returned neither id_token nor access_token")
}

func loadConfig() (*Config, error) {
	path := os.Getenv("DOCKER_CREDENTIAL_OIDC_CONFIG")
	if path == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return nil, fmt.Errorf("finding user config dir: %w", err)
		}
		path = filepath.Join(dir, "docker-credential-oidc", "config.yaml")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config %q: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing config %q: %w", path, err)
	}
	return &cfg, nil
}

func normalizeHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			return u.Host
		}
	}
	if idx := strings.IndexByte(raw, '/'); idx > 0 {
		return raw[:idx]
	}
	return raw
}
