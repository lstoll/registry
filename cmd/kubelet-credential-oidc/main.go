package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
)

var version = "dev"

type credentialProviderRequest struct {
	APIVersion          string `json:"apiVersion"`
	Kind                string `json:"kind"`
	Image               string `json:"image"`
	ServiceAccountToken string `json:"serviceAccountToken"`
}

type authConfig struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type credentialProviderResponse struct {
	APIVersion    string                `json:"apiVersion"`
	Kind          string                `json:"kind"`
	CacheKeyType  string                `json:"cacheKeyType"`
	CacheDuration string                `json:"cacheDuration,omitempty"`
	Auth          map[string]authConfig `json:"auth"`
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version" || os.Args[1] == "-v") {
		fmt.Println(version)
		return
	}
	if err := handle(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func handle(r io.Reader, w io.Writer) error {
	var req credentialProviderRequest
	if err := json.NewDecoder(r).Decode(&req); err != nil {
		return fmt.Errorf("decoding CredentialProviderRequest: %w", err)
	}
	if req.Image == "" {
		return fmt.Errorf("CredentialProviderRequest missing image")
	}
	if req.ServiceAccountToken == "" {
		return fmt.Errorf("CredentialProviderRequest missing serviceAccountToken (ensure KEP-4412 tokenAttributes is configured)")
	}

	host := normalizeHost(req.Image)
	apiVersion := req.APIVersion
	if apiVersion == "" {
		apiVersion = "credentialprovider.kubelet.k8s.io/v1"
	}

	resp := credentialProviderResponse{
		APIVersion:    apiVersion,
		Kind:          "CredentialProviderResponse",
		CacheKeyType:  "Token",
		CacheDuration: "5m",
		Auth: map[string]authConfig{
			host: {
				Username: "oidc",
				Password: req.ServiceAccountToken,
			},
		},
	}
	return json.NewEncoder(w).Encode(resp)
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
