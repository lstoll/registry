package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestKubeletCredentialProvider(t *testing.T) {
	input := `{
		"apiVersion": "credentialprovider.kubelet.k8s.io/v1",
		"kind": "CredentialProviderRequest",
		"image": "registry.example.com/apps/api:v1.2.3",
		"serviceAccountToken": "eyJhbGciOiJFZERTQSJ9.payload.sig"
	}`

	var out bytes.Buffer
	if err := handle(strings.NewReader(input), &out); err != nil {
		t.Fatalf("handle: %v", err)
	}

	var resp credentialProviderResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp.Kind != "CredentialProviderResponse" {
		t.Errorf("Kind = %q, want CredentialProviderResponse", resp.Kind)
	}
	if resp.CacheKeyType != "Registry" {
		t.Errorf("CacheKeyType = %q, want Registry", resp.CacheKeyType)
	}
	cred, ok := resp.Auth["registry.example.com"]
	if !ok {
		t.Fatalf("missing auth entry for registry.example.com: %+v", resp.Auth)
	}
	if cred.Username != "oidc" || cred.Password != "eyJhbGciOiJFZERTQSJ9.payload.sig" {
		t.Errorf("unexpected creds: %+v", cred)
	}
}
