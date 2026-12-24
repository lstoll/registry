package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"lds.li/oauth2ext/jwt"
	"lds.li/oauth2ext/provider"
	"lds.li/registry/internal/policy"
)

type testOIDCProvider struct {
	issuer string
	signer *jwt.SigningKeySet
	prov   *provider.Provider
}

func newTestOIDCProvider(t *testing.T, issuer string) *testOIDCProvider {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	id, err := jwt.NewSigningIdentity(priv, jwt.EdDSA, "test-kid")
	if err != nil {
		t.Fatalf("NewSigningIdentity: %v", err)
	}
	sks, err := jwt.NewSigningKeySet(id)
	if err != nil {
		t.Fatalf("NewSigningKeySet: %v", err)
	}
	vks, err := jwt.NewVerificationKeySetFromSigner(sks)
	if err != nil {
		t.Fatalf("NewVerificationKeySetFromSigner: %v", err)
	}

	p := provider.New(&provider.OIDCProviderMetadata{
		Issuer:                           issuer,
		IDTokenSigningAlgValuesSupported: []string{string(jwt.EdDSA)},
	})
	p.VerificationKeys = vks

	return &testOIDCProvider{
		issuer: issuer,
		signer: sks,
		prov:   p,
	}
}

func (p *testOIDCProvider) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	now := time.Now().UTC()
	claims["iss"] = p.issuer
	if _, ok := claims["iat"]; !ok {
		claims["iat"] = now.Unix()
	}
	if _, ok := claims["exp"]; !ok {
		claims["exp"] = now.Add(5 * time.Minute).Unix()
	}
	tok, err := p.signer.Sign(context.Background(), claims, jwt.SignOptions{
		Type:      "JWT",
		Algorithm: jwt.EdDSA,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return tok
}

func TestTokenEndpoint(t *testing.T) {
	gh := newTestOIDCProvider(t, "https://token.actions.githubusercontent.com")
	k3s := newTestOIDCProvider(t, "https://k3s.example.com")

	pol, err := policy.Parse([]byte(`
providers:
  github:
    issuer: https://token.actions.githubusercontent.com
    audiences: ["https://registry.example.com"]
  k3s:
    issuer: https://k3s.example.com
    audiences: ["registry.example.com"]
    max_actions: [pull]

public:
  - "public/**"

rules:
  - provider: github
    repos: ["apps/**"]
    actions: [pull, push]
    when: claims.repository == "org/app"
  - provider: k3s
    repos: ["apps/**"]
    actions: [pull]
    when: sub.startsWith("system:serviceaccount:prod:")
`))
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}

	a, err := New(Config{
		Service:    "registry.example.com",
		PolicyFunc: func() *policy.Policy { return pol },
	})
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	a.RegisterProvider(gh.issuer, gh.prov)
	a.RegisterProvider(k3s.issuer, k3s.prov)

	exchange := func(scope, oidcToken string) (int, string, *policy.Identity) {
		req := httptest.NewRequest(http.MethodGet, "/token?service=registry.example.com&scope="+scope, nil)
		if oidcToken != "" {
			req.SetBasicAuth("oidc", oidcToken)
		}
		rec := httptest.NewRecorder()
		a.TokenHandler(rec, req)
		if rec.Code != http.StatusOK {
			return rec.Code, "", nil
		}
		var body struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode token response: %v", err)
		}
		id, err := a.VerifyBearer(context.Background(), body.Token)
		if err != nil {
			t.Fatalf("VerifyBearer: %v", err)
		}
		return rec.Code, body.Token, id
	}

	// 1. Anonymous pull on public repo succeeds, returns sentinel token.
	code, tok, id := exchange("repository:public/tool:pull,push", "")
	if code != http.StatusOK || tok != AnonymousToken || id != nil {
		t.Fatalf("expected 200 anonymous, got code=%d tok=%q id=%+v", code, tok, id)
	}
	if !a.Allows(id, "public/tool", policy.ActionPull) {
		t.Errorf("expected pull allowed on public/tool")
	}
	if a.Allows(id, "public/tool", policy.ActionPush) {
		t.Errorf("expected push denied on public/tool")
	}

	// 2. GitHub OIDC token is passed through unchanged and gets push+pull on apps/api.
	ghTok := gh.sign(t, map[string]any{
		"sub":        "repo:org/app:ref:refs/heads/main",
		"aud":        "https://registry.example.com",
		"repository": "org/app",
	})
	code, tok, id = exchange("repository:apps/api:pull,push", ghTok)
	if code != http.StatusOK || tok != ghTok {
		t.Fatalf("expected pass-through github token, got code=%d", code)
	}
	if !a.Allows(id, "apps/api", policy.ActionPush) || !a.Allows(id, "apps/api", policy.ActionPull) {
		t.Errorf("expected pull+push allowed for github token")
	}

	// 3. k3s SA token gets pull only on apps/api.
	k3sTok := k3s.sign(t, map[string]any{
		"sub": "system:serviceaccount:prod:web",
		"aud": []string{"registry.example.com"},
	})
	code, tok, id = exchange("repository:apps/api:pull,push", k3sTok)
	if code != http.StatusOK || tok != k3sTok {
		t.Fatalf("expected pass-through k3s token, got code=%d", code)
	}
	if !a.Allows(id, "apps/api", policy.ActionPull) {
		t.Errorf("expected pull allowed for k3s token")
	}
	if a.Allows(id, "apps/api", policy.ActionPush) {
		t.Errorf("expected push denied for k3s token")
	}

	// 4. Invalid audience is rejected with 401.
	badAudTok := gh.sign(t, map[string]any{
		"sub": "repo:org/app:ref:refs/heads/main",
		"aud": "https://wrong.example.com",
	})
	code, _, _ = exchange("repository:apps/api:pull", badAudTok)
	if code != http.StatusUnauthorized {
		t.Errorf("expected 401 for wrong audience, got %d", code)
	}
}
