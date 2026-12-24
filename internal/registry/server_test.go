package registry_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"lds.li/oauth2ext/jwt"
	"lds.li/oauth2ext/provider"
	"lds.li/registry/internal/auth"
	"lds.li/registry/internal/policy"
	"lds.li/registry/internal/registry"
	"lds.li/registry/internal/storage"
)

func newTestOIDC(t *testing.T, issuer string) (*provider.Provider, *jwt.SigningKeySet) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	id, err := jwt.NewSigningIdentity(priv, jwt.EdDSA, "kid-1")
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
	return p, sks
}

func signToken(t *testing.T, sks *jwt.SigningKeySet, issuer string, claims map[string]any) string {
	t.Helper()
	now := time.Now().UTC()
	claims["iss"] = issuer
	claims["iat"] = now.Unix()
	claims["exp"] = now.Add(5 * time.Minute).Unix()
	tok, err := sks.Sign(context.Background(), claims, jwt.SignOptions{
		Type:      "JWT",
		Algorithm: jwt.EdDSA,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return tok
}

func TestEndToEndWithCrane(t *testing.T) {
	runEndToEnd(t, storage.NewMemoryStore(), 1024)
}

// TestEndToEndWithCraneS3 pushes and pulls through the streaming S3 upload
// path with real client behaviour, when S3_TEST_ENDPOINT and S3_TEST_BUCKET
// are set (e.g. via docker-compose).
func TestEndToEndWithCraneS3(t *testing.T) {
	endpoint, bucket := os.Getenv("S3_TEST_ENDPOINT"), os.Getenv("S3_TEST_BUCKET")
	if endpoint == "" || bucket == "" {
		t.Skip("set S3_TEST_ENDPOINT and S3_TEST_BUCKET to run S3 integration tests")
	}
	client := s3.New(s3.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(endpoint),
		Credentials:  credentials.NewStaticCredentialsProvider("test", "test", ""),
		UsePathStyle: true,
	})
	store := storage.NewS3Store(client, bucket, fmt.Sprintf("test-e2e-%d", time.Now().UnixNano()))
	// Layers above the 8 MiB part size go through S3 multipart.
	runEndToEnd(t, store, 20<<20)
}

func runEndToEnd(t *testing.T, store storage.Store, layerSize int64) {
	ghProv, ghSigner := newTestOIDC(t, "https://token.actions.githubusercontent.com")
	k3sProv, k3sSigner := newTestOIDC(t, "https://k3s.example.com")

	pol, err := policy.Parse([]byte(`
providers:
  github:
    issuer: https://token.actions.githubusercontent.com
    audiences: ["https://registry.test"]
  k3s:
    issuer: https://k3s.example.com
    audiences: ["registry.test"]
    max_actions: [pull]

public:
  - "public/**"

rules:
  - provider: github
    repos: ["public/**"]
    actions: [pull, push]
    when: claims.repository == "org/public-app"
  - provider: github
    repos: ["private/**"]
    actions: [pull, push, delete]
    when: claims.repository == "org/private-app"
  - provider: k3s
    repos: ["private/**"]
    actions: [pull]
    when: sub.startsWith("system:serviceaccount:prod:")
`))
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}

	authenticator, err := auth.New(auth.Config{
		Service:    "registry.test",
		PolicyFunc: func() *policy.Policy { return pol },
	})
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	authenticator.RegisterProvider("https://token.actions.githubusercontent.com", ghProv)
	authenticator.RegisterProvider("https://k3s.example.com", k3sProv)

	srv, err := registry.NewServer(registry.Config{
		Store:     store,
		Auth:      authenticator,
		PublicURL: "https://registry.test",
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	host := "registry.test"
	// Requests for the registry host go to the handler; blob redirects to
	// the bucket go out over the network.
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != host {
			return http.DefaultTransport.RoundTrip(req)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})
	withTransport := crane.WithTransport(rt)

	// Generate random test image.
	img, err := random.Image(layerSize, 2)
	if err != nil {
		t.Fatalf("random.Image: %v", err)
	}
	wantDigest, err := img.Digest()
	if err != nil {
		t.Fatalf("img.Digest: %v", err)
	}

	// 1. Push to private repo with GitHub OIDC token.
	ghPrivateTok := signToken(t, ghSigner, "https://token.actions.githubusercontent.com", map[string]any{
		"sub":        "repo:org/private-app:ref:refs/heads/main",
		"aud":        "https://registry.test",
		"repository": "org/private-app",
	})
	privateRef := host + "/private/api:v1"
	if err := crane.Push(img, privateRef, withTransport, crane.WithAuth(&authn.Basic{Username: "oidc", Password: ghPrivateTok})); err != nil {
		t.Fatalf("crane.Push(private): %v", err)
	}

	// 2. Anonymous pull from private repo must fail.
	if _, err := crane.Pull(privateRef, withTransport, crane.WithAuth(authn.Anonymous)); err == nil {
		t.Fatalf("expected anonymous pull from private repo to fail")
	}

	// 3. k3s SA token can pull from private repo.
	k3sTok := signToken(t, k3sSigner, "https://k3s.example.com", map[string]any{
		"sub": "system:serviceaccount:prod:api",
		"aud": "registry.test",
	})
	pulled, err := crane.Pull(privateRef, withTransport, crane.WithAuth(&authn.Basic{Username: "oidc", Password: k3sTok}))
	if err != nil {
		t.Fatalf("crane.Pull(private, k3s): %v", err)
	}
	gotDigest, err := pulled.Digest()
	if err != nil || gotDigest != wantDigest {
		t.Fatalf("pulled digest = %v (err=%v), want %v", gotDigest, err, wantDigest)
	}

	// 4. k3s SA token cannot push to private repo.
	if err := crane.Push(img, host+"/private/api:v2", withTransport, crane.WithAuth(&authn.Basic{Username: "oidc", Password: k3sTok})); err == nil {
		t.Fatalf("expected k3s push to private repo to fail")
	}

	// 5. List tags.
	tags, err := crane.ListTags(host+"/private/api", withTransport, crane.WithAuth(&authn.Basic{Username: "oidc", Password: k3sTok}))
	if err != nil || !slices.Equal(tags, []string{"v1"}) {
		t.Fatalf("ListTags = %v (err=%v), want [v1]", tags, err)
	}

	// 6. Push to public repo with GitHub token, then pull anonymously.
	ghPubTok := signToken(t, ghSigner, "https://token.actions.githubusercontent.com", map[string]any{
		"sub":        "repo:org/public-app:ref:refs/heads/main",
		"aud":        "https://registry.test",
		"repository": "org/public-app",
	})
	pubRef := host + "/public/tool:latest"
	if err := crane.Push(img, pubRef, withTransport, crane.WithAuth(&authn.Basic{Username: "oidc", Password: ghPubTok})); err != nil {
		t.Fatalf("crane.Push(public): %v", err)
	}
	pubPulled, err := crane.Pull(pubRef, withTransport, crane.WithAuth(authn.Anonymous))
	if err != nil {
		t.Fatalf("crane.Pull(public, anonymous): %v", err)
	}
	if d, err := pubPulled.Digest(); err != nil || d != wantDigest {
		t.Fatalf("public pulled digest = %v (err=%v), want %v", d, err, wantDigest)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

// publishingStore wraps MemoryStore with a fake public endpoint, recording
// which blobs were published.
type publishingStore struct {
	*storage.MemoryStore
	published []string
}

func (p *publishingStore) PublishBlob(ctx context.Context, repo, digest string) (string, error) {
	if _, err := p.BlobSize(ctx, repo, digest); err != nil {
		return "", err
	}
	p.published = append(p.published, repo+"@"+digest)
	return "https://cdn.test/blobs/" + digest, nil
}

func TestPublicBlobsRedirectToCDN(t *testing.T) {
	ctx := context.Background()
	ghProv, ghSigner := newTestOIDC(t, "https://token.actions.githubusercontent.com")
	pol, err := policy.Parse([]byte(`
providers:
  github:
    issuer: https://token.actions.githubusercontent.com
    audiences: ["https://registry.test"]
public:
  - "public/**"
rules:
  - provider: github
    repos: ["private/**"]
    actions: [pull]
    when: claims.repository == "org/app"
`))
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}
	authenticator, err := auth.New(auth.Config{
		Service:    "registry.test",
		PolicyFunc: func() *policy.Policy { return pol },
	})
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	authenticator.RegisterProvider("https://token.actions.githubusercontent.com", ghProv)

	store := &publishingStore{MemoryStore: storage.NewMemoryStore()}
	payload := []byte("layer bytes")
	digest := storage.ComputeDigest(payload)
	for _, repo := range []string{"public/tool", "private/app"} {
		uid, err := store.InitUpload(ctx, repo)
		if err != nil {
			t.Fatalf("InitUpload: %v", err)
		}
		if err := store.CompleteUpload(ctx, repo, uid, digest, bytes.NewReader(payload)); err != nil {
			t.Fatalf("CompleteUpload: %v", err)
		}
	}

	srv, err := registry.NewServer(registry.Config{Store: store, Auth: authenticator, PublicURL: "https://registry.test"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	get := func(path, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Anonymous pull from a public repo goes to the CDN.
	rec := get("/v2/public/tool/blobs/"+digest, "")
	if rec.Code != http.StatusTemporaryRedirect || rec.Header().Get("Location") != "https://cdn.test/blobs/"+digest {
		t.Fatalf("public GET = %d Location=%q, want 307 to CDN", rec.Code, rec.Header().Get("Location"))
	}

	// Authenticated pull from a private repo must not publish the blob.
	tok := signToken(t, ghSigner, "https://token.actions.githubusercontent.com", map[string]any{
		"sub":        "repo:org/app",
		"aud":        "https://registry.test",
		"repository": "org/app",
	})
	rec = get("/v2/private/app/blobs/"+digest, tok)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), payload) {
		t.Fatalf("private GET = %d body=%q, want 200 with blob", rec.Code, rec.Body.Bytes())
	}
	if rec := get("/v2/private/app/blobs/"+digest, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous private GET = %d, want 401", rec.Code)
	}

	// A public repo that does not hold the blob must not publish it.
	if rec := get("/v2/public/other/blobs/"+digest, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("public GET of unlinked blob = %d, want 404", rec.Code)
	}

	if want := []string{"public/tool@" + digest}; !slices.Equal(store.published, want) {
		t.Fatalf("published = %v, want %v", store.published, want)
	}
}
