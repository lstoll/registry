# lds.li/registry

A stateless, OIDC-native OCI container registry backed by S3 / DigitalOcean Spaces.

## Features

- **OCI Distribution Spec v1.1**: Manifests (including multi-arch indexes), chunked & monolithic blob uploads, cross-repo blob mounts, tag listing, and deletes.
- **Multi-OIDC Auth (Zero Signing Keys)**: Verifies tokens from multiple OIDC issuers (GitHub Actions, Kubernetes/k3s Service Accounts, personal IdP) using [`lds.li/oauth2ext`](https://pkg.go.dev/lds.li/oauth2ext). `/token` passes verified OIDC JWTs straight through—no server-side signing keys or shared secrets needed across replicas.
- **CEL-Powered YAML Policy**: Load from a local file or directly from S3/Spaces (`s3://bucket/policy.yaml`) with automatic ETag-based reload. Supports top-level `public:` repo patterns, optional provider `max_actions` guardrails, and type-checked CEL `when:` expressions over `repo`, `claims`, and `sub`.
- **Stateless S3 / DO Spaces Backend**:
  - `GET` blobs return `307 Temporary Redirect` to presigned S3 URLs.
  - Blobs in public repos are made `public-read` in place (no copy) and redirected to the Spaces CDN, so widely pulled images are cached at the edge. See [Public blobs and the CDN](#public-blobs-and-the-cdn).
  - Per-repo blob link markers prevent cross-repo blob leaks while deduplicating storage.
  - Uploads stream straight into S3 multipart uploads, with no local disk and at most one 8 MiB part in memory per request. Upload state, including the running SHA-256, is kept in the bucket, so any replica can continue an upload.
- **CLI Helpers**:
  - [`cmd/docker-credential-oidc`](cmd/docker-credential-oidc): Docker credential helper powered by `oauth2ext/clitoken` + `tokencache`.
  - [`cmd/kubelet-credential-oidc`](cmd/kubelet-credential-oidc): Tiny stdlib-only Kubernetes KEP-4412 kubelet credential provider.

## Running the Server

```bash
go run ./cmd/registry \
  --listen :8080 \
  --service registry.example.com \
  --public-url https://registry.example.com \
  --policy ./example-policy.yaml \
  --s3-bucket my-space \
  --s3-endpoint https://nyc3.digitaloceanspaces.com \
  --s3-region nyc3
```

Flags can also be set by environment variable:

| Variable | Flag | Notes |
| --- | --- | --- |
| `PORT` / `LISTEN_ADDR` | `--listen` | App Platform sets `PORT` |
| `REGISTRY_SERVICE` | `--service` | Service name, e.g. `registry.example.com` |
| `REGISTRY_PUBLIC_URL` | `--public-url` | External base URL for the auth challenge |
| `POLICY_SOURCE`, `POLICY_REFRESH` | `--policy`, `--policy-refresh` | File path or `s3://bucket/key`; reloaded on change (default every `1m`) |
| `S3_BUCKET`, `S3_ENDPOINT`, `S3_REGION`, `S3_PREFIX`, `S3_PATH_STYLE` | `--s3-*` | Path style is for local emulators |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | | Secrets |
| `PUBLIC_BLOB_URL` | `--public-blob-url` | Optional CDN base URL; see [Public blobs and the CDN](#public-blobs-and-the-cdn) |
| `USE_MEMORY_STORE` | `--memory` | Ephemeral in-memory storage, for development |
| `GC_INTERVAL`, `GC_GRACE` | `--gc-interval`, `--gc-grace` | See [Garbage collection](#garbage-collection) |

## Deploying

The infrastructure is managed outside this repo; on DigitalOcean the Terraform provider covers all of it. The registry needs:

- **A Space** (`digitalocean_spaces_bucket`) with file listing restricted. It holds blobs, manifests, upload state, GC state, and the policy.
- **The policy file** in the Space (e.g. `digitalocean_spaces_bucket_object`), kept private, which is the default.
- **A CDN endpoint** on the Space (`digitalocean_cdn`) if public repos should be served from the edge. Its endpoint becomes `PUBLIC_BLOB_URL`.
- **An access key** scoped to the bucket with `readwrite` permission (`digitalocean_spaces_key`). That is enough for `PutObjectAcl`, multipart uploads and copies.
- **The app** (`digitalocean_app`): one service running an image of this repo's Dockerfile (build `linux/amd64`), pushed to a container registry. App Platform can't build from this repository's source: it is a SHA-256 git repo, which App Platform's git integration can't read. With DOCR as the image source, `deploy_on_push` redeploys on every push of the tag. The app listens on HTTP port 8080, with a health check on `/healthz`, and the environment variables above, with the key as secrets.

## Public blobs and the CDN

The Spaces CDN cannot cache presigned URLs, so blob serving is split by repo:

- **Public repos** (matching the policy's `public:` patterns): on the first `GET` the blob's object gets a `public-read` ACL in place and a `published/sha256/<hex>` marker is written. That request and every later one redirect to `PUBLIC_BLOB_URL/blobs/sha256/<hex>`. Blobs are written with `Cache-Control: public, max-age=31536000, immutable`.
- **Private repos** get presigned origin URLs, except for blobs already published through a public repo, which are public anyway and go to the CDN.

Because publishing happens at pull time, making a repo public in the policy takes effect without any backfill. The reverse is not automatic: blobs stay readable at their CDN URLs after a repo is made private. Garbage collection (below) makes them private again once no public repo uses them. The CDN may keep serving its cached copy until the endpoint's TTL expires.

## Garbage collection

The server garbage-collects the bucket in the background (`GC_INTERVAL`, default `24h`, `0` disables). Each run:

1. Deletes repo blob links that no manifest in that repo references.
2. Deletes blobs that no repo links to any more.
3. Makes published blobs private again when no public repo links them.
4. Deletes abandoned uploads and aborts their S3 multipart uploads.

Manifests are never deleted by GC, tagged or not: delete them through the API to free their blobs. Nothing modified within `GC_GRACE` (default `24h`) is touched, because pushes upload blobs before the manifest that references them.

The time of the last finished run is kept at `gc/last-run` in the bucket, so the schedule survives restarts and deploys. Replicas coordinate through `gc/lock`, created with `If-None-Match: *` and taken over after 2 hours if stale. If the store rejects conditional writes, GC runs without the lock. That is safe, because every step can be repeated.

To see what a run would do against real data without changing anything:

```bash
go run ./cmd/registry --gc-dry-run --s3-bucket ... --policy ...
```

## Local CLI / Docker Credential Helper

Install `docker-credential-oidc` onto your `PATH` (from GitHub Releases or `go install lds.li/registry/cmd/docker-credential-oidc@latest`), then add to `~/.docker/config.json`:

```json
{
  "credHelpers": {
    "registry.example.com": "oidc"
  }
}
```

Configure `~/.config/docker-credential-oidc/config.yaml`:

```yaml
registries:
  registry.example.com:
    issuer: https://id.example.com
    client_id: registry-cli
    # Optional: bind tokens to a Secure Enclave/TPM key. Needed where the
    # issuer only allows refresh with DPoP.
    dpop: true
```

Tokens (and DPoP keys) are cached in the macOS keychain or the Linux TPM and refreshed with `offline_access`, so the browser login only happens when the refresh token runs out. `$DOCKER_CREDENTIAL_OIDC_CONFIG` overrides the config path.

## Kubernetes (k3s 1.34+ / KEP-4412)

Place the `kubelet-credential-oidc` binary on each node (either via node provisioning or a privileged DaemonSet copying to a `hostPath` directory) and configure k3s kubelet flags:

```text
--kubelet-arg=image-credential-provider-bin-dir=/var/lib/rancher/k3s/agent/credential-providers
--kubelet-arg=image-credential-provider-config=/var/lib/rancher/k3s/agent/credential-providers/config.yaml
```

Example `config.yaml`:

```yaml
apiVersion: kubelet.config.k8s.io/v1
kind: CredentialProviderConfig
providers:
  - name: kubelet-credential-oidc
    matchImages:
      - "registry.example.com"
    defaultCacheDuration: "5m"
    apiVersion: credentialprovider.kubelet.k8s.io/v1
    tokenAttributes:
      serviceAccountTokenAudience: "registry.example.com"
      cacheType: "Token"
      requireServiceAccount: true
```

## Tests

```bash
# Unit + end-to-end crane tests (in-memory store)
go test ./...

# Real S3 integration test using docker-compose (SeaweedFS)
docker compose up -d
S3_TEST_ENDPOINT=http://localhost:8333 S3_TEST_BUCKET=registry-test go test -v -run 'TestS3|TestEndToEndWithCraneS3' ./internal/storage ./internal/registry
docker compose down
```
