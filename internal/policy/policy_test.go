package policy

import (
	"slices"
	"testing"
)

const samplePolicyYAML = `
providers:
  github:
    issuer: https://token.actions.githubusercontent.com
    audiences:
      - https://registry.example.com
  k3s:
    issuer: https://k3s.example.com
    audiences:
      - registry.example.com
  k3s_ro:
    issuer: https://k3s-ro.example.com
    audiences:
      - registry.example.com
    max_actions: [pull]
  personal:
    issuer: https://id.example.com
    audiences:
      - registry-cli

public:
  - "public/**"

rules:
  # GitHub Actions: 1:1 repo isolation — myorg/<name> can only push to apps/<name> or public/<name>
  - provider: github
    repos: ["apps/*", "public/*"]
    actions: [pull, push]
    when: >
      claims.repository == "myorg/" + repo.split("/")[1] &&
      (claims.ref == "refs/heads/main" || claims.ref.startsWith("refs/tags/v"))

  # k3s in-cluster builder namespace can push
  - provider: k3s
    repos: ["apps/**"]
    actions: [pull, push]
    when: >
      claims["kubernetes.io"].namespace == "ci" &&
      claims["kubernetes.io"].serviceaccount.name == "builder"

  # k3s prod & staging namespaces can pull only
  - provider: k3s
    repos: ["apps/**"]
    actions: [pull]
    when: >
      claims["kubernetes.io"].namespace in ["prod", "staging"]

  # Misconfigured rule trying to grant push to a max_actions:[pull] provider
  - provider: k3s_ro
    repos: ["apps/**"]
    actions: [pull, push]

  # Personal IdP admin across all repos
  - provider: personal
    repos: ["**"]
    actions: [pull, push, delete]
    when: claims.email == "alice@example.com"
`

func TestPolicyEvaluation(t *testing.T) {
	p, err := Parse([]byte(samplePolicyYAML))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	tests := []struct {
		name string
		repo string
		id   *Identity
		req  []Action
		want []Action
	}{
		{
			name: "public anonymous pull",
			repo: "public/hello/world",
			id:   nil,
			req:  []Action{ActionPull, ActionPush},
			want: []Action{ActionPull},
		},
		{
			name: "private anonymous denied",
			repo: "apps/api",
			id:   nil,
			req:  []Action{ActionPull},
			want: nil,
		},
		{
			name: "github 1:1 repo match allowed",
			repo: "apps/web",
			id: &Identity{
				Provider: "github",
				Claims: map[string]any{
					"repository": "myorg/web",
					"ref":        "refs/tags/v1.2.3",
				},
			},
			req:  []Action{ActionPull, ActionPush, ActionDelete},
			want: []Action{ActionPull, ActionPush},
		},
		{
			name: "github cross-repo push denied",
			repo: "apps/api",
			id: &Identity{
				Provider: "github",
				Claims: map[string]any{
					"repository": "myorg/web",
					"ref":        "refs/heads/main",
				},
			},
			req:  []Action{ActionPull, ActionPush},
			want: nil,
		},
		{
			name: "github wrong branch denied",
			repo: "apps/web",
			id: &Identity{
				Provider: "github",
				Claims: map[string]any{
					"repository": "myorg/web",
					"ref":        "refs/heads/feature",
				},
			},
			req:  []Action{ActionPush},
			want: nil,
		},
		{
			name: "k3s ci builder can push",
			repo: "apps/api",
			id: &Identity{
				Provider: "k3s",
				Subject:  "system:serviceaccount:ci:builder",
				Claims: map[string]any{
					"kubernetes.io": map[string]any{
						"namespace":      "ci",
						"serviceaccount": map[string]any{"name": "builder"},
					},
				},
			},
			req:  []Action{ActionPull, ActionPush, ActionDelete},
			want: []Action{ActionPull, ActionPush},
		},
		{
			name: "k3s prod namespace pull only",
			repo: "apps/api",
			id: &Identity{
				Provider: "k3s",
				Subject:  "system:serviceaccount:prod:web",
				Claims: map[string]any{
					"kubernetes.io": map[string]any{
						"namespace":      "prod",
						"serviceaccount": map[string]any{"name": "web"},
					},
				},
			},
			req:  []Action{ActionPull, ActionPush},
			want: []Action{ActionPull},
		},
		{
			name: "k3s missing nested claim safely denied",
			repo: "apps/api",
			id: &Identity{
				Provider: "k3s",
				Subject:  "system:serviceaccount:prod:web",
				Claims:   map[string]any{},
			},
			req:  []Action{ActionPull},
			want: nil,
		},
		{
			name: "provider max_actions caps push",
			repo: "apps/api",
			id: &Identity{
				Provider: "k3s_ro",
				Subject:  "system:serviceaccount:prod:web",
			},
			req:  []Action{ActionPull, ActionPush},
			want: []Action{ActionPull},
		},
		{
			name: "personal admin wildcard repo",
			repo: "anything/deep/repo",
			id: &Identity{
				Provider: "personal",
				Claims: map[string]any{
					"email": "alice@example.com",
				},
			},
			req:  []Action{ActionPull, ActionPush, ActionDelete},
			want: []Action{ActionPull, ActionPush, ActionDelete},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := p.AllowedActions(tc.repo, tc.id, tc.req)
			if !slices.Equal(got, tc.want) {
				t.Errorf("AllowedActions(%q) = %v, want %v", tc.repo, got, tc.want)
			}
		})
	}
}

func TestPolicyValidationErrors(t *testing.T) {
	badPolicies := []struct {
		name string
		yaml string
	}{
		{
			name: "invalid CEL syntax",
			yaml: `
providers:
  gh: { issuer: https://gh.example, audiences: [reg] }
rules:
  - provider: gh
    repos: ["**"]
    actions: [pull]
    when: "claims.foo =="
`,
		},
		{
			name: "CEL returns non-bool",
			yaml: `
providers:
  gh: { issuer: https://gh.example, audiences: [reg] }
rules:
  - provider: gh
    repos: ["**"]
    actions: [pull]
    when: "repo"
`,
		},
	}

	for _, tc := range badPolicies {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
