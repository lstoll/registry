package policy

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/ext"
	"go.yaml.in/yaml/v3"
)

// Action represents an OCI registry permission.
type Action string

const (
	ActionPull   Action = "pull"
	ActionPush   Action = "push"
	ActionDelete Action = "delete"
)

// Policy is the top-level authorization configuration loaded from YAML.
type Policy struct {
	Providers map[string]ProviderConfig `yaml:"providers"`
	// Public lists repository patterns that allow unauthenticated (anonymous) pull.
	Public []string `yaml:"public,omitempty"`
	// Rules grant actions to authenticated OIDC identities.
	Rules []Rule `yaml:"rules,omitempty"`
}

// ProviderConfig defines a trusted OIDC identity provider.
type ProviderConfig struct {
	// Issuer is the exact OIDC issuer URL (iss claim).
	Issuer string `yaml:"issuer"`
	// Audiences is the list of accepted aud claim values.
	Audiences []string `yaml:"audiences"`
	// AllowedAlgorithms optionally restricts JWS signing algorithms.
	// If empty, algorithms advertised by the provider's discovery metadata are used.
	AllowedAlgorithms []string `yaml:"allowed_algorithms,omitempty"`
	// MaxActions optionally caps the actions this provider can ever grant,
	// regardless of what individual rules specify (e.g. [pull] for read-only).
	MaxActions []Action `yaml:"max_actions,omitempty"`
}

// Rule grants a set of actions when the token was issued by Provider, the
// target repository matches at least one pattern in Repos, and the optional
// CEL expression When evaluates to true.
type Rule struct {
	// Provider is the key into Policy.Providers.
	Provider string `yaml:"provider"`
	// Repos lists repository glob patterns ("*" single segment, "**" multi-segment).
	Repos []string `yaml:"repos"`
	// Actions granted when this rule matches (pull, push, delete).
	Actions []Action `yaml:"actions"`
	// When is an optional CEL boolean expression evaluated with:
	//   repo     (string)           - target OCI repository name
	//   claims   (map(string, dyn)) - verified OIDC JWT claims
	//   sub      (string)           - JWT subject claim
	//   provider (string)           - matched provider name
	// If omitted, any valid token from Provider matches.
	When string `yaml:"when,omitempty"`

	program cel.Program
}

func newCELEnv() (*cel.Env, error) {
	return cel.NewEnv(
		ext.Strings(),
		cel.Variable("repo", cel.StringType),
		cel.Variable("claims", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("sub", cel.StringType),
		cel.Variable("provider", cel.StringType),
	)
}

// Parse decodes, validates, and compiles all CEL expressions in a YAML policy document.
func Parse(data []byte) (*Policy, error) {
	var p Policy
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parsing policy yaml: %w", err)
	}
	if err := p.ValidateAndCompile(); err != nil {
		return nil, err
	}
	return &p, nil
}

// ValidateAndCompile checks policy structure, references, and compiles all CEL rules.
func (p *Policy) ValidateAndCompile() error {
	seenIssuers := make(map[string]string, len(p.Providers))
	for name, prov := range p.Providers {
		if name == "" {
			return fmt.Errorf("provider name must not be empty")
		}
		if prov.Issuer == "" {
			return fmt.Errorf("provider %q: issuer is required", name)
		}
		if prev, dup := seenIssuers[prov.Issuer]; dup {
			return fmt.Errorf("provider %q: duplicate issuer %q (already used by %q)", name, prov.Issuer, prev)
		}
		seenIssuers[prov.Issuer] = name
		if len(prov.Audiences) == 0 {
			return fmt.Errorf("provider %q: at least one audience is required", name)
		}
		for _, a := range prov.MaxActions {
			if !validAction(a) {
				return fmt.Errorf("provider %q: invalid max_action %q", name, a)
			}
		}
	}

	for i, pat := range p.Public {
		if pat == "" {
			return fmt.Errorf("public[%d]: pattern must not be empty", i)
		}
	}

	env, err := newCELEnv()
	if err != nil {
		return fmt.Errorf("initializing CEL environment: %w", err)
	}

	for i := range p.Rules {
		r := &p.Rules[i]
		if _, ok := p.Providers[r.Provider]; !ok {
			return fmt.Errorf("rules[%d]: unknown provider %q", i, r.Provider)
		}
		if len(r.Repos) == 0 {
			return fmt.Errorf("rules[%d]: at least one repo pattern is required", i)
		}
		for j, pat := range r.Repos {
			if pat == "" {
				return fmt.Errorf("rules[%d].repos[%d]: pattern must not be empty", i, j)
			}
		}
		if len(r.Actions) == 0 {
			return fmt.Errorf("rules[%d]: at least one action is required", i)
		}
		for _, a := range r.Actions {
			if !validAction(a) {
				return fmt.Errorf("rules[%d]: invalid action %q", i, a)
			}
		}
		if strings.TrimSpace(r.When) != "" {
			ast, iss := env.Compile(r.When)
			if iss != nil && iss.Err() != nil {
				return fmt.Errorf("rules[%d].when: %w", i, iss.Err())
			}
			if ast.OutputType() != cel.BoolType {
				return fmt.Errorf("rules[%d].when: expression must return bool, got %v", i, ast.OutputType())
			}
			prg, err := env.Program(ast)
			if err != nil {
				return fmt.Errorf("rules[%d].when: building program: %w", i, err)
			}
			r.program = prg
		}
	}
	return nil
}

func validAction(a Action) bool {
	switch a {
	case ActionPull, ActionPush, ActionDelete:
		return true
	default:
		return false
	}
}

// ProviderByIssuer finds the provider name and config for a given issuer URL.
func (p *Policy) ProviderByIssuer(issuer string) (string, ProviderConfig, bool) {
	for name, cfg := range p.Providers {
		if cfg.Issuer == issuer {
			return name, cfg, true
		}
	}
	return "", ProviderConfig{}, false
}

// Identity represents a verified OIDC caller.
type Identity struct {
	Provider string
	Subject  string
	Claims   map[string]any
}

// AllowedActions returns the subset of requested actions permitted for repo.
// If id is nil, only anonymous (public) rules are evaluated.
func (p *Policy) AllowedActions(repo string, id *Identity, requested []Action) []Action {
	if p == nil {
		return nil
	}
	granted := make(map[Action]bool)

	for _, pat := range p.Public {
		if matchRepo(pat, repo) {
			granted[ActionPull] = true
			break
		}
	}

	if id != nil {
		provCfg := p.Providers[id.Provider]
		claims := id.Claims
		if claims == nil {
			claims = map[string]any{}
		}
		vars := map[string]any{
			"repo":     repo,
			"claims":   claims,
			"sub":      id.Subject,
			"provider": id.Provider,
		}

		for i := range p.Rules {
			r := &p.Rules[i]
			if r.Provider != id.Provider {
				continue
			}
			if !matchAnyRepo(r.Repos, repo) {
				continue
			}
			if r.program != nil {
				out, _, err := r.program.Eval(vars)
				if err != nil {
					// Missing optional claim keys or runtime eval errors simply do not match.
					continue
				}
				b, ok := out.Value().(bool)
				if !ok || !b {
					continue
				}
			}
			for _, a := range r.Actions {
				if len(provCfg.MaxActions) > 0 && !slices.Contains(provCfg.MaxActions, a) {
					continue
				}
				granted[a] = true
			}
		}
	}

	var out []Action
	for _, req := range requested {
		if granted[req] && !slices.Contains(out, req) {
			out = append(out, req)
		}
	}
	return out
}

// IsPublic returns true if anonymous pull is allowed on repo.
func (p *Policy) IsPublic(repo string) bool {
	return len(p.AllowedActions(repo, nil, []Action{ActionPull})) > 0
}

func matchAnyRepo(patterns []string, repo string) bool {
	for _, pat := range patterns {
		if matchRepo(pat, repo) {
			return true
		}
	}
	return false
}

// matchRepo matches a repository name against a pattern supporting "*" (single
// path segment) and "**" (zero or more path segments).
func matchRepo(pattern, repo string) bool {
	if pattern == "**" || pattern == repo {
		return true
	}
	if prefix, ok := strings.CutSuffix(pattern, "/**"); ok {
		return repo == prefix || strings.HasPrefix(repo, prefix+"/")
	}
	if !strings.Contains(pattern, "**") {
		matched, err := path.Match(pattern, repo)
		return err == nil && matched
	}
	return matchSegments(strings.Split(pattern, "/"), strings.Split(repo, "/"))
}

func matchSegments(pat, seg []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			pat = pat[1:]
			if len(pat) == 0 {
				return true
			}
			for i := 0; i <= len(seg); i++ {
				if matchSegments(pat, seg[i:]) {
					return true
				}
			}
			return false
		}
		if len(seg) == 0 {
			return false
		}
		ok, err := path.Match(pat[0], seg[0])
		if err != nil || !ok {
			return false
		}
		pat = pat[1:]
		seg = seg[1:]
	}
	return len(seg) == 0
}
