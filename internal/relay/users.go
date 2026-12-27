package relay

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// UserConfig defines an individual token entry in a multi-user relay tokens
// file (JSON or YAML).
type UserConfig struct {
	Name          string   `yaml:"name" json:"name"`
	Token         string   `yaml:"token" json:"token"`
	Subdomains    []string `yaml:"subdomains,omitempty" json:"subdomains,omitempty"`
	CustomDomains []string `yaml:"custom_domains,omitempty" json:"custom_domains,omitempty"`
	AllowRandom   *bool    `yaml:"allow_random,omitempty" json:"allow_random,omitempty"`
	AllowTCP      *bool    `yaml:"allow_tcp,omitempty" json:"allow_tcp,omitempty"`
	MaxTunnels    int      `yaml:"max_tunnels,omitempty" json:"max_tunnels,omitempty"`
}

// TokensFile is the top-level schema for --tokens-file (YAML or JSON).
type TokensFile struct {
	Users []UserConfig `yaml:"users" json:"users"`
}

type userPolicy struct {
	name        string
	token       string
	ownedSubs   map[string]struct{}
	ownedCustom map[string]struct{}
	allowRandom bool
	allowTCP    bool
	maxTunnels  int
}

type userRegistry struct {
	users        []*userPolicy
	subOwners    map[string]string
	customOwners map[string]string
}

func loadUsersFile(path, baseDomain string) (*userRegistry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read --tokens-file %q: %w", path, err)
	}
	expanded := os.ExpandEnv(string(raw))
	var tf TokensFile
	if err := yaml.Unmarshal([]byte(expanded), &tf); err != nil {
		return nil, fmt.Errorf("parse --tokens-file %q: %w", path, err)
	}
	if len(tf.Users) == 0 {
		return nil, fmt.Errorf("--tokens-file %q defines no users", path)
	}
	return newUserRegistry(tf.Users, baseDomain)
}

func newUserRegistry(cfgs []UserConfig, baseDomain string) (*userRegistry, error) {
	ur := &userRegistry{
		users:        make([]*userPolicy, 0, len(cfgs)),
		subOwners:    make(map[string]string),
		customOwners: make(map[string]string),
	}
	seenNames := make(map[string]struct{}, len(cfgs))

	for i, c := range cfgs {
		name := strings.TrimSpace(c.Name)
		if name == "" {
			return nil, fmt.Errorf("tokens user #%d: name is required", i+1)
		}
		lowerName := strings.ToLower(name)
		if _, dup := seenNames[lowerName]; dup {
			return nil, fmt.Errorf("tokens user %q: duplicate name", name)
		}
		seenNames[lowerName] = struct{}{}

		if c.Token == "" {
			return nil, fmt.Errorf("tokens user %q: token is required", name)
		}
		if c.MaxTunnels < 0 {
			return nil, fmt.Errorf("tokens user %q: max_tunnels must be non-negative", name)
		}

		allowRandom := true
		if c.AllowRandom != nil {
			allowRandom = *c.AllowRandom
		}
		allowTCP := true
		if c.AllowTCP != nil {
			allowTCP = *c.AllowTCP
		}

		p := &userPolicy{
			name:        name,
			token:       c.Token,
			ownedSubs:   make(map[string]struct{}, len(c.Subdomains)),
			ownedCustom: make(map[string]struct{}, len(c.CustomDomains)),
			allowRandom: allowRandom,
			allowTCP:    allowTCP,
			maxTunnels:  c.MaxTunnels,
		}

		for _, rawSub := range c.Subdomains {
			sub := normalizeSub(rawSub)
			if sub == "" {
				return nil, fmt.Errorf("tokens user %q: invalid or reserved subdomain %q", name, rawSub)
			}
			if prev, exists := ur.subOwners[sub]; exists && prev != name {
				return nil, fmt.Errorf("tokens user %q: subdomain %q already reserved by %q", name, sub, prev)
			}
			ur.subOwners[sub] = name
			p.ownedSubs[sub] = struct{}{}
		}

		for _, rawDom := range c.CustomDomains {
			dom, err := normalizeCustomDomain(rawDom, baseDomain)
			if err != nil {
				return nil, fmt.Errorf("tokens user %q: %w", name, err)
			}
			if prev, exists := ur.customOwners[dom]; exists && prev != name {
				return nil, fmt.Errorf("tokens user %q: custom domain %q already reserved by %q", name, dom, prev)
			}
			ur.customOwners[dom] = name
			p.ownedCustom[dom] = struct{}{}
		}

		ur.users = append(ur.users, p)
	}
	return ur, nil
}

// authenticate checks token against all configured users in constant time
// across every entry so response time does not reveal token positions.
func (ur *userRegistry) authenticate(token string) (*userPolicy, bool) {
	if ur == nil || token == "" {
		return nil, false
	}
	var matched *userPolicy
	for _, u := range ur.users {
		if constantTimeEqual(token, u.token) {
			matched = u
		}
	}
	return matched, matched != nil
}

func (ur *userRegistry) canUseSubdomain(u *userPolicy, sub string) error {
	if ur == nil {
		return nil
	}
	if owner, reserved := ur.subOwners[sub]; reserved {
		if u == nil || owner != u.name {
			return fmt.Errorf("subdomain %q is reserved for another user", sub)
		}
	}
	if u != nil && !u.allowRandom {
		if _, ok := u.ownedSubs[sub]; !ok {
			return fmt.Errorf("subdomain %q is not allowed for user %q", sub, u.name)
		}
	}
	return nil
}

func (ur *userRegistry) canUseRandomSubdomain(u *userPolicy) error {
	if ur == nil || u == nil {
		return nil
	}
	if !u.allowRandom {
		return fmt.Errorf("user %q must request one of their reserved subdomains", u.name)
	}
	return nil
}

func (ur *userRegistry) canUseCustomDomain(u *userPolicy, domain string) error {
	if ur == nil {
		return nil
	}
	if owner, reserved := ur.customOwners[domain]; reserved {
		if u == nil || owner != u.name {
			return fmt.Errorf("custom domain %q is reserved for another user", domain)
		}
	}
	if u != nil && !u.allowRandom {
		if _, ok := u.ownedCustom[domain]; !ok {
			return fmt.Errorf("custom domain %q is not allowed for user %q", domain, u.name)
		}
	}
	return nil
}

func (ur *userRegistry) canUseTCP(u *userPolicy) error {
	if ur == nil || u == nil {
		return nil
	}
	if !u.allowTCP {
		return errors.New("TCP tunnels are not permitted for this token")
	}
	return nil
}

func (ur *userRegistry) hasCustomDomainOwner(domain string) bool {
	if ur == nil {
		return false
	}
	_, ok := ur.customOwners[domain]
	return ok
}
