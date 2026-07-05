// Package policy loads the gate policy file and evaluates an SBOM and
// vulnerability list against it.
package policy

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Policy struct {
	Vulnerabilities Vulnerabilities `yaml:"vulnerabilities"`
	Licenses        Licenses        `yaml:"licenses"`
	SBOM            SBOMRules       `yaml:"sbom"`
	Gate            GateRules       `yaml:"gate"`
}

type Vulnerabilities struct {
	// MaxCritical and MaxHigh are nil when unset, which means no limit.
	MaxCritical *int `yaml:"maxCritical"`
	MaxHigh     *int `yaml:"maxHigh"`
	// IgnoreUnfixed leaves vulnerabilities without a fixed version out of
	// the counts. They are still in the JSON output of the scanner.
	IgnoreUnfixed bool         `yaml:"ignoreUnfixed"`
	Allowlist     []AllowEntry `yaml:"allowlist"`
}

type AllowEntry struct {
	ID string `yaml:"id"`
	// Package, when set, limits the entry to vulnerabilities on a package
	// with this name or base purl.
	Package string `yaml:"package"`
	Expires Date   `yaml:"expires"`
	Reason  string `yaml:"reason"`
}

type Licenses struct {
	Banned []string `yaml:"banned"`
}

type SBOMRules struct {
	// RequiredFields lists component fields that must be present:
	// version, purl, licenses, supplier. "timestamp" requires the document
	// creation time.
	RequiredFields []string `yaml:"requiredFields"`
	MaxAge         Duration `yaml:"maxAge"`
}

type GateRules struct {
	RequireSignature   bool `yaml:"requireSignature"`
	RequireAttestation bool `yaml:"requireAttestation"`
}

// Date is a calendar day. An allowlist entry is valid through the end of its
// expiry day in UTC.
type Date struct{ time.Time }

func (d *Date) UnmarshalYAML(n *yaml.Node) error {
	t, err := time.Parse("2006-01-02", n.Value)
	if err != nil {
		return fmt.Errorf("line %d: expires must be YYYY-MM-DD, got %q", n.Line, n.Value)
	}
	d.Time = t
	return nil
}

// Duration accepts Go durations ("720h") and whole days ("30d").
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	d.Duration = v
	return nil
}

func ParseDuration(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("bad duration %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	v, err := time.ParseDuration(s)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("bad duration %q", s)
	}
	return v, nil
}

var componentFields = map[string]bool{"version": true, "purl": true, "licenses": true, "supplier": true, "timestamp": true}

func Parse(data []byte) (*Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, err
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

func (p *Policy) validate() error {
	v := p.Vulnerabilities
	if v.MaxCritical != nil && *v.MaxCritical < 0 || v.MaxHigh != nil && *v.MaxHigh < 0 {
		return fmt.Errorf("vulnerability limits must not be negative")
	}
	for i, e := range v.Allowlist {
		if e.ID == "" {
			return fmt.Errorf("allowlist entry %d has no id", i+1)
		}
		if e.Expires.IsZero() {
			return fmt.Errorf("allowlist entry %s has no expires date; every exception needs one", e.ID)
		}
		if strings.TrimSpace(e.Reason) == "" {
			return fmt.Errorf("allowlist entry %s has no reason", e.ID)
		}
	}
	for _, f := range p.SBOM.RequiredFields {
		if !componentFields[f] {
			return fmt.Errorf("unknown required field %q (want version, purl, licenses, supplier or timestamp)", f)
		}
	}
	return nil
}

func (p *Policy) requires(field string) bool {
	for _, f := range p.SBOM.RequiredFields {
		if f == field {
			return true
		}
	}
	return false
}
