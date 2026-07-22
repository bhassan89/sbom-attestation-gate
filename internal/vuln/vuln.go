// Package vuln reads scanner output (Trivy, Grype, CycloneDX vulnerabilities
// and VEX) into one list and applies VEX statements to it.
package vuln

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/bhassan89/sbom-attestation-gate/internal/sbom"
	"github.com/bhassan89/sbom-attestation-gate/internal/severity"
)

type Vulnerability struct {
	ID           string         `json:"id"`
	Aliases      []string       `json:"aliases,omitempty"`
	Severity     severity.Level `json:"severity"`
	Package      string         `json:"package"`
	Version      string         `json:"version,omitempty"`
	PURL         string         `json:"purl,omitempty"`
	FixedVersion string         `json:"fixedVersion,omitempty"`
	// State is the CycloneDX analysis state when the report carries one
	// (not_affected, false_positive, resolved, exploitable, in_triage).
	State  string `json:"state,omitempty"`
	Source string `json:"source"`
}

// Suppressed reports whether a VEX-style analysis says this finding does not
// apply.
func (v Vulnerability) Suppressed() bool {
	switch v.State {
	case "not_affected", "false_positive", "resolved", "resolved_with_pedigree":
		return true
	}
	return false
}

// Matches reports whether id is the vulnerability's id or one of its aliases.
func (v Vulnerability) Matches(id string) bool {
	if strings.EqualFold(v.ID, id) {
		return true
	}
	for _, a := range v.Aliases {
		if strings.EqualFold(a, id) {
			return true
		}
	}
	return false
}

// Parse detects the report format.
func Parse(data []byte, source string) ([]Vulnerability, error) {
	var probe struct {
		SchemaVersion json.RawMessage `json:"SchemaVersion"`
		Results       json.RawMessage `json:"Results"`
		Matches       json.RawMessage `json:"matches"`
		BOMFormat     string          `json:"bomFormat"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("decode vulnerability report: %w", err)
	}
	switch {
	case probe.SchemaVersion != nil || probe.Results != nil:
		return parseTrivy(data, source)
	case probe.Matches != nil:
		return parseGrype(data, source)
	case probe.BOMFormat == "CycloneDX":
		return parseCycloneDX(data, source)
	default:
		return nil, fmt.Errorf("not a Trivy, Grype or CycloneDX vulnerability report")
	}
}

func ParseFile(path string) ([]Vulnerability, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	vs, err := Parse(data, path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return vs, nil
}

func key(v Vulnerability) string {
	pkg := sbom.BasePURL(v.PURL)
	if pkg == "" {
		pkg = strings.ToLower(v.Package + "@" + v.Version)
	}
	return strings.ToUpper(v.ID) + "|" + pkg
}

// Merge combines reports from several scanners. The same id on the same
// package is kept once with the highest severity and the union of aliases.
// Records that only carry a VEX analysis (no other scanner reported them)
// are kept so that their state is visible, then Apply uses them.
func Merge(reports ...[]Vulnerability) []Vulnerability {
	byKey := map[string]int{}
	var out []Vulnerability
	for _, r := range reports {
		for _, v := range r {
			k := key(v)
			i, ok := byKey[k]
			if !ok {
				byKey[k] = len(out)
				out = append(out, v)
				continue
			}
			m := &out[i]
			if v.Severity > m.Severity {
				m.Severity = v.Severity
			}
			if m.FixedVersion == "" {
				m.FixedVersion = v.FixedVersion
			}
			if m.State == "" {
				m.State = v.State
			}
			m.Aliases = union(m.Aliases, v.Aliases)
			if !strings.Contains(m.Source, v.Source) {
				m.Source += "," + v.Source
			}
		}
	}
	applyVEX(out)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].PURL < out[j].PURL
	})
	return out
}

// applyVEX copies a suppressing state from a VEX statement to every finding
// with the same id (or alias) on the same package. A statement without a
// package applies to the id everywhere.
func applyVEX(vs []Vulnerability) {
	for _, s := range vs {
		if !s.Suppressed() {
			continue
		}
		for i := range vs {
			v := &vs[i]
			if v.State != "" || !(v.Matches(s.ID) || s.Matches(v.ID)) {
				continue
			}
			if s.PURL != "" && sbom.BasePURL(s.PURL) != sbom.BasePURL(v.PURL) {
				continue
			}
			v.State = s.State
		}
	}
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
