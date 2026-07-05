// Package report holds gate findings and writes them as a table, JSON or
// SARIF.
package report

import (
	"sort"

	"github.com/bhassan89/sbom-attestation-gate/internal/severity"
)

type Finding struct {
	RuleID   string         `json:"ruleId"`
	Severity severity.Level `json:"severity"`
	// Target is what the finding is about: a purl, a component name, an
	// image digest or an allowlist entry.
	Target  string `json:"target"`
	Message string `json:"message"`
	// Source is the input file the finding came from.
	Source string `json:"source,omitempty"`
}

// Sort orders findings by severity (highest first), then rule, target and
// message so output is stable.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.Message < b.Message
	})
}

// Failed reports whether any finding is at or above the threshold.
func Failed(fs []Finding, threshold severity.Level) bool {
	for _, f := range fs {
		if f.Severity >= threshold {
			return true
		}
	}
	return false
}
