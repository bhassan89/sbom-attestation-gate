package policy

import (
	"fmt"
	"strings"
	"time"

	"github.com/bhassan89/sbom-attestation-gate/internal/license"
	"github.com/bhassan89/sbom-attestation-gate/internal/report"
	"github.com/bhassan89/sbom-attestation-gate/internal/sbom"
	"github.com/bhassan89/sbom-attestation-gate/internal/severity"
	"github.com/bhassan89/sbom-attestation-gate/internal/vuln"
)

// Input is what a policy is evaluated against. Doc and Vulns may each be
// nil; the checks that need them are skipped.
type Input struct {
	Doc       *sbom.Document
	DocSource string
	Vulns     []vuln.Vulnerability
	// ImageDigest, when set, is compared with the digest recorded as the
	// SBOM subject.
	ImageDigest string
	Now         time.Time
}

func (p *Policy) Evaluate(in Input) []report.Finding {
	var fs []report.Finding
	if in.Doc != nil {
		fs = append(fs, p.checkSBOM(in)...)
		fs = append(fs, p.checkLicenses(in)...)
	}
	report.Sort(fs)
	return fs
}

func componentName(c sbom.Component) string {
	if c.PURL != "" {
		return c.PURL
	}
	if c.Version != "" {
		return c.Name + "@" + c.Version
	}
	return c.Name
}

func (p *Policy) checkSBOM(in Input) []report.Finding {
	doc := in.Doc
	var fs []report.Finding
	add := func(rule string, sev severity.Level, target, msg string) {
		fs = append(fs, report.Finding{RuleID: rule, Severity: sev, Target: target, Message: msg, Source: in.DocSource})
	}
	subject := "sbom"
	if doc.Subject != nil {
		subject = doc.Subject.Name
	}
	if len(doc.Components) == 0 {
		add("SBOM004", severity.High, subject, "SBOM lists no components")
	}
	if doc.Created.IsZero() {
		if p.requires("timestamp") || p.SBOM.MaxAge.Duration > 0 {
			add("SBOM003", severity.High, subject, "SBOM has no creation timestamp, its age cannot be checked")
		}
	} else if max := p.SBOM.MaxAge.Duration; max > 0 {
		if age := in.Now.Sub(doc.Created); age > max {
			add("SBOM002", severity.High, subject, fmt.Sprintf("SBOM created %s is %s old, policy allows %s",
				doc.Created.Format(time.RFC3339), days(age), days(max)))
		}
	}
	if in.ImageDigest != "" && doc.Subject != nil && strings.HasPrefix(doc.Subject.Version, "sha256:") &&
		!strings.EqualFold(doc.Subject.Version, in.ImageDigest) {
		add("SBOM005", severity.High, subject, fmt.Sprintf("SBOM subject digest %s is not the gated image %s",
			doc.Subject.Version, in.ImageDigest))
	}
	for _, c := range doc.Components {
		var missing []string
		if p.requires("version") && c.Version == "" {
			missing = append(missing, "version")
		}
		if p.requires("purl") && c.PURL == "" {
			missing = append(missing, "purl")
		}
		if p.requires("licenses") && len(c.Licenses) == 0 {
			missing = append(missing, "licenses")
		}
		if p.requires("supplier") && c.Supplier == "" {
			missing = append(missing, "supplier")
		}
		if len(missing) > 0 {
			add("SBOM001", severity.Medium, componentName(c), "missing "+strings.Join(missing, ", "))
		}
	}
	return fs
}

func days(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
	}
	return fmt.Sprintf("%.1fd", d.Hours()/24)
}

func (p *Policy) checkLicenses(in Input) []report.Finding {
	if len(p.Licenses.Banned) == 0 {
		return nil
	}
	set := license.NewSet(p.Licenses.Banned)
	var fs []report.Finding
	for _, c := range in.Doc.Components {
		if bad := set.Banned(c.Licenses); len(bad) > 0 {
			fs = append(fs, report.Finding{
				RuleID:   "LIC001",
				Severity: severity.High,
				Target:   componentName(c),
				Message:  fmt.Sprintf("banned license %s in %q", strings.Join(bad, ", "), strings.Join(c.Licenses, " AND ")),
				Source:   in.DocSource,
			})
		}
	}
	return fs
}

