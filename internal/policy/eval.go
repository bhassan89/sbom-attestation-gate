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
	if in.Vulns != nil {
		fs = append(fs, p.checkVulns(in)...)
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

func (e AllowEntry) matches(v vuln.Vulnerability) bool {
	if !v.Matches(e.ID) {
		return false
	}
	if e.Package == "" {
		return true
	}
	return strings.EqualFold(e.Package, v.Package) || sbom.BasePURL(e.Package) == sbom.BasePURL(v.PURL)
}

func (e AllowEntry) expired(now time.Time) bool {
	return !now.Before(e.Expires.Add(24 * time.Hour))
}

func vulnTarget(v vuln.Vulnerability) string {
	if v.PURL != "" {
		return v.PURL
	}
	return v.Package + "@" + v.Version
}

func (p *Policy) checkVulns(in Input) []report.Finding {
	var fs []report.Finding
	used := make([]bool, len(p.Vulnerabilities.Allowlist))
	expiredHit := make([]bool, len(p.Vulnerabilities.Allowlist))
	var counted []vuln.Vulnerability

	var purls map[string]bool
	if in.Doc != nil {
		purls = in.Doc.PURLs()
	}

	for _, v := range in.Vulns {
		if v.Suppressed() {
			continue
		}
		if purls != nil && len(purls) > 0 && v.PURL != "" && !purls[sbom.BasePURL(v.PURL)] {
			fs = append(fs, report.Finding{RuleID: "VULN005", Severity: severity.Medium, Target: vulnTarget(v),
				Message: fmt.Sprintf("%s reported on a package that is not in the SBOM", v.ID), Source: v.Source})
		}
		allowed := false
		for i, e := range p.Vulnerabilities.Allowlist {
			if !e.matches(v) {
				continue
			}
			used[i] = true
			if e.expired(in.Now) {
				expiredHit[i] = true
				continue
			}
			allowed = true
		}
		if allowed {
			continue
		}
		if p.Vulnerabilities.IgnoreUnfixed && v.FixedVersion == "" {
			continue
		}
		counted = append(counted, v)
	}

	for i, e := range p.Vulnerabilities.Allowlist {
		switch {
		case expiredHit[i]:
			fs = append(fs, report.Finding{RuleID: "VULN003", Severity: severity.Medium, Target: e.ID,
				Message: fmt.Sprintf("allowlist entry expired on %s (%s)", e.Expires.Format("2006-01-02"), e.Reason)})
		case !used[i]:
			fs = append(fs, report.Finding{RuleID: "VULN004", Severity: severity.Low, Target: e.ID,
				Message: "allowlist entry matches no reported vulnerability"})
		}
	}

	fs = append(fs, overLimit(counted, severity.Critical, p.Vulnerabilities.MaxCritical, "VULN001")...)
	fs = append(fs, overLimit(counted, severity.High, p.Vulnerabilities.MaxHigh, "VULN002")...)
	return fs
}

// overLimit reports every vulnerability at sev when there are more than max
// of them. Reporting all of them, not just the ones past the limit, is
// deliberate: which one is "over" depends only on sort order.
func overLimit(vs []vuln.Vulnerability, sev severity.Level, max *int, rule string) []report.Finding {
	if max == nil {
		return nil
	}
	var at []vuln.Vulnerability
	for _, v := range vs {
		if v.Severity == sev {
			at = append(at, v)
		}
	}
	if len(at) <= *max {
		return nil
	}
	noun := "vulnerabilities"
	if len(at) == 1 {
		noun = "vulnerability"
	}
	var fs []report.Finding
	for _, v := range at {
		fix := "no fix available"
		if v.FixedVersion != "" {
			fix = "fixed in " + v.FixedVersion
		}
		fs = append(fs, report.Finding{
			RuleID:   rule,
			Severity: sev,
			Target:   vulnTarget(v),
			Message:  fmt.Sprintf("%s (%s); %d %s %s, policy allows %d", v.ID, fix, len(at), sev, noun, *max),
			Source:   v.Source,
		})
	}
	return fs
}
