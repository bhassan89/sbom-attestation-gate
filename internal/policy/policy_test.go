package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/bhassan89/sbom-attestation-gate/internal/report"
	"github.com/bhassan89/sbom-attestation-gate/internal/sbom"
	"github.com/bhassan89/sbom-attestation-gate/internal/severity"
	"github.com/bhassan89/sbom-attestation-gate/internal/vuln"
)

var now = time.Date(2026, 7, 20, 12, 0, 0, 0, time.UTC)

func mustParse(t *testing.T, y string) *Policy {
	t.Helper()
	p, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func rules(fs []report.Finding) map[string]int {
	m := map[string]int{}
	for _, f := range fs {
		m[f.RuleID]++
	}
	return m
}

func goodDoc() *sbom.Document {
	return &sbom.Document{
		Created: now.Add(-48 * time.Hour),
		Subject: &sbom.Component{Name: "ghcr.io/example/app", Version: "sha256:" + strings.Repeat("a", 64)},
		Components: []sbom.Component{
			{Name: "a", Version: "1.0.0", PURL: "pkg:npm/a@1.0.0", Licenses: []string{"MIT"}, Supplier: "a inc"},
			{Name: "b", Version: "2.0.0", PURL: "pkg:npm/b@2.0.0", Licenses: []string{"Apache-2.0 OR SSPL-1.0"}, Supplier: "b inc"},
		},
	}
}

func TestLoadFixtures(t *testing.T) {
	for _, name := range []string{"strict.yaml", "lenient.yaml"} {
		if _, err := Load("../../testdata/policy/" + name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, want := range map[string]string{
		"bad-no-expiry.yaml":   "no expires date",
		"bad-unknown-key.yaml": "maxCriticals",
	} {
		_, err := Load("../../testdata/policy/" + name)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", name, err, want)
		}
	}
}

func TestParseValidation(t *testing.T) {
	bad := []string{
		"sbom:\n  requiredFields: [colour]\n",
		"sbom:\n  maxAge: 3w\n",
		"vulnerabilities:\n  maxHigh: -1\n",
		"vulnerabilities:\n  allowlist:\n    - id: CVE-1\n      expires: 2026-13-01\n      reason: x\n",
		"vulnerabilities:\n  allowlist:\n    - id: CVE-1\n      expires: 2026-12-01\n",
	}
	for _, y := range bad {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("accepted %q", y)
		}
	}
	p := mustParse(t, "sbom:\n  maxAge: 30d\n")
	if p.SBOM.MaxAge.Duration != 720*time.Hour {
		t.Errorf("30d = %v", p.SBOM.MaxAge)
	}
}

func TestCleanDocPasses(t *testing.T) {
	p := mustParse(t, `
licenses: {banned: [SSPL-1.0]}
sbom: {requiredFields: [version, purl, licenses, supplier, timestamp], maxAge: 7d}
`)
	if fs := p.Evaluate(Input{Doc: goodDoc(), Now: now, ImageDigest: "sha256:" + strings.Repeat("a", 64)}); len(fs) != 0 {
		t.Errorf("unexpected findings %+v", fs)
	}
}

func TestSBOMRules(t *testing.T) {
	p := mustParse(t, "sbom: {requiredFields: [version, purl, licenses, supplier], maxAge: 7d}\n")
	doc := goodDoc()
	doc.Created = now.Add(-10 * 24 * time.Hour)
	doc.Components = append(doc.Components, sbom.Component{Name: "c"})
	got := rules(p.Evaluate(Input{Doc: doc, Now: now, ImageDigest: "sha256:" + strings.Repeat("b", 64)}))
	want := map[string]int{"SBOM001": 1, "SBOM002": 1, "SBOM005": 1}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %d want %d", k, got[k], v)
		}
	}

	doc = &sbom.Document{}
	got = rules(p.Evaluate(Input{Doc: doc, Now: now}))
	if got["SBOM003"] != 1 || got["SBOM004"] != 1 {
		t.Errorf("empty undated sbom: %v", got)
	}
	// no maxAge and no timestamp requirement: a missing timestamp is fine
	q := mustParse(t, "sbom: {requiredFields: [purl]}\n")
	if got := rules(q.Evaluate(Input{Doc: &sbom.Document{Components: goodDoc().Components}, Now: now})); got["SBOM003"] != 0 {
		t.Errorf("SBOM003 without a reason: %v", got)
	}
}

func TestSubjectNotADigest(t *testing.T) {
	p := mustParse(t, "{}")
	doc := goodDoc()
	doc.Subject.Version = "1.4.0"
	if fs := p.Evaluate(Input{Doc: doc, Now: now, ImageDigest: "sha256:" + strings.Repeat("b", 64)}); len(fs) != 0 {
		t.Errorf("subject version that is not a digest should not be compared: %+v", fs)
	}
}

func TestBannedLicense(t *testing.T) {
	p := mustParse(t, "licenses: {banned: [AGPL-3.0-only]}\n")
	doc := goodDoc()
	doc.Components[1].Licenses = []string{"MIT AND AGPL-3.0-only"}
	fs := p.Evaluate(Input{Doc: doc, Now: now})
	if len(fs) != 1 || fs[0].RuleID != "LIC001" || fs[0].Target != "pkg:npm/b@2.0.0" {
		t.Fatalf("%+v", fs)
	}
}

func vulns() []vuln.Vulnerability {
	return []vuln.Vulnerability{
		{ID: "CVE-C1", Severity: severity.Critical, Package: "a", PURL: "pkg:npm/a@1.0.0", FixedVersion: "1.0.1"},
		{ID: "CVE-H1", Severity: severity.High, Package: "a", PURL: "pkg:npm/a@1.0.0"},
		{ID: "GHSA-xxxx", Aliases: []string{"CVE-H2"}, Severity: severity.High, Package: "b", PURL: "pkg:npm/b@2.0.0", FixedVersion: "2.0.1"},
		{ID: "CVE-M1", Severity: severity.Medium, Package: "b", PURL: "pkg:npm/b@2.0.0"},
		{ID: "CVE-H3", Severity: severity.High, Package: "b", PURL: "pkg:npm/b@2.0.0", State: "not_affected"},
	}
}

func TestVulnThresholds(t *testing.T) {
	p := mustParse(t, "vulnerabilities: {maxCritical: 0, maxHigh: 1}\n")
	got := rules(p.Evaluate(Input{Vulns: vulns(), Now: now}))
	if got["VULN001"] != 1 || got["VULN002"] != 2 {
		t.Errorf("got %v", got)
	}
	p = mustParse(t, "vulnerabilities: {maxCritical: 1, maxHigh: 2}\n")
	if fs := p.Evaluate(Input{Vulns: vulns(), Now: now}); len(fs) != 0 {
		t.Errorf("at the limit should pass, VEX'd high should not count: %+v", fs)
	}
	p = mustParse(t, "vulnerabilities: {maxCritical: 0, maxHigh: 0, ignoreUnfixed: true}\n")
	got = rules(p.Evaluate(Input{Vulns: vulns(), Now: now}))
	if got["VULN001"] != 1 || got["VULN002"] != 1 {
		t.Errorf("ignoreUnfixed: got %v", got)
	}
}

func TestAllowlist(t *testing.T) {
	p := mustParse(t, `
vulnerabilities:
  maxCritical: 0
  maxHigh: 0
  allowlist:
    - {id: CVE-C1, expires: 2026-07-20, reason: last day still valid}
    - {id: CVE-H2, package: pkg:npm/b@2.0.0, expires: 2026-08-01, reason: alias match}
    - {id: CVE-H1, expires: 2026-07-19, reason: expired yesterday}
    - {id: CVE-H1, package: other, expires: 2027-01-01, reason: wrong package}
    - {id: CVE-NOPE, expires: 2027-01-01, reason: unused}
`)
	fs := p.Evaluate(Input{Vulns: vulns(), Now: now})
	got := rules(fs)
	want := map[string]int{"VULN002": 1, "VULN003": 1, "VULN004": 2}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %d want %d (%v)", k, got[k], v, got)
		}
	}
	if got["VULN001"] != 0 {
		t.Error("entry should be valid through its expiry day")
	}
	// a day later the critical counts again
	got = rules(p.Evaluate(Input{Vulns: vulns(), Now: now.Add(24 * time.Hour)}))
	if got["VULN001"] != 1 || got["VULN003"] != 2 {
		t.Errorf("after expiry: %v", got)
	}
}

func TestScanNotInSBOM(t *testing.T) {
	p := mustParse(t, "{}")
	vs := append(vulns(), vuln.Vulnerability{ID: "CVE-X", Severity: severity.Low, Package: "z", PURL: "pkg:npm/z@9?x=y"})
	fs := p.Evaluate(Input{Doc: goodDoc(), Vulns: vs, Now: now})
	if len(fs) != 1 || fs[0].RuleID != "VULN005" || fs[0].Target != "pkg:npm/z@9?x=y" {
		t.Errorf("%+v", fs)
	}
	// without an SBOM there is nothing to compare against
	if fs := p.Evaluate(Input{Vulns: vs, Now: now}); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
}
