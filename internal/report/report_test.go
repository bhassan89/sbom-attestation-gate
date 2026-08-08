package report

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/bhassan89/sbom-attestation-gate/internal/severity"
)

func sample() []Finding {
	fs := []Finding{
		{RuleID: "SBOM001", Severity: severity.Medium, Target: "x", Message: "missing purl", Source: "bom.json"},
		{RuleID: "VULN001", Severity: severity.Critical, Target: "pkg:npm/a@1", Message: "CVE-1", Source: "trivy.json"},
		{RuleID: "GATE001", Severity: severity.Critical, Target: "sha256:aa", Message: "no signature"},
		{RuleID: "VULN004", Severity: severity.Low, Target: "CVE-2", Message: "unused"},
	}
	Sort(fs)
	return fs
}

func TestSortAndFailed(t *testing.T) {
	fs := sample()
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.RuleID)
	}
	if strings.Join(ids, ",") != "GATE001,VULN001,SBOM001,VULN004" {
		t.Errorf("order %v", ids)
	}
	if !Failed(fs, severity.Critical) || Failed(fs[2:], severity.High) {
		t.Error("Failed threshold wrong")
	}
}

func TestSARIF(t *testing.T) {
	var buf bytes.Buffer
	if err := SARIF(&buf, sample(), "test", "policy.yaml"); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if len(run.Tool.Driver.Rules) != 4 || len(run.Results) != 4 {
		t.Fatalf("rules %d results %d", len(run.Tool.Driver.Rules), len(run.Results))
	}
	for _, r := range run.Results {
		if run.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("ruleIndex wrong for %s", r.RuleID)
		}
		if r.RuleID == "GATE001" && r.Locations[0].PhysicalLocation.ArtifactLocation.URI != "policy.yaml" {
			t.Error("fallback uri not used")
		}
		if r.RuleID == "VULN004" && r.Level != "note" {
			t.Errorf("low should be note, got %s", r.Level)
		}
	}
}

func TestEmptyOutputs(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, nil, Summarize(nil, true, "high")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"findings": []`) {
		t.Errorf("nil findings should encode as []: %s", buf.String())
	}
	buf.Reset()
	if err := SARIF(&buf, nil, "test", "p.yaml"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"results": []`) {
		t.Error("empty results should be []")
	}
	buf.Reset()
	if err := Table(&buf, nil, Summarize(nil, true, "high")); err != nil || buf.String() != "PASS: 0 finding(s), fail-on high\n" {
		t.Errorf("%q", buf.String())
	}
}

// Every rule is documented here and in the README table.
func TestRulesDocumented(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for id, d := range Rules {
		if d.Name == "" || d.Short == "" || d.Help == "" {
			t.Errorf("%s: incomplete doc", id)
		}
		if !strings.Contains(string(readme), "| "+id+" ") {
			t.Errorf("%s missing from README rule table", id)
		}
	}
	for _, m := range regexp.MustCompile(`\| ([A-Z]+\d{3}) `).FindAllStringSubmatch(string(readme), -1) {
		if _, ok := Rules[m[1]]; !ok {
			t.Errorf("README lists unknown rule %s", m[1])
		}
	}
}
