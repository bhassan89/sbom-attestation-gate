package vuln

import (
	"testing"

	"github.com/bhassan89/sbom-attestation-gate/internal/severity"
)

func load(t *testing.T, name string) []Vulnerability {
	t.Helper()
	vs, err := ParseFile("../../testdata/vulns/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return vs
}

func byID(vs []Vulnerability, id string) *Vulnerability {
	for i := range vs {
		if vs[i].ID == id {
			return &vs[i]
		}
	}
	return nil
}

func TestTrivy(t *testing.T) {
	vs := load(t, "trivy.json")
	if len(vs) != 6 {
		t.Fatalf("got %d", len(vs))
	}
	v := byID(vs, "CVE-2024-24790")
	if v.Severity != severity.Critical || v.PURL != "pkg:golang/stdlib@1.21.3" || v.FixedVersion != "1.21.11, 1.22.4" {
		t.Errorf("%+v", v)
	}
}

func TestGrype(t *testing.T) {
	vs := load(t, "grype.json")
	if len(vs) != 4 {
		t.Fatalf("got %d", len(vs))
	}
	g := byID(vs, "GHSA-qppj-fm5r-hxr3")
	if g == nil || !g.Matches("CVE-2023-44487") || g.Severity != severity.Medium {
		t.Errorf("related vulnerabilities should become aliases: %+v", g)
	}
	if tar := byID(vs, "CVE-2005-2541"); tar.Severity != severity.Low || tar.FixedVersion != "" {
		t.Errorf("negligible/wont-fix: %+v", tar)
	}
}

func TestCycloneDXVEX(t *testing.T) {
	vs := load(t, "vex.cdx.json")
	if len(vs) != 3 {
		t.Fatalf("got %d", len(vs))
	}
	o := byID(vs, "CVE-2023-5363")
	if !o.Suppressed() || o.PURL != "pkg:deb/debian/openssl@3.0.11-1~deb12u1?arch=arm64&distro=debian-12" {
		t.Errorf("BOM-Link ref not resolved: %+v", o)
	}
	if v := byID(vs, "CVE-2024-6119"); v.Suppressed() || v.Severity != severity.High {
		t.Errorf("in_triage must count: %+v", v)
	}
}

func TestEmbeddedCycloneDXVulns(t *testing.T) {
	doc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5",
	  "components":[{"bom-ref":"c1","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}],
	  "vulnerabilities":[{"id":"CVE-2021-23337","ratings":[{"severity":"high"},{"severity":"medium"}],"affects":[{"ref":"c1"}]}]}`)
	vs, err := Parse(doc, "bom.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 1 || vs[0].PURL != "pkg:npm/lodash@4.17.20" || vs[0].Severity != severity.High {
		t.Errorf("%+v", vs)
	}
}

func TestMergeDedupAndVEX(t *testing.T) {
	merged := Merge(load(t, "trivy.json"), load(t, "grype.json"), load(t, "vex.cdx.json"))
	stdlib := 0
	for _, v := range merged {
		if v.ID == "CVE-2024-24790" {
			stdlib++
			if v.Source != "../../testdata/vulns/trivy.json,../../testdata/vulns/grype.json" {
				t.Errorf("source %q", v.Source)
			}
		}
	}
	if stdlib != 1 {
		t.Errorf("same id on same purl from two scanners kept %d times", stdlib)
	}
	// Trivy's openssl purl has distro=debian-12.2, the VEX one debian-12:
	// qualifiers are ignored when matching.
	for _, v := range merged {
		if v.ID == "CVE-2023-5363" && !v.Suppressed() {
			t.Errorf("VEX not applied: %+v", v)
		}
		if v.ID == "CVE-2024-45337" && !v.Suppressed() {
			t.Errorf("false_positive not applied: %+v", v)
		}
	}
	// sorted by severity
	for i := 1; i < len(merged); i++ {
		if merged[i].Severity > merged[i-1].Severity {
			t.Fatalf("not sorted at %d", i)
		}
	}
}

func TestVEXOtherPackageNotApplied(t *testing.T) {
	merged := Merge(
		[]Vulnerability{{ID: "CVE-1", PURL: "pkg:npm/a@1", Severity: severity.High}},
		[]Vulnerability{{ID: "CVE-1", PURL: "pkg:npm/b@1", State: "not_affected"}},
	)
	for _, v := range merged {
		if v.PURL == "pkg:npm/a@1" && v.Suppressed() {
			t.Error("VEX for package b suppressed package a")
		}
	}
}

func TestParseUnknown(t *testing.T) {
	if _, err := ParseFile("../../testdata/vulns/unknown.json"); err == nil {
		t.Error("expected error")
	}
}
