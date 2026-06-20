package sbom

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func load(t *testing.T, name string) *Document {
	t.Helper()
	doc, err := ParseFile("../../testdata/sbom/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func find(doc *Document, name string) *Component {
	for i := range doc.Components {
		if doc.Components[i].Name == name {
			return &doc.Components[i]
		}
	}
	return nil
}

func TestCycloneDX15(t *testing.T) {
	doc := load(t, "cyclonedx-1.5.json")
	if doc.Format != CycloneDX || doc.SpecVersion != "1.5" {
		t.Fatalf("format %s %s", doc.Format, doc.SpecVersion)
	}
	if want := time.Date(2026, 7, 2, 9, 14, 0, 0, time.UTC); !doc.Created.Equal(want) {
		t.Errorf("created %v", doc.Created)
	}
	if !reflect.DeepEqual(doc.Tools, []string{"syft@1.18.1"}) {
		t.Errorf("tools %v", doc.Tools)
	}
	if doc.Subject == nil || doc.Subject.Name != "ghcr.io/example/payments-api" {
		t.Errorf("subject %+v", doc.Subject)
	}
	if len(doc.Components) != 8 {
		t.Errorf("got %d components", len(doc.Components))
	}
	c := find(doc, "@acme/report-render")
	if c == nil || c.Version != "2.4.0" || !reflect.DeepEqual(c.Licenses, []string{"AGPL-3.0-only"}) {
		t.Errorf("group/name not joined or license lost: %+v", c)
	}
	if c := find(doc, "libc6"); c == nil || c.Licenses[0] != "LGPL-2.1-or-later AND GPL-2.0-or-later" {
		t.Errorf("expression license: %+v", c)
	}
	if c := find(doc, "openssl"); c == nil || c.Supplier != "Debian OpenSSL Team" {
		t.Errorf("supplier: %+v", c)
	}
}

func TestCycloneDX14LegacyTools(t *testing.T) {
	doc := load(t, "cyclonedx-1.4.json")
	if !reflect.DeepEqual(doc.Tools, []string{"syft@0.98.0"}) {
		t.Errorf("tools %v", doc.Tools)
	}
	if len(doc.Components) != 2 {
		t.Errorf("got %d components", len(doc.Components))
	}
}

func TestCycloneDX16Nested(t *testing.T) {
	doc := load(t, "cyclonedx-1.6.json")
	// two nested under the application component, plus three top level
	if len(doc.Components) != 5 {
		t.Fatalf("got %d components, nested ones not flattened", len(doc.Components))
	}
	if find(doc, "github.com/jackc/pgx/v5") == nil {
		t.Error("nested component missing")
	}
}

func TestSPDX(t *testing.T) {
	doc := load(t, "spdx-2.3.json")
	if doc.Format != SPDX || doc.SpecVersion != "2.3" {
		t.Fatalf("format %s %s", doc.Format, doc.SpecVersion)
	}
	if doc.Subject == nil || doc.Subject.Name != "ghcr.io/example/payments-api" {
		t.Errorf("described package should be the subject: %+v", doc.Subject)
	}
	if len(doc.Components) != 5 {
		t.Errorf("got %d components", len(doc.Components))
	}
	if !reflect.DeepEqual(doc.Tools, []string{"syft-1.18.1"}) {
		t.Errorf("tools %v", doc.Tools)
	}
	gin := find(doc, "github.com/gin-gonic/gin")
	if gin == nil || gin.PURL != "pkg:golang/github.com/gin-gonic/gin@v1.9.1" {
		t.Errorf("purl from externalRefs: %+v", gin)
	}
	if gin.Licenses[0] != "MIT" || gin.Supplier != "" {
		t.Errorf("NOASSERTION concluded should fall back to declared: %+v", gin)
	}
	if c := find(doc, "openssl"); c.Supplier != "Debian OpenSSL Team <pkg-openssl-devel@alioth-lists.debian.net>" {
		t.Errorf("supplier %q", c.Supplier)
	}
	if c := find(doc, "healthcheck"); c.PURL != "" || len(c.Licenses) != 0 {
		t.Errorf("healthcheck should have no purl or license: %+v", c)
	}
}

func TestParseErrors(t *testing.T) {
	if _, err := ParseFile("../../testdata/sbom/cyclonedx-1.2-unsupported.json"); err == nil {
		t.Error("1.2 should be rejected")
	}
	if _, err := Parse([]byte(`{"foo":1}`)); !errors.Is(err, ErrUnknownFormat) {
		t.Errorf("got %v", err)
	}
	if _, err := Parse([]byte(`{"spdxVersion":"SPDX-2.2"}`)); err == nil {
		t.Error("SPDX 2.2 should be rejected")
	}
	if _, err := Parse([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"timestamp":"yesterday"}}`)); err == nil {
		t.Error("bad timestamp should fail")
	}
}

func TestBasePURL(t *testing.T) {
	got := BasePURL("pkg:deb/debian/openssl@3.0.11-1~deb12u1?arch=arm64&distro=debian-12#sub")
	if got != "pkg:deb/debian/openssl@3.0.11-1~deb12u1" {
		t.Error(got)
	}
}
