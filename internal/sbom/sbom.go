// Package sbom reads CycloneDX and SPDX JSON documents into one component
// model. Only the fields the gate needs are kept.
package sbom

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

type Format string

const (
	CycloneDX Format = "cyclonedx"
	SPDX      Format = "spdx"
)

type Component struct {
	// Ref is the bom-ref (CycloneDX) or SPDXID (SPDX).
	Ref     string `json:"ref,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl,omitempty"`
	// Licenses holds SPDX license expressions or free-text names as written
	// in the document. Several entries are treated as all applying.
	Licenses []string `json:"licenses,omitempty"`
	Supplier string   `json:"supplier,omitempty"`
}

type Document struct {
	Format      Format `json:"format"`
	SpecVersion string `json:"specVersion"`
	// Created is zero when the document has no timestamp.
	Created    time.Time   `json:"created"`
	Tools      []string    `json:"tools,omitempty"`
	Subject    *Component  `json:"subject,omitempty"`
	Components []Component `json:"components"`
}

var ErrUnknownFormat = errors.New("not a CycloneDX or SPDX JSON document")

// Parse detects the format from the top-level keys.
func Parse(data []byte) (*Document, error) {
	var probe struct {
		BOMFormat   string `json:"bomFormat"`
		SPDXVersion string `json:"spdxVersion"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("decode sbom: %w", err)
	}
	switch {
	case probe.BOMFormat == "CycloneDX":
		return parseCycloneDX(data)
	case probe.SPDXVersion != "":
		return parseSPDX(data)
	default:
		return nil, ErrUnknownFormat
	}
}

func ParseFile(path string) (*Document, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	doc, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return doc, nil
}

// PURLs returns the set of package URLs in the document, without qualifiers
// or subpath, for matching against scanner output.
func (d *Document) PURLs() map[string]bool {
	m := map[string]bool{}
	for _, c := range d.Components {
		if c.PURL != "" {
			m[BasePURL(c.PURL)] = true
		}
	}
	return m
}

// BasePURL strips qualifiers (?arch=...) and subpath (#...) from a purl.
// Scanners disagree on which qualifiers they emit for the same package.
func BasePURL(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	return strings.ToLower(p)
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("bad timestamp %q: %w", s, err)
	}
	return t.UTC(), nil
}
