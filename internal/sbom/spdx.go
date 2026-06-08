package sbom

import (
	"encoding/json"
	"fmt"
	"strings"
)

type spdxDoc struct {
	SPDXVersion  string `json:"spdxVersion"`
	SPDXID       string `json:"SPDXID"`
	CreationInfo struct {
		Created  string   `json:"created"`
		Creators []string `json:"creators"`
	} `json:"creationInfo"`
	DocumentDescribes []string      `json:"documentDescribes"`
	Packages          []spdxPackage `json:"packages"`
	Relationships     []struct {
		Element string `json:"spdxElementId"`
		Type    string `json:"relationshipType"`
		Related string `json:"relatedSpdxElement"`
	} `json:"relationships"`
}

type spdxPackage struct {
	SPDXID           string `json:"SPDXID"`
	Name             string `json:"name"`
	VersionInfo      string `json:"versionInfo"`
	Supplier         string `json:"supplier"`
	LicenseConcluded string `json:"licenseConcluded"`
	LicenseDeclared  string `json:"licenseDeclared"`
	ExternalRefs     []struct {
		Category string `json:"referenceCategory"`
		Type     string `json:"referenceType"`
		Locator  string `json:"referenceLocator"`
	} `json:"externalRefs"`
}

func parseSPDX(data []byte) (*Document, error) {
	var d spdxDoc
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("decode spdx: %w", err)
	}
	if d.SPDXVersion != "SPDX-2.3" {
		return nil, fmt.Errorf("spdxVersion %q not supported (SPDX-2.3)", d.SPDXVersion)
	}
	created, err := parseTime(d.CreationInfo.Created)
	if err != nil {
		return nil, err
	}
	doc := &Document{Format: SPDX, SpecVersion: strings.TrimPrefix(d.SPDXVersion, "SPDX-"), Created: created}
	for _, c := range d.CreationInfo.Creators {
		if t, ok := strings.CutPrefix(c, "Tool: "); ok {
			doc.Tools = append(doc.Tools, t)
		}
	}

	// The package the document describes (the image itself for syft output)
	// is the subject, not a component.
	described := map[string]bool{}
	for _, id := range d.DocumentDescribes {
		described[id] = true
	}
	for _, r := range d.Relationships {
		if r.Element == d.SPDXID && r.Type == "DESCRIBES" {
			described[r.Related] = true
		}
	}
	for _, p := range d.Packages {
		c := p.toComponent()
		if described[p.SPDXID] && doc.Subject == nil {
			doc.Subject = &c
			continue
		}
		doc.Components = append(doc.Components, c)
	}
	return doc, nil
}

// noAssertion reports whether an SPDX license field carries no information.
func noAssertion(s string) bool {
	return s == "" || s == "NOASSERTION" || s == "NONE"
}

func (p spdxPackage) toComponent() Component {
	c := Component{Ref: p.SPDXID, Name: p.Name, Version: p.VersionInfo}
	if !noAssertion(p.Supplier) {
		c.Supplier = strings.TrimPrefix(strings.TrimPrefix(p.Supplier, "Organization: "), "Person: ")
	}
	switch {
	case !noAssertion(p.LicenseConcluded):
		c.Licenses = []string{p.LicenseConcluded}
	case !noAssertion(p.LicenseDeclared):
		c.Licenses = []string{p.LicenseDeclared}
	}
	for _, r := range p.ExternalRefs {
		if r.Category == "PACKAGE-MANAGER" || r.Category == "PACKAGE_MANAGER" {
			if r.Type == "purl" {
				c.PURL = r.Locator
				break
			}
		}
	}
	return c
}
