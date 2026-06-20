package sbom

import (
	"encoding/json"
	"fmt"
)

type cdxBOM struct {
	BOMFormat   string `json:"bomFormat"`
	SpecVersion string `json:"specVersion"`
	Metadata    struct {
		Timestamp string          `json:"timestamp"`
		Component *cdxComponent   `json:"component"`
		Tools     json.RawMessage `json:"tools"`
	} `json:"metadata"`
	Components []cdxComponent `json:"components"`
}

type cdxComponent struct {
	BOMRef     string             `json:"bom-ref"`
	Type       string             `json:"type"`
	Group      string             `json:"group"`
	Name       string             `json:"name"`
	Version    string             `json:"version"`
	PURL       string             `json:"purl"`
	Supplier   *cdxOrg            `json:"supplier"`
	Licenses   []cdxLicenseChoice `json:"licenses"`
	Components []cdxComponent     `json:"components"`
}

type cdxOrg struct {
	Name string `json:"name"`
}

type cdxLicenseChoice struct {
	License *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"license"`
	Expression string `json:"expression"`
}

type cdxTool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

var cdxVersions = map[string]bool{"1.4": true, "1.5": true, "1.6": true}

func parseCycloneDX(data []byte) (*Document, error) {
	var bom cdxBOM
	if err := json.Unmarshal(data, &bom); err != nil {
		return nil, fmt.Errorf("decode cyclonedx: %w", err)
	}
	if !cdxVersions[bom.SpecVersion] {
		return nil, fmt.Errorf("cyclonedx specVersion %q not supported (1.4 to 1.6)", bom.SpecVersion)
	}
	created, err := parseTime(bom.Metadata.Timestamp)
	if err != nil {
		return nil, err
	}
	doc := &Document{Format: CycloneDX, SpecVersion: bom.SpecVersion, Created: created}
	doc.Tools, err = cdxTools(bom.Metadata.Tools)
	if err != nil {
		return nil, err
	}
	if bom.Metadata.Component != nil {
		c := bom.Metadata.Component.toComponent()
		doc.Subject = &c
	}
	var walk func([]cdxComponent)
	walk = func(cs []cdxComponent) {
		for _, c := range cs {
			doc.Components = append(doc.Components, c.toComponent())
			walk(c.Components)
		}
	}
	walk(bom.Components)
	return doc, nil
}

// cdxTools reads metadata.tools, which is an array of tools in 1.4 and an
// object with components and services from 1.5 on (the array form is
// deprecated but still accepted).
func cdxTools(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var legacy []cdxTool
	if raw[0] == '[' {
		if err := json.Unmarshal(raw, &legacy); err != nil {
			return nil, fmt.Errorf("metadata.tools: %w", err)
		}
	} else {
		var obj struct {
			Components []cdxTool `json:"components"`
			Services   []cdxTool `json:"services"`
		}
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, fmt.Errorf("metadata.tools: %w", err)
		}
		legacy = append(obj.Components, obj.Services...)
	}
	var out []string
	for _, t := range legacy {
		s := t.Name
		if t.Version != "" {
			s += "@" + t.Version
		}
		out = append(out, s)
	}
	return out, nil
}

func (c cdxComponent) toComponent() Component {
	name := c.Name
	if c.Group != "" {
		name = c.Group + "/" + c.Name
	}
	out := Component{Ref: c.BOMRef, Name: name, Version: c.Version, PURL: c.PURL}
	if c.Supplier != nil {
		out.Supplier = c.Supplier.Name
	}
	for _, l := range c.Licenses {
		switch {
		case l.Expression != "":
			out.Licenses = append(out.Licenses, l.Expression)
		case l.License != nil && l.License.ID != "":
			out.Licenses = append(out.Licenses, l.License.ID)
		case l.License != nil && l.License.Name != "":
			out.Licenses = append(out.Licenses, l.License.Name)
		}
	}
	return out
}
