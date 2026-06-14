package vuln

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/bhassan89/sbom-attestation-gate/internal/severity"
)

type trivyReport struct {
	Results []struct {
		Target          string `json:"Target"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			PkgIdentifier    struct {
				PURL string `json:"PURL"`
			} `json:"PkgIdentifier"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

func parseTrivy(data []byte, source string) ([]Vulnerability, error) {
	var r trivyReport
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("decode trivy report: %w", err)
	}
	var out []Vulnerability
	for _, res := range r.Results {
		for _, v := range res.Vulnerabilities {
			out = append(out, Vulnerability{
				ID:           v.VulnerabilityID,
				Severity:     severity.FromScanner(v.Severity),
				Package:      v.PkgName,
				Version:      v.InstalledVersion,
				PURL:         v.PkgIdentifier.PURL,
				FixedVersion: v.FixedVersion,
				Source:       source,
			})
		}
	}
	return out, nil
}

type grypeReport struct {
	Matches []struct {
		Vulnerability struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
			Fix      struct {
				Versions []string `json:"versions"`
				State    string   `json:"state"`
			} `json:"fix"`
		} `json:"vulnerability"`
		RelatedVulnerabilities []struct {
			ID string `json:"id"`
		} `json:"relatedVulnerabilities"`
		Artifact struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			PURL    string `json:"purl"`
		} `json:"artifact"`
	} `json:"matches"`
}

func parseGrype(data []byte, source string) ([]Vulnerability, error) {
	var r grypeReport
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("decode grype report: %w", err)
	}
	var out []Vulnerability
	for _, m := range r.Matches {
		v := Vulnerability{
			ID:       m.Vulnerability.ID,
			Severity: severity.FromScanner(m.Vulnerability.Severity),
			Package:  m.Artifact.Name,
			Version:  m.Artifact.Version,
			PURL:     m.Artifact.PURL,
			Source:   source,
		}
		if m.Vulnerability.Fix.State == "fixed" {
			v.FixedVersion = strings.Join(m.Vulnerability.Fix.Versions, ", ")
		}
		for _, rel := range m.RelatedVulnerabilities {
			if rel.ID != v.ID {
				v.Aliases = append(v.Aliases, rel.ID)
			}
		}
		out = append(out, v)
	}
	return out, nil
}

type cdxVulnDoc struct {
	Components []struct {
		BOMRef  string `json:"bom-ref"`
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	} `json:"components"`
	Vulnerabilities []struct {
		ID         string `json:"id"`
		References []struct {
			ID string `json:"id"`
		} `json:"references"`
		Ratings []struct {
			Severity string `json:"severity"`
		} `json:"ratings"`
		Affects []struct {
			Ref string `json:"ref"`
		} `json:"affects"`
		Analysis *struct {
			State string `json:"state"`
		} `json:"analysis"`
	} `json:"vulnerabilities"`
}

// parseCycloneDX reads the vulnerabilities section of a CycloneDX BOM. In a
// standalone VEX document the affects refs are usually purls or BOM-Link
// URNs into another document; in an SBOM with embedded vulnerabilities they
// are bom-refs of its own components.
func parseCycloneDX(data []byte, source string) ([]Vulnerability, error) {
	var d cdxVulnDoc
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("decode cyclonedx vulnerabilities: %w", err)
	}
	type comp struct{ name, version, purl string }
	refs := map[string]comp{}
	for _, c := range d.Components {
		refs[c.BOMRef] = comp{c.Name, c.Version, c.PURL}
	}
	var out []Vulnerability
	for _, cv := range d.Vulnerabilities {
		sev := severity.Unknown
		for _, r := range cv.Ratings {
			if s := severity.FromScanner(r.Severity); s > sev {
				sev = s
			}
		}
		var aliases []string
		for _, r := range cv.References {
			aliases = append(aliases, r.ID)
		}
		state := ""
		if cv.Analysis != nil {
			state = cv.Analysis.State
		}
		base := Vulnerability{ID: cv.ID, Aliases: aliases, Severity: sev, State: state, Source: source}
		if len(cv.Affects) == 0 {
			out = append(out, base)
			continue
		}
		for _, a := range cv.Affects {
			v := base
			if c, ok := refs[a.Ref]; ok {
				v.Package, v.Version, v.PURL = c.name, c.version, c.purl
			} else if strings.HasPrefix(a.Ref, "pkg:") {
				v.PURL = a.Ref
				v.Package = a.Ref
			} else if i := strings.LastIndex(a.Ref, "#"); strings.HasPrefix(a.Ref, "urn:cdx:") && i >= 0 {
				// BOM-Link: urn:cdx:<serial>/<version>#<bom-ref>. Syft and
				// Trivy use the purl as bom-ref, so the fragment often is one.
				frag := a.Ref[i+1:]
				if strings.HasPrefix(frag, "pkg:") {
					v.PURL = frag
				}
				v.Package = frag
			} else {
				v.Package = a.Ref
			}
			out = append(out, v)
		}
	}
	return out, nil
}
