package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sort"

	"github.com/bhassan89/sbom-attestation-gate/internal/severity"
)

// Minimal SARIF 2.1.0 model, only the fields we emit.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string        `json:"id"`
	Name                 string        `json:"name"`
	ShortDescription     sarifMessage  `json:"shortDescription"`
	Help                 sarifMessage  `json:"help"`
	DefaultConfiguration sarifConfig   `json:"defaultConfiguration"`
	Properties           sarifRuleProp `json:"properties"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifRuleProp struct {
	Tags []string `json:"tags"`
	// GitHub code scanning reads this to bucket alerts.
	SecuritySeverity string `json:"security-severity"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical  `json:"physicalLocation"`
	LogicalLocations []sarifLogical `json:"logicalLocations"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifLogical struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

func sarifLevel(s severity.Level) string {
	switch s {
	case severity.Critical, severity.High:
		return "error"
	case severity.Medium:
		return "warning"
	default:
		return "note"
	}
}

var securitySeverity = map[severity.Level]string{
	severity.Critical: "9.5", severity.High: "8.0", severity.Medium: "5.5", severity.Low: "3.0", severity.Unknown: "0.0",
}

// ruleSeverity is the level a rule is reported at by default, for the rule
// metadata. Individual results carry their own level.
func ruleSeverity(id string, fs []Finding) severity.Level {
	max := severity.Unknown
	for _, f := range fs {
		if f.RuleID == id && f.Severity > max {
			max = f.Severity
		}
	}
	return max
}

// SARIF writes findings as SARIF 2.1.0. Results point at the input file the
// finding came from, or at fallbackURI when it has none.
func SARIF(w io.Writer, fs []Finding, version, fallbackURI string) error {
	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name:           "sbom-gate",
			Version:        version,
			InformationURI: "https://github.com/bhassan89/sbom-attestation-gate",
			Rules:          []sarifRule{},
		}},
		Results: []sarifResult{},
	}
	var ids []string
	seen := map[string]bool{}
	for _, f := range fs {
		if !seen[f.RuleID] {
			seen[f.RuleID] = true
			ids = append(ids, f.RuleID)
		}
	}
	sort.Strings(ids)
	index := map[string]int{}
	for i, id := range ids {
		index[id] = i
		d := Rules[id]
		sev := ruleSeverity(id, fs)
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
			ID:                   id,
			Name:                 d.Name,
			ShortDescription:     sarifMessage{Text: d.Short},
			Help:                 sarifMessage{Text: d.Help},
			DefaultConfiguration: sarifConfig{Level: sarifLevel(sev)},
			Properties:           sarifRuleProp{Tags: []string{"security", "supply-chain"}, SecuritySeverity: securitySeverity[sev]},
		})
	}
	for _, f := range fs {
		uri := f.Source
		if uri == "" {
			uri = fallbackURI
		}
		sum := sha256.Sum256([]byte(f.RuleID + "|" + f.Target))
		run.Results = append(run.Results, sarifResult{
			RuleID:    f.RuleID,
			RuleIndex: index[f.RuleID],
			Level:     sarifLevel(f.Severity),
			Message:   sarifMessage{Text: f.Message},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: uri}},
				LogicalLocations: []sarifLogical{{FullyQualifiedName: f.Target, Kind: "package"}},
			}},
			PartialFingerprints: map[string]string{"ruleTarget/v1": hex.EncodeToString(sum[:16])},
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	})
}
