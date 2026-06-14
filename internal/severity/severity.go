// Package severity is the ordered severity scale shared by vulnerability
// reports and gate findings.
package severity

import (
	"encoding/json"
	"fmt"
	"strings"
)

type Level int

const (
	Unknown Level = iota
	Low
	Medium
	High
	Critical
)

var names = [...]string{"unknown", "low", "medium", "high", "critical"}

func (l Level) String() string {
	if l < Unknown || l > Critical {
		return "unknown"
	}
	return names[l]
}

func (l Level) MarshalJSON() ([]byte, error) { return json.Marshal(l.String()) }

// Parse is strict and is used for flags and policy files.
func Parse(s string) (Level, error) {
	for i, n := range names {
		if strings.EqualFold(s, n) {
			return Level(i), nil
		}
	}
	return Unknown, fmt.Errorf("unknown severity %q (want low, medium, high or critical)", s)
}

// FromScanner maps the severity strings used by Trivy, Grype and CycloneDX
// ratings. Anything it does not recognise is Unknown.
func FromScanner(s string) Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return Critical
	case "high":
		return High
	case "medium", "moderate":
		return Medium
	case "low", "negligible", "info", "none":
		return Low
	default:
		return Unknown
	}
}
