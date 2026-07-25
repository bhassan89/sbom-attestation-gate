package report

import (
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"
)

type Summary struct {
	Passed   bool           `json:"passed"`
	FailOn   string         `json:"failOn"`
	Total    int            `json:"total"`
	Severity map[string]int `json:"bySeverity"`
}

func Summarize(fs []Finding, passed bool, failOn string) Summary {
	s := Summary{Passed: passed, FailOn: failOn, Total: len(fs), Severity: map[string]int{}}
	for _, f := range fs {
		s.Severity[f.Severity.String()]++
	}
	return s
}

func Table(w io.Writer, fs []Finding, s Summary) error {
	if len(fs) > 0 {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "SEVERITY\tRULE\tTARGET\tMESSAGE")
		for _, f := range fs {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", f.Severity, f.RuleID, f.Target, f.Message)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	verdict := "PASS"
	if !s.Passed {
		verdict = "FAIL"
	}
	_, err := fmt.Fprintf(w, "%s: %d finding(s), fail-on %s\n", verdict, s.Total, s.FailOn)
	return err
}

func JSON(w io.Writer, fs []Finding, s Summary) error {
	if fs == nil {
		fs = []Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Summary  Summary   `json:"summary"`
		Findings []Finding `json:"findings"`
	}{s, fs})
}
