package main

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

const (
	ledger   = "sha256:4a3c7e0f5b9d2a1e8c6f0b3d7a5e9c1f2b4d6a8c0e2f4a6b8d0c2e4f6a8b0c2d"
	payments = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	now      = "2026-07-20"
)

var repoRoot, _ = filepath.Abs("../..")

// runAt runs the CLI from the repository root so paths in the output are
// the same as in the README.
func runAt(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	t.Chdir(repoRoot)
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("output differs from %s, rerun with -update and review the diff\n%s", path, got)
	}
}

var paymentsCheck = []string{"check",
	"--policy", "testdata/policy/strict.yaml",
	"--sbom", "testdata/sbom/cyclonedx-1.5.json",
	"--vulns", "testdata/vulns/trivy.json",
	"--vulns", "testdata/vulns/grype.json",
	"--vulns", "testdata/vulns/vex.cdx.json",
	"--now", now,
}

func TestGolden(t *testing.T) {
	cases := []struct {
		name   string
		args   []string
		code   int
		golden string
	}{
		{"check payments table", paymentsCheck, exitFailed, "check-payments.txt"},
		{"check payments json", append(paymentsCheck, "-o", "json"), exitFailed, "check-payments.json"},
		{"check payments sarif", append(paymentsCheck, "-o", "sarif"), exitFailed, "check-payments.sarif"},
		{"check spdx", []string{"check", "--policy", "testdata/policy/strict.yaml",
			"--sbom", "testdata/sbom/spdx-2.3.json", "--now", now, "-o", "json"}, exitOK, "check-spdx.json"},
		{"check old sbom", []string{"check", "--policy", "testdata/policy/strict.yaml",
			"--sbom", "testdata/sbom/cyclonedx-1.4.json", "--digest", payments, "--now", now}, exitFailed, "check-old.txt"},
		{"gate ledger passes", []string{"gate", "--policy", "testdata/policy/lenient.yaml",
			"--key", "testdata/cosign/cosign.pub", "--digest", ledger,
			"--payload", "testdata/cosign/payload-ledger.json", "--signature", "testdata/cosign/payload-ledger.sig",
			"--reference", "ghcr.io/example/ledger:1.4.0",
			"--attestation", "testdata/cosign/attestation-ledger.jsonl",
			"--vulns", "testdata/vulns/trivy-clean.json", "--now", now, "-o", "json"}, exitOK, "gate-ledger.json"},
		{"gate payments fails", []string{"gate", "--policy", "testdata/policy/strict.yaml",
			"--key", "testdata/cosign/cosign.pub", "--digest", payments,
			"--payload", "testdata/cosign/payload-payments.json", "--signature", "testdata/cosign/payload-payments.sig",
			"--attestation", "testdata/cosign/attestation-payments.jsonl",
			"--vulns", "testdata/vulns/trivy.json", "--vulns", "testdata/vulns/grype.json", "--vulns", "testdata/vulns/vex.cdx.json",
			"--now", now, "-o", "sarif"}, exitFailed, "gate-payments.sarif"},
		{"gate forged", []string{"gate", "--policy", "testdata/policy/strict.yaml",
			"--key", "testdata/cosign/cosign.pub", "--digest", payments,
			"--payload", "testdata/cosign/payload-ledger-tampered.json", "--signature", "testdata/cosign/payload-ledger.sig",
			"--attestation", "testdata/cosign/attestation-ledger.jsonl", "--now", now}, exitFailed, "gate-forged.txt"},
		{"gate unsigned", []string{"gate", "--policy", "testdata/policy/strict.yaml", "--digest", ledger,
			"--sbom", "testdata/sbom/cyclonedx-1.6.json", "--now", now}, exitFailed, "gate-unsigned.txt"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, out, errOut := runAt(t, c.args...)
			if code != c.code {
				t.Fatalf("exit %d, want %d\nstderr: %s", code, c.code, errOut)
			}
			golden(t, c.golden, out)
		})
	}
}

func TestVerifyCommands(t *testing.T) {
	cases := []struct {
		args []string
		code int
		out  string
	}{
		{[]string{"verify-sig", "--key", "testdata/cosign/cosign.pub", "--digest", ledger,
			"--payload", "testdata/cosign/payload-ledger.json", "--signature", "testdata/cosign/payload-ledger.sig"}, exitOK, "PASS"},
		{[]string{"verify-sig", "--key", "testdata/cosign/other.pub", "--digest", ledger,
			"--payload", "testdata/cosign/payload-ledger.json", "--signature", "testdata/cosign/payload-ledger.sig"}, exitFailed, "SIG001"},
		{[]string{"verify-sig", "--key", "testdata/cosign/cosign.pub", "--digest", payments,
			"--payload", "testdata/cosign/payload-ledger.json", "--signature", "testdata/cosign/payload-ledger.sig"}, exitFailed, "SIG002"},
		{[]string{"verify-attestation", "--key", "testdata/cosign/cosign.pub", "--digest", ledger,
			"--attestation", "testdata/cosign/attestation-ledger.jsonl"}, exitOK, "PASS"},
		{[]string{"verify-attestation", "--key", "testdata/cosign/cosign.pub", "--digest", ledger,
			"--attestation", "testdata/cosign/attestation-spdx.jsonl"}, exitFailed, "ATT003"},
		{[]string{"verify-attestation", "--key", "testdata/cosign/cosign.pub", "--digest", ledger,
			"--attestation", "testdata/cosign/attestation-spdx.jsonl", "--type", "https://spdx.dev/Document"}, exitOK, "PASS"},
		// --fail-on critical lets a high finding through
		{[]string{"verify-attestation", "--key", "testdata/cosign/cosign.pub", "--digest", ledger,
			"--attestation", "testdata/cosign/attestation-spdx.jsonl", "--fail-on", "critical"}, exitOK, "ATT003"},
	}
	for _, c := range cases {
		code, out, errOut := runAt(t, c.args...)
		if code != c.code || !strings.Contains(out, c.out) {
			t.Errorf("%v: exit %d, output %q, stderr %q", c.args, code, out, errOut)
		}
	}
}

func TestPredicateOut(t *testing.T) {
	out := filepath.Join(t.TempDir(), "bom.json")
	code, _, errOut := runAt(t, "verify-attestation", "--key", "testdata/cosign/cosign.pub", "--digest", ledger,
		"--attestation", "testdata/cosign/attestation-ledger.jsonl", "--predicate-out", out)
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if !strings.Contains(errOut, "cyclonedx 1.6, 5 components") {
		t.Errorf("stderr %q", errOut)
	}
	// the extracted predicate can be fed back into check
	code, _, errOut = runAt(t, "check", "--policy", "testdata/policy/lenient.yaml", "--sbom", out, "--now", now)
	if code != exitOK {
		t.Errorf("exit %d: %s", code, errOut)
	}
}

func TestUsageAndInputErrors(t *testing.T) {
	cases := []struct {
		args []string
		code int
	}{
		{nil, exitUsage},
		{[]string{"frobnicate"}, exitUsage},
		{[]string{"check", "--policy", "testdata/policy/strict.yaml"}, exitUsage},
		{[]string{"check", "--sbom", "testdata/sbom/cyclonedx-1.5.json"}, exitUsage},
		{[]string{"check", "--policy", "testdata/policy/strict.yaml", "--sbom", "x", "-o", "xml"}, exitUsage},
		{[]string{"check", "--policy", "testdata/policy/strict.yaml", "--sbom", "x", "--fail-on", "severe"}, exitUsage},
		{[]string{"check", "--policy", "testdata/policy/strict.yaml", "--sbom", "x", "--now", "tomorrow"}, exitUsage},
		{[]string{"check", "--policy", "testdata/policy/strict.yaml", "--sbom", "testdata/sbom/missing.json"}, exitError},
		{[]string{"check", "--policy", "testdata/policy/bad-no-expiry.yaml", "--sbom", "testdata/sbom/cyclonedx-1.6.json"}, exitError},
		{[]string{"check", "--policy", "testdata/policy/strict.yaml", "--vulns", "testdata/vulns/unknown.json"}, exitError},
		{[]string{"verify-sig", "--key", "testdata/cosign/cosign.pub", "--digest", "sha256:abc",
			"--payload", "a", "--signature", "b"}, exitUsage},
		{[]string{"verify-sig", "--digest", ledger, "--payload", "a", "--signature", "b"}, exitUsage},
		{[]string{"verify-sig", "--key", "testdata/policy/strict.yaml", "--digest", ledger, "--payload", "a", "--signature", "b"}, exitError},
		{[]string{"gate", "--policy", "testdata/policy/strict.yaml", "--digest", ledger, "--payload", "a"}, exitUsage},
		{[]string{"gate", "--policy", "testdata/policy/strict.yaml", "--digest", ledger,
			"--attestation", "a", "--sbom", "b"}, exitUsage},
		{[]string{"gate", "--policy", "testdata/policy/strict.yaml", "--digest", ledger,
			"--attestation", "testdata/cosign/attestation-ledger.jsonl"}, exitUsage},
		{[]string{"version"}, exitOK},
	}
	for _, c := range cases {
		code, _, _ := runAt(t, c.args...)
		if code != c.code {
			t.Errorf("%v: exit %d, want %d", c.args, code, c.code)
		}
	}
}
