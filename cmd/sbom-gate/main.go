package main

import (
	"crypto/ecdsa"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/bhassan89/sbom-attestation-gate/internal/cosign"
	"github.com/bhassan89/sbom-attestation-gate/internal/gate"
	"github.com/bhassan89/sbom-attestation-gate/internal/policy"
	"github.com/bhassan89/sbom-attestation-gate/internal/report"
	"github.com/bhassan89/sbom-attestation-gate/internal/sbom"
	"github.com/bhassan89/sbom-attestation-gate/internal/severity"
	"github.com/bhassan89/sbom-attestation-gate/internal/vuln"
)

// Exit codes.
const (
	exitOK     = 0
	exitError  = 1 // an input could not be read or parsed
	exitUsage  = 2
	exitFailed = 3 // findings at or above --fail-on
)

// version is set with -ldflags "-X main.version=..." for release builds.
var version = ""

func getVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "check":
		return check(args[1:], stdout, stderr)
	case "verify-sig":
		return verifySig(args[1:], stdout, stderr)
	case "verify-attestation":
		return verifyAttestation(args[1:], stdout, stderr)
	case "gate":
		return runGate(args[1:], stdout, stderr)
	case "version", "--version":
		fmt.Fprintln(stdout, getVersion())
		return exitOK
	case "-h", "--help", "help":
		usage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		usage(stderr)
		return exitUsage
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `usage:
  sbom-gate check --policy p.yaml [--sbom bom.json] [--vulns report.json ...]
  sbom-gate verify-sig --key cosign.pub --payload payload.json --signature payload.sig --digest sha256:...
  sbom-gate verify-attestation --key cosign.pub --attestation att.jsonl --digest sha256:... [--predicate-out bom.json]
  sbom-gate gate --policy p.yaml --key cosign.pub --digest sha256:... [--payload f --signature f] [--attestation f | --sbom f] [--vulns f ...]

common flags: -o table|json|sarif, --fail-on low|medium|high|critical (default high)

exit codes: 0 pass, 1 input error, 2 usage error, 3 findings at or above --fail-on`)
}

// output holds the flags every subcommand shares.
type output struct {
	format string
	failOn string
	now    string
}

func (o *output) register(fs *flag.FlagSet) {
	fs.StringVar(&o.format, "o", "table", "output format: table, json, sarif")
	fs.StringVar(&o.failOn, "fail-on", "high", "exit 3 if any finding is at or above this severity")
	fs.StringVar(&o.now, "now", "", "evaluate as of this time (YYYY-MM-DD or RFC 3339), for reproducible runs")
}

func (o *output) validate() error {
	switch o.format {
	case "table", "json", "sarif":
	default:
		return fmt.Errorf("unknown output %q", o.format)
	}
	_, err := severity.Parse(o.failOn)
	return err
}

func (o *output) time() (time.Time, error) {
	if o.now == "" {
		return time.Now().UTC(), nil
	}
	if t, err := time.Parse("2006-01-02", o.now); err == nil {
		return t, nil
	}
	t, err := time.Parse(time.RFC3339, o.now)
	if err != nil {
		return time.Time{}, fmt.Errorf("--now: want YYYY-MM-DD or RFC 3339, got %q", o.now)
	}
	return t.UTC(), nil
}

// write prints findings and returns the exit code.
func (o *output) write(stdout, stderr io.Writer, fs []report.Finding, sarifURI string) int {
	report.Sort(fs)
	threshold, _ := severity.Parse(o.failOn)
	failed := report.Failed(fs, threshold)
	sum := report.Summarize(fs, !failed, threshold.String())
	var err error
	switch o.format {
	case "json":
		err = report.JSON(stdout, fs, sum)
	case "sarif":
		err = report.SARIF(stdout, fs, getVersion(), sarifURI)
	default:
		err = report.Table(stdout, fs, sum)
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}
	if failed {
		return exitFailed
	}
	return exitOK
}

func usageErr(stderr io.Writer, msg string) int {
	fmt.Fprintln(stderr, "error:", msg)
	return exitUsage
}

func inputErr(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "error:", err)
	return exitError
}

func loadVulns(paths []string) ([]vuln.Vulnerability, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	var reports [][]vuln.Vulnerability
	for _, p := range paths {
		vs, err := vuln.ParseFile(p)
		if err != nil {
			return nil, err
		}
		reports = append(reports, vs)
	}
	merged := vuln.Merge(reports...)
	if merged == nil {
		merged = []vuln.Vulnerability{}
	}
	return merged, nil
}

func check(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var out output
	out.register(fs)
	policyPath := fs.String("policy", "", "policy file (YAML)")
	sbomPath := fs.String("sbom", "", "CycloneDX or SPDX JSON SBOM")
	digest := fs.String("digest", "", "image digest; checked against the SBOM subject when it records one")
	var vulnPaths stringList
	fs.Var(&vulnPaths, "vulns", "Trivy, Grype or CycloneDX VEX JSON (repeatable)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := out.validate(); err != nil {
		return usageErr(stderr, err.Error())
	}
	if *policyPath == "" {
		return usageErr(stderr, "--policy is required")
	}
	if *sbomPath == "" && len(vulnPaths) == 0 {
		return usageErr(stderr, "give --sbom, --vulns or both")
	}
	now, err := out.time()
	if err != nil {
		return usageErr(stderr, err.Error())
	}
	pol, err := policy.Load(*policyPath)
	if err != nil {
		return inputErr(stderr, err)
	}
	in := policy.Input{DocSource: *sbomPath, Now: now, ImageDigest: normDigest(*digest)}
	if *sbomPath != "" {
		if in.Doc, err = sbom.ParseFile(*sbomPath); err != nil {
			return inputErr(stderr, err)
		}
	}
	if in.Vulns, err = loadVulns(vulnPaths); err != nil {
		return inputErr(stderr, err)
	}
	return out.write(stdout, stderr, pol.Evaluate(in), *policyPath)
}

func normDigest(d string) string {
	if d == "" {
		return ""
	}
	return cosign.NormalizeDigest(d)
}

func validDigest(d string) bool {
	d = cosign.NormalizeDigest(d)
	hex, ok := strings.CutPrefix(d, "sha256:")
	if !ok || len(hex) != 64 {
		return false
	}
	return strings.Trim(hex, "0123456789abcdef") == ""
}

func loadKey(stderr io.Writer, path string) (*ecdsa.PublicKey, int) {
	if path == "" {
		return nil, usageErr(stderr, "--key is required")
	}
	k, err := cosign.LoadPublicKeyFile(path)
	if err != nil {
		return nil, inputErr(stderr, err)
	}
	return k, exitOK
}

func verifySig(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-sig", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var out output
	out.register(fs)
	keyPath := fs.String("key", "", "cosign public key (PEM, ECDSA P-256)")
	var in gate.SignatureInput
	fs.StringVar(&in.PayloadPath, "payload", "", "simple signing payload (cosign download signature, or the payload of the .sig image)")
	fs.StringVar(&in.SignaturePath, "signature", "", "base64 signature over the payload")
	fs.StringVar(&in.Digest, "digest", "", "image manifest digest the signature must cover")
	fs.StringVar(&in.Reference, "reference", "", "repository the signature must name (optional)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := out.validate(); err != nil {
		return usageErr(stderr, err.Error())
	}
	if in.PayloadPath == "" || in.SignaturePath == "" {
		return usageErr(stderr, "--payload and --signature are required")
	}
	if !validDigest(in.Digest) {
		return usageErr(stderr, "--digest must be sha256:<64 hex>")
	}
	key, code := loadKey(stderr, *keyPath)
	if key == nil {
		return code
	}
	findings, err := gate.Signature(key, in)
	if err != nil {
		return inputErr(stderr, err)
	}
	if len(findings) == 0 {
		fmt.Fprintf(stderr, "verified signature for %s\n", cosign.NormalizeDigest(in.Digest))
	}
	return out.write(stdout, stderr, findings, in.PayloadPath)
}

func verifyAttestation(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-attestation", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var out output
	out.register(fs)
	keyPath := fs.String("key", "", "cosign public key (PEM, ECDSA P-256)")
	attPath := fs.String("attestation", "", "DSSE envelope(s), JSON or JSON lines")
	digest := fs.String("digest", "", "image manifest digest the attestation subject must include")
	predType := fs.String("type", cosign.CycloneDXPredicate, "required predicate type")
	predOut := fs.String("predicate-out", "", "write the verified SBOM predicate to this file")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := out.validate(); err != nil {
		return usageErr(stderr, err.Error())
	}
	if *attPath == "" {
		return usageErr(stderr, "--attestation is required")
	}
	if !validDigest(*digest) {
		return usageErr(stderr, "--digest must be sha256:<64 hex>")
	}
	key, code := loadKey(stderr, *keyPath)
	if key == nil {
		return code
	}
	res, err := gate.Attestation(key, *attPath, *digest, *predType)
	if err != nil {
		return inputErr(stderr, err)
	}
	if res.SBOM != nil {
		fmt.Fprintf(stderr, "verified attestation for %s: %s %s, %d components\n",
			cosign.NormalizeDigest(*digest), res.SBOM.Format, res.SBOM.SpecVersion, len(res.SBOM.Components))
		if *predOut != "" {
			if err := os.WriteFile(*predOut, res.Predicate, 0o644); err != nil {
				return inputErr(stderr, err)
			}
		}
	}
	return out.write(stdout, stderr, res.Findings, *attPath)
}

func runGate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var out output
	out.register(fs)
	policyPath := fs.String("policy", "", "policy file (YAML)")
	keyPath := fs.String("key", "", "cosign public key (PEM, ECDSA P-256)")
	digest := fs.String("digest", "", "image manifest digest being gated")
	var sig gate.SignatureInput
	fs.StringVar(&sig.PayloadPath, "payload", "", "simple signing payload")
	fs.StringVar(&sig.SignaturePath, "signature", "", "base64 signature over the payload")
	fs.StringVar(&sig.Reference, "reference", "", "repository the signature must name (optional)")
	attPath := fs.String("attestation", "", "DSSE envelope(s) carrying the SBOM")
	predType := fs.String("type", cosign.CycloneDXPredicate, "required predicate type")
	sbomPath := fs.String("sbom", "", "unsigned SBOM, when there is no attestation")
	var vulnPaths stringList
	fs.Var(&vulnPaths, "vulns", "Trivy, Grype or CycloneDX VEX JSON (repeatable)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := out.validate(); err != nil {
		return usageErr(stderr, err.Error())
	}
	if *policyPath == "" {
		return usageErr(stderr, "--policy is required")
	}
	if !validDigest(*digest) {
		return usageErr(stderr, "--digest must be sha256:<64 hex>")
	}
	if (sig.PayloadPath == "") != (sig.SignaturePath == "") {
		return usageErr(stderr, "--payload and --signature go together")
	}
	if *attPath != "" && *sbomPath != "" {
		return usageErr(stderr, "use --attestation or --sbom, not both")
	}
	now, err := out.time()
	if err != nil {
		return usageErr(stderr, err.Error())
	}
	pol, err := policy.Load(*policyPath)
	if err != nil {
		return inputErr(stderr, err)
	}
	target := cosign.NormalizeDigest(*digest)
	var key *ecdsa.PublicKey
	if sig.PayloadPath != "" || *attPath != "" {
		var code int
		if key, code = loadKey(stderr, *keyPath); key == nil {
			return code
		}
	}

	var findings []report.Finding
	if sig.PayloadPath != "" {
		sig.Digest = *digest
		f, err := gate.Signature(key, sig)
		if err != nil {
			return inputErr(stderr, err)
		}
		findings = append(findings, f...)
	} else if pol.Gate.RequireSignature {
		findings = append(findings, report.Finding{RuleID: "GATE001", Severity: severity.Critical, Target: target,
			Message: "policy requires an image signature, none given", Source: *policyPath})
	}

	in := policy.Input{Now: now, ImageDigest: target}
	switch {
	case *attPath != "":
		res, err := gate.Attestation(key, *attPath, *digest, *predType)
		if err != nil {
			return inputErr(stderr, err)
		}
		findings = append(findings, res.Findings...)
		in.Doc, in.DocSource = res.SBOM, *attPath
	case *sbomPath != "":
		if in.Doc, err = sbom.ParseFile(*sbomPath); err != nil {
			return inputErr(stderr, err)
		}
		in.DocSource = *sbomPath
	}
	if *attPath == "" && pol.Gate.RequireAttestation {
		findings = append(findings, report.Finding{RuleID: "GATE002", Severity: severity.Critical, Target: target,
			Message: "policy requires a signed SBOM attestation, none given", Source: *policyPath})
	}
	if in.Vulns, err = loadVulns(vulnPaths); err != nil {
		return inputErr(stderr, err)
	}
	findings = append(findings, pol.Evaluate(in)...)
	return out.write(stdout, stderr, findings, *policyPath)
}
