// Package gate turns signature and attestation verification results into
// findings, so the CLI can report them next to policy findings.
package gate

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"os"

	"github.com/bhassan89/sbom-attestation-gate/internal/cosign"
	"github.com/bhassan89/sbom-attestation-gate/internal/report"
	"github.com/bhassan89/sbom-attestation-gate/internal/sbom"
	"github.com/bhassan89/sbom-attestation-gate/internal/severity"
)

// SignatureInput names the files for one cosign image signature.
type SignatureInput struct {
	PayloadPath   string
	SignaturePath string
	Digest        string
	// Reference is optional; when set, the signed repository must match.
	Reference string
}

// Signature verifies a simple signing payload. A returned error means the
// inputs could not be read at all; verification failures are findings.
func Signature(pub *ecdsa.PublicKey, in SignatureInput) ([]report.Finding, error) {
	payload, err := os.ReadFile(in.PayloadPath)
	if err != nil {
		return nil, err
	}
	sig, err := os.ReadFile(in.SignaturePath)
	if err != nil {
		return nil, err
	}
	target := cosign.NormalizeDigest(in.Digest)
	_, verr := cosign.VerifySimpleSigning(pub, payload, sig, in.Digest, in.Reference)
	if verr == nil {
		return nil, nil
	}
	f := report.Finding{Target: target, Message: verr.Error(), Source: in.PayloadPath}
	switch {
	case errors.Is(verr, cosign.ErrBadSignature):
		f.RuleID, f.Severity = "SIG001", severity.Critical
		f.Source = in.SignaturePath
	case errors.Is(verr, cosign.ErrDigestMismatch):
		f.RuleID, f.Severity = "SIG002", severity.Critical
	case errors.Is(verr, cosign.ErrReferenceMismatch):
		f.RuleID, f.Severity = "SIG003", severity.High
	default:
		f.RuleID, f.Severity = "SIG004", severity.Critical
	}
	return []report.Finding{f}, nil
}

// AttestationResult is the outcome of checking an attestation file. SBOM is
// the parsed predicate of the first envelope that passed every check.
type AttestationResult struct {
	Findings  []report.Finding
	SBOM      *sbom.Document
	Predicate []byte
}

// Attestation checks every envelope in path (cosign can attach several) and
// accepts the attestation if at least one verifies, is about the digest and
// has the wanted predicate type with a parseable SBOM. When none does, the
// findings from every envelope are returned.
func Attestation(pub *ecdsa.PublicKey, path, digest, predicateType string) (*AttestationResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	target := cosign.NormalizeDigest(digest)
	envs, err := cosign.ReadEnvelopes(data)
	if err != nil {
		return &AttestationResult{Findings: []report.Finding{{
			RuleID: "ATT004", Severity: severity.Critical, Target: target, Message: err.Error(), Source: path,
		}}}, nil
	}
	res := &AttestationResult{}
	for i, e := range envs {
		add := func(rule string, sev severity.Level, msg string) {
			if len(envs) > 1 {
				msg = fmt.Sprintf("envelope %d: %s", i+1, msg)
			}
			res.Findings = append(res.Findings, report.Finding{RuleID: rule, Severity: sev, Target: target, Message: msg, Source: path})
		}
		st, verr := cosign.VerifyAttestation(pub, e, digest, predicateType)
		switch {
		case verr == nil:
		case errors.Is(verr, cosign.ErrBadSignature):
			add("ATT001", severity.Critical, verr.Error())
			continue
		case errors.Is(verr, cosign.ErrSubjectDigest):
			add("ATT002", severity.Critical, verr.Error())
			continue
		case errors.Is(verr, cosign.ErrPredicateType):
			add("ATT003", severity.High, verr.Error())
			continue
		default:
			add("ATT004", severity.Critical, verr.Error())
			continue
		}
		doc, perr := sbom.Parse(st.Predicate)
		if perr != nil {
			add("ATT003", severity.High, "predicate is not a supported SBOM: "+perr.Error())
			continue
		}
		// One good envelope is enough; drop findings from the others.
		return &AttestationResult{SBOM: doc, Predicate: st.Predicate}, nil
	}
	return res, nil
}
