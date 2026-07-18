package gate

import (
	"crypto/ecdsa"
	"os"
	"path/filepath"
	"testing"

	"github.com/bhassan89/sbom-attestation-gate/internal/cosign"
)

const (
	dir            = "../../testdata/cosign/"
	ledgerDigest   = "sha256:4a3c7e0f5b9d2a1e8c6f0b3d7a5e9c1f2b4d6a8c0e2f4a6b8d0c2e4f6a8b0c2d"
	paymentsDigest = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
)

func pub(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	k, err := cosign.LoadPublicKeyFile(dir + "cosign.pub")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSignature(t *testing.T) {
	cases := []struct {
		payload, sig, digest, ref string
		want                      string
	}{
		{"payload-ledger.json", "payload-ledger.sig", ledgerDigest, "", ""},
		{"payload-ledger.json", "payload-ledger.sig", ledgerDigest, "ghcr.io/example/ledger:1.4.0", ""},
		{"payload-ledger-tampered.json", "payload-ledger.sig", paymentsDigest, "", "SIG001"},
		{"payload-payments.json", "payload-payments.sig", ledgerDigest, "", "SIG002"},
		{"payload-ledger.json", "payload-ledger.sig", ledgerDigest, "ghcr.io/example/payments-api", "SIG003"},
	}
	for _, c := range cases {
		fs, err := Signature(pub(t), SignatureInput{PayloadPath: dir + c.payload, SignaturePath: dir + c.sig, Digest: c.digest, Reference: c.ref})
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if len(fs) == 1 {
			got = fs[0].RuleID
		} else if len(fs) > 1 {
			t.Fatalf("%+v", fs)
		}
		if got != c.want {
			t.Errorf("%s/%s/%s: got %q want %q", c.payload, c.digest[:12], c.ref, got, c.want)
		}
	}
}

func TestSignatureNotSimpleSigning(t *testing.T) {
	// a validly signed blob that is not a simple signing payload
	tmp := t.TempDir()
	payload := filepath.Join(tmp, "p.json")
	if err := os.WriteFile(payload, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	// sign with a throwaway key and verify with it
	k, sig := signWithNewKey(t, []byte("{}"))
	sigPath := filepath.Join(tmp, "p.sig")
	if err := os.WriteFile(sigPath, []byte(sig), 0o644); err != nil {
		t.Fatal(err)
	}
	fs, err := Signature(k, SignatureInput{PayloadPath: payload, SignaturePath: sigPath, Digest: ledgerDigest})
	if err != nil || len(fs) != 1 || fs[0].RuleID != "SIG004" {
		t.Fatalf("%v %+v", err, fs)
	}
}

func TestSignatureMissingFile(t *testing.T) {
	if _, err := Signature(pub(t), SignatureInput{PayloadPath: dir + "nope", SignaturePath: dir + "nope"}); err == nil {
		t.Error("expected error")
	}
}

func TestAttestation(t *testing.T) {
	cases := []struct {
		file, digest, pred string
		want               string
	}{
		{"attestation-ledger.jsonl", ledgerDigest, cosign.CycloneDXPredicate, ""},
		{"attestation-other-key.jsonl", ledgerDigest, cosign.CycloneDXPredicate, "ATT001"},
		{"attestation-ledger.jsonl", paymentsDigest, cosign.CycloneDXPredicate, "ATT002"},
		{"attestation-spdx.jsonl", ledgerDigest, cosign.CycloneDXPredicate, "ATT003"},
		{"payload-ledger.json", ledgerDigest, cosign.CycloneDXPredicate, "ATT001"},
	}
	for _, c := range cases {
		res, err := Attestation(pub(t), dir+c.file, c.digest, c.pred)
		if err != nil {
			t.Fatal(err)
		}
		if c.want == "" {
			if len(res.Findings) != 0 || res.SBOM == nil || len(res.SBOM.Components) != 5 {
				t.Errorf("%s: %+v", c.file, res)
			}
			continue
		}
		if len(res.Findings) != 1 || res.Findings[0].RuleID != c.want || res.SBOM != nil {
			t.Errorf("%s: got %+v, want %s", c.file, res.Findings, c.want)
		}
	}
}

func TestAttestationSPDXPredicate(t *testing.T) {
	res, err := Attestation(pub(t), dir+"attestation-spdx.jsonl", ledgerDigest, cosign.SPDXPredicate)
	if err != nil || len(res.Findings) != 0 || res.SBOM == nil || res.SBOM.Format != "spdx" {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestAttestationOneGoodEnvelopeIsEnough(t *testing.T) {
	bad, _ := os.ReadFile(dir + "attestation-other-key.jsonl")
	good, _ := os.ReadFile(dir + "attestation-ledger.jsonl")
	path := filepath.Join(t.TempDir(), "both.jsonl")
	if err := os.WriteFile(path, append(bad, good...), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Attestation(pub(t), path, ledgerDigest, cosign.CycloneDXPredicate)
	if err != nil || len(res.Findings) != 0 || res.SBOM == nil {
		t.Fatalf("%v %+v", err, res)
	}
	// both bad: findings are numbered per envelope
	if err := os.WriteFile(path, append(bad, bad...), 0o644); err != nil {
		t.Fatal(err)
	}
	res, _ = Attestation(pub(t), path, ledgerDigest, cosign.CycloneDXPredicate)
	if len(res.Findings) != 2 || res.Findings[1].Message[:10] != "envelope 2" {
		t.Fatalf("%+v", res.Findings)
	}
}

func TestAttestationGarbage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(path, []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Attestation(pub(t), path, ledgerDigest, cosign.CycloneDXPredicate)
	if err != nil || len(res.Findings) != 1 || res.Findings[0].RuleID != "ATT004" {
		t.Fatalf("%v %+v", err, res)
	}
}
