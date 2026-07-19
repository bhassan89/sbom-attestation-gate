// Command genfixtures writes the signed test fixtures in testdata/cosign:
// a fresh ECDSA P-256 key pair, cosign simple signing payloads and DSSE
// in-toto attestations carrying the SBOMs from testdata/sbom.
//
// The private key is thrown away after signing; only the public keys are
// written. Signatures change on every run (ECDSA is randomised), the golden
// outputs do not, because they never include signature bytes.
//
//	go generate ./internal/cosign
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/bhassan89/sbom-attestation-gate/internal/cosign"
)

const (
	ledgerRef      = "ghcr.io/example/ledger"
	ledgerDigest   = "sha256:4a3c7e0f5b9d2a1e8c6f0b3d7a5e9c1f2b4d6a8c0e2f4a6b8d0c2e4f6a8b0c2d"
	paymentsRef    = "ghcr.io/example/payments-api"
	paymentsDigest = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
)

func main() {
	out := flag.String("out", "testdata/cosign", "output directory")
	sbomDir := flag.String("sbom", "", "directory with the SBOM fixtures (default: ../sbom next to -out)")
	flag.Parse()
	if *sbomDir == "" {
		*sbomDir = filepath.Join(*out, "..", "sbom")
	}
	if err := run(*out, *sbomDir); err != nil {
		log.Fatal(err)
	}
}

func run(out, sbomDir string) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	w := writer{dir: out}
	w.pub("cosign.pub", &key.PublicKey)
	w.pub("other.pub", &other.PublicKey)

	// Image signatures.
	ledger := w.payload("payload-ledger.json", ledgerRef, ledgerDigest)
	w.sign("payload-ledger.sig", key, ledger)
	payments := w.payload("payload-payments.json", paymentsRef, paymentsDigest)
	w.sign("payload-payments.sig", key, payments)
	// The ledger signature next to a payload edited to point at another
	// digest: the signature no longer matches.
	w.payload("payload-ledger-tampered.json", ledgerRef, paymentsDigest)

	// Attestations.
	cdx16 := w.read(filepath.Join(sbomDir, "cyclonedx-1.6.json"))
	cdx15 := w.read(filepath.Join(sbomDir, "cyclonedx-1.5.json"))
	spdx := w.read(filepath.Join(sbomDir, "spdx-2.3.json"))
	w.attest("attestation-ledger.jsonl", key, ledgerRef, ledgerDigest, cosign.CycloneDXPredicate, cdx16)
	w.attest("attestation-payments.jsonl", key, paymentsRef, paymentsDigest, cosign.CycloneDXPredicate, cdx15)
	w.attest("attestation-spdx.jsonl", key, ledgerRef, ledgerDigest, cosign.SPDXPredicate, spdx)
	// Signed by the other key: does not verify under cosign.pub.
	w.attest("attestation-other-key.jsonl", other, ledgerRef, ledgerDigest, cosign.CycloneDXPredicate, cdx16)

	return w.err
}

type writer struct {
	dir string
	err error
}

func (w *writer) write(name string, data []byte) {
	if w.err != nil {
		return
	}
	w.err = os.WriteFile(filepath.Join(w.dir, name), data, 0o644)
}

func (w *writer) read(path string) []byte {
	if w.err != nil {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		w.err = err
	}
	return data
}

func (w *writer) pub(name string, k *ecdsa.PublicKey) {
	b, err := cosign.MarshalPublicKey(k)
	if err != nil {
		w.err = err
		return
	}
	w.write(name, b)
}

func (w *writer) payload(name, ref, digest string) []byte {
	b, err := cosign.NewSimpleSigning(ref, digest)
	if err != nil {
		w.err = err
		return nil
	}
	w.write(name, b)
	return b
}

func (w *writer) sign(name string, k *ecdsa.PrivateKey, data []byte) {
	sig, err := cosign.SignBlob(k, data)
	if err != nil {
		w.err = err
		return
	}
	w.write(name, []byte(sig))
}

func (w *writer) attest(name string, k *ecdsa.PrivateKey, ref, digest, predicateType string, predicate []byte) {
	if w.err != nil {
		return
	}
	alg, hex := digest[:6], digest[7:]
	st := cosign.Statement{
		Type:          "https://in-toto.io/Statement/v0.1",
		Subject:       []cosign.Subject{{Name: ref, Digest: map[string]string{alg: hex}}},
		PredicateType: predicateType,
		Predicate:     json.RawMessage(compact(predicate)),
	}
	body, err := json.Marshal(st)
	if err != nil {
		w.err = err
		return
	}
	env, err := cosign.SignEnvelope(k, "", cosign.InTotoPayloadType, body)
	if err != nil {
		w.err = err
		return
	}
	line, err := json.Marshal(env)
	if err != nil {
		w.err = err
		return
	}
	w.write(name, append(line, '\n'))
}

func compact(b []byte) []byte {
	var buf bytes.Buffer
	if err := json.Compact(&buf, b); err != nil {
		panic(fmt.Sprintf("predicate is not JSON: %v", err))
	}
	return buf.Bytes()
}
