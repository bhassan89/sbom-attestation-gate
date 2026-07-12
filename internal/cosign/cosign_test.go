package cosign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"testing"
)

const (
	ledgerDigest   = "sha256:4a3c7e0f5b9d2a1e8c6f0b3d7a5e9c1f2b4d6a8c0e2f4a6b8d0c2e4f6a8b0c2d"
	paymentsDigest = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../../testdata/cosign/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func key(t *testing.T, name string) *ecdsa.PublicKey {
	t.Helper()
	k, err := LoadPublicKey(read(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestPAE(t *testing.T) {
	// Example from the DSSE protocol spec.
	got := string(PAE("http://example.com/HelloWorld", []byte("hello world")))
	want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
	if got != want {
		t.Errorf("got %q", got)
	}
	if got := string(PAE("", nil)); got != "DSSEv1 0  0 " {
		t.Errorf("empty: %q", got)
	}
}

func TestLoadPublicKey(t *testing.T) {
	key(t, "cosign.pub")
	if _, err := LoadPublicKey([]byte("not pem")); err == nil {
		t.Error("expected error")
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	pem, _ := MarshalPublicKey(&p384.PublicKey)
	if _, err := LoadPublicKey(pem); err == nil || !strings.Contains(err.Error(), "P-256") {
		t.Errorf("P-384 accepted: %v", err)
	}
}

func TestVerifySimpleSigning(t *testing.T) {
	pub := key(t, "cosign.pub")
	payload, sig := read(t, "payload-ledger.json"), read(t, "payload-ledger.sig")

	p, err := VerifySimpleSigning(pub, payload, sig, ledgerDigest, "ghcr.io/example/ledger:1.4.0")
	if err != nil {
		t.Fatal(err)
	}
	if p.Critical.Identity.DockerReference != "ghcr.io/example/ledger" {
		t.Errorf("%+v", p)
	}
	// bare hex digest is accepted
	if _, err := VerifySimpleSigning(pub, payload, sig, strings.TrimPrefix(ledgerDigest, "sha256:"), ""); err != nil {
		t.Error(err)
	}

	cases := []struct {
		name    string
		pub     *ecdsa.PublicKey
		payload []byte
		digest  string
		ref     string
		want    error
	}{
		{"other key", key(t, "other.pub"), payload, ledgerDigest, "", ErrBadSignature},
		{"tampered payload", pub, read(t, "payload-ledger-tampered.json"), paymentsDigest, "", ErrBadSignature},
		{"other image", pub, payload, paymentsDigest, "", ErrDigestMismatch},
		{"other repo", pub, payload, ledgerDigest, "ghcr.io/example/payments-api", ErrReferenceMismatch},
	}
	for _, c := range cases {
		_, err := VerifySimpleSigning(c.pub, c.payload, sig, c.digest, c.ref)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func TestVerifyBlobRawDER(t *testing.T) {
	pub := key(t, "cosign.pub")
	der, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(read(t, "payload-ledger.sig"))))
	if err := VerifyBlob(pub, read(t, "payload-ledger.json"), der); err != nil {
		t.Errorf("raw DER signature: %v", err)
	}
	if err := VerifyBlob(pub, []byte("x"), []byte("")); !errors.Is(err, ErrBadSignature) {
		t.Errorf("empty signature: %v", err)
	}
}

func TestPayloadTypeChecked(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	payload := []byte(`{"critical":{"type":"atomic container signature","image":{"docker-manifest-digest":"` + ledgerDigest + `"}}}`)
	sig, _ := SignBlob(priv, payload)
	if _, err := VerifySimpleSigning(&priv.PublicKey, payload, []byte(sig), ledgerDigest, ""); !errors.Is(err, ErrPayload) {
		t.Errorf("got %v", err)
	}
}

func envelope(t *testing.T, name string) Envelope {
	t.Helper()
	es, err := ReadEnvelopes(read(t, name))
	if err != nil || len(es) != 1 {
		t.Fatalf("%v %d", err, len(es))
	}
	return es[0]
}

func TestVerifyAttestation(t *testing.T) {
	pub := key(t, "cosign.pub")
	st, err := VerifyAttestation(pub, envelope(t, "attestation-ledger.jsonl"), ledgerDigest, CycloneDXPredicate)
	if err != nil {
		t.Fatal(err)
	}
	if st.Subject[0].Name != "ghcr.io/example/ledger" || len(st.Predicate) == 0 {
		t.Errorf("%+v", st)
	}

	cases := []struct {
		file, digest, pred string
		want               error
	}{
		{"attestation-other-key.jsonl", ledgerDigest, CycloneDXPredicate, ErrBadSignature},
		{"attestation-ledger.jsonl", paymentsDigest, CycloneDXPredicate, ErrSubjectDigest},
		{"attestation-spdx.jsonl", ledgerDigest, CycloneDXPredicate, ErrPredicateType},
	}
	for _, c := range cases {
		_, err := VerifyAttestation(pub, envelope(t, c.file), c.digest, c.pred)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.file, err, c.want)
		}
	}
}

func TestPayloadTypeBoundBySignature(t *testing.T) {
	pub := key(t, "cosign.pub")
	e := envelope(t, "attestation-ledger.jsonl")
	e.PayloadType = "application/json"
	if _, err := e.Verify(pub); !errors.Is(err, ErrBadSignature) {
		t.Errorf("changing payloadType must break the signature, got %v", err)
	}
	e = envelope(t, "attestation-ledger.jsonl")
	e.Signatures = nil
	if _, err := e.Verify(pub); !errors.Is(err, ErrBadSignature) {
		t.Errorf("no signatures: %v", err)
	}
}

func TestWrongPayloadTypeSigned(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	e, _ := SignEnvelope(priv, "", "application/json", []byte(`{}`))
	if _, err := VerifyAttestation(&priv.PublicKey, *e, ledgerDigest, ""); !errors.Is(err, ErrEnvelope) {
		t.Errorf("got %v", err)
	}
	e, _ = SignEnvelope(priv, "", InTotoPayloadType, []byte(`{"_type":"something-else"}`))
	if _, err := VerifyAttestation(&priv.PublicKey, *e, ledgerDigest, ""); !errors.Is(err, ErrEnvelope) {
		t.Errorf("got %v", err)
	}
}

func TestReadEnvelopes(t *testing.T) {
	lines := string(read(t, "attestation-other-key.jsonl")) + "\n" + string(read(t, "attestation-ledger.jsonl"))
	es, err := ReadEnvelopes([]byte(lines))
	if err != nil || len(es) != 2 {
		t.Fatalf("%v %d", err, len(es))
	}
	pretty := "{\n  \"payloadType\": \"x\",\n  \"payload\": \"e30=\",\n  \"signatures\": []\n}\n"
	es, err = ReadEnvelopes([]byte(pretty))
	if err != nil || len(es) != 1 || es[0].PayloadType != "x" {
		t.Fatalf("pretty printed: %v %+v", err, es)
	}
	if _, err := ReadEnvelopes([]byte("garbage")); !errors.Is(err, ErrEnvelope) {
		t.Errorf("got %v", err)
	}
	if _, err := ReadEnvelopes([]byte("\n\n")); !errors.Is(err, ErrEnvelope) {
		t.Errorf("got %v", err)
	}
}

func TestRepository(t *testing.T) {
	for in, want := range map[string]string{
		"ghcr.io/a/b":                 "ghcr.io/a/b",
		"ghcr.io/a/b:1.0":             "ghcr.io/a/b",
		"ghcr.io/a/b@sha256:abc":      "ghcr.io/a/b",
		"localhost:5000/b:latest":     "localhost:5000/b",
		"localhost:5000/b@sha256:abc": "localhost:5000/b",
	} {
		if got := repository(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}
