package gate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/bhassan89/sbom-attestation-gate/internal/cosign"
)

func signWithNewKey(t *testing.T, data []byte) (*ecdsa.PublicKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := cosign.SignBlob(k, data)
	if err != nil {
		t.Fatal(err)
	}
	return &k.PublicKey, sig
}
