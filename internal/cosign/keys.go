// Package cosign verifies cosign image signatures and in-toto attestations
// offline, with a public key and the standard library only.
//
// It covers key-based signing (cosign generate-key-pair, KMS keys exported
// as PEM). Keyless signing with Fulcio certificates and Rekor inclusion
// proofs is out of scope; see the README.
package cosign

//go:generate go run ../../hack/genfixtures -out ../../testdata/cosign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

// LoadPublicKey reads a PEM "PUBLIC KEY" block (as written by cosign
// generate-key-pair) and requires ECDSA P-256, the cosign default.
func LoadPublicKey(data []byte) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block in public key")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("PEM block is %q, want PUBLIC KEY", block.Type)
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	ec, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is %T, only ECDSA P-256 is supported", key)
	}
	if ec.Curve != elliptic.P256() {
		return nil, fmt.Errorf("public key curve is %s, want P-256", ec.Curve.Params().Name)
	}
	return ec, nil
}

func LoadPublicKeyFile(path string) (*ecdsa.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := LoadPublicKey(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// MarshalPublicKey encodes a key the way cosign writes cosign.pub.
func MarshalPublicKey(k *ecdsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

var ErrBadSignature = errors.New("signature does not verify")

// decodeSig accepts the base64 text cosign stores in the signature
// annotation and in --output-signature files, or raw DER.
func decodeSig(sig []byte) ([]byte, error) {
	s := strings.TrimSpace(string(sig))
	if s == "" {
		return nil, errors.New("empty signature")
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if len(sig) > 0 && sig[0] == 0x30 {
		return sig, nil
	}
	return nil, errors.New("signature is neither base64 nor DER")
}

// VerifyBlob checks an ASN.1 ECDSA signature over sha256(data).
func VerifyBlob(pub *ecdsa.PublicKey, data, sig []byte) error {
	der, err := decodeSig(sig)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	sum := sha256.Sum256(data)
	if !ecdsa.VerifyASN1(pub, sum[:], der) {
		return ErrBadSignature
	}
	return nil
}

// SignBlob is the counterpart of VerifyBlob. It is used to generate test
// fixtures; the gate itself never signs anything.
func SignBlob(priv *ecdsa.PrivateKey, data []byte) (string, error) {
	sum := sha256.Sum256(data)
	der, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// NormalizeDigest lowercases a digest and adds the sha256: prefix if it is a
// bare hex string.
func NormalizeDigest(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	if !strings.Contains(d, ":") && len(d) == 64 {
		d = "sha256:" + d
	}
	return d
}
