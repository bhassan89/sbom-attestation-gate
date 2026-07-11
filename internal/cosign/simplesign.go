package cosign

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// SimpleSigningType is critical.type in every cosign image signature payload.
const SimpleSigningType = "cosign container image signature"

// SimpleSigning is the payload cosign signs for an image (the "simple
// signing" format from containers/image). The signature covers these exact
// bytes, so the payload must be verified before it is parsed or trusted.
type SimpleSigning struct {
	Critical struct {
		Identity struct {
			DockerReference string `json:"docker-reference"`
		} `json:"identity"`
		Image struct {
			DockerManifestDigest string `json:"docker-manifest-digest"`
		} `json:"image"`
		Type string `json:"type"`
	} `json:"critical"`
	Optional map[string]any `json:"optional"`
}

var (
	ErrPayload           = errors.New("not a cosign simple signing payload")
	ErrDigestMismatch    = errors.New("signed digest does not match")
	ErrReferenceMismatch = errors.New("signed reference does not match")
)

// VerifySimpleSigning checks the signature over payload first, then that the
// payload names wantDigest and, if wantRef is not empty, that repository.
// The returned payload is only non-nil when the signature verified.
func VerifySimpleSigning(pub *ecdsa.PublicKey, payload, sig []byte, wantDigest, wantRef string) (*SimpleSigning, error) {
	if err := VerifyBlob(pub, payload, sig); err != nil {
		return nil, err
	}
	var p SimpleSigning
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPayload, err)
	}
	if p.Critical.Type != SimpleSigningType {
		return &p, fmt.Errorf("%w: critical.type is %q", ErrPayload, p.Critical.Type)
	}
	got := NormalizeDigest(p.Critical.Image.DockerManifestDigest)
	if got != NormalizeDigest(wantDigest) {
		return &p, fmt.Errorf("%w: payload has %s, want %s", ErrDigestMismatch, got, NormalizeDigest(wantDigest))
	}
	if wantRef != "" && repository(p.Critical.Identity.DockerReference) != repository(wantRef) {
		return &p, fmt.Errorf("%w: payload has %q, want %q", ErrReferenceMismatch,
			p.Critical.Identity.DockerReference, repository(wantRef))
	}
	return &p, nil
}

// repository strips a tag or digest from an image reference:
// ghcr.io/a/b:1.0 and ghcr.io/a/b@sha256:... both give ghcr.io/a/b.
func repository(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	return strings.ToLower(ref)
}

// NewSimpleSigning builds a payload the way cosign does, for fixtures.
func NewSimpleSigning(ref, digest string) ([]byte, error) {
	var p SimpleSigning
	p.Critical.Identity.DockerReference = ref
	p.Critical.Image.DockerManifestDigest = digest
	p.Critical.Type = SimpleSigningType
	return json.Marshal(p)
}
