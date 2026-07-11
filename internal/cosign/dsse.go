package cosign

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	InTotoPayloadType = "application/vnd.in-toto+json"
	// CycloneDXPredicate is what cosign attest --type cyclonedx sets.
	CycloneDXPredicate = "https://cyclonedx.org/bom"
	SPDXPredicate      = "https://spdx.dev/Document"
)

// Envelope is a DSSE envelope as written by cosign attest and printed by
// cosign verify-attestation.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// Statement is an in-toto v0.1 or v1 statement.
type Statement struct {
	Type          string          `json:"_type"`
	Subject       []Subject       `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

var (
	ErrEnvelope       = errors.New("malformed attestation")
	ErrSubjectDigest  = errors.New("attestation subject does not include the image digest")
	ErrPredicateType  = errors.New("unexpected predicate type")
	statementTypes    = map[string]bool{"https://in-toto.io/Statement/v0.1": true, "https://in-toto.io/Statement/v1": true}
	errNoSignatures   = errors.New("envelope has no signatures")
	errPayloadEncoded = errors.New("payload is not base64")
)

// PAE is the DSSE pre-authentication encoding. Signing the encoding rather
// than the payload binds the payload type into the signature, so a payload
// cannot be replayed under another type.
//
//	"DSSEv1" SP LEN(type) SP type SP LEN(body) SP body
func PAE(payloadType string, body []byte) []byte {
	var b bytes.Buffer
	b.WriteString("DSSEv1 ")
	b.WriteString(strconv.Itoa(len(payloadType)))
	b.WriteByte(' ')
	b.WriteString(payloadType)
	b.WriteByte(' ')
	b.WriteString(strconv.Itoa(len(body)))
	b.WriteByte(' ')
	b.Write(body)
	return b.Bytes()
}

// Verify returns the decoded payload when at least one signature verifies
// over PAE(payloadType, payload).
func (e *Envelope) Verify(pub *ecdsa.PublicKey) ([]byte, error) {
	body, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEnvelope, errPayloadEncoded)
	}
	if len(e.Signatures) == 0 {
		return nil, fmt.Errorf("%w: %v", ErrBadSignature, errNoSignatures)
	}
	pae := PAE(e.PayloadType, body)
	for _, s := range e.Signatures {
		if VerifyBlob(pub, pae, []byte(s.Sig)) == nil {
			return body, nil
		}
	}
	return nil, ErrBadSignature
}

// ReadEnvelopes accepts one envelope as JSON, or several as JSON lines (the
// output of cosign verify-attestation and cosign download attestation).
func ReadEnvelopes(data []byte) ([]Envelope, error) {
	var out []Envelope
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var e Envelope
		if err := json.Unmarshal(line, &e); err != nil {
			// Not JSON lines; try the whole input as one document.
			var single Envelope
			if err2 := json.Unmarshal(data, &single); err2 != nil {
				return nil, fmt.Errorf("%w: %v", ErrEnvelope, err)
			}
			return []Envelope{single}, nil
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no envelopes", ErrEnvelope)
	}
	return out, nil
}

// VerifyAttestation verifies the envelope signature, then checks that the
// payload is an in-toto statement with the wanted predicate type whose
// subject includes wantDigest. The statement is returned when the signature
// verified, even if a later check failed, so callers can report it.
func VerifyAttestation(pub *ecdsa.PublicKey, e Envelope, wantDigest, wantPredicate string) (*Statement, error) {
	body, err := e.Verify(pub)
	if err != nil {
		return nil, err
	}
	if e.PayloadType != InTotoPayloadType {
		return nil, fmt.Errorf("%w: payloadType %q", ErrEnvelope, e.PayloadType)
	}
	var st Statement
	if err := json.Unmarshal(body, &st); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEnvelope, err)
	}
	if !statementTypes[st.Type] {
		return nil, fmt.Errorf("%w: _type %q", ErrEnvelope, st.Type)
	}
	if wantPredicate != "" && st.PredicateType != wantPredicate {
		return &st, fmt.Errorf("%w: %q, want %q", ErrPredicateType, st.PredicateType, wantPredicate)
	}
	want := NormalizeDigest(wantDigest)
	alg, hex, _ := strings.Cut(want, ":")
	for _, s := range st.Subject {
		if strings.EqualFold(s.Digest[alg], hex) {
			return &st, nil
		}
	}
	var have []string
	for _, s := range st.Subject {
		if d, ok := s.Digest["sha256"]; ok {
			have = append(have, "sha256:"+d)
		}
	}
	return &st, fmt.Errorf("%w: want %s, statement has %s", ErrSubjectDigest, want, strings.Join(have, ", "))
}

// SignEnvelope builds a signed envelope, for fixtures.
func SignEnvelope(priv *ecdsa.PrivateKey, keyID, payloadType string, body []byte) (*Envelope, error) {
	sig, err := SignBlob(priv, PAE(payloadType, body))
	if err != nil {
		return nil, err
	}
	return &Envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(body),
		Signatures:  []Signature{{KeyID: keyID, Sig: sig}},
	}, nil
}
