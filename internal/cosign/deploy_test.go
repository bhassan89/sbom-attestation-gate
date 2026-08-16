package cosign

import (
	"bytes"
	"os"
	"testing"

	"gopkg.in/yaml.v3"
)

// The Kyverno policy embeds the test public key. If the fixtures are
// regenerated the key changes, and the policy has to be updated with it.
func TestKyvernoPolicyKey(t *testing.T) {
	data, err := os.ReadFile("../../deploy/kyverno/verify-sbom-attestation.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("policy is not valid YAML: %v", err)
	}
	if doc["kind"] != "ClusterPolicy" {
		t.Fatalf("kind %v", doc["kind"])
	}
	want, err := os.ReadFile("../../testdata/cosign/cosign.pub")
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, c := range v {
				if s, ok := c.(string); ok && k == "publicKeys" {
					keys = append(keys, s)
				}
				walk(c)
			}
		case []any:
			for _, c := range v {
				walk(c)
			}
		}
	}
	walk(doc)
	if len(keys) != 2 {
		t.Fatalf("found %d publicKeys entries, want 2 (image and attestation)", len(keys))
	}
	for _, k := range keys {
		if _, err := LoadPublicKey([]byte(k)); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(bytes.TrimSpace([]byte(k)), bytes.TrimSpace(want)) {
			t.Error("Kyverno policy key differs from testdata/cosign/cosign.pub; copy the new key in after go generate")
		}
	}
}
