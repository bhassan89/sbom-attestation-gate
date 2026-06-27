package license

import (
	"reflect"
	"testing"
)

func TestBanned(t *testing.T) {
	set := NewSet([]string{"AGPL-3.0-only", "SSPL-1.0", "GPL-3.0-only"})
	tests := []struct {
		exprs []string
		want  []string
	}{
		{[]string{"MIT"}, []string{}},
		{[]string{"AGPL-3.0-only"}, []string{"AGPL-3.0-only"}},
		{[]string{"agpl-3.0-only"}, []string{"agpl-3.0-only"}},
		{[]string{"SSPL-1.0 OR Apache-2.0"}, []string{}},
		{[]string{"SSPL-1.0 OR AGPL-3.0-only"}, []string{"AGPL-3.0-only", "SSPL-1.0"}},
		{[]string{"MIT AND SSPL-1.0"}, []string{"SSPL-1.0"}},
		{[]string{"(AGPL-3.0-only OR LicenseRef-acme-commercial) AND MIT"}, []string{}},
		{[]string{"MIT OR Apache-2.0 AND GPL-3.0-only"}, []string{}},
		{[]string{"(MIT OR Apache-2.0) AND GPL-3.0-only"}, []string{"GPL-3.0-only"}},
		{[]string{"GPL-3.0-only WITH GCC-exception-3.1"}, []string{"GPL-3.0-only"}},
		{[]string{"MIT", "AGPL-3.0-only"}, []string{"AGPL-3.0-only"}},
		// free-text names are compared whole
		{[]string{"Apache License 2.0"}, []string{}},
	}
	for _, tt := range tests {
		got := set.Banned(tt.exprs)
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Banned(%q) = %q, want %q", tt.exprs, got, tt.want)
		}
	}
}

func TestBannedFreeText(t *testing.T) {
	set := NewSet([]string{"Server Side Public License"})
	got := set.Banned([]string{"Server Side Public License"})
	if len(got) != 1 {
		t.Fatalf("got %q", got)
	}
}

func TestValid(t *testing.T) {
	for _, s := range []string{"MIT", "(MIT OR Apache-2.0) AND BSD-3-Clause", "GPL-2.0+ WITH Classpath-exception-2.0"} {
		if !Valid(s) {
			t.Errorf("%q should parse", s)
		}
	}
	for _, s := range []string{"", "MIT AND", "(MIT", "MIT)", "OR MIT", "MIT WITH", "Apache License 2.0"} {
		if Valid(s) {
			t.Errorf("%q should not parse", s)
		}
	}
}
