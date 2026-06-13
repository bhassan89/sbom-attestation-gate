package severity

import "testing"

func TestParse(t *testing.T) {
	for _, s := range []string{"low", "MEDIUM", "High", "critical"} {
		if _, err := Parse(s); err != nil {
			t.Error(err)
		}
	}
	if _, err := Parse("severe"); err == nil {
		t.Error("expected error")
	}
}

func TestFromScanner(t *testing.T) {
	for in, want := range map[string]Level{
		"CRITICAL": Critical, "High": High, "moderate": Medium, "Negligible": Low, "UNKNOWN": Unknown, "": Unknown,
	} {
		if got := FromScanner(in); got != want {
			t.Errorf("%q: got %s want %s", in, got, want)
		}
	}
	if Critical <= High || High <= Medium || Medium <= Low || Low <= Unknown {
		t.Error("levels out of order")
	}
}
