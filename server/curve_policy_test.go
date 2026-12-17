package server

import (
	"crypto/tls"
	"testing"
)

func TestNativeGroupSelection(t *testing.T) {
	if g, err := parseCurvePreferences("MLKEM1024"); err != nil || g != tls.MLKEM1024 {
		t.Fatal("missing native KEM")
	}
	for _, name := range []string{"CurveP256", "SecP256r1MLKEM768"} {
		if _, err := parseCurvePreferences(name); err == nil {
			t.Fatalf("unexpected group %s", name)
		}
	}
	for _, g := range defaultCurvePreferences() {
		if g == tls.CurveP256 || g == tls.SecP256r1MLKEM768 {
			t.Fatal("P-256 in default groups")
		}
	}
}
