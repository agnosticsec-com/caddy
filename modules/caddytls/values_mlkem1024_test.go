package caddytls

import (
	"crypto/tls"
	"testing"
)

// The pure ML-KEM-1024 key exchange (FIPS 203 parameter set) must be selectable
// by name in the Caddyfile curves directive, without X25519.
func TestSupportedCurvesIncludesPureMLKEM1024(t *testing.T) {
	got, ok := SupportedCurves["mlkem1024"]
	if !ok {
		t.Fatal(`SupportedCurves lacks "mlkem1024"`)
	}
	if got != tls.MLKEM1024 {
		t.Fatalf(`"mlkem1024" maps to %v, want tls.MLKEM1024`, got)
	}
}
