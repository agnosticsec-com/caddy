package caddytls

import (
	"crypto/tls"
	"testing"
)

// The P-384 + ML-KEM-1024 hybrid (RFC 10024) must be selectable by name in the
// Caddyfile curves directive. Pure ML-KEM-1024 is not mapped: it needs a Go
// release that defines tls.MLKEM1024 (not in Go 1.26.0).
func TestSupportedCurvesSecP384MLKEM1024(t *testing.T) {
	got, ok := SupportedCurves["secp384r1mlkem1024"]
	if !ok {
		t.Fatal(`SupportedCurves lacks "secp384r1mlkem1024"`)
	}
	if got != tls.SecP384r1MLKEM1024 {
		t.Fatalf("secp384r1mlkem1024 maps to %v, want tls.SecP384r1MLKEM1024", got)
	}
}

// Pure ML-KEM-1024 (FIPS 203). Needs Go 1.27.0 or later: tls.MLKEM1024 is not
// defined in Go 1.26.
func TestSupportedCurvesMLKEM1024(t *testing.T) {
	got, ok := SupportedCurves["mlkem1024"]
	if !ok {
		t.Fatal(`SupportedCurves lacks "mlkem1024"`)
	}
	if got != tls.MLKEM1024 {
		t.Fatalf("mlkem1024 maps to %v, want tls.MLKEM1024", got)
	}
}
