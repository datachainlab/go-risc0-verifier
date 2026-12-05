package risc0

import "testing"

func TestMustParseUint256(t *testing.T) {
	// A value shorter than 32 bytes is right-aligned.
	var expected [32]byte
	expected[30], expected[31] = 0x01, 0x02
	if actual := mustParseUint256("258"); actual != expected {
		t.Fatalf("expected: %x, actual: %x", expected, actual)
	}
	for _, s := range []string{"-1", "115792089237316195423570985008687907853269984665640564039457584007913129639936", "0x1"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("expected a panic for %q", s)
				}
			}()
			mustParseUint256(s)
		}()
	}
}
