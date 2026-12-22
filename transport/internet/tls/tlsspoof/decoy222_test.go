package tlsspoof

import "testing"

func TestParseDecoy222(t *testing.T) {
	m, err := ParseMethod("decoy222")
	if err != nil || m != MethodDecoy222 || m.String() != "decoy222" {
		t.Fatal(m, err)
	}
	for _, want := range []int32{0, 7} {
		if got, err := ParseTTL(m, want); err != nil || int32(got) != want {
			t.Fatal(got, err)
		}
	}
}
