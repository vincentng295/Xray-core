package tlsspoof

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestParseMethodLowTTL(t *testing.T) {
	m, err := ParseMethod("low-ttl")
	if err != nil {
		t.Fatal("ParseMethod(low-ttl): unexpected error:", err)
	}
	if m != MethodLowTTL {
		t.Fatalf("expected MethodLowTTL, got %v", m)
	}
	if m.String() != "low-ttl" {
		t.Fatalf("unexpected method string: %s", m.String())
	}
}

func TestParseTTL(t *testing.T) {
	cases := []struct {
		name    string
		method  Method
		ttl     int32
		want    uint8
		wantErr bool
	}{
		{"low-ttl default", MethodLowTTL, 0, DefaultLowTTL, false},
		{"low-ttl explicit", MethodLowTTL, 7, 7, false},
		{"low-ttl max", MethodLowTTL, 255, 255, false},
		{"low-ttl too big", MethodLowTTL, 256, 0, true},
		{"low-ttl negative", MethodLowTTL, -1, 0, true},
		{"other method unset", MethodWrongSequence, 0, 0, false},
		{"other method set", MethodWrongChecksum, 5, 0, true},
	}
	for _, tc := range cases {
		got, err := ParseTTL(tc.method, tc.ttl)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", tc.name, err, tc.wantErr)
			continue
		}
		if err == nil && got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestFakeTTL(t *testing.T) {
	if got := fakeTTL(MethodLowTTL, 3, 64); got != 3 {
		t.Fatalf("low-ttl should use configured TTL, got %d", got)
	}
	if got := fakeTTL(MethodWrongSequence, 3, 64); got != 64 {
		t.Fatalf("other methods should keep the inherited TTL, got %d", got)
	}
}

// low-ttl must produce a packet that is valid in every respect except that
// its TTL is low: same seq/ack as the real data, correct checksum, no options.
func TestLowTTLFrameIsValidButShortLived(t *testing.T) {
	src := netip.MustParseAddrPort("198.51.100.9:50000")
	dst := netip.MustParseAddrPort("203.0.113.5:443")
	const sendNext, receiveNext = 1000, 2000
	payload := []byte("fake client hello")

	frame, err := buildSpoofFrame(MethodLowTTL, src, dst, sendNext, receiveNext, 0, ipHeaderInfo{ttl: 3, df: true}, nil, payload)
	if err != nil {
		t.Fatal("buildSpoofFrame:", err)
	}
	ip := IPv4(frame[:IPv4MinimumSize])
	if ip.TTL() != 3 {
		t.Fatalf("TTL = %d, want 3", ip.TTL())
	}
	tcp := TCP(frame[IPv4MinimumSize:])
	if tcp.SequenceNumber() != sendNext {
		t.Fatalf("seq = %d, want %d", tcp.SequenceNumber(), sendNext)
	}
	if tcp.AckNumber() != receiveNext {
		t.Fatalf("ack = %d, want %d", tcp.AckNumber(), receiveNext)
	}
	if len(tcp.Options()) != 0 {
		t.Fatalf("unexpected TCP options: %x", tcp.Options())
	}

	// wrong-checksum with the same inputs differs only by a flipped checksum,
	// so XOR of the two checksums being 0xFFFF proves low-ttl's is the valid one.
	bad, err := buildSpoofFrame(MethodWrongChecksum, src, dst, sendNext, receiveNext, 0, ipHeaderInfo{ttl: 3, df: true}, nil, payload)
	if err != nil {
		t.Fatal("buildSpoofFrame(wrong-checksum):", err)
	}
	good := binary.BigEndian.Uint16(frame[IPv4MinimumSize+16:])
	flipped := binary.BigEndian.Uint16(bad[IPv4MinimumSize+16:])
	if good^flipped != 0xFFFF {
		t.Fatalf("low-ttl checksum %#04x is not the valid one (wrong-checksum has %#04x)", good, flipped)
	}
}
