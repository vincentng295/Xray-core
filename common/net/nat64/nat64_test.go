package nat64_test

import (
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/nat64"
)

func TestRoundTrip(t *testing.T) {
	v6, ok := nat64.Synthesize(net.ParseIP("192.0.2.33"))
	if !ok || v6.String() != "64:ff9b:1::c000:221" {
		t.Fatal(v6, ok)
	}
	v4, ok := nat64.Extract(v6)
	if !ok || v4.String() != "192.0.2.33" {
		t.Fatal(v4, ok)
	}
}

func TestRejected(t *testing.T) {
	for _, s := range []string{"64:ff9b:1::7f00:1", "64:ff9b:1::", "64:ff9b::c000:221", "64:ff9b:1:1::c000:221", "2001:db8::1"} {
		if _, ok := nat64.Extract(net.ParseIP(s)); ok {
			t.Error("translated", s)
		}
	}
	for _, s := range []string{"127.0.0.1", "0.0.0.0", "224.0.0.1", "2001:db8::1"} {
		if _, ok := nat64.Synthesize(net.ParseIP(s)); ok {
			t.Error("synthesized", s)
		}
	}
}
