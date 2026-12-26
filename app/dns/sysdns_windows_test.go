//go:build windows

package dns

import (
	"context"
	"net/netip"
	"testing"

	"github.com/xtls/xray-core/transport/internet"
)

func TestPlatformSystemDNS(t *testing.T) {
	ips, err := platformSystemDNS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Log("system DNS:", ips)
	if len(ips) == 0 {
		t.Skip("no adapter with a gateway and a DNS server")
	}
	if !hasSystemDNS() {
		t.Error("hasSystemDNS() = false")
	}

	skipped := netip.MustParseAddr(ips[0].String())
	internet.SkipDNSServers([]netip.Addr{skipped})
	t.Cleanup(func() { internet.SkipDNSServers(nil) })
	rest, err := platformSystemDNS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range rest {
		if ip.String() == skipped.String() {
			t.Error("a skipped server is still listed: ", ip)
		}
	}
}
