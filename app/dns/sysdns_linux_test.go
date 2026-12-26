//go:build linux && !android

package dns

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/xtls/xray-core/transport/internet"
)

func TestPlatformSystemDNS(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "stub.conf")
	upstream := filepath.Join(dir, "upstream.conf")
	if err := os.WriteFile(stub, []byte("# stub\nnameserver 127.0.0.53\noptions edns0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upstream, []byte("nameserver 172.18.0.2\nnameserver 192.168.1.1\nsearch lan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := resolvConfPaths
	resolvConfPaths = []string{stub, upstream}
	internet.SkipDNSServers([]netip.Addr{netip.MustParseAddr("172.18.0.2")})
	defer func() {
		resolvConfPaths = old
		internet.SkipDNSServers(nil)
	}()

	ips, err := platformSystemDNS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0].String() != "192.168.1.1" {
		t.Fatal("unexpected servers: ", ips)
	}

	resolvConfPaths = []string{stub}
	if _, err := platformSystemDNS(context.Background()); err == nil {
		t.Fatal("expected an error with only a loopback server")
	}
}
