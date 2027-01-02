package dns

import (
	go_errors "errors"
	"testing"

	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

func TestLookup64(t *testing.T) {
	real6 := net.ParseIP("2001:db8::1")
	timeout := go_errors.New("timeout")
	for _, c := range []struct {
		name    string
		mode    dns64Mode
		aaaaErr error
		aaaa    []net.IP
		want    string
	}{
		{"real AAAA kept", dns64Fallback, nil, []net.IP{real6}, "2001:db8::1"},
		{"no AAAA", dns64Fallback, dns.ErrEmptyResponse, nil, "64:ff9b:1::c000:201"},
		{"wrapped no AAAA", dns64Fallback, errors.New("x").Base(dns.ErrEmptyResponse), nil, "64:ff9b:1::c000:201"},
		{"failure is passed on", dns64Fallback, timeout, nil, ""},
		{"IPv4 mode ignores real AAAA", dns64Always, nil, []net.IP{real6}, "64:ff9b:1::c000:201"},
	} {
		ips, _, err := lookup64(c.mode, dns.IPOption{IPv6Enable: true}, func(o dns.IPOption) ([]net.IP, uint32, error) {
			if o.IPv4Enable {
				return []net.IP{net.ParseIP("192.0.2.1")}, 60, nil
			}
			return c.aaaa, 60, c.aaaaErr
		})
		got := ""
		if err == nil {
			got = ips[0].String()
		}
		if got != c.want {
			t.Errorf("%s: got %q (%v), want %q", c.name, got, err, c.want)
		}
	}
}
