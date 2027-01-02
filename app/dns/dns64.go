package dns

import (
	go_errors "errors"

	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/nat64"
)

// dns64Mode is how the "+DNS64" query strategies answer AAAA lookups.
type dns64Mode int

const (
	dns64Off      dns64Mode = iota
	dns64Fallback           // UseIP+DNS64, UseIPv6+DNS64: only when there is no real AAAA
	dns64Always             // UseIPv4+DNS64: every AAAA answer comes from the A record
)

type lookupFunc func(option dns.IPOption) ([]net.IP, uint32, error)

// lookup64 answers an AAAA-only lookup according to the DNS64 mode.
func lookup64(mode dns64Mode, option dns.IPOption, lookup lookupFunc) ([]net.IP, uint32, error) {
	if mode == dns64Fallback {
		ips, ttl, err := lookup(option)
		// Only a missing record is replaced. NXDOMAIN, SERVFAIL, timeouts etc.
		// are passed on.
		if (err == nil && len(ips) > 0) || (err != nil && !go_errors.Is(err, dns.ErrEmptyResponse)) {
			return ips, ttl, err
		}
	}

	option.IPv4Enable, option.IPv6Enable = true, false
	ips, ttl, err := lookup(option)
	if err != nil {
		return nil, 0, err
	}
	var out []net.IP
	for _, ip := range ips {
		if v6, ok := nat64.Synthesize(ip); ok {
			out = append(out, v6)
		}
	}
	if len(out) == 0 {
		return nil, 0, dns.ErrEmptyResponse
	}
	return out, ttl, nil
}
