//go:build windows

package dns

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Windows has no host process handing over MV_DNS_SYSTEM_FD: localdns reads the
// servers from the network adapters itself.
const platformHasSystemDNS = true

// Windows lists these on IPv6 adapters that have no DNS server configured.
var siteLocalDNS = netip.MustParsePrefix("fec0:0:0:ffff::/64")

// platformSystemDNS returns the DNS servers of the adapters that are up and have
// a gateway, the preferred adapter's first. It is read on every call, so that a
// network switch takes effect at once.
func platformSystemDNS(context.Context) ([]net.IP, error) {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludeGateways)
	if err != nil {
		return nil, errors.New("failed to list network adapters").Base(err)
	}
	slices.SortStableFunc(adapters, func(a, b *winipcfg.IPAdapterAddresses) int {
		return int(min(a.Ipv4Metric, a.Ipv6Metric)) - int(min(b.Ipv4Metric, b.Ipv6Metric))
	})
	var servers []string
	for _, adapter := range adapters {
		if adapter.OperStatus != winipcfg.IfOperStatusUp || adapter.FirstGatewayAddress == nil {
			continue
		}
		for server := adapter.FirstDNSServerAddress; server != nil; server = server.Next {
			addr, ok := netip.AddrFromSlice(server.Address.IP())
			if !ok {
				continue
			}
			addr = addr.Unmap()
			// The DNS servers of Xray's own TUN lead back into Xray.
			if siteLocalDNS.Contains(addr) || internet.IsSkippedDNSServer(netip.AddrPortFrom(addr, 53).String()) {
				continue
			}
			servers = append(servers, addr.String())
		}
	}
	return parseSystemDNSList(strings.Join(servers, ",")), nil
}
