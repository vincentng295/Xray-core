//go:build linux && !android

package dns

import (
	"bufio"
	"context"
	"net/netip"
	"os"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// Desktop and router Linux have no host process handing over MV_DNS_SYSTEM_FD:
// localdns reads the servers from the resolver's configuration itself.
const platformHasSystemDNS = true

// resolvConfPaths are read in order until one lists a usable server. The first
// often only names a local stub (systemd-resolved, NetworkManager's dnsmasq);
// the others are where those keep the servers they forward to.
var resolvConfPaths = []string{
	"/etc/resolv.conf",
	"/run/systemd/resolve/resolv.conf",
	"/run/NetworkManager/no-stub-resolv.conf",
}

// platformSystemDNS returns the system's DNS servers. It is read on every call,
// so that a network switch takes effect at once.
func platformSystemDNS(context.Context) ([]net.IP, error) {
	for _, path := range resolvConfPaths {
		if ips := parseSystemDNSList(strings.Join(readNameservers(path), ",")); len(ips) > 0 {
			return ips, nil
		}
	}
	return nil, errors.New("no usable DNS server (loopback ones are skipped) in ", strings.Join(resolvConfPaths, ", "))
}

func readNameservers(path string) []string {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()

	var servers []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		host, _, _ := strings.Cut(fields[1], "%")
		addr, err := netip.ParseAddr(host)
		// The DNS server of Xray's own TUN leads back into Xray.
		if err != nil || internet.IsSkippedDNSServer(netip.AddrPortFrom(addr.Unmap(), 53).String()) {
			continue
		}
		servers = append(servers, host)
	}
	return servers
}
