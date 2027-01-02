// Package nat64 handles the local-use IPv4/IPv6 translation prefix
// 64:ff9b:1::/96 (inside the 64:ff9b:1::/48 block of RFC 8215). The IPv4
// address is the last 32 bits.
//
// DNS64 answers are synthesized into this prefix, and Xray itself is the
// translator: such a destination is turned back into IPv4 before it is sniffed,
// routed or dialed.
package nat64

import "github.com/xtls/xray-core/common/net"

var prefix = [12]byte{0x00, 0x64, 0xff, 0x9b, 0x00, 0x01}

// usable rejects IPv4 addresses that must never be reachable through the prefix.
// Loopback matters most: a client must not reach services on the Xray host.
func usable(ip net.IP) bool {
	return ip[0] != 0 && !ip.IsLoopback() && !ip.IsMulticast() && !ip.Equal(net.IP{255, 255, 255, 255})
}

// Synthesize embeds an IPv4 address in the prefix.
func Synthesize(ip net.IP) (net.IP, bool) {
	v4 := ip.To4()
	if v4 == nil || !usable(v4) {
		return nil, false
	}
	out := make(net.IP, net.IPv6len)
	copy(out, prefix[:])
	copy(out[12:], v4)
	return out, true
}

// Extract returns the IPv4 address embedded in an address of the prefix.
func Extract(ip net.IP) (net.IP, bool) {
	if len(ip) != net.IPv6len || [12]byte(ip[:12]) != prefix {
		return nil, false
	}
	v4 := net.IP{ip[12], ip[13], ip[14], ip[15]}
	if !usable(v4) {
		return nil, false
	}
	return v4, true
}

// Address is Extract for a net.Address.
func Address(addr net.Address) (net.Address, bool) {
	if addr == nil || !addr.Family().IsIPv6() {
		return addr, false
	}
	if v4, ok := Extract(addr.IP()); ok {
		return net.IPAddress(v4), true
	}
	return addr, false
}
