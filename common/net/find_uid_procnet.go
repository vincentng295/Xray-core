package net

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/common/errors"
)

// procNetUIDLookup finds the owner UID of a local socket from the kernel socket tables in
// <root>/{tcp,tcp6,udp,udp6} (root is "/proc/net"). Those tables carry the UID of every
// socket directly, so no inode -> PID walk through /proc/<pid>/fd is needed.
//
// Android apps mostly use AF_INET6 sockets even for IPv4 traffic, so an IPv4 source address
// is looked up both in the IPv4 table and, as an IPv4-mapped address (::ffff:a.b.c.d), in the
// IPv6 table. An unconnected UDP socket is bound to the wildcard address, so for UDP a socket
// bound to the same port on the wildcard address is accepted when there is no exact match.
//
// found is false when the tables are readable but hold no such socket. An error is returned
// only when no table could be read at all (for example no permission on /proc/net).
func procNetUIDLookup(root, network string, ip net.IP, port uint16) (uid int, found bool, err error) {
	var names []string
	switch network {
	case "tcp":
		names = []string{"tcp", "tcp6"}
	case "udp":
		names = []string{"udp", "udp6"}
	default:
		return 0, false, errors.New("unsupported network for UID lookup: ", network)
	}
	v4 := ip.To4()
	ip16 := ip.To16()
	if ip16 == nil {
		return 0, false, errors.New("invalid source address for UID lookup")
	}

	wildcardUID, haveWildcard := 0, false
	readable := 0
	var firstErr error

	for _, name := range names {
		isV6File := strings.HasSuffix(name, "6")
		var exact, wildcard string
		if isV6File {
			exact = procNetAddrHex(ip16, port) // an IPv4 address is looked up in its mapped form
			wildcard = procNetAddrHex(net.IPv6unspecified, port)
		} else {
			if v4 == nil {
				continue // an IPv6 address cannot be in the IPv4 table
			}
			exact = procNetAddrHex(v4, port)
			wildcard = procNetAddrHex(net.IPv4zero.To4(), port)
		}

		f, openErr := os.Open(filepath.Join(root, name))
		if openErr != nil {
			if firstErr == nil {
				firstErr = openErr
			}
			continue
		}
		readable++
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			// sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode ...
			if len(fields) < 8 {
				continue
			}
			local := fields[1]
			if local != exact && !(network == "udp" && local == wildcard) {
				continue
			}
			if network == "tcp" && fields[3] == "06" {
				continue // TIME_WAIT sockets have lost their owner (uid 0)
			}
			u, convErr := strconv.Atoi(fields[7])
			if convErr != nil {
				continue
			}
			if local == exact {
				f.Close()
				return u, true, nil
			}
			if !haveWildcard {
				wildcardUID, haveWildcard = u, true
			}
		}
		f.Close()
	}

	if haveWildcard {
		return wildcardUID, true, nil
	}
	if readable == 0 && firstErr != nil {
		return 0, false, errors.New("cannot read the socket tables in ", root).Base(firstErr)
	}
	return 0, false, nil
}

// procNetAddrHex formats an address the way /proc/net/* prints it: every 32-bit word of the
// address as native-endian hex, then ":" and the port as 4 hex digits.
func procNetAddrHex(addr []byte, port uint16) string {
	var b strings.Builder
	b.Grow(len(addr)*2 + 5)
	for i := 0; i+4 <= len(addr); i += 4 {
		fmt.Fprintf(&b, "%08X", binary.NativeEndian.Uint32(addr[i:i+4]))
	}
	fmt.Fprintf(&b, ":%04X", port)
	return b.String()
}
