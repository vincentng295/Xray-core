package fakedns

import (
	"strings"

	"github.com/xtls/xray-core/common/net"
)

// The map file is a log of "pool\tdomain\tip\n" lines, newest last.
type mapEntry struct{ pool, domain, ip string }

// latestEntries drops entries superseded by a newer one with the same domain or IP
// in the same pool, and keeps the original order.
func latestEntries(data string) []mapEntry {
	lines := strings.Split(data, "\n")
	lines = lines[:len(lines)-1] // empty, or a line cut off while being written
	seen := make(map[string]bool)
	var out []mapEntry
	for i := len(lines) - 1; i >= 0; i-- {
		f := strings.Split(lines[i], "\t")
		if len(f) != 3 || f[1] == "" {
			continue
		}
		byDomain, byIP := f[0]+"\td"+f[1], f[0]+"\ti"+f[2]
		if !seen[byDomain] && !seen[byIP] {
			out = append(out, mapEntry{f[0], f[1], f[2]})
		}
		seen[byDomain], seen[byIP] = true, true
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func encodeEntries(entries []mapEntry) string {
	var b strings.Builder
	for _, e := range entries {
		b.WriteString(e.pool + "\t" + e.domain + "\t" + e.ip + "\n")
	}
	return b.String()
}

// restore loads this pool's mappings left by a previous process.
func (fkdns *Holder) restore(lruSize int) {
	pool := fkdns.ipRange.String()
	var mine []mapEntry
	for _, e := range mapStore.load() {
		if e.pool == pool {
			mine = append(mine, e)
		}
	}
	if len(mine) > lruSize {
		mine = mine[len(mine)-lruSize:]
	}
	for _, e := range mine {
		ip := net.ParseAddress(e.ip)
		if ip.Family().IsIP() && fkdns.ipRange.Contains(ip.IP()) {
			fkdns.domainToIP.Put(e.domain, ip)
		}
	}
}
