//go:build android

package net

import (
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

// Android has no /proc/<pid> view of other apps, so routing "process" rules match the owner
// UID of the socket instead: the finder registered here returns the UID as the process name
// ("10123"), and "-1" when the connection is local but its socket cannot be found (the token
// __unknown_apps__ of the WebUI). The WebUI turns package names into UIDs when it builds the
// config. "self/" still works: any socket owned by Xray's own UID reports Xray's PID.
//
// The socket tables are only readable by a privileged process (root mode); in a plain app
// process the lookup fails with an error and the rule simply does not match.

const (
	androidUIDCacheTTL = 3 * time.Second
	androidUIDCacheMax = 4096
)

type androidUIDCacheEntry struct {
	uid     int
	found   bool
	expires time.Time
}

var (
	androidUIDCacheMu sync.Mutex
	androidUIDCache   = make(map[string]androidUIDCacheEntry)
)

func init() {
	RegisterAndroidProcessFinder(findProcessByUID)
}

func findProcessByUID(network, srcIP string, srcPort uint16, _ string, _ uint16) (int, string, string, error) {
	ip := net.ParseIP(srcIP)
	if ip == nil {
		return 0, "", "", errors.New("invalid source address: ", srcIP)
	}
	// Traffic of tethering clients is not from this machine: it has no owner app here.
	if local, err := IsLocal(ip); err == nil && !local {
		return 0, "", "", ErrNotLocal
	}

	key := network + "|" + ip.String() + "|" + strconv.Itoa(int(srcPort))
	now := time.Now()

	androidUIDCacheMu.Lock()
	entry, ok := androidUIDCache[key]
	androidUIDCacheMu.Unlock()

	if !ok || now.After(entry.expires) {
		uid, found, err := procNetUIDLookup("/proc/net", network, ip, srcPort)
		if err != nil {
			return 0, "", "", err
		}
		entry = androidUIDCacheEntry{uid: uid, found: found, expires: now.Add(androidUIDCacheTTL)}
		androidUIDCacheMu.Lock()
		if len(androidUIDCache) >= androidUIDCacheMax {
			androidUIDCache = make(map[string]androidUIDCacheEntry)
		}
		androidUIDCache[key] = entry
		androidUIDCacheMu.Unlock()
	}

	if !entry.found {
		return -1, "-1", "", nil
	}
	pid := -1
	if entry.uid == os.Getuid() {
		pid = os.Getpid()
	}
	return pid, strconv.Itoa(entry.uid), "", nil
}
