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
// Two ways to learn the UID, chosen at run time:
//   - MV_UID_SOCK is set (non-root: xray is a child of the VPN app and cannot read /proc/net):
//     ask the app, which calls ConnectivityManager.getConnectionOwnerUid (see find_uid_app.go);
//   - otherwise (root mode): read the socket tables in /proc/net (see find_uid_procnet.go).
// If the lookup fails with an error the rule simply does not match.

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

func findProcessByUID(network, srcIP string, srcPort uint16, destIP string, destPort uint16) (int, string, string, error) {
	ip := net.ParseIP(srcIP)
	if ip == nil {
		return 0, "", "", errors.New("invalid source address: ", srcIP)
	}
	// Traffic of tethering clients is not from this machine: it has no owner app here.
	if local, err := IsLocal(ip); err == nil && !local {
		return 0, "", "", ErrNotLocal
	}

	appSock := os.Getenv("MV_UID_SOCK")

	key := network + "|" + ip.String() + "|" + strconv.Itoa(int(srcPort))
	if appSock != "" {
		key += "|" + destIP + "|" + strconv.Itoa(int(destPort)) // the app's lookup needs the whole 5-tuple
	}
	now := time.Now()

	androidUIDCacheMu.Lock()
	entry, ok := androidUIDCache[key]
	androidUIDCacheMu.Unlock()

	if !ok || now.After(entry.expires) {
		var uid int
		var found bool
		var err error
		if appSock != "" {
			uid, err = appUIDLookup(appSock, network, ip.String(), srcPort, destIP, destPort)
			found = uid >= 0
		} else {
			uid, found, err = procNetUIDLookup("/proc/net", network, ip, srcPort)
		}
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
