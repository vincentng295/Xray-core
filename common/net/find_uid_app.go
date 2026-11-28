package net

import (
	"bufio"
	"fmt"
	stdnet "net"
	"strconv"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

// appUIDLookup asks the host app for the owner UID of a connection. Used where xray cannot read
// the socket tables itself (non-root Android): the app is the active VPN and may call
// ConnectivityManager.getConnectionOwnerUid, which needs the full 5-tuple.
//
// sock is the abstract unix socket the app listens on ("name", "@name" or a filesystem path).
// Protocol: one line "tcp|udp SRC_IP SRC_PORT DST_IP DST_PORT", answered with one line holding
// the UID (-1: unknown to the system) or "err MESSAGE".
func appUIDLookup(sock, network, srcIP string, srcPort uint16, dstIP string, dstPort uint16) (int, error) {
	if dstIP == "" {
		return 0, errors.New("the destination address is unknown, the app cannot look up the owner")
	}
	addr := sock
	if !strings.HasPrefix(addr, "@") && !strings.HasPrefix(addr, "/") {
		addr = "@" + addr // abstract namespace
	}
	c, err := stdnet.DialTimeout("unix", addr, time.Second)
	if err != nil {
		return 0, errors.New("cannot reach the app's UID lookup service").Base(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))

	if _, err := fmt.Fprintf(c, "%s %s %d %s %d\n", network, srcIP, srcPort, dstIP, dstPort); err != nil {
		return 0, errors.New("cannot send the UID lookup request").Base(err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return 0, errors.New("cannot read the UID lookup reply").Base(err)
	}
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "err") {
		return 0, errors.New("the app could not look up the owner: ", strings.TrimSpace(strings.TrimPrefix(line, "err")))
	}
	uid, err := strconv.Atoi(line)
	if err != nil {
		return 0, errors.New("unexpected UID lookup reply: ", line)
	}
	return uid, nil
}
