//go:build linux

package decoy

import (
	"bytes"
	"context"
	gonet "net"
	"syscall"

	"github.com/xtls/xray-core/common/errors"
)

// AutoLowTTL picks the TTL of a fake ClientHello sent beside conn: a little
// under the measured hop count, cached like the decoy222 TTL. sni is the name of
// the fake, the measuring probes carry it too. ttl is 0 when
// unknown. Pass report the fake and the server's first bytes: a ServerHello
// answering the fake means the TTL was too high, and lowers it from then on.
func AutoLowTTL(ctx context.Context, conn gonet.Conn, sni string) (ttl uint8, report func(fake, server []byte)) {
	sc, ok := conn.(syscall.Conn)
	addr, isTCP := conn.RemoteAddr().(*gonet.TCPAddr)
	if !ok || !isTCP {
		return 0, nil
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, nil
	}
	key := ttlKey(conn.LocalAddr(), addr)
	t := ttls.decoyTTL(key, func() int {
		return measureHop(ctx, raw, conn.LocalAddr(), addr, DialControllers(), &decoyOption{method: decoyHello, decoy: sni})
	})
	if t <= 0 {
		return 0, nil
	}
	return uint8(t), func(fake, server []byte) {
		if !answers(fake, server) {
			ttls.worked(key)
			return
		}
		errors.LogWarning(ctx, "tls_spoof: the fake sent with ttl ", t, " reached ", addr, ", lowering it")
		ttls.reached(key, decoyDrop{kind: dropTTL, ttl: t})
	}
}

// answers reports whether server is a ServerHello echoing fake's session ID.
func answers(fake, server []byte) bool {
	sid := helloSessionID(fake)
	return sid != nil && bytes.Equal(helloSessionID(server), sid)
}
