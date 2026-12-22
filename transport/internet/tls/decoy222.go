package tls

import (
	"context"
	"net"
	"strconv"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet/decoy"
)

// wrapDecoy222 replaces the start of the first ClientHello with a decoy naming
// sni. ttl 0 picks the TTL automatically. spoofCount does not apply.
func wrapDecoy222(c net.Conn, sni string, ttl uint8) (net.Conn, error) {
	drop := "auto"
	if ttl != 0 {
		drop = strconv.Itoa(int(ttl))
	}
	opt, ok := decoy.Parse("hello." + drop + "." + sni)
	if !ok {
		return nil, errors.New("tls_spoof: decoy222 can't use spoof name ", sni)
	}
	return decoy.NewConn(context.Background(), c, opt, decoy.DialControllers())
}
