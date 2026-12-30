//go:build !linux

package decoy

import (
	"context"
	gonet "net"
)

// AutoLowTTL is only implemented on Linux and Android.
func AutoLowTTL(context.Context, gonet.Conn, string) (uint8, func(fake, server []byte)) {
	return 0, nil
}
