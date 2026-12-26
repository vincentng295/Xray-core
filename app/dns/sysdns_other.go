//go:build !windows && (!linux || android)

package dns

import (
	"context"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

const platformHasSystemDNS = false

func platformSystemDNS(context.Context) ([]net.IP, error) {
	return nil, errors.New("system DNS fd is not available")
}
