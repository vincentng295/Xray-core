package internet

import (
	"slices"

	"github.com/xtls/xray-core/transport/internet/decoy"
)

func init() {
	decoy.DialControllers = func() []decoy.Controller {
		ControllersLock.Lock()
		defer ControllersLock.Unlock()
		out := make([]decoy.Controller, len(Controllers))
		for i, ctl := range slices.Clone(Controllers) {
			out[i] = ctl
		}
		return out
	}
}
