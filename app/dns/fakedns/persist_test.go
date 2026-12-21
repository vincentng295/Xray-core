//go:build unix

package fakedns

import (
	"os"
	"strconv"
	"sync"
	"testing"
)

func TestMapsSurviveRestart(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "maps")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	t.Setenv(mapsFDEnv, strconv.Itoa(int(f.Fd())))
	restart := func() *Holder {
		mapStore = fdStore{once: sync.Once{}}
		h, err := NewFakeDNSHolder()
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	ip := restart().GetFakeIPForDomain("example.com")[0]
	h := restart()
	if d := h.GetDomainFromFakeDNS(ip); d != "example.com" {
		t.Fatalf("domain %q", d)
	}
	if got := h.GetFakeIPForDomain("example.com")[0]; got != ip {
		t.Fatalf("ip %v, want %v", got, ip)
	}
}
