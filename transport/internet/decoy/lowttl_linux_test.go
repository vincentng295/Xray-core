//go:build linux

package decoy

import (
	"testing"

	utls "github.com/refraction-networking/utls"
)

func TestAnswersAndLowersTTL(t *testing.T) {
	fake := ClientHello("allowed.example.com", utls.HelloChrome_120, 0)
	other := ClientHello("real.example.com", utls.HelloChrome_120, 0)
	// a ClientHello keeps its session ID where a ServerHello does
	if !answers(fake, fake) || answers(fake, other) {
		t.Fatal("session ID match is wrong")
	}
	c := newTTLCache()
	key := "10.0.0.2>192.0.2.1:443"
	first := c.decoyTTL(key, func() int { return 12 })
	c.reached(key, decoyDrop{kind: dropTTL, ttl: first})
	if next := c.decoyTTL(key, func() int { return 12 }); first >= 12 || next >= first {
		t.Fatal(first, next)
	}
}
