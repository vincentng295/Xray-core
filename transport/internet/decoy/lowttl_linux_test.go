//go:build linux

package decoy

import "testing"

func TestAnswersAndLowersTTL(t *testing.T) {
	fake, err := freshHello("allowed.example.com")
	if err != nil {
		t.Fatal(err)
	}
	other, _ := freshHello("real.example.com")
	// a ClientHello keeps its session ID where a ServerHello does
	if !answers(fake, fake) || answers(fake, other) {
		t.Fatal("session ID match is wrong")
	}
	c := newTTLCache()
	key := "10.0.0.2>192.0.2.1:443"
	first := c.decoyTTL(key, func(int) int { return 12 })
	c.reached(key, decoyDrop{kind: dropTTL, ttl: first})
	if next := c.decoyTTL(key, func(int) int { return 12 }); first != 10 || next != 9 {
		t.Fatal(first, next)
	}
}
