package tls

import (
	"io"
	"net"
	"testing"
)

func TestWrapDecoy222(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			io.Copy(io.Discard, c)
		}
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := WrapWithSpoof(c, "allowed.example.com", "decoy222", 0, 0, "real.example.com"); err != nil {
		t.Fatal(err)
	}
	p, _ := net.Pipe()
	if _, err := WrapWithSpoof(p, "allowed.example.com", "decoy222", 0, 5, "real.example.com"); err == nil {
		t.Fatal("non-TCP conn accepted")
	}
}
