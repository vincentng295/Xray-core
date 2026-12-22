package tlsspoof

import (
	"bytes"
	"io"
	"net"
	"os"
	"testing"

	"github.com/xtls/xray-core/transport/internet/finalmask/fragment"
)

type countingConn struct {
	net.Conn
	writes [][]byte
}

func (c *countingConn) Write(b []byte) (int, error) {
	c.writes = append(c.writes, bytes.Clone(b))
	return c.Conn.Write(b)
}

func (c *countingConn) RawConn() net.Conn { return c.Conn }

// Needs CAP_NET_RAW.
func TestFragmentUnderSpoof(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		b, _ := io.ReadAll(c)
		got <- b
	}()
	tcp, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	wire := &countingConn{Conn: tcp}
	masked, _ := fragment.NewConnClient(&fragment.Config{
		PacketsTo: 1, LengthsMin: []int64{20}, LengthsMax: []int64{20},
		DelaysMin: []int64{2}, DelaysMax: []int64{2},
	}, wire, false)
	spoofed, err := NewConn(masked, MethodWrongSequence, "allowed.example.com", 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	hello, err := buildFakeClientHello("real.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spoofed.Write(hello); err != nil {
		t.Fatal(err)
	}
	spoofed.Close()
	server := <-got
	if len(wire.writes) < 2 {
		t.Fatalf("real hello was not split: %d write(s)", len(wire.writes))
	}
	if !bytes.Equal(server, bytes.Join(wire.writes, nil)) {
		t.Fatal("server saw bytes other than the fragmented real hello")
	}
	t.Log("real hello sent in", len(wire.writes), "pieces")
}
