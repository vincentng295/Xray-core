package dispatcher

import (
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

type packets struct {
	in, out buf.MultiBuffer
}

func (p *packets) ReadMultiBuffer() (buf.MultiBuffer, error) { return p.in, nil }
func (p *packets) WriteMultiBuffer(mb buf.MultiBuffer) error { p.out = mb; return nil }

func packet(addr string) *buf.Buffer {
	b := buf.New()
	d := net.UDPDestination(net.ParseAddress(addr), 443)
	b.UDP = &d
	return b
}

func TestWrapNAT64(t *testing.T) {
	p := &packets{in: buf.MultiBuffer{packet("64:ff9b:1::c000:201"), packet("64:ff9b:1::c000:202")}}
	link := wrapNAT64(&buf.Link{Reader: p, Writer: p}, net.ParseAddress("64:ff9b:1::c000:201"))
	mb, _ := link.Reader.ReadMultiBuffer()
	if got := mb[0].UDP.Address.String(); got != "[64:ff9b:1::c000:201]" {
		t.Error("primary target must be left to the outbound handler:", got)
	}
	if got := mb[1].UDP.Address.String(); got != "192.0.2.2" {
		t.Error("uplink:", got)
	}
	_ = link.Writer.WriteMultiBuffer(buf.MultiBuffer{packet("192.0.2.2"), packet("192.0.2.9")})
	if got := p.out[0].UDP.Address.String(); got != "[64:ff9b:1::c000:202]" {
		t.Error("reply:", got)
	}
	if got := p.out[1].UDP.Address.String(); got != "192.0.2.9" {
		t.Error("unrelated reply:", got)
	}
}
