package dispatcher

import (
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/nat64"
)

// translateNAT64 turns a 64:ff9b:1::/96 destination into its IPv4 address.
func translateNAT64(destination net.Destination) net.Destination {
	destination.Address, _ = nat64.Address(destination.Address)
	return destination
}

// wrapNAT64 translates the per-packet addresses of a UDP session, which may
// reach several destinations, and restores them on replies.
//
// Packets to skip (the session's original target) are left alone: the outbound
// handler already maps that one to ob.Target and back.
func wrapNAT64(link *buf.Link, skip net.Address) *buf.Link {
	seen := new(sync.Map) // IPv4 address -> the IPv6 address the client used
	return &buf.Link{
		Reader: &nat64Reader{Reader: link.Reader, skip: skip, seen: seen},
		Writer: &nat64Writer{Writer: link.Writer, seen: seen},
	}
}

type nat64Reader struct {
	buf.Reader
	skip net.Address
	seen *sync.Map
}

func (r *nat64Reader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	for _, b := range mb {
		if b.UDP == nil || b.UDP.Address == r.skip {
			continue
		}
		if v4, ok := nat64.Address(b.UDP.Address); ok {
			r.seen.Store(v4, b.UDP.Address)
			dest := *b.UDP // the Destination may be shared, do not edit it in place
			dest.Address = v4
			b.UDP = &dest
		}
	}
	return mb, err
}

func (r *nat64Reader) Interrupt()   { common.Interrupt(r.Reader) }
func (r *nat64Reader) Close() error { return common.Close(r.Reader) }

type nat64Writer struct {
	buf.Writer
	seen *sync.Map
}

func (w *nat64Writer) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for _, b := range mb {
		if b.UDP == nil {
			continue
		}
		if v6, ok := w.seen.Load(b.UDP.Address); ok {
			dest := *b.UDP
			dest.Address = v6.(net.Address)
			b.UDP = &dest
		}
	}
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *nat64Writer) Interrupt()   { common.Interrupt(w.Writer) }
func (w *nat64Writer) Close() error { return common.Close(w.Writer) }
