package tlsspoof

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"syscall"
	"time"

	"github.com/xtls/xray-core/transport/internet/decoy"
)

type Method int

const (
	MethodWrongSequence Method = iota
	MethodWrongChecksum
	MethodWrongAcknowledgment
	MethodWrongMD5Sig
	MethodWrongTimestamp
	// MethodLowTTL sends a fully valid ClientHello (correct seq/ack/checksum)
	// whose IP TTL is too small to reach the server. A middlebox closer than
	// that many hops still sees the fake SNI. Needs the TTL to be below the hop
	// count to the server, otherwise the server accepts the fake as real data.
	MethodLowTTL
	// MethodDecoy222 needs no root: the fake ClientHello goes out on the real
	// socket with a low TTL and its retransmission carries the real bytes.
	// See transport/internet/decoy.
	MethodDecoy222
)

const (
	MethodNameWrongSequence       = "wrong-sequence"
	MethodNameWrongChecksum       = "wrong-checksum"
	MethodNameWrongAcknowledgment = "wrong-ack"
	MethodNameWrongMD5Sig         = "wrong-md5"
	MethodNameWrongTimestamp      = "wrong-timestamp"
	MethodNameLowTTL              = "low-ttl"
	MethodNameDecoy222            = "decoy222"
)

// DefaultLowTTL is what low-ttl falls back to when no TTL is configured and
// the hop count can't be measured.
const DefaultLowTTL uint8 = 3

func ParseOptions(spoof, method string) (string, Method, error) {
	if spoof == "" {
		if method != "" {
			return "", 0, errors.New("spoof_method requires spoof")
		}
		return "", 0, nil
	}
	if net.ParseIP(spoof) != nil {
		return "", 0, errors.New("tls_spoof: IP-literal server names are not allowed")
	}
	if !PlatformSupported {
		return "", 0, errors.New("tls_spoof is not supported on this platform")
	}
	parsedMethod, err := ParseMethod(method)
	if err != nil {
		return "", 0, err
	}
	return spoof, parsedMethod, nil
}

func ParseMethod(s string) (Method, error) {
	switch s {
	case "", MethodNameWrongSequence:
		return MethodWrongSequence, nil
	case MethodNameWrongChecksum:
		return MethodWrongChecksum, nil
	case MethodNameWrongAcknowledgment:
		return MethodWrongAcknowledgment, nil
	case MethodNameWrongMD5Sig:
		return MethodWrongMD5Sig, nil
	case MethodNameWrongTimestamp:
		return MethodWrongTimestamp, nil
	case MethodNameLowTTL:
		return MethodLowTTL, nil
	case MethodNameDecoy222:
		return MethodDecoy222, nil
	default:
		return 0, fmt.Errorf("tls_spoof: unknown method: %s", s)
	}
}

// ParseTTL validates the configured spoof TTL for method. 0 means "not set":
// low-ttl and decoy222 then measure it. Other methods ignore the TTL but reject a
// value that was set, so a misplaced spoofTTL is not silently dropped.
func ParseTTL(method Method, ttl int32) (uint8, error) {
	if ttl < 0 || ttl > 255 {
		return 0, fmt.Errorf("tls_spoof: spoofTTL must be between 1 and 255, got %d", ttl)
	}
	if method == MethodDecoy222 {
		return uint8(ttl), nil // 0: measure the hop count automatically
	}
	if method != MethodLowTTL {
		if ttl != 0 {
			return 0, errors.New("tls_spoof: spoofTTL is only used by the low-ttl and decoy222 methods")
		}
		return 0, nil
	}
	return uint8(ttl), nil
}

// fakeTTL returns the TTL to put on the fake packet: the configured one for
// low-ttl, otherwise inherited is returned unchanged (0 => default TTL).
func fakeTTL(method Method, configured, inherited uint8) uint8 {
	if method == MethodLowTTL {
		return configured
	}
	return inherited
}

func (m Method) String() string {
	switch m {
	case MethodWrongSequence:
		return MethodNameWrongSequence
	case MethodWrongChecksum:
		return MethodNameWrongChecksum
	case MethodWrongAcknowledgment:
		return MethodNameWrongAcknowledgment
	case MethodWrongMD5Sig:
		return MethodNameWrongMD5Sig
	case MethodWrongTimestamp:
		return MethodNameWrongTimestamp
	case MethodLowTTL:
		return MethodNameLowTTL
	case MethodDecoy222:
		return MethodNameDecoy222
	default:
		return "unknown"
	}
}

type rawSpoofer interface {
	Inject(payload []byte) error
	Close() error
}

// dropConfirmer is implemented by spoofers that can see inbound packets.
// Windows does the confirm inside run() so it doesn't need it.
type dropConfirmer interface {
	// supported=false: platform can't see inbound at all
	ConfirmDrop(timeout time.Duration) (confirmed, supported bool, err error)
}

// fallbackMode is used when no dup ack came in time
type fallbackMode int

const (
	// default, imo a lost ack should not kill the connection
	fallbackPassthrough fallbackMode = iota
	fallbackDelay
	fallbackClose
)

const (
	defaultConfirmTimeout = 2 * time.Second
	defaultConfirmDelay   = 50 * time.Millisecond
)

// TODO: expose in json config
type confirmConfig struct {
	// only for wrong-sequence, other methods have nothing to wait for
	enabled  bool
	timeout  time.Duration
	fallback fallbackMode
	delay    time.Duration
}

type Conn struct {
	net.Conn
	spoofer        rawSpoofer
	fakeHello      []byte
	injectionCount int
	maxInjections  int // how many times to inject; default 1
	confirm        confirmConfig

	// fakeSNI and respoof let the Conn spoof again when a new TLS handshake
	// (another ClientHello) is written after the injection budget is spent,
	// e.g. a HelloRetryRequest retry on the same TCP connection. respoof builds
	// a fresh raw spoofer so it reads the current sequence numbers. nil disables it.
	fakeSNI string
	respoof func() (rawSpoofer, error)

	// report, set by the automatic TTL, gets the server's first bytes
	report   func(fake, server []byte)
	reported bool
}

// NewConn wraps a connection with TLS spoofing. maxInjections controls how
// many Write() calls will trigger a fake ClientHello injection (0 or 1 = single-shot).
// ttl is only used by MethodLowTTL (see ParseTTL).
func NewConn(conn net.Conn, method Method, fakeSNI string, maxInjections int, ttl uint8) (*Conn, error) {
	confirm := defaultConfirmConfig(method)
	// The fake goes out on a raw socket, so masks never touch it. Real data
	// keeps going through conn, so a finalmask fragment still splits it.
	sock := socketOf(conn)
	var report func(fake, server []byte)
	if method == MethodLowTTL && ttl == 0 {
		ttl, report = decoy.AutoLowTTL(context.Background(), sock, fakeSNI)
		if ttl == 0 {
			ttl = DefaultLowTTL
		}
	}
	spoofer, err := newRawSpoofer(sock, method, confirm, ttl)
	if err != nil {
		return nil, wrapPermissionError(err)
	}
	result, err := newConn(conn, spoofer, fakeSNI, maxInjections, confirm)
	if err != nil {
		spoofer.Close()
		return nil, err
	}
	result.report = report
	result.respoof = func() (rawSpoofer, error) {
		fresh, err := newRawSpoofer(sock, method, confirm, ttl)
		if err != nil {
			return nil, wrapPermissionError(err)
		}
		return fresh, nil
	}
	return result, nil
}

// socketOf returns the connection under any finalmask TCP masks.
func socketOf(conn net.Conn) net.Conn {
	for {
		mask, ok := conn.(interface{ RawConn() net.Conn })
		if !ok || mask.RawConn() == nil {
			return conn
		}
		conn = mask.RawConn()
	}
}

func defaultConfirmConfig(method Method) confirmConfig {
	return confirmConfig{
		enabled:  method == MethodWrongSequence,
		timeout:  defaultConfirmTimeout,
		fallback: fallbackPassthrough,
		delay:    defaultConfirmDelay,
	}
}

func newConn(conn net.Conn, spoofer rawSpoofer, fakeSNI string, maxInjections int, confirm confirmConfig) (*Conn, error) {
	fakeHello, err := buildFakeClientHello(fakeSNI)
	if err != nil {
		return nil, func(err error, m string) error { return err }(err, "tls_spoof: build fake ClientHello")
	}
	if maxInjections <= 0 {
		maxInjections = 1
	}
	return &Conn{
		Conn:          conn,
		spoofer:       spoofer,
		fakeHello:     fakeHello,
		maxInjections: maxInjections,
		confirm:       confirm,
		fakeSNI:       fakeSNI,
	}, nil
}

// isClientHelloRecord reports whether b starts with a TLS handshake record
// carrying a ClientHello (record type 0x16, handshake type 0x01).
func isClientHelloRecord(b []byte) bool {
	return len(b) >= 6 && b[0] == 0x16 && b[5] == 0x01
}

// rearm prepares the Conn to spoof a new handshake: it opens a fresh raw
// spoofer (current sequence numbers), builds a fresh fake ClientHello and
// resets the injection budget. On failure the Conn is left untouched.
func (c *Conn) rearm() error {
	spoofer, err := c.respoof()
	if err != nil {
		return err
	}
	if hello, err := buildFakeClientHello(c.fakeSNI); err == nil {
		c.fakeHello = hello
	}
	c.spoofer.Close()
	c.spoofer = spoofer
	c.injectionCount = 0
	return nil
}

func (c *Conn) Write(b []byte) (n int, err error) {
	if c.injectionCount >= c.maxInjections {
		if c.respoof == nil || !isClientHelloRecord(b) {
			return c.Conn.Write(b)
		}
		// A new handshake started on this connection: spoof it again.
		if err := c.rearm(); err != nil {
			return 0, func(err error, m string) error { return err }(err, "tls_spoof: re-arm for new handshake")
		}
	}
	err = c.spoofer.Inject(c.fakeHello)
	if err != nil {
		return 0, func(err error, m string) error { return err }(err, "tls_spoof: inject")
	}
	c.injectionCount++

	if err := c.confirmFakeDropped(); err != nil {
		c.spoofer.Close()
		return 0, err
	}

	n, err = c.Conn.Write(b)

	// must close after Write, on windows Close() waits for run() to catch the real
	// packet. Closing before it just timed out and the reorder never happened.
	if c.injectionCount >= c.maxInjections {
		closeErr := c.spoofer.Close()
		if closeErr != nil && err == nil {
			return n, func(err error, m string) error { return err }(closeErr, "tls_spoof: close spoofer")
		}
	}
	return n, err
}

func (c *Conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.report != nil && !c.reported {
		c.reported = true
		c.report(c.fakeHello, p[:n])
	}
	return n, err
}

func (c *Conn) confirmFakeDropped() error {
	if !c.confirm.enabled {
		return nil
	}
	confirmer, ok := c.spoofer.(dropConfirmer)
	if !ok {
		return nil
	}
	confirmed, supported, err := confirmer.ConfirmDrop(c.confirm.timeout)
	if err != nil {
		return func(err error, m string) error { return err }(err, "tls_spoof: confirm fake drop")
	}
	if confirmed {
		return nil
	}
	if !supported {
		// can't confirm here, small delay is better than abort imo
		time.Sleep(c.confirm.delay)
		return nil
	}
	switch c.confirm.fallback {
	case fallbackClose:
		return errors.New("tls_spoof: fake-drop confirmation timed out")
	case fallbackDelay:
		time.Sleep(c.confirm.delay)
		return nil
	default: // fallbackPassthrough
		return nil
	}
}

func (c *Conn) Close() error {
	return func(e1, e2 error) error {
		if e1 != nil {
			return e1
		}
		return e2
	}(c.Conn.Close(), c.spoofer.Close())
}

func (c *Conn) ReaderReplaceable() bool {
	return true
}

func (c *Conn) WriterReplaceable() bool {
	return c.injectionCount >= c.maxInjections
}

func (c *Conn) Upstream() any {
	return c.Conn
}

// wrapPermissionError adds platform-specific hints when the spoofer fails
// due to insufficient privileges.
func wrapPermissionError(err error) error {
	if !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EACCES) {
		return err
	}
	switch runtime.GOOS {
	case "linux":
		return fmt.Errorf("%w\n  Hint: run as root, or grant capabilities:\n  sudo setcap cap_net_raw,cap_net_admin+ep /path/to/xray", err)
	case "darwin":
		return fmt.Errorf("%w\n  Hint: TLS spoofing requires root on macOS. Run with: sudo ./xray", err)
	case "freebsd":
		return fmt.Errorf("%w\n  Hint: TLS spoofing requires root on FreeBSD. Run with: sudo ./xray", err)
	default:
		return err
	}
}
