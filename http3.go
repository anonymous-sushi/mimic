package mimic

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/anonymous-sushi/quic-go"
	"github.com/anonymous-sushi/quic-go/http3"
	"github.com/quic-go/qpack"
	tlsx "github.com/saucesteals/tlsx"

	"github.com/saucesteals/mimic/v2/wire"
)

const (
	// http3Grace is how long a request waits for an HTTP/3 connection before it
	// goes out over TCP, as in Chromium.
	http3Grace = 300 * time.Millisecond
	// http3Broken is how long HTTP/3 is avoided after a failure. It doubles with
	// each further one.
	http3Broken = 5 * time.Minute
	// http3Silence is how long a request sent along with the handshake waits for
	// the server's part of it before it is repeated over TCP. Browsers wait longer.
	http3Silence    = time.Second
	http3MaxEntries = 1000
)

// HTTP3Profile describes HTTP/3 and QUIC behavior.
type HTTP3Profile struct {
	// ClientHello returns a fresh specification for each connection.
	ClientHello func() (*wire.ClientHelloProfile, error)
	// TransportParameters returns serialized QUIC transport parameters. They must
	// match the limits below. The round-trip time is that of an earlier connection
	// to the server, or zero.
	TransportParameters func(rtt time.Duration) []byte
	// Settings are sent in order, followed by a random one if Chromium is set.
	Settings                []HTTP3Setting
	PseudoHeaderOrder       []string
	StreamReceiveWindow     uint64
	ConnectionReceiveWindow uint64
	MaxIncomingUniStreams   int64
	IdleTimeout             time.Duration
	// PacketSize is the size of the first packets, without IP and UDP headers.
	PacketSize uint16
	// Chromium reproduces Chromium's first packets, and its random settings and frames.
	Chromium bool
}

// HTTP3Setting is a setting identifier and value.
type HTTP3Setting = http3.Setting

func (p *HTTP3Profile) setting(id uint64) uint64 {
	for _, s := range p.Settings {
		if s.ID == id {
			return s.Value
		}
	}

	return 0
}

// http3Transport sends requests over QUIC to servers known to support it.
type http3Transport struct {
	*http3.Transport
	profile *Profile
	// dialer is the caller's; network is ip, ip4 or ip6. Without lookups, only
	// Alt-Svc tells that a server speaks HTTP/3.
	dialer        net.Dialer
	network       string
	lookups       bool
	headerTimeout time.Duration

	mu      sync.Mutex
	servers map[string]*http3Server // by host and port
}

// http3Server is what is known about an origin.
type http3Server struct {
	port    string    // from Alt-Svc, valid until expires
	expires time.Time // zero without an Alt-Svc entry
	broken  time.Time // avoided until then
	failed  int
	rtt     time.Duration
}

func newHTTP3Transport(profile *Profile, config *tlsx.Config) *http3Transport {
	p := profile.HTTP3
	t := &http3Transport{profile: profile, servers: make(map[string]*http3Server)}
	config = config.Clone()
	if config.ClientSessionCache != nil {
		config.ClientSessionCache = newTicketCache() // TCP sessions are of no use here
	}
	var tokens quic.TokenStore
	if config.ClientSessionCache != nil { // tokens link connections, as sessions do
		tokens = quic.NewLRUTokenStore(http3MaxEntries, 1)
	}
	const maxFieldSection, datagrams = 6, 0x33
	t.Transport = &http3.Transport{
		TLSClientConfig: config,
		QUICConfig: &quic.Config{
			MaxIdleTimeout:                 p.IdleTimeout,
			InitialStreamReceiveWindow:     p.StreamReceiveWindow,
			MaxStreamReceiveWindow:         p.StreamReceiveWindow,
			InitialConnectionReceiveWindow: p.ConnectionReceiveWindow,
			MaxConnectionReceiveWindow:     p.ConnectionReceiveWindow,
			MaxIncomingUniStreams:          p.MaxIncomingUniStreams,
			InitialPacketSize:              p.PacketSize,
			DisablePathMTUDiscovery:        true, // off in browsers
			EnableDatagrams:                p.setting(datagrams) == 1,
			// Like browsers, keep the latest token of each server and use it once.
			TokenStore: tokens,
		},
		EnableDatagrams:        p.setting(datagrams) == 1,
		MaxResponseHeaderBytes: int(p.setting(maxFieldSection)),
		DisableCompression:     true,
		Dial:                   t.dial,
		Browser: &http3.Browser{
			Settings: p.Settings,
			Grease:   p.Chromium,
			Fields: func(fields []qpack.HeaderField) []qpack.HeaderField {
				return wire.OrderHTTP3Fields(fields, p.PseudoHeaderOrder, profile.orderedHeaders)
			},
		},
	}

	return t
}

type echKey struct{}

// dial opens a connection on a socket of its own.
func (t *http3Transport) dial(ctx context.Context, addr string, config *tlsx.Config, quicConfig *quic.Config) (*quic.Conn, error) {
	p := t.profile.HTTP3
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	var rtt time.Duration
	if s := t.servers[addr]; s != nil {
		rtt = s.rtt
		if time.Now().Before(s.expires) {
			port = s.port
		}
	}
	t.mu.Unlock()
	resolver := t.dialer.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	addresses, err := resolver.LookupNetIP(ctx, t.network, host)
	if err != nil {
		return nil, err
	}
	config.ClientSessionCache = ticketsFor(config.ClientSessionCache, addr)
	if p.Chromium {
		config.Time = wholeSeconds(config.Time)
	}
	// Without a list of the server's own, one that the caller configured stays.
	if list, _ := ctx.Value(echKey{}).([]byte); len(list) > 0 {
		config.EncryptedClientHelloConfigList = list
	}
	if len(config.EncryptedClientHelloConfigList) > 0 {
		config.MinVersion = 0 // ECH itself requires TLS 1.3.
	}
	quicConfig = quicConfig.Clone()
	quicConfig.Browser = &quic.Browser{
		TransportParameters:           func([]byte) []byte { return p.TransportParameters(rtt) },
		DestinationConnectionIDLength: 8,
		Chromium:                      p.Chromium,
	}
	// One address of each family, in the system's order of preference.
	var tried [2]bool
	for _, address := range addresses {
		address = address.Unmap()
		family := 0
		if address.Is6() {
			family = 1
		}
		if tried[family] {
			continue
		}
		tried[family] = true
		hello, helloErr := p.ClientHello()
		if helloErr != nil {
			return nil, helloErr
		}
		spec := *hello
		spec.PeerApplicationSettings = func(string, []byte) error { return nil }
		attempt := config.Clone()
		attempt.CurvePreferences = spec.Groups
		attempt.Compatibility = spec.Compatibility
		conn, dialErr := t.connect(ctx, net.JoinHostPort(address.String(), port), attempt, quicConfig)
		if dialErr == nil {
			context.AfterFunc(conn.Context(), func() { t.learnRTT(addr, conn.ConnectionStats().SmoothedRTT) })
			return conn, nil
		}
		err = errors.Join(err, dialErr)
	}
	if err == nil {
		err = errors.New("mimic: no address")
	}

	return nil, err
}

// connect opens a connection on a socket of its own, set up like the dialer's.
func (t *http3Transport) connect(ctx context.Context, address string, config *tlsx.Config, quicConfig *quic.Config) (*quic.Conn, error) {
	remote, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, err
	}
	network, local := "udp4", net.UDPAddr{IP: net.IPv4zero}
	if remote.IP.To4() == nil {
		network, local.IP = "udp6", net.IPv6zero
	}
	switch from := t.dialer.LocalAddr.(type) {
	case nil:
	case *net.TCPAddr:
		if len(from.IP) > 0 {
			local.IP, local.Zone = from.IP, from.Zone
		}
	default:
		return nil, errors.New("mimic: unsupported local address")
	}
	listen := net.ListenConfig{Control: t.dialer.Control}
	if control := t.dialer.ControlContext; control != nil {
		listen.Control = func(network, address string, c syscall.RawConn) error {
			return control(ctx, network, address, c)
		}
	}
	// This fails if the local address is not of the server's family.
	socket, err := listen.ListenPacket(ctx, network, local.String())
	if err != nil {
		return nil, err
	}
	conn, err := quic.DialEarly(ctx, socket, remote, config, quicConfig)
	if err != nil {
		socket.Close()
		return nil, err
	}
	context.AfterFunc(conn.Context(), func() { socket.Close() })

	return conn, nil
}

// server returns the entry of an origin, creating it if needed. The caller must
// hold the lock.
func (t *http3Transport) server(addr string) *http3Server {
	s := t.servers[addr]
	if s == nil {
		if len(t.servers) >= http3MaxEntries {
			clear(t.servers)
		}
		s = new(http3Server)
		t.servers[addr] = s
	}

	return s
}

func (t *http3Transport) learnRTT(addr string, rtt time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if rtt > 0 {
		t.server(addr).rtt = rtt
	}
}

// learn records the Alt-Svc header of a response.
func (t *http3Transport) learn(addr string, header http.Header) {
	values := header.Values("Alt-Svc")
	if len(values) == 0 {
		return
	}
	port, age := parseAltSvc(strings.Join(values, ","))
	t.mu.Lock()
	defer t.mu.Unlock()
	if port == "" {
		if s := t.servers[addr]; s != nil {
			s.expires = time.Time{}
		}
		return
	}
	s := t.server(addr)
	s.port, s.expires = port, time.Now().Add(age)
}

// supported reports whether Alt-Svc announced HTTP/3, and whether it is usable at
// all, not having failed lately.
func (t *http3Transport) supported(addr string) (announced, usable bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.servers[addr]
	if s == nil {
		return false, true
	}
	now := time.Now()

	return now.Before(s.expires), !now.Before(s.broken)
}

func (t *http3Transport) report(addr string, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if ok {
		if s := t.servers[addr]; s != nil {
			s.failed, s.broken = 0, time.Time{}
		}
		return
	}
	s := t.server(addr)
	if time.Now().Before(s.broken) {
		return // another request has seen the same failure
	}
	s.broken = time.Now().Add(http3Broken << min(s.failed, 8))
	s.failed++
}

// roundTrip sends a request over HTTP/3. It returns nil without an error if the
// request must go out over TCP instead, which is then still possible.
func (t *http3Transport) roundTrip(r *http.Request, addr string, ech []byte) (*http.Response, error) {
	ctx := context.WithValue(r.Context(), echKey{}, ech)
	early := (r.Method == http.MethodGet || r.Method == http.MethodHead) && (r.Body == nil || r.Body == http.NoBody)
	grace, cancel := context.WithTimeout(ctx, http3Grace)
	err := t.Connect(grace, addr, !early)
	cancel()
	if err != nil {
		if grace.Err() == nil || !errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			t.report(addr, false)
		}
		return nil, nil
	}
	sent, abandon := context.WithCancelCause(ctx) // canceled at the end of the response
	if early && !t.Confirmed(addr) {
		t.mu.Lock()
		wait := max(http3Silence, 4*t.server(addr).rtt)
		t.mu.Unlock()
		go func() {
			watch, done := context.WithTimeout(sent, wait)
			defer done()
			if t.Connect(watch, addr, true) != nil && errors.Is(watch.Err(), context.DeadlineExceeded) && !t.Confirmed(addr) {
				abandon(errNoHandshake)
			}
		}()
	}
	resp, err := t.awaitHeaders(r.WithContext(sent))
	if context.Cause(sent) == errNoHandshake {
		if err == nil {
			resp.Body.Close()
		}
		abandon(nil)
		t.report(addr, false)
		return nil, nil
	}
	if err != nil {
		abandon(nil)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		_, unanswered := errors.AsType[*http3.HandshakeError](err)
		if unanswered || early && connectionLost(err) {
			t.report(addr, false)
			return nil, nil
		}
		return nil, err
	}
	t.report(addr, true)
	t.learn(addr, resp.Header)
	resp.Body = &http3Body{ReadCloser: resp.Body, ctx: ctx, release: func() { abandon(nil) }}

	return resp, nil
}

// connectionLost reports whether a request failed along with its connection.
func connectionLost(err error) bool {
	var idle *quic.IdleTimeoutError
	var reset *quic.StatelessResetError
	var transport *quic.TransportError
	var application *quic.ApplicationError

	return errors.As(err, &idle) || errors.As(err, &reset) || errors.As(err, &transport) || errors.As(err, &application)
}

// http3Body reports a canceled request like net/http does.
type http3Body struct {
	io.ReadCloser
	ctx     context.Context
	release func()
}

func (b *http3Body) Close() error {
	err := b.ReadCloser.Close()
	b.release()

	return err
}

func (b *http3Body) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF && b.ctx.Err() != nil {
		err = b.ctx.Err()
	}

	return n, err
}

var errNoHandshake = errors.New("mimic: no answer to the QUIC handshake")

// errHeaderTimeout is like the unexported error of net/http.
var errHeaderTimeout error = headerTimeoutError{}

type headerTimeoutError struct{}

func (headerTimeoutError) Error() string        { return "mimic: timeout awaiting response headers" }
func (headerTimeoutError) Timeout() bool        { return true }
func (headerTimeoutError) Temporary() bool      { return true }
func (headerTimeoutError) Is(target error) bool { return target == context.DeadlineExceeded }

// awaitHeaders sends a request and applies ResponseHeaderTimeout, which starts when
// the request has been sent.
func (t *http3Transport) awaitHeaders(r *http.Request) (*http.Response, error) {
	if t.headerTimeout <= 0 {
		return t.RoundTrip(r)
	}
	ctx, cancel := context.WithCancelCause(r.Context())
	var decided atomic.Bool // by the timer or the response, whichever is first
	timer := time.AfterFunc(t.headerTimeout, func() {
		if decided.CompareAndSwap(false, true) {
			cancel(errHeaderTimeout)
		}
	})
	defer timer.Stop()
	r = r.WithContext(ctx)
	if r.Body != nil && r.Body != http.NoBody {
		timer.Stop()
		r.Body = &observedBody{ReadCloser: r.Body, done: sync.OnceFunc(func() { timer.Reset(t.headerTimeout) })}
	}
	resp, err := t.RoundTrip(r)
	if !decided.CompareAndSwap(false, true) {
		if err == nil {
			resp.Body.Close()
		}
		return nil, errHeaderTimeout
	}
	if err != nil {
		cancel(nil)
		return nil, err
	}
	resp.Body = &observedBody{ReadCloser: resp.Body, done: func() { cancel(nil) }}

	return resp, nil
}

// observedBody reports the end or the closing of a body.
type observedBody struct {
	io.ReadCloser
	done func()
}

func (b *observedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.done()
	}

	return n, err
}

func (b *observedBody) Close() error {
	err := b.ReadCloser.Close()
	b.done()

	return err
}

// http3Addr returns the origin of a request that HTTP/3 can carry.
func http3Addr(r *http.Request) (string, bool) {
	if r.URL.Scheme != "https" || r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "" || r.Close {
		return "", false
	}
	port := r.URL.Port()
	if port == "" {
		port = "443"
	}

	return net.JoinHostPort(strings.ToLower(r.URL.Hostname()), port), r.URL.Hostname() != ""
}

// parseAltSvc finds HTTP/3 on the origin's own host in an Alt-Svc header (RFC 7838).
func parseAltSvc(value string) (port string, age time.Duration) {
	for entry := range strings.SplitSeq(value, ",") {
		service, parameters, _ := strings.Cut(strings.TrimSpace(entry), ";")
		protocol, authority, _ := strings.Cut(strings.TrimSpace(service), "=")
		host, p, err := net.SplitHostPort(strings.Trim(authority, `"`))
		if number, bad := strconv.ParseUint(p, 10, 16); protocol != "h3" || err != nil || host != "" || bad != nil || number == 0 {
			continue
		}
		seconds := 86400
		for parameter := range strings.SplitSeq(parameters, ";") {
			if ma, ok := strings.CutPrefix(strings.TrimSpace(parameter), "ma="); ok {
				if n, err := strconv.Atoi(strings.Trim(ma, `"`)); err == nil {
					seconds = max(0, min(n, 1<<30))
				}
			}
		}
		return p, time.Duration(seconds) * time.Second
	}

	return "", 0
}

// direct reports whether a proxy function sends a request straight to its server.
func direct(proxy func(*http.Request) (*url.URL, error), r *http.Request) bool {
	if proxy == nil {
		return true
	}
	u, err := proxy(r)

	return err == nil && u == nil
}
