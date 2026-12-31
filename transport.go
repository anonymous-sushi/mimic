// Package mimic applies browser profiles to stock net/http using an importable
// crypto/tls fork and small connection-level HTTP wire adapters.
package mimic

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	tlsx "github.com/saucesteals/tlsx"

	"github.com/saucesteals/mimic/v2/wire"
)

type requestKey struct{}

// Transport sends browser-profiled requests and manages idle connections.
// Implementations are safe for concurrent use and should be reused.
type Transport interface {
	http.RoundTripper
	CloseIdleConnections()
}

// Config describes a browser-profiled transport. NewTransport snapshots HTTP and
// TLS configuration. Profile must remain immutable for the transport's lifetime.
type Config struct {
	// Profile is required and supplies browser TLS and HTTP wire choices.
	Profile *Profile
	// HTTP supplies standard transport options. Nil uses http.DefaultTransport.
	// Existing connections are not shared, and the supplied transport is not modified.
	// TLSClientConfig applies only to HTTPS proxies, not origin connections.
	HTTP *http.Transport
	// TLS configures origin connections. Nil uses default TLS settings.
	// Profile owns ALPN and Compatibility.
	TLS *tlsx.Config
	// ECH returns an origin's Encrypted Client Hello configuration list, or nil to
	// send the profile's placeholder. Nil ECH asks the system's DNS server, like a
	// browser, but only for direct connections made with the default dialer: names
	// reached through a proxy or a custom dialer are never looked up locally.
	// It is unused if the profile disables ECH or TLS sets a configuration list.
	ECH func(ctx context.Context, host string) ([]byte, error)
	// Dialer optionally opens connections in place of HTTP.DialContext, which must
	// then be nil. Unlike a DialContext function, it keeps HTTP/3 and the lookup of
	// ECH keys: UDP sockets follow its LocalAddr, Resolver and control functions.
	// With a Resolver, there are no lookups besides its own.
	Dialer *net.Dialer
	// IPVersion limits connections to IPv4 or IPv6 if it is 4 or 6. With a custom
	// DialContext, it selects the network passed to it.
	IPVersion int
	// DisableHTTP3 keeps to TCP. Otherwise, servers that announce HTTP/3 in DNS or
	// in an Alt-Svc header get it if the profile has it, like in a browser, but only
	// over direct connections made with the default dialer.
	DisableHTTP3 bool
}

type transport struct {
	http    *http.Transport
	profile *Profile
	ech     echResolver
	http3   *http3Transport // nil if unused
	// webSockets opens HTTP/1.1 connections for WebSockets.
	webSockets func() *http.Transport
	sessions   http2Sessions
	useECH     bool
	findECH    func(ctx context.Context, host string) ([]byte, error)
	proxy      func(*http.Request) (*url.URL, error)
}

// NewTransport validates configuration and constructs a reusable transport.
// It performs no network I/O. ClientHello factory errors are returned when dialing.
func NewTransport(options Config) (Transport, error) {
	if options.Profile == nil || options.Profile.ClientHello == nil || options.Profile.HTTP2 == nil {
		return nil, errors.New("mimic: incomplete profile")
	}
	base := options.HTTP
	if base == nil {
		var ok bool
		base, ok = http.DefaultTransport.(*http.Transport)
		if !ok || base == nil {
			return nil, errors.New("mimic: invalid default transport")
		}
	}
	if base.DialTLS != nil || base.DialTLSContext != nil {
		return nil, errors.New("mimic: custom TLS dialing conflicts with browser profiles")
	}
	tr := base.Clone()
	cfg := &tlsx.Config{}
	if options.TLS != nil {
		cfg = options.TLS.Clone()
	}
	if cfg.Compatibility != nil {
		return nil, errors.New("mimic: browser profiles own TLS compatibility")
	}
	if len(cfg.CipherSuites) > 0 || len(cfg.CurvePreferences) > 0 {
		return nil, errors.New("mimic: browser profiles select cipher suites and curves")
	}
	if options.Profile.ResumeSessions && cfg.ClientSessionCache == nil {
		cfg.ClientSessionCache = newTicketCache()
	}
	chromium := options.Profile.HTTP2.Chromium
	if chromium {
		cfg.DynamicRecordSizingDisabled = true
		if cfg.Renegotiation == tlsx.RenegotiateNever {
			cfg.Renegotiation = tlsx.RenegotiateFreelyAsClient // only up to TLS 1.2
		}
		// The transport counts connections through different proxies, and to all
		// plain HTTP sites behind one, together.
		if tr.MaxConnsPerHost == 0 && tr.Proxy == nil {
			tr.MaxConnsPerHost = 6
		}
		if tr.MaxIdleConnsPerHost == 0 {
			tr.MaxIdleConnsPerHost = 6
		}
	}
	useECH := options.Profile.ECH && cfg.EncryptedClientHelloConfigList == nil && cfg.ServerName == "" &&
		(cfg.MaxVersion == 0 || cfg.MaxVersion >= tls.VersionTLS13)
	defaultDialer := options.HTTP == nil || base.DialContext == nil && base.Dial == nil
	if options.Dialer != nil {
		if !defaultDialer {
			return nil, errors.New("mimic: both Dialer and HTTP.DialContext are set")
		}
		d := *options.Dialer
		tr.DialContext = d.DialContext
	}
	var suffix string
	switch options.IPVersion {
	case 0:
	case 4, 6:
		suffix = strconv.Itoa(options.IPVersion)
	default:
		return nil, fmt.Errorf("mimic: invalid IP version %d", options.IPVersion)
	}
	// Whether servers' DNS records may be looked up here.
	lookups := defaultDialer && (options.Dialer == nil || options.Dialer.Resolver == nil)
	h2, err := options.Profile.HTTP2.nativeConfig()
	if err != nil {
		return nil, err
	}
	t := &transport{
		http:    tr,
		profile: options.Profile,
		useECH:  useECH,
		findECH: options.ECH,
		proxy:   tr.Proxy,
	}
	if options.Profile.HTTP3 != nil && !options.DisableHTTP3 && defaultDialer && !tr.DisableKeepAlives &&
		(tr.Protocols == nil || tr.Protocols.HTTP2()) && (cfg.MaxVersion == 0 || cfg.MaxVersion >= tls.VersionTLS13) {
		t.http3 = newHTTP3Transport(options.Profile, cfg)
		t.http3.lookups = lookups
		t.http3.network = "ip" + suffix
		t.http3.headerTimeout = tr.ResponseHeaderTimeout
		if options.Dialer != nil {
			t.http3.dialer = *options.Dialer
		}
	}
	t.webSockets = sync.OnceValue(t.newWebSockets)
	tr.TLSNextProto = nil
	tr.ForceAttemptHTTP2 = true
	tr.HTTP2 = &h2
	dial := dialer(tr.DialContext)
	if dial == nil {
		if legacy := tr.Dial; legacy != nil {
			dial = func(_ context.Context, network, addr string) (net.Conn, error) {
				return legacy(network, addr)
			}
		} else {
			dial = (&net.Dialer{}).DialContext
		}
	}
	if d := options.Dialer; chromium && defaultDialer && (d == nil || d.KeepAlive == 0 && !d.KeepAliveConfig.Enable) {
		inner := dial
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := inner(ctx, network, addr)
			if tcp, ok := c.(*net.TCPConn); ok && err == nil {
				interval := 45 * time.Second
				if runtime.GOOS == "darwin" {
					interval = -1 // Chromium leaves it alone there
				}
				_ = tcp.SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: 45 * time.Second, Interval: interval, Count: -1})
			}
			return c, err
		}
	}
	if suffix != "" {
		anyVersion := dial
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "tcp" {
				network += suffix
			}
			return anyVersion(ctx, network, addr)
		}
	}
	wrap := func(c net.Conn, protocol string) net.Conn {
		return t.wire(c, "", protocol, h2.MaxEncoderHeaderTableSize, nil)
	}
	proxy := tr.Proxy
	tr.Proxy = func(req *http.Request) (*url.URL, error) {
		if req.URL.Scheme == "https" || proxy == nil {
			return nil, nil
		}
		return proxy(req)
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		var proxyURL *url.URL
		if proxy != nil && openingWebSocket(ctx) {
			var err error
			if proxyURL, err = proxy(ctx.Value(requestKey{}).(*http.Request).WithContext(ctx)); err != nil {
				return nil, err
			}
		}
		c, err := dialTunnel(ctx, dial, tr, t.profile, proxyURL, addr)
		if err != nil {
			return nil, err
		}
		protocol := "http/1.1"
		if tr.Protocols != nil && tr.Protocols.UnencryptedHTTP2() && !tr.Protocols.HTTP1() {
			protocol = "h2"
		}
		return wrap(c, protocol), nil
	}
	connect := func(ctx context.Context, raw net.Conn, addr string, echList []byte) (*browserConn, error) {
		config := cfg.Clone()
		hello, err := t.profile.ClientHello()
		if err != nil {
			raw.Close()
			return nil, err
		}
		if hello == nil {
			raw.Close()
			return nil, errors.New("mimic: nil ClientHello profile")
		}
		localSettings, err := wire.ParseHTTP2Settings(hello.ApplicationSettings["h2"])
		if err != nil {
			raw.Close()
			return nil, err
		}
		for _, setting := range localSettings {
			if !slices.Contains(t.profile.HTTP2.Settings, setting) {
				raw.Close()
				return nil, errors.New("mimic: ALPS settings must match the HTTP/2 profile")
			}
		}
		var peerSettings []wire.Setting
		spec := *hello
		webSocket := openingWebSocket(ctx)
		if webSocket || tr.Protocols != nil && !tr.Protocols.HTTP2() {
			spec.Extensions = slices.DeleteFunc(slices.Clone(spec.Extensions), func(e wire.ClientHelloExtension) bool {
				// Application settings exist for HTTP/2 only.
				return e.ID == 17513 || e.ID == 17613 ||
					webSocket && t.profile.WebSocket != nil && slices.Contains(t.profile.WebSocket.OmitExtensions, e.ID)
			})
		}
		spec.PeerApplicationSettings = func(protocol string, data []byte) error {
			if protocol != "h2" {
				return errors.New("mimic: application settings require HTTP/2")
			}
			var err error
			peerSettings, err = wire.ParseHTTP2Settings(data)
			if err == nil && hello.PeerApplicationSettings != nil {
				err = hello.PeerApplicationSettings(protocol, data)
			}
			return err
		}
		config.CurvePreferences = slices.Clone(hello.Groups)
		config.Compatibility = spec.Compatibility
		// An absent PSK-modes extension is a no-ticket profile, not a request
		// to hide native resumption state after it has already been created.
		if !slices.ContainsFunc(hello.Extensions, func(e wire.ClientHelloExtension) bool {
			return e.ID == 45
		}) {
			config.SessionTicketsDisabled = true
		}
		if config.ServerName == "" {
			config.ServerName, _, err = net.SplitHostPort(addr)
			if err != nil {
				raw.Close()
				return nil, err
			}
		}
		config.NextProtos = []string{"h2", "http/1.1"}
		if webSocket {
			config.NextProtos = []string{"http/1.1"}
		} else if tr.Protocols != nil {
			config.NextProtos = nil
			if tr.Protocols.HTTP2() {
				config.NextProtos = append(config.NextProtos, "h2")
			}
			if tr.Protocols.HTTP1() {
				config.NextProtos = append(config.NextProtos, "http/1.1")
			}
		}
		config.EncryptedClientHelloConfigList = nil
		if len(echList) > 0 {
			config.EncryptedClientHelloConfigList = echList
			config.MinVersion = 0 // ECH itself requires TLS 1.3.
		}
		config.ClientSessionCache = ticketsFor(config.ClientSessionCache, strings.ToLower(addr))
		if chromium {
			config.Time = wholeSeconds(config.Time)
			raw = &chromiumRaw{Conn: raw}
		}
		c := tlsx.Client(raw, config)
		var closer net.Conn = c
		if chromium {
			closer = chromiumTLS{c, sync.OnceValue(raw.Close)}
		}
		conn := handshaker(closer, c.HandshakeContext, func() tls.ConnectionState {
			return c.ConnectionState().Standard()
		}, tr, func(c net.Conn, protocol string) net.Conn {
			return t.wire(c, strings.ToLower(addr), protocol, h2.MaxEncoderHeaderTableSize, peerSettings)
		})
		conn.http1 = conn.http1 || webSocket

		return conn, nil
	}
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		req := ctx.Value(requestKey{}).(*http.Request)
		if req.URL.Scheme == "http" {
			raw, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			c := proxyTLS(raw, tr.TLSClientConfig, addr)
			return handshaker(c, c.HandshakeContext, c.ConnectionState, tr, wrap), nil
		}
		var proxyURL *url.URL
		if proxy != nil {
			var err error
			proxyURL, err = proxy(req.WithContext(ctx))
			if err != nil {
				return nil, err
			}
		}
		var pending *echEntry
		host, eligible := echHost(addr)
		eligible = eligible && useECH
		if eligible && options.ECH == nil && lookups && proxyURL == nil {
			pending = t.ech.lookup(host)
		}
		raw, err := dialTunnel(ctx, dial, tr, t.profile, proxyURL, addr)
		if err != nil {
			return nil, err
		}
		echList := cfg.EncryptedClientHelloConfigList
		if pending != nil {
			echList, _ = pending.wait(ctx)
		} else if eligible && options.ECH != nil {
			if echList, err = options.ECH(ctx, host); err != nil {
				raw.Close()
				return nil, err
			}
			if !usableECH(echList) {
				echList = nil
			}
		}
		conn, err := connect(ctx, raw, addr, echList)
		if err != nil {
			return nil, err
		}
		if len(echList) == 0 {
			return conn, nil
		}
		// Only a completed handshake tells whether the server accepts ECH. As in
		// browsers, a rejection is authenticated and permits one new connection
		// with the server's replacement, or without ECH if it offers none.
		var rejected *tlsx.ECHRejectionError
		if err = conn.HandshakeContext(ctx); err == nil {
			return conn, nil
		}
		conn.Close()
		if !errors.As(err, &rejected) {
			return nil, err
		}
		if raw, err = dialTunnel(ctx, dial, tr, t.profile, proxyURL, addr); err != nil {
			return nil, err
		}
		if echList = rejected.RetryConfigList; !usableECH(echList) {
			echList = nil
		}
		if conn, err = connect(ctx, raw, addr, echList); err != nil {
			return nil, err
		}

		return conn, nil
	}

	return t, nil
}

// RoundTrip implements http.RoundTripper without mutating the caller's request.
func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, errors.New("mimic: nil request")
	}
	if req.URL == nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, errors.New("mimic: nil request URL")
	}
	if webSocketRequested(req) {
		return t.roundTripWebSocket(req)
	}
	tr := t.http
	r := req.Clone(context.WithValue(req.Context(), requestKey{}, req))
	if r.Header == nil {
		r.Header = make(http.Header)
	}
	r.URL.RawQuery = escapeQuery(r.URL.RawQuery)
	redirected := req.Response != nil
	originAdded := redirected && redirect(r, req)
	secure := trustworthy(req.URL)
	profileEncoding := false
defaults:
	for k, v := range t.profile.Headers {
		for present := range r.Header {
			if strings.EqualFold(present, k) {
				continue defaults
			}
		}
		if strings.EqualFold(k, "Accept-Encoding") {
			k = "Accept-Encoding"
			profileEncoding = true
		}
		r.Header[k] = append([]string(nil), v...)
	}
	if !secure {
		if profileEncoding {
			r.Header.Set("Accept-Encoding", "gzip, deflate")
		}
		deleteHeaders(r.Header, "sec-ch-")
	}
	// Resolve all defaults before negotiating compression. net/http uses the
	// canonical keys for these fields; caller headers still win case-insensitively.
	for k, v := range r.Header {
		canonical := ""
		switch {
		case strings.EqualFold(k, "Accept-Encoding"):
			canonical = "Accept-Encoding"
		case strings.EqualFold(k, "Range"):
			canonical = "Range"
		}
		if canonical != "" && k != canonical {
			r.Header[canonical] = append(r.Header[canonical], v...)
			delete(r.Header, k)
		}
	}
	decode := false
	if profileEncoding {
		switch {
		case tr.DisableCompression:
			r.Header.Del("Accept-Encoding")
		case r.Header.Get("Range") != "":
			// Fetch requires this, since ranges of encoded data are of little use.
			r.Header.Set("Accept-Encoding", "identity")
		default:
			decode = r.Method != http.MethodHead && r.Header.Get("Accept-Encoding") != ""
		}
	}
	if !tr.DisableKeepAlives && !r.Close && r.Header.Get("Connection") == "" {
		r.Header.Set("Connection", "keep-alive")
	}
	var size *atomic.Int32
	if n := t.profile.HTTP2.dataSize(); n > 0 && r.Body != nil && r.Body != http.NoBody {
		size = new(atomic.Int32)
		size.Store(int32(n))
		r.Body = chunkedBody{r.Body, size}
		if getBody := r.GetBody; getBody != nil {
			r.GetBody = func() (io.ReadCloser, error) {
				body, err := getBody()
				if err != nil {
					return nil, err
				}
				return chunkedBody{body, size}, nil
			}
		}
	}
	if t.profile.RequestHeaderOrder != nil {
		if order := t.profile.RequestHeaderOrder(r.Header); order != nil {
			if at := slices.Index(order, "sec-fetch-dest"); originAdded && at >= 0 {
				order = slices.Insert(slices.Clone(order), at+1, "origin")
				if i := slices.Index(order, "origin"); i < at {
					order = slices.Delete(order, i, i+1)
				}
			}
			r.Header[HeaderOrderKey] = slices.Concat(r.Header[HeaderOrderKey], order)
		}
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); redirected && (mode == "" || mode == "navigate") {
		r.Header[HeaderOrderKey] = slices.Concat(r.Header[HeaderOrderKey], t.profile.RedirectHeaderOrder)
	}
	wire.PrepareHeaderOrder(r.Header)
	// Only HTTP/1 connections take the order from here.
	order := t.profile.HTTP1HeaderOrder
	if order == nil {
		order = t.profile.orderedHeaders(r.Header.Get("Sec-Fetch-Mode"))
	}
	if !secure {
		// The mode above still tells what kind of request this is.
		deleteHeaders(r.Header, "sec-fetch-")
	}
	trace := beginTrace(order)
	if size != nil && t.profile.HTTP2.Chromium {
		begin := trace.GotConn
		trace.GotConn = func(info httptrace.GotConnInfo) {
			begin(info)
			if isHTTP1(info.Conn) {
				size.Store(16384) // a TLS record
			}
		}
	}
	r = r.WithContext(httptrace.WithClientTrace(r.Context(), trace))
	resp, err := t.send(r)
	if resp != nil {
		resp.Request = req
		if decode && err == nil {
			decodeResponse(resp)
		}
	}

	return resp, err
}

// send picks the protocol for a complete request.
func (t *transport) send(r *http.Request) (*http.Response, error) {
	addr, eligible := http3Addr(r)
	if t.http3 == nil || !eligible || !direct(t.proxy, r) {
		return t.overTCP(r)
	}
	announced, usable := t.http3.supported(addr)
	if usable {
		var ech []byte
		if host, ok := echHost(addr); ok {
			// Only ordinary names on the default port have records.
			if t.http3.lookups {
				list, found := t.ech.lookup(host).wait(r.Context())
				announced = announced || found
				if t.useECH && t.findECH == nil {
					ech = list
				}
			}
			if announced && t.useECH && t.findECH != nil {
				list, err := t.findECH(r.Context(), host)
				if err == nil && usableECH(list) {
					ech = list
				}
			}
		}
		if announced {
			resp, err := t.http3.roundTrip(r, addr, ech)
			if resp != nil || err != nil {
				return resp, err
			}
		}
	}
	resp, err := t.overTCP(r)
	if err == nil && resp.TLS != nil {
		t.http3.learn(addr, resp.Header)
	}

	return resp, err
}

// overTCP repeats a request if a connection used before turns out to be gone, like
// Chromium. Unlike Chromium, it does so only where a repetition does no harm.
func (t *transport) overTCP(r *http.Request) (*http.Response, error) {
	var reused atomic.Bool
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) }}
	resp, err := t.http.RoundTrip(r.WithContext(httptrace.WithClientTrace(r.Context(), trace)))
	if err == nil || !reused.Load() || r.Context().Err() != nil || r.Body != nil && r.Body != http.NoBody ||
		!slices.Contains([]string{"", http.MethodGet, http.MethodHead, http.MethodOptions}, r.Method) {
		return resp, err
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return t.http.RoundTrip(r)
	}

	return nil, err
}

// wholeSeconds makes a clock without fractions. Chromium's ticket ages have none.
func wholeSeconds(clock func() time.Time) func() time.Time {
	if clock == nil {
		clock = time.Now
	}

	return func() time.Time { return clock().Truncate(time.Second) }
}

func isHTTP1(c net.Conn) bool {
	if browser, ok := c.(*browserConn); ok {
		c = browser.Conn
	}
	_, ok := c.(*wire.HTTP1Conn)

	return ok
}

// trustworthy reports whether browsers treat an origin as secure. To any other
// they send neither client hints nor fetch metadata, and offer only the
// compressions that old intermediaries understand.
func trustworthy(u *url.URL) bool {
	if u.Scheme != "http" {
		return true
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}

func deleteHeaders(headers http.Header, prefix string) {
	for name := range headers {
		if len(name) >= len(prefix) && strings.EqualFold(name[:len(prefix)], prefix) {
			delete(headers, name)
		}
	}
}

// CloseIdleConnections closes idle connections in the stock transport.
func (t *transport) CloseIdleConnections() {
	t.http.CloseIdleConnections()
	if t.http3 != nil {
		t.http3.CloseIdleConnections()
	}
}

func (t *transport) wire(c net.Conn, addr, protocol string, encoderLimit int, peerSettings []wire.Setting) net.Conn {
	if protocol != "h2" {
		return &wire.HTTP1Conn{Conn: c, Chromium: t.profile.HTTP2.Chromium}
	}
	p := t.profile.HTTP2

	var conn net.Conn
	conn = wire.NewHTTP2(c, wire.HTTP2Config{
		Settings:              p.Settings,
		PeerSettings:          peerSettings,
		PseudoHeaderOrder:     p.PseudoHeaderOrder,
		Chromium:              p.Chromium,
		Firefox:               p.Firefox,
		Priority:              p.Priority,
		PriorityWeight:        p.PriorityWeight,
		HeaderOrder:           t.profile.orderedHeaders,
		EncoderLimit:          encoderLimit,
		OnClose:               func() { t.sessions.remove(addr, conn) },
		StreamWindowIncrement: p.streamWindowIncrement(),
	})
	if addr != "" {
		t.sessions.add(addr, conn)
	}

	return conn
}

// chunkedBody limits reads, which net/http turns into DATA frames, to the browser's
// largest frame payload.
type chunkedBody struct {
	io.ReadCloser
	size *atomic.Int32
}

func (b chunkedBody) Read(p []byte) (int, error) {
	return b.ReadCloser.Read(p[:min(len(p), int(b.size.Load()))])
}
