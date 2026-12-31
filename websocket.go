package mimic

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"sync"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/publicsuffix"

	"github.com/saucesteals/mimic/v2/wire"
)

// WebSocketProfile describes how a browser opens WebSockets.
type WebSocketProfile struct {
	// Headers are defaults in addition to the User-Agent and Accept-Encoding of
	// the profile, the only ones of its headers that WebSockets carry.
	Headers     http.Header
	HeaderOrder []string
	// FetchSite adds a Sec-Fetch-Site header derived from the Origin header.
	FetchSite bool
	// OmitExtensions lists TLS extensions absent from connections for WebSockets.
	OmitExtensions []uint16
	// CloseEndsStream makes a Close frame the end of an HTTP/2 stream.
	CloseEndsStream bool
	// WindowBits adds the parameter client_max_window_bits to an offer of plain
	// permessage-deflate. Its use by the server is refused, as few do.
	WindowBits bool
}

type webSocketKey struct{}

// openingWebSocket reports whether a connection is being opened for a WebSocket.
func openingWebSocket(ctx context.Context) bool { return ctx.Value(webSocketKey{}) != nil }

// webSocketRequested reports whether a request is the opening handshake of a
// WebSocket, by RFC 6455.
func webSocketRequested(r *http.Request) bool {
	var upgrade, connection []string
	for name, values := range r.Header {
		switch {
		case strings.EqualFold(name, "Upgrade"):
			upgrade = append(upgrade, values...)
		case strings.EqualFold(name, "Connection"):
			connection = append(connection, values...)
		}
	}

	return (r.Method == http.MethodGet || r.Method == "") &&
		httpguts.HeaderValuesContainsToken(connection, "Upgrade") &&
		httpguts.HeaderValuesContainsToken(upgrade, "websocket")
}

// webSocketNames are the spellings that browsers use over HTTP/1.1 where they
// differ from Go's.
var webSocketNames = map[string]string{
	"Sec-Websocket-Key":        "Sec-WebSocket-Key",
	"Sec-Websocket-Version":    "Sec-WebSocket-Version",
	"Sec-Websocket-Extensions": "Sec-WebSocket-Extensions",
	"Sec-Websocket-Protocol":   "Sec-WebSocket-Protocol",
}

// roundTripWebSocket opens a WebSocket. Like browsers, it uses an existing HTTP/2
// connection to the server if that supports WebSockets, and a new HTTP/1.1
// connection of its own otherwise. The response is that of HTTP/1.1 either way:
// status 101 and a body that is also an io.Writer.
func (t *transport) roundTripWebSocket(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		req.Body.Close()
	}
	r := req.Clone(req.Context())
	r.Body, r.GetBody, r.ContentLength = nil, nil, 0
	switch r.URL.Scheme {
	case "ws":
		r.URL.Scheme = "http"
	case "wss":
		r.URL.Scheme = "https"
	}
	p := t.profile.WebSocket
	if p == nil {
		p = new(WebSocketProfile)
	}

	header := make(http.Header, len(r.Header)+8)
	for name, values := range r.Header {
		name = http.CanonicalHeaderKey(name)
		if spelling, ok := webSocketNames[name]; ok {
			name = spelling
		}
		header[name] = append(header[name], values...)
	}
	add := func(name, value string) {
		if _, ok := header[name]; !ok && value != "" {
			header[name] = []string{value}
		}
	}
	add("User-Agent", t.profile.Headers.Get("User-Agent"))
	encodings := t.profile.Headers.Get("Accept-Encoding")
	secure := trustworthy(r.URL)
	if !secure && encodings != "" {
		encodings = "gzip, deflate"
	}
	add("Accept-Encoding", encodings)
	for name, values := range p.Headers {
		add(name, strings.Join(values, ", "))
	}
	if p.FetchSite {
		add("Sec-Fetch-Site", fetchSite(header.Get("Origin"), r.URL))
	}
	if !secure {
		deleteHeaders(header, "sec-fetch-")
	}
	header["Connection"], header["Upgrade"] = []string{"Upgrade"}, []string{"websocket"}
	const extensions = "Sec-WebSocket-Extensions"
	windowBits := p.WindowBits && slices.Equal(header[extensions], []string{"permessage-deflate"})
	if windowBits {
		header[extensions] = []string{"permessage-deflate; client_max_window_bits"}
	}
	order := p.HeaderOrder
	if order == nil {
		order = t.profile.orderedHeaders("")
	}
	header[HeaderOrderKey] = slices.Concat(header[HeaderOrderKey], order)
	wire.PrepareHeaderOrder(header)
	r.Header = header

	var resp *http.Response
	var err error
	if t.profile.WebSocket != nil && r.URL.Scheme == "https" && t.sessions.find(hostPort(r.URL)) {
		resp, err = t.webSocketHTTP2(r, p)
		if err != nil && r.Context().Err() != nil {
			return nil, err
		}
	}
	if resp == nil {
		ctx := context.WithValue(r.Context(), webSocketKey{}, true)
		ctx = httptrace.WithClientTrace(context.WithValue(ctx, requestKey{}, r), beginTrace(order))
		if resp, err = t.webSockets().RoundTrip(r.WithContext(ctx)); err != nil {
			return nil, err
		}
	}
	resp.Request = req
	if windowBits && resp.StatusCode == http.StatusSwitchingProtocols {
		if err = withoutWindowBits(resp.Header); err != nil {
			resp.Body.Close()
			return nil, err
		}
	}

	return resp, nil
}

// beginTrace hands the header order to HTTP/1 connections.
func beginTrace(order []string) *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if c, ok := info.Conn.(interface{ Begin([]string) }); ok {
				c.Begin(order)
			}
		},
	}
}

// withoutWindowBits hides a parameter that the caller did not offer. The value 15
// asks for nothing; the caller could not honor a lower one.
func withoutWindowBits(header http.Header) error {
	const name = "Sec-Websocket-Extensions"
	values := header[name]
	for i, value := range values {
		var kept []string
		for parameter := range strings.SplitSeq(value, ";") {
			key, bits, _ := strings.Cut(strings.TrimSpace(parameter), "=")
			if strings.EqualFold(strings.TrimSpace(key), "client_max_window_bits") {
				if bits = strings.Trim(strings.TrimSpace(bits), `"`); bits != "15" {
					return errors.New("mimic: server limits the WebSocket compression window")
				}
				continue
			}
			kept = append(kept, strings.TrimSpace(parameter))
		}
		values[i] = strings.Join(kept, "; ")
	}

	return nil
}

func fetchSite(origin string, target *url.URL) string {
	from, err := url.Parse(origin)
	if err != nil || from.Host == "" {
		return "cross-site"
	}
	if from.Scheme == target.Scheme && hostPort(from) == hostPort(target) {
		return "same-origin"
	}
	site := func(u *url.URL) string {
		host := strings.ToLower(u.Hostname())
		if domain, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
			return domain
		}
		return host
	}
	if from.Scheme == target.Scheme && site(from) == site(target) {
		return "same-site"
	}

	return "cross-site"
}

// webSocketHTTP2 opens a WebSocket on a pooled HTTP/2 connection. An error means
// that it was not opened.
func (t *transport) webSocketHTTP2(r *http.Request, p *WebSocketProfile) (*http.Response, error) {
	// The stream lives on after the handshake, which the request's context governs.
	ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	stop := context.AfterFunc(r.Context(), cancel)
	key := strings.Join(r.Header["Sec-WebSocket-Key"], "")
	reader, writer := io.Pipe()
	connect := r.Clone(ctx)
	connect.Method = http.MethodConnect
	connect.Body = &webSocketBody{PipeReader: reader, size: t.profile.HTTP2.dataSize(), closeEnds: p.CloseEndsStream}
	connect.ContentLength = -1
	for _, name := range []string{"Connection", "Upgrade", "Sec-WebSocket-Key"} {
		delete(connect.Header, name)
	}
	connect.Header.Set(wire.WebSocketPath, r.URL.RequestURI())
	connect = connect.WithContext(httptrace.WithClientTrace(context.WithValue(ctx, requestKey{}, connect), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			// The connection found earlier may be gone, or have no room.
			if c, ok := info.Conn.(*browserConn); !ok || !allowsWebSockets(c.Conn) {
				cancel()
			}
		},
	}))
	resp, err := t.http.RoundTrip(connect)
	if !stop() && err == nil {
		resp.Body.Close()
		err = context.Cause(r.Context())
	}
	if err != nil {
		cancel()
		writer.Close()
		return nil, err
	}
	stream := &webSocketStream{body: resp.Body, writer: writer, cancel: cancel}
	resp.Body = stream
	if resp.StatusCode != http.StatusOK {
		return resp, nil
	}
	resp.StatusCode, resp.Status = http.StatusSwitchingProtocols, "101 Switching Protocols"
	resp.ContentLength = 0
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	resp.Header.Set("Connection", "Upgrade")
	resp.Header.Set("Upgrade", "websocket")
	resp.Header.Set("Sec-Websocket-Accept", base64.StdEncoding.EncodeToString(sum[:]))

	return resp, nil
}

// webSocketBody is what the caller writes, as the body of a request.
type webSocketBody struct {
	*io.PipeReader
	size      int
	closeEnds bool
	frames    wire.WebSocketFrames
}

func (b *webSocketBody) Read(p []byte) (int, error) {
	if b.size > 0 {
		p = p[:min(len(p), b.size)]
	}
	n, err := b.PipeReader.Read(p)
	if b.closeEnds && b.frames.Closed(p[:n]) && err == nil {
		err = io.EOF
	}

	return n, err
}

// webSocketStream is the HTTP/2 stream of a WebSocket.
type webSocketStream struct {
	body   io.ReadCloser
	writer *io.PipeWriter
	cancel context.CancelFunc
}

func (s *webSocketStream) Read(p []byte) (int, error)  { return s.body.Read(p) }
func (s *webSocketStream) Write(p []byte) (int, error) { return s.writer.Write(p) }

func (s *webSocketStream) Close() error {
	s.writer.Close()
	err := s.body.Close()
	s.cancel()

	return err
}

// http2Sessions are the open HTTP/2 connections by host and port.
type http2Sessions struct {
	mu    sync.Mutex
	conns map[string][]net.Conn
}

func (s *http2Sessions) add(addr string, c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns == nil {
		s.conns = make(map[string][]net.Conn)
	}
	s.conns[addr] = append(s.conns[addr], c)
}

func (s *http2Sessions) remove(addr string, c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns[addr] = slices.DeleteFunc(s.conns[addr], func(other net.Conn) bool { return other == c })
	if len(s.conns[addr]) == 0 {
		delete(s.conns, addr)
	}
}

// find reports whether a connection to a server takes WebSockets.
func (s *http2Sessions) find(addr string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.ContainsFunc(s.conns[addr], allowsWebSockets)
}

func allowsWebSockets(c net.Conn) bool {
	session, ok := c.(interface{ AllowsWebSockets() bool })

	return ok && session.AllowsWebSockets()
}

// hostPort returns the address of an HTTP or HTTPS URL, as connections are pooled.
func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" || u.Scheme == "wss" {
			port = "443"
		}
	}

	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// newWebSockets derives the transport of connections used by one WebSocket each.
func (t *transport) newWebSockets() *http.Transport {
	tr := t.http.Clone()
	tr.Proxy = nil // these are always tunneled, by the dialers
	tr.DisableKeepAlives = true
	tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	tr.ForceAttemptHTTP2 = false
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetHTTP1(true)

	return tr
}
