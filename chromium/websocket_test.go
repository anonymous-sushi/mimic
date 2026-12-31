package chromium_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	stdtls "crypto/tls"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	tlsx "github.com/saucesteals/tlsx"

	"github.com/saucesteals/mimic/v2"
	"github.com/saucesteals/mimic/v2/chromium"
	"github.com/saucesteals/mimic/v2/firefox"
)

//go:embed testdata/websocket.json
var webSockets []byte

type webSocketRecording struct {
	Browser, Version string
	Extensions       []uint16
	HTTP1            [][]string
	HTTP2            []struct {
		Weight uint8
		Block  string
		Fields []string
	}
}

func (r webSocketRecording) profile(t *testing.T) *mimic.Profile {
	t.Helper()
	var profile *mimic.Profile
	var err error
	if r.Browser == "Firefox" {
		profile, err = firefox.New(firefox.Config{Version: r.Version, Platform: firefox.Linux})
	} else {
		profile, err = chromium.New(chromium.Config{Brand: chromium.Chrome, Version: r.Version, Platform: chromium.Linux})
	}
	if err != nil {
		t.Fatal(err)
	}

	return profile
}

func recordedWebSockets(t *testing.T) []webSocketRecording {
	t.Helper()
	var recorded []webSocketRecording
	if err := json.Unmarshal(webSockets, &recorded); err != nil {
		t.Fatal(err)
	}

	return recorded
}

// webSocketServer echoes frames over HTTP/1.1 and, if allowed, HTTP/2. It answers
// any other request with "ok".
type webSocketServer struct {
	addr       string
	config     *stdtls.Config
	http2      bool   // whether HTTP/2 connections take WebSockets
	refuse     bool   // answer 403
	extensions string // in the response

	mu       sync.Mutex
	hellos   []*stdtls.ClientHelloInfo
	requests []string // request heads over HTTP/1.1
	blocks   []string // header blocks over HTTP/2, preceded by the weight
	data     []http2.FrameHeader
	conns    []net.Conn
}

func (s *webSocketServer) start(t *testing.T) *webSocketServer {
	t.Helper()
	leaf, intermediate, key, _ := issue(t)
	s.config = &stdtls.Config{
		Certificates: []stdtls.Certificate{{Certificate: [][]byte{leaf, intermediate}, PrivateKey: key}},
		NextProtos:   []string{"h2", "http/1.1"},
		GetConfigForClient: func(hello *stdtls.ClientHelloInfo) (*stdtls.Config, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.hellos = append(s.hellos, hello)
			return nil, nil
		},
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.addr = listener.Addr().String()
	t.Cleanup(func() {
		listener.Close()
		s.closeConns()
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, conn)
			s.mu.Unlock()
			go s.serve(conn)
		}
	}()

	return s
}

func (s *webSocketServer) closeConns() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, conn := range s.conns {
		conn.Close()
	}
}

// transport reaches the server under any name.
func (s *webSocketServer) transport(t *testing.T, profile *mimic.Profile, proxy *url.URL) mimic.Transport {
	t.Helper()
	transport, err := mimic.NewTransport(mimic.Config{
		Profile: profile,
		TLS:     &tlsx.Config{InsecureSkipVerify: true},
		HTTP: &http.Transport{
			Proxy: http.ProxyURL(proxy),
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, network, s.addr)
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(transport.CloseIdleConnections)

	return transport
}

type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c peekedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (s *webSocketServer) serve(conn net.Conn) {
	defer conn.Close()
	peeked := peekedConn{conn, bufio.NewReader(conn)}
	if first, err := peeked.r.Peek(1); err != nil {
		return
	} else if first[0] != 0x16 {
		s.serveHTTP1(peeked)
		return
	}
	secure := stdtls.Server(peeked, s.config)
	if secure.Handshake() != nil {
		return
	}
	if secure.ConnectionState().NegotiatedProtocol == "h2" {
		s.serveHTTP2(secure)
	} else {
		s.serveHTTP1(secure)
	}
}

func (s *webSocketServer) serveHTTP1(conn net.Conn) {
	reader := bufio.NewReader(conn)
	for {
		var head strings.Builder
		for !strings.HasSuffix(head.String(), "\r\n\r\n") {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			head.WriteString(line)
		}
		s.mu.Lock()
		s.requests = append(s.requests, strings.TrimSpace(head.String()))
		s.mu.Unlock()
		_, key, webSocket := strings.Cut(head.String(), "Sec-WebSocket-Key: ")
		key, _, _ = strings.Cut(key, "\r\n")
		switch {
		case strings.HasPrefix(head.String(), "CONNECT "):
			io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
			s.serve(peekedConn{conn, reader})
			return
		case webSocket && s.refuse:
			io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\nrefuse")
		case webSocket:
			extensions := ""
			if s.extensions != "" {
				extensions = "Sec-WebSocket-Extensions: " + s.extensions + "\r\n"
			}
			fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n%sSec-WebSocket-Accept: %s\r\n\r\n",
				extensions, acceptKey(key))
			io.Copy(conn, reader)
			return
		default:
			io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		}
	}
}

func acceptKey(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))

	return base64.StdEncoding.EncodeToString(sum[:])
}

func (s *webSocketServer) serveHTTP2(conn net.Conn) {
	if _, err := io.CopyN(io.Discard, conn, 24); err != nil {
		return
	}
	framer := http2.NewFramer(conn, conn)
	var settings []http2.Setting
	if s.http2 {
		settings = append(settings, http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1})
	}
	framer.WriteSettings(settings...)
	decoder := hpack.NewDecoder(65536, nil)
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			return
		}
		switch frame := frame.(type) {
		case *http2.SettingsFrame:
			if !frame.IsAck() {
				framer.WriteSettingsAck()
			}
		case *http2.HeadersFrame:
			fields, err := decoder.DecodeFull(frame.HeaderBlockFragment())
			if err != nil {
				return
			}
			s.mu.Lock()
			s.blocks = append(s.blocks, fmt.Sprintf("%d %x", frame.Priority.Weight, frame.HeaderBlockFragment()))
			s.mu.Unlock()
			webSocket := slices.Contains(fields, hpack.HeaderField{Name: ":protocol", Value: "websocket"})
			status := "200"
			if webSocket && s.refuse {
				status = "403"
			}
			var block bytes.Buffer
			hpack.NewEncoder(&block).WriteField(hpack.HeaderField{Name: ":status", Value: status})
			framer.WriteHeaders(http2.HeadersFrameParam{StreamID: frame.StreamID, BlockFragment: block.Bytes(), EndHeaders: true})
			if !webSocket {
				framer.WriteData(frame.StreamID, true, []byte("ok"))
			} else if s.refuse {
				framer.WriteData(frame.StreamID, true, []byte("refuse"))
			}
		case *http2.DataFrame:
			s.mu.Lock()
			s.data = append(s.data, frame.Header())
			s.mu.Unlock()
			if n := uint32(len(frame.Data())); n > 0 {
				framer.WriteWindowUpdate(0, n)
				framer.WriteWindowUpdate(frame.StreamID, n)
			}
			closing := len(frame.Data()) > 0 && frame.Data()[0] == 0x88
			framer.WriteData(frame.StreamID, frame.StreamEnded() || closing, frame.Data())
		}
	}
}

func webSocketRequest(ctx context.Context, url string) *http.Request {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		panic(err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")

	return req
}

// openWebSocket opens a WebSocket and checks that it echoes.
func openWebSocket(t *testing.T, transport http.RoundTripper, req *http.Request) (io.ReadWriteCloser, *http.Response) {
	t.Helper()
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Request != req || resp.Header.Get("Upgrade") != "websocket" ||
		resp.Header.Get("Sec-WebSocket-Accept") != acceptKey(req.Header.Get("Sec-WebSocket-Key")) {
		t.Fatalf("response %s %v", resp.Status, resp.Header)
	}
	stream, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		t.Fatalf("body is a %T", resp.Body)
	}
	t.Cleanup(func() { stream.Close() })
	echo(t, stream, []byte{0x81, 0x85, 0, 0, 0, 0, 'h', 'e', 'l', 'l', 'o'})

	return stream, resp
}

func echo(t *testing.T, stream io.ReadWriter, data []byte) {
	t.Helper()
	failed := make(chan error, 1)
	go func() {
		_, err := stream.Write(data)
		failed <- err
	}()
	got := make([]byte, len(data))
	if _, err := io.ReadFull(stream, got); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("echo of %d bytes: %v", len(data), err)
	}
	if err := <-failed; err != nil {
		t.Fatal(err)
	}
}

// TestWebSocketRecordings compares handshakes with those of real browsers.
func TestWebSocketRecordings(t *testing.T) {
	for _, want := range recordedWebSockets(t) {
		// request sets what is up to the caller.
		request := func(lines []string, url string) *http.Request {
			req := webSocketRequest(t.Context(), url)
			req.Header.Set("Sec-WebSocket-Extensions", "permessage-deflate")
			for _, line := range lines {
				name, value, _ := strings.Cut(line, ": ")
				switch http.CanonicalHeaderKey(name) {
				case "User-Agent", "Accept-Language", "Origin", "Cookie", "Sec-Websocket-Protocol", "Sec-Websocket-Key":
					if name == "cookie" && req.Header.Get(name) != "" {
						value = req.Header.Get(name) + "; " + value
					}
					req.Header.Set(name, value)
				}
			}
			return req
		}
		t.Run(want.Browser+"/HTTP1", func(t *testing.T) {
			server := (&webSocketServer{http2: false}).start(t)
			transport := server.transport(t, want.profile(t), nil)
			// An HTTP/2 connection that does not take WebSockets must stay unused.
			for _, lines := range want.HTTP1 {
				host := strings.TrimPrefix(lines[1], "Host: ")
				path := strings.Fields(lines[0])[1]
				scheme := "http"
				if strings.Contains(strings.Join(lines, "\n"), "br, zstd") {
					scheme = "https"
				}
				openWebSocket(t, transport, request(lines, scheme+"://"+host+path))
				server.mu.Lock()
				got := server.requests[len(server.requests)-1]
				server.mu.Unlock()
				if expected := strings.Join(lines, "\r\n"); got != expected {
					t.Errorf("got\n%s\nwant\n%s", got, expected)
				}
			}
			for _, hello := range server.hellos {
				var extensions []uint16
				for _, id := range hello.Extensions {
					if id&0x0f0f != 0x0a0a {
						extensions = append(extensions, id)
					}
				}
				slices.Sort(extensions)
				// The recorded connection was resumed; Firefox then drops the ticket extension.
				expected := slices.DeleteFunc(slices.Clone(want.Extensions), func(id uint16) bool { return id == 41 })
				extensions = slices.DeleteFunc(extensions, func(id uint16) bool {
					return id == 41 || want.Browser == "Firefox" && id == 35
				})
				if !slices.Equal(extensions, expected) || !slices.Equal(hello.SupportedProtos, []string{"http/1.1"}) {
					t.Errorf("extensions %v, protocols %v", extensions, hello.SupportedProtos)
				}
			}
		})
		t.Run(want.Browser+"/HTTP2", func(t *testing.T) {
			server := (&webSocketServer{http2: true}).start(t)
			transport := server.transport(t, want.profile(t), nil)
			for i, recorded := range want.HTTP2 {
				value := func(name string) string {
					for _, field := range recorded.Fields {
						if v, ok := strings.CutPrefix(field, name+": "); ok {
							return v
						}
					}
					return ""
				}
				target := "https://" + value(":authority") + value(":path")
				if i == 0 {
					req, _ := http.NewRequestWithContext(t.Context(), "GET", target, nil)
					for _, field := range recorded.Fields {
						if name, v, _ := strings.Cut(field, ": "); !strings.HasPrefix(name, ":") && name != "te" {
							req.Header.Set(name, v)
						}
					}
					resp, err := transport.RoundTrip(req)
					if err != nil {
						t.Fatal(err)
					}
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				} else {
					stream, _ := openWebSocket(t, transport, request(recorded.Fields, target))
					echo(t, stream, []byte{0x88, 0x80, 0, 0, 0, 0})
					if n, err := stream.Read(make([]byte, 1)); n != 0 || err != io.EOF {
						t.Errorf("read %d, %v after the end", n, err)
					}
				}
				server.mu.Lock()
				got := server.blocks[len(server.blocks)-1]
				ended := i > 0 && server.data[len(server.data)-1].Flags.Has(http2.FlagDataEndStream)
				server.mu.Unlock()
				if expected := fmt.Sprintf("%d %s", recorded.Weight, recorded.Block); got != expected {
					t.Errorf("request %d: got\n%s\nwant\n%s", i, got, expected)
				}
				if i > 0 && ended != (want.Browser == "Chrome") {
					t.Errorf("stream ended with the Close frame: %v", ended)
				}
			}
			if len(server.hellos) != 1 {
				t.Errorf("%d connections", len(server.hellos))
			}
		})
	}
}

func TestWebSocketProxies(t *testing.T) {
	for _, want := range recordedWebSockets(t) {
		server := new(webSocketServer).start(t)
		transport := server.transport(t, want.profile(t), &url.URL{Scheme: "http", Host: "proxy.test:3128"})
		for target, authority := range map[string]string{
			"ws://site.example/a": "site.example:80", "wss://site.example/a": "site.example:443", "http://site.example:81/": "site.example:81",
		} {
			server.requests = nil
			openWebSocket(t, transport, webSocketRequest(t.Context(), target))
			if len(server.requests) != 2 || !strings.HasPrefix(server.requests[0], "CONNECT "+authority+" ") ||
				!strings.HasPrefix(server.requests[1], "GET /") {
				t.Errorf("%s %s: %q", want.Browser, target, server.requests)
			}
		}
	}
}

func TestWebSocketRefused(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		server := (&webSocketServer{http2: http2, refuse: true}).start(t)
		transport := server.transport(t, recordedWebSockets(t)[0].profile(t), nil)
		visit(t, transport)
		resp, err := transport.RoundTrip(webSocketRequest(t.Context(), "https://site.example/"))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || string(body) != "refuse" || err != nil {
			t.Errorf("HTTP/2 %v: %s, %q, %v", http2, resp.Status, body, err)
		}
	}
}

// visit makes an ordinary request, which opens an HTTP/2 connection.
func visit(t *testing.T, transport http.RoundTripper) {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), "GET", "https://site.example/", nil)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if body, err := io.ReadAll(resp.Body); string(body) != "ok" || err != nil {
		t.Fatalf("%q, %v", body, err)
	}
	resp.Body.Close()
}

func TestWebSocketWindowBits(t *testing.T) {
	for answer, want := range map[string]string{
		"":                   "",
		"permessage-deflate": "permessage-deflate",
		"permessage-deflate; client_max_window_bits=15":                                "permessage-deflate",
		"permessage-deflate; client_max_window_bits=\"15\"; server_max_window_bits=12": "permessage-deflate; server_max_window_bits=12",
		"permessage-deflate; client_max_window_bits=10":                                "error",
	} {
		server := (&webSocketServer{extensions: answer}).start(t)
		transport := server.transport(t, recordedWebSockets(t)[0].profile(t), nil)
		req := webSocketRequest(t.Context(), "wss://site.example/")
		req.Header.Set("Sec-WebSocket-Extensions", "permessage-deflate")
		resp, err := transport.RoundTrip(req)
		got := "error"
		if err == nil {
			got = resp.Header.Get("Sec-WebSocket-Extensions")
			resp.Body.Close()
		}
		if got != want {
			t.Errorf("answer %q: got %q", answer, got)
		}
		if !strings.Contains(server.requests[0], "permessage-deflate; client_max_window_bits\r\n") &&
			!strings.HasSuffix(server.requests[0], "permessage-deflate; client_max_window_bits") {
			t.Errorf("offer: %s", server.requests[0])
		}
		// Without compression, or with other parameters, the caller's offer stands.
		req.Header.Set("Sec-WebSocket-Extensions", "permessage-deflate; client_no_context_takeover")
		if resp, err := transport.RoundTrip(req); err == nil {
			resp.Body.Close()
		}
		if strings.Contains(server.requests[1], "client_max_window_bits") {
			t.Errorf("offer: %s", server.requests[1])
		}
	}
}

// TestWebSocketLifetime covers what ends a WebSocket, and what must not.
func TestWebSocketLifetime(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP2=%v", http2), func(t *testing.T) {
			server := (&webSocketServer{http2: http2}).start(t)
			transport := server.transport(t, recordedWebSockets(t)[0].profile(t), nil)
			visit(t, transport)

			ctx, cancel := context.WithCancel(t.Context())
			stream, _ := openWebSocket(t, transport, webSocketRequest(ctx, "https://site.example/"))
			cancel() // the context is that of the handshake
			transport.CloseIdleConnections()
			time.Sleep(20 * time.Millisecond)
			message := make([]byte, 14+300000)
			message[0], message[1], message[7], message[8], message[9] = 0x82, 0xff, 300000>>16, 300000>>8&255, 300000&255
			echo(t, stream, message)
			echo(t, stream, message)

			reading := make(chan error, 1)
			go func() {
				_, err := stream.Read(make([]byte, 1))
				reading <- err
			}()
			time.Sleep(10 * time.Millisecond)
			stream.Close()
			select {
			case err := <-reading:
				if err == nil {
					t.Error("read data after Close")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Close does not end Read")
			}
			if _, err := stream.Write([]byte{0x81, 0x80, 0, 0, 0, 0}); err == nil {
				t.Error("wrote after Close")
			}

			// The server may vanish.
			stream, _ = openWebSocket(t, transport, webSocketRequest(t.Context(), "https://site.example/"))
			server.closeConns()
			if _, err := stream.Read(make([]byte, 1)); err == nil {
				t.Error("read data after the connection was lost")
			}
			stream.Close()
			// A lost HTTP/2 connection must not prevent new ones.
			openWebSocket(t, transport, webSocketRequest(t.Context(), "https://site.example/"))

			ctx, cancel = context.WithCancel(t.Context())
			cancel()
			if _, err := transport.RoundTrip(webSocketRequest(ctx, "https://site.example/")); !errors.Is(err, context.Canceled) {
				t.Errorf("canceled: %v", err)
			}
		})
	}
}

func TestWebSocketsConcurrently(t *testing.T) {
	for _, recorded := range recordedWebSockets(t) {
		server := (&webSocketServer{http2: true}).start(t)
		transport := server.transport(t, recorded.profile(t), nil)
		visit(t, transport)
		var group sync.WaitGroup
		for i := range 20 {
			group.Go(func() {
				resp, err := transport.RoundTrip(webSocketRequest(t.Context(), fmt.Sprintf("https://site.example/%d", i)))
				if err != nil {
					t.Error(err)
					return
				}
				stream := resp.Body.(io.ReadWriteCloser)
				defer stream.Close()
				message := append([]byte{0x81, 0x80 | 100, 0, 0, 0, 0}, bytes.Repeat([]byte{byte('a' + i)}, 100)...)
				got := make([]byte, len(message))
				for range 20 {
					if _, err := stream.Write(message); err != nil {
						t.Error(err)
						return
					}
					if _, err := io.ReadFull(stream, got); err != nil || !bytes.Equal(got, message) {
						t.Errorf("echo %d: %v", i, err)
						return
					}
				}
			})
		}
		group.Wait()
		if len(server.hellos) != 1 {
			t.Errorf("%s: %d connections", recorded.Browser, len(server.hellos))
		}
	}
}
