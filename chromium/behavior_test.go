package chromium_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tlsx "github.com/saucesteals/tlsx"

	"github.com/saucesteals/mimic/v2"
	"github.com/saucesteals/mimic/v2/chromium"
)

// wireLog keeps what the client wrote to its connections, by write.
type wireLog struct {
	mu     sync.Mutex
	writes [][][]byte // by connection
}

type loggedConn struct {
	net.Conn
	log *wireLog
	n   int
}

func (c *loggedConn) Write(p []byte) (int, error) {
	c.log.mu.Lock()
	c.log.writes[c.n] = append(c.log.writes[c.n], slices.Clone(p))
	c.log.mu.Unlock()

	return c.Conn.Write(p)
}

func (l *wireLog) dialTo(addr string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		c, err := new(net.Dialer).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		l.writes = append(l.writes, nil)

		return &loggedConn{c, l, len(l.writes) - 1}, nil
	}
}

// records lists the type and length of each TLS record sent on a connection.
func (l *wireLog) records(conn int) (types []byte, lengths []int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	data := slices.Concat(l.writes[conn]...)
	for len(data) >= 5 {
		n := int(data[3])<<8 | int(data[4])
		types, lengths = append(types, data[0]), append(lengths, n)
		data = data[min(len(data), 5+n):]
	}

	return types, lengths
}

func loggedTransport(t *testing.T, addr string) (mimic.Transport, *wireLog) {
	log := new(wireLog)

	return newTransport(t, mimic.Config{
		TLS:  &tlsx.Config{InsecureSkipVerify: true},
		HTTP: &http.Transport{DialContext: log.dialTo(addr)},
	}), log
}

func startTLS(t *testing.T, h2 bool, handler http.HandlerFunc, configure func(*httptest.Server)) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = h2
	server.TLS = new(tls.Config)
	if configure != nil {
		configure(server)
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	return server
}

// TestConnectionRecords checks what an observer sees of a connection from its start
// to its end: one record for the whole HTTP/2 preface, and no alert.
func TestConnectionRecords(t *testing.T) {
	ended := make(chan string, 1)
	server := startTLS(t, true, func(http.ResponseWriter, *http.Request) {}, func(s *httptest.Server) {
		s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				ended <- "closed"
			}
		}
		// The second hello after a HelloRetryRequest comes with change_cipher_spec.
		s.TLS.CurvePreferences = []tls.CurveID{tls.CurveP384}
	})
	transport, log := loggedTransport(t, server.Listener.Addr().String())
	do(t, transport, "GET", "https://cap.test/", nil, nil)
	transport.CloseIdleConnections()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection stays open")
	}
	types, lengths := log.records(0)
	// hello, change_cipher_spec, hello, Finished with ALPS, preface, request, ...
	if len(types) < 6 || !slices.Equal(types[:3], []byte{22, 20, 22}) {
		t.Fatalf("records %v %v", types, lengths)
	}
	if slices.Contains(types, 21) {
		t.Errorf("an alert was sent: %v", types)
	}
	log.mu.Lock()
	second := log.writes[0][1]
	log.mu.Unlock()
	if second[0] != 20 || len(second) < 500 {
		t.Errorf("change_cipher_spec was sent on its own, %d bytes", len(second))
	}
	// 24 bytes of preface, SETTINGS with 4 or 5 entries, WINDOW_UPDATE, type and tag
	preface := 24 + 9 + 13 + 17
	if !slices.Contains(lengths, preface+4*6) && !slices.Contains(lengths, preface+5*6) {
		t.Errorf("no record holds the whole preface: %v", lengths)
	}
	if n := len(types); n > 1 && lengths[n-1] == 19 {
		t.Errorf("the last record looks like an encrypted alert: %v", lengths)
	}
}

// TestTickets checks that a TLS 1.3 ticket is used once, and by its own server only.
func TestTickets(t *testing.T) {
	server := newRecorder(t)
	transport, _ := loggedTransport(t, server.listener.Addr().String())
	open := func(host string) (resumed bool) {
		t.Helper()
		req := fetch(t, "/", "u=1, i", nil)
		req.URL.Host = host
		resp, err := transport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()

		return resp.TLS.DidResume
	}
	if open("cap.test") {
		t.Fatal("resumed nothing")
	}
	if open("cap.test:8443") {
		t.Error("a ticket was used on another port")
	}
	seen := make(map[string]bool)
	for range 4 {
		transport.CloseIdleConnections()
		if !open("cap.test") {
			t.Error("not resumed")
		}
		server.mu.Lock()
		hello := server.hellos[len(server.hellos)-1]
		server.mu.Unlock()
		_, extensions := parseHello(t, hello)
		for _, e := range extensions {
			if e.id == 41 {
				identity := string(e.data[:len(e.data)-2-1-32-4])
				if seen[identity] {
					t.Error("a ticket was used twice")
				}
				seen[identity] = true
			}
		}
	}
	if len(seen) != 4 {
		t.Errorf("%d tickets", len(seen))
	}
}

// TestUploadRecords checks the record sizes of an HTTP/1.1 upload.
func TestUploadRecords(t *testing.T) {
	server := startTLS(t, false, func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }, nil)
	transport, log := loggedTransport(t, server.Listener.Addr().String())
	do(t, transport, "POST", "https://cap.test/", strings.NewReader(strings.Repeat("a", 10*16384)), nil)
	_, lengths := log.records(0)
	full := 0
	for _, n := range lengths {
		if n == 16384+17 {
			full++
		}
	}
	if full < 9 {
		t.Errorf("records %v", lengths)
	}
}

// TestConnectionLimit checks that at most six HTTP/1.1 connections go to one server,
// and that this does not hold up HTTP/2 requests beyond a server's stream limit.
func TestConnectionLimit(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		var open, most atomic.Int32
		server := startTLS(t, h2, func(http.ResponseWriter, *http.Request) { time.Sleep(20 * time.Millisecond) }, func(s *httptest.Server) {
			s.Config.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: 100}
			s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				switch state {
				case http.StateNew:
					n := open.Add(1)
					for old := most.Load(); n > old && !most.CompareAndSwap(old, n); old = most.Load() {
					}
				case http.StateClosed:
					open.Add(-1)
				}
			}
		})
		transport, _ := loggedTransport(t, server.Listener.Addr().String())
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		var all sync.WaitGroup
		for range map[bool]int{false: 40, true: 300}[h2] {
			all.Go(func() {
				resp, err := transport.RoundTrip(fetch(t, "/", "u=1, i", nil).WithContext(ctx))
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			})
		}
		all.Wait()
		if n := most.Load(); n > 6 && !h2 { // Go itself opens more for HTTP/2
			t.Errorf("HTTP/2 %t: %d connections", h2, n)
		}
	}
}

// TestLostConnection checks that a request survives a server that drops a connection
// just as it is used again, but only if repeating it is harmless.
func TestLostConnection(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		for method, retried := range map[string]bool{"GET": true, "POST": false} {
			var requests atomic.Int32
			var conns sync.Map
			server := startTLS(t, h2, func(_ http.ResponseWriter, r *http.Request) {
				if requests.Add(1) == 2 {
					if c, ok := conns.Load(r.RemoteAddr); ok {
						c.(net.Conn).Close()
					}
				}
			}, func(s *httptest.Server) {
				s.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
					if tlsConn, ok := c.(*tls.Conn); ok {
						c = tlsConn.NetConn()
					}
					conns.Store(c.RemoteAddr().String(), c)
					return ctx
				}
			})
			transport, _ := loggedTransport(t, server.Listener.Addr().String())
			for i := range 2 {
				var body io.Reader
				if method == "POST" {
					body = strings.NewReader("order")
				}
				resp, err := transport.RoundTrip(fetch(t, "/", "u=1, i", body))
				if err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
				if ok := i == 0 || retried; ok != (err == nil) {
					t.Errorf("HTTP/2 %t, %s %d: %v", h2, method, i, err)
				}
			}
			if want := map[bool]int32{true: 3, false: 2}[retried]; requests.Load() != want {
				t.Errorf("HTTP/2 %t, %s: %d requests", h2, method, requests.Load())
			}
		}
	}
}

// TestRedirects compares the last request of a chain with what Chrome 159 sends.
func TestRedirects(t *testing.T) {
	const page = "https://a.cap.test/page?x=1"
	hop := func(code, to string) string { return "/redirect?code=" + code + "&to=" + url.QueryEscape(to) }
	document := []string{"upgrade-insecure-requests", "user-agent", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"}
	for _, test := range []struct {
		name, method, path       string
		mode, site, from, origin string // of the first request
		wantSite, wantReferer    string
		wantOrigin               string
		order                    []string
	}{
		{"typed", "GET", hop("302", "/end"), "navigate", "none", "", "", "none", "", "", document},
		{"typed cross", "GET", hop("302", "https://other.test/end"), "navigate", "none", "", "", "none", "", "", document},
		{"link", "GET", hop("302", "/end"), "navigate", "same-origin", page, "", "same-origin", page, "", nil},
		{"link to subdomain", "GET", hop("302", "https://b.cap.test/end"), "navigate", "same-origin", page, "", "same-site", "https://a.cap.test/", "", nil},
		{"link cross", "GET", hop("302", "https://other.test/end"), "navigate", "same-origin", page, "", "cross-site", "https://a.cap.test/", "", nil},
		{"link cross and back", "GET", hop("302", "https://other.test"+hop("302", "https://a.cap.test/end")), "navigate", "same-origin", page, "", "cross-site", "https://a.cap.test/", "", nil},
		{"form", "POST", hop("302", "/end"), "navigate", "same-origin", page, "https://a.cap.test", "same-origin", page, "", nil},
		{"form cross 307", "POST", hop("307", "https://other.test/end"), "navigate", "same-origin", page, "https://a.cap.test", "cross-site", "https://a.cap.test/", "null", nil},
		{"fetch", "GET", hop("302", "/end"), "cors", "same-origin", page, "", "same-origin", page, "", nil},
		{"fetch cross", "GET", hop("302", "https://other.test/end"), "cors", "same-origin", page, "", "cross-site", "https://a.cap.test/", "https://a.cap.test", nil},
		{"fetch cross and back", "GET", hop("302", "https://other.test"+hop("302", "https://a.cap.test/end")), "cors", "same-origin", page, "", "cross-site", "https://a.cap.test/", "null", nil},
		{"fetch POST", "POST", hop("302", "/end"), "cors", "same-origin", page, "https://a.cap.test", "same-origin", page, "", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := newRecorder(t)
			client := newClient(t, latest, chromium.Windows, server.listener.Addr().String())
			var body io.Reader
			if test.method == "POST" {
				body = strings.NewReader("a=b")
			}
			req, err := http.NewRequest(test.method, "https://a.cap.test"+test.path, body)
			if err != nil {
				t.Fatal(err)
			}
			for name, value := range map[string]string{
				"User-Agent": "x", "Accept": "*/*", "Sec-Ch-Ua": "x", "Sec-Ch-Ua-Mobile": "?0", "Sec-Ch-Ua-Platform": "x",
				"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": test.mode, "Sec-Fetch-Site": test.site,
				"Referer": test.from, "Origin": test.origin,
			} {
				if value != "" {
					req.Header.Set(name, value)
				}
			}
			if test.mode == "navigate" {
				req.Header.Set("Upgrade-Insecure-Requests", "1")
				req.Header.Set("Sec-Fetch-User", "?1")
			}
			given := req.Header.Clone()
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			for name := range given {
				if given.Get(name) != req.Header.Get(name) {
					t.Errorf("the caller's %s changed", name)
				}
			}
			server.mu.Lock()
			defer server.mu.Unlock()
			got := make(map[string]string)
			var names []string
			for _, field := range server.got.Requests[len(server.got.Requests)-1].Headers {
				name, value, _ := strings.Cut(field[1:], ": ")
				if name = field[:1] + name; name[0] != ':' {
					names = append(names, name)
				}
				got[name] = value
			}
			if got[":path"] != "/end" {
				t.Fatalf("ended at %q", got[":path"])
			}
			for name, want := range map[string]string{"sec-fetch-site": test.wantSite, "referer": test.wantReferer, "origin": test.wantOrigin} {
				if got[name] != want {
					t.Errorf("%s is %q, want %q", name, got[name], want)
				}
			}
			if test.order != nil && !slices.Equal(names[:len(test.order)], test.order) {
				t.Errorf("order %v", names)
			}
			if test.wantOrigin != "" && test.origin == "" && names[slices.Index(names, "origin")-1] != "sec-fetch-dest" {
				t.Errorf("order %v", names)
			}
		})
	}
}

// TestRedirectChoices checks that a caller's own values survive, in any case.
func TestRedirectChoices(t *testing.T) {
	server := newRecorder(t)
	client := newClient(t, latest, chromium.Windows, server.listener.Addr().String())
	last := func(path string, fields map[string]string) []string {
		t.Helper()
		req := fetch(t, path, "u=1, i", nil)
		for name, value := range fields {
			req.Header[name] = []string{value}
		}
		get(t, client, req)
		server.mu.Lock()
		defer server.mu.Unlock()

		return server.got.Requests[len(server.got.Requests)-1].Headers
	}
	const path = "/redirect?code=302&to=https%3A%2F%2Fother.test%2Fend"
	headers := last(path, map[string]string{"referer": "https://cap.test/page?secret", "sec-fetch-site": "same-origin"})
	for _, want := range []string{"referer: https://cap.test/", "sec-fetch-site: cross-site", "origin: https://cap.test"} {
		if !slices.Contains(headers, want) {
			t.Errorf("no %q in %q", want, headers)
		}
	}
	client.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		req.Header.Set("Referer", "https://custom.test/x")
		req.Header.Set("Origin", "https://custom.test")
		return nil
	}
	headers = last(path, map[string]string{"Referer": "https://cap.test/page", "Sec-Fetch-Site": "same-origin"})
	for _, want := range []string{"referer: https://custom.test/x", "origin: https://custom.test"} {
		if !slices.Contains(headers, want) {
			t.Errorf("no %q in %q", want, headers)
		}
	}
	position := func(headers []string, name string) int {
		return slices.IndexFunc(headers, func(field string) bool { return strings.HasPrefix(field, name+":") })
	}
	lower := last("/", map[string]string{"device-memory": "8", "sec-ch-ua": "x"})
	upper := last("/", map[string]string{"Device-Memory": "8", "Sec-Ch-Ua": "x"})
	if position(lower, "device-memory") != position(upper, "device-memory") {
		t.Errorf("order depends on case:\n%q\n%q", lower, upper)
	}
}

// TestProxyConnections checks that slow requests through one proxy do not hold up
// others, as they share a pool in the transport.
func TestProxyConnections(t *testing.T) {
	release := make(chan struct{})
	proxy := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.URL.Host != "fast.test" {
			<-release
		}
	}))
	defer proxy.Close()
	defer close(release)
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := newTransport(t, mimic.Config{HTTP: &http.Transport{Proxy: http.ProxyURL(proxyURL)}})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	get := func(host string) error {
		req, err := http.NewRequestWithContext(ctx, "GET", "http://"+host+"/", nil)
		if err != nil {
			return err
		}
		resp, err := transport.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	for range 8 {
		go func() { _ = get("slow.test") }()
	}
	time.Sleep(200 * time.Millisecond)
	if err := get("fast.test"); err != nil {
		t.Error(err)
	}
}

// closeCounter counts how often its owner's connection is closed.
type closeCounter struct {
	net.Conn
	closes *atomic.Int32
}

func (c closeCounter) Close() error {
	c.closes.Add(1)

	return c.Conn.Close()
}

func TestClosedOnce(t *testing.T) {
	server := newRecorder(t)
	closes := new(atomic.Int32)
	transport := newTransport(t, mimic.Config{
		TLS: &tlsx.Config{InsecureSkipVerify: true},
		HTTP: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			c, err := new(net.Dialer).DialContext(ctx, network, server.listener.Addr().String())
			return closeCounter{c, closes}, err
		}},
	})
	do(t, transport, "GET", "https://cap.test/", nil, nil)
	transport.CloseIdleConnections()
	time.Sleep(200 * time.Millisecond)
	if n := closes.Load(); n != 1 {
		t.Errorf("closed %d times", n)
	}
}

// TestQuery checks the escapes of a query against the URL standard.
func TestQuery(t *testing.T) {
	server := newRecorder(t)
	client := newClient(t, latest, chromium.Windows, server.listener.Addr().String())
	req := fetch(t, "/", "u=1, i", nil)
	req.URL.RawQuery = `q=a b"c<d>'é|{}[]^` + "`" + `\%zz%20`
	get(t, client, req)
	server.mu.Lock()
	defer server.mu.Unlock()
	const want = `:path: /?q=a%20b%22c%3Cd%3E%27%C3%A9|{}[]^` + "`" + `\%zz%20`
	if headers := server.got.Requests[0].Headers; !slices.Contains(headers, want) {
		t.Errorf("sent %q", headers)
	}
}
