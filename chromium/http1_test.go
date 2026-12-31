package chromium_test

import (
	"bufio"
	"context"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/http2"

	tlsx "github.com/saucesteals/tlsx"

	"github.com/saucesteals/mimic/v2"
	"github.com/saucesteals/mimic/v2/chromium"
	"github.com/saucesteals/mimic/v2/firefox"
	"github.com/saucesteals/mimic/v2/safari"
)

//go:embed testdata/http1.json
var http1Requests []byte

type http1Recording struct {
	Chrome, Firefox, Safari []http1Request
	Oversized               []recordedRequest
}

// http1Request is one request as sent over HTTP/1.1.
type http1Request struct {
	Via   string // "" directly, "proxy" to a proxy, "tunnel" through one with TLS
	Lines []string
}

func (r http1Request) url() string {
	target := strings.Fields(r.Lines[0])[1]
	if !strings.HasPrefix(target, "/") {
		return target
	}
	for _, line := range r.Lines {
		if host, ok := strings.CutPrefix(line, "Host: "); ok {
			target = host + target
		}
	}
	if r.Via == "tunnel" {
		return "https://" + target
	}

	return "http://" + target
}

// TestHTTP1Requests compares plain HTTP, proxied and tunneled requests, and what the
// browsers say to the proxy itself, with recordings of the same page.
func TestHTTP1Requests(t *testing.T) {
	var recorded http1Recording
	if err := json.Unmarshal(http1Requests, &recorded); err != nil {
		t.Fatal(err)
	}
	// Full versions, as a user would copy them: User-Agent has only the major one.
	chrome, err := chromium.New(chromium.Config{Brand: chromium.Chrome, Version: "158.0.8127.88", Platform: chromium.Linux})
	if err != nil {
		t.Fatal(err)
	}
	fox, err := firefox.New(firefox.Config{Version: "162.0.2", Platform: firefox.Linux})
	if err != nil {
		t.Fatal(err)
	}
	safari26, err := safari.New(safari.Config{Version: "26.1", Platform: safari.Mac})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("Safari", func(t *testing.T) { testHTTP1(t, safari26, recorded.Safari) })
	t.Run("Chrome", func(t *testing.T) { testHTTP1(t, chrome, recorded.Chrome) })
	t.Run("Firefox", func(t *testing.T) { testHTTP1(t, fox, recorded.Firefox) })
}

func testHTTP1(t *testing.T, profile *mimic.Profile, requests []http1Request) {
	config := newRecorder(t).config.Clone()
	config.NextProtos = []string{"http/1.1"}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	received := make(chan []string, 100)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveHTTP1(conn, config, received)
		}
	}()

	newTransport := func(proxy *url.URL) http.RoundTripper {
		transport, err := mimic.NewTransport(mimic.Config{
			Profile: profile,
			TLS:     &tlsx.Config{InsecureSkipVerify: true},
			HTTP: &http.Transport{
				Proxy: http.ProxyURL(proxy),
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return new(net.Dialer).DialContext(ctx, network, listener.Addr().String())
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(transport.CloseIdleConnections)

		return transport
	}
	direct, proxied := newTransport(nil), newTransport(&url.URL{Scheme: "http", Host: "proxy.test:3128"})

	var connect []string
	for _, want := range requests {
		if strings.HasPrefix(want.Lines[0], "CONNECT ") {
			connect = want.Lines
			continue
		}
		transport := proxied
		if want.Via == "" {
			transport = direct
		}
		// The fetch metadata is absent from insecure requests, but tells the profile
		// what kind of request to imitate.
		var body io.Reader
		header := http.Header{}
		mode := "cors"
		for _, line := range want.Lines[1:] {
			name, value, _ := strings.Cut(line, ": ")
			switch name {
			case "Host", "Connection", "Proxy-Connection", "User-Agent", "Accept-Encoding",
				"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform":
			case "Content-Length":
				body = strings.NewReader("abc")
			case "Upgrade-Insecure-Requests":
				mode = "navigate"
				header[name] = []string{value}
			default:
				header[name] = []string{value}
			}
		}
		header.Set("Sec-Fetch-Mode", mode)
		if profile.HTTP2.Chromium {
			header.Set("Priority", "u=1, i") // which Chromium sends over HTTP/2 only
		}
		req, err := http.NewRequest(strings.Fields(want.Lines[0])[0], want.url(), body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = header
		resp, err := transport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		got := <-received
		if strings.HasPrefix(got[0], "CONNECT ") {
			if !slices.Equal(got, connect) {
				t.Errorf("proxy:\n got %q\nwant %q", got, connect)
			}
			connect = nil
			got = <-received
		}
		if !slices.Equal(got, want.Lines) {
			t.Errorf("%s:\n got %q\nwant %q", want.Via, got, want.Lines)
		}
	}
	if connect != nil {
		t.Error("the proxy saw no CONNECT request")
	}
}

func serveHTTP1(conn net.Conn, config *tls.Config, received chan<- []string) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		var lines []string
		length := 0
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimSuffix(line, "\r\n")
			if line == "" {
				break
			}
			if strings.EqualFold(line, "content-length: 3") {
				length = 3
			}
			lines = append(lines, line)
		}
		if _, err := reader.Discard(length); err != nil {
			return
		}
		received <- lines
		io.WriteString(conn, "HTTP/1.1 200 OK\r\n")
		if strings.HasPrefix(lines[0], "CONNECT ") {
			io.WriteString(conn, "\r\n")
			conn = tls.Server(conn, config)
			reader = bufio.NewReader(conn)
			continue
		}
		io.WriteString(conn, "Content-Length: 0\r\n\r\n")
	}
}

// TestSecureLoopback checks that plain HTTP to this machine counts as secure.
func TestSecureLoopback(t *testing.T) {
	for host, secure := range map[string]bool{
		"localhost": true, "app.localhost": true, "127.0.0.1": true, "[::1]": true,
		"site.example": false, "192.0.2.1": false, "localhost.example": false,
	} {
		server, client := net.Pipe()
		transport, err := mimic.NewTransport(mimic.Config{
			Profile: mustChrome(t),
			HTTP: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
				return client, nil
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		received := make(chan []string, 1)
		go serveHTTP1(server, nil, received)
		req, _ := http.NewRequest("GET", "http://"+host+"/", nil)
		resp, err := transport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		lines := strings.Join(<-received, "\n")
		if strings.Contains(lines, "sec-ch-ua:") != secure || strings.Contains(lines, "br, zstd") != secure {
			t.Errorf("%s: secure should be %t:\n%s", host, secure, lines)
		}
		transport.CloseIdleConnections()
	}
}

func mustChrome(t *testing.T) *mimic.Profile {
	t.Helper()
	profile, err := chromium.New(chromium.Config{Brand: chromium.Chrome, Version: latest, Platform: chromium.Windows})
	if err != nil {
		t.Fatal(err)
	}

	return profile
}

// TestOversizedHeader compares header blocks around a field too large for the
// table, on a server that announces the table size that is the default anyway.
func TestOversizedHeader(t *testing.T) {
	var want http1Recording
	if err := json.Unmarshal(http1Requests, &want); err != nil {
		t.Fatal(err)
	}
	server := newRecorder(t)
	server.mu.Lock()
	server.settings = []http2.Setting{{ID: http2.SettingHeaderTableSize, Val: 4096}}
	server.mu.Unlock()
	client := newClient(t, "158", chromium.Linux, server.listener.Addr().String())
	for _, recorded := range want.Oversized {
		get(t, client, replay(t, recorded))
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	for i, recorded := range want.Oversized {
		got := server.got.Requests[i]
		if !slices.Equal(got.Headers, recorded.Headers) {
			t.Errorf("request %d:\n got %.600q\nwant %.600q", i, got.Headers, recorded.Headers)
		}
		// Blocks with a User-Agent are cut short: the recorded Chrome ran headless.
		if !strings.HasPrefix(got.Block, recorded.Block) {
			t.Errorf("request %d header block:\n got %.300s\nwant %.300s", i, got.Block, recorded.Block)
		}
	}
}

// TestOversizedHeaderTables checks that the peer still decodes what follows,
// whatever table size it announced.
func TestOversizedHeaderTables(t *testing.T) {
	for _, size := range []uint32{0, 100, 1000, 4096, 65536} {
		server := newRecorder(t)
		server.mu.Lock()
		server.settings = []http2.Setting{{ID: http2.SettingHeaderTableSize, Val: size}}
		server.mu.Unlock()
		client := newClient(t, latest, chromium.Windows, server.listener.Addr().String())
		var want [][2]string
		for i, n := range []int{1, 5000, 1, 900, 1, 70000, 1, 1} {
			req, _ := http.NewRequest("GET", "https://cap.test/", nil)
			value := strings.Repeat(string(rune('a'+i)), n)
			// One name in the static table, one that is new.
			req.Header.Set("Referer", value)
			req.Header.Set("X-Big", value)
			want = append(want, [2]string{"referer: " + value, "x-big: " + value})
			get(t, client, req)
		}
		server.mu.Lock()
		for i, fields := range want {
			got := server.got.Requests[i].Headers
			if !slices.Contains(got, fields[0]) || !slices.Contains(got, fields[1]) || !slices.Contains(got, ":authority: cap.test") {
				t.Errorf("table of %d: request %d decoded wrongly: %.300q", size, i, got)
			}
		}
		server.mu.Unlock()
	}
}
