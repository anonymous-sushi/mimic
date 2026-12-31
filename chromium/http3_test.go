package chromium_test

import (
	"context"
	stdtls "crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/anonymous-sushi/quic-go"
	"github.com/anonymous-sushi/quic-go/http3"
	tlsx "github.com/saucesteals/tlsx"

	"github.com/saucesteals/mimic/v2"
	"github.com/saucesteals/mimic/v2/chromium"
)

// http3Server serves the same port over TCP, which announces HTTP/3, and QUIC.
func http3Server(t *testing.T, quicAnswers bool) (url string, roots *x509.CertPool) {
	t.Helper()
	leaf, intermediate, key, roots := issue(t)
	chain := [][]byte{leaf, intermediate}
	var tcp net.Listener
	var udp *net.UDPConn
	for range 20 {
		var err error
		if tcp, err = net.Listen("tcp4", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tcp.Addr().(*net.TCPAddr).Port}); err == nil {
			break
		}
		tcp.Close()
	}
	t.Cleanup(func() { udp.Close() })
	port := tcp.Addr().(*net.TCPAddr).Port
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor < 3 {
			w.Header().Set("Alt-Svc", fmt.Sprintf(`h3=":%d"; ma=60`, port))
		}
		w.Header().Set("X-Cookies", strings.Join(r.Header.Values("Cookie"), "|"))
		w.Header().Set("X-Client", r.RemoteAddr)
		query := r.URL.Query()
		if query.Has("early") {
			go io.Copy(io.Discard, r.Body)
		} else if query.Has("drip") {
			io.Copy(io.Discard, r.Body)
		}
		if drips, _ := strconv.Atoi(query.Get("drip")); drips > 0 {
			for range drips {
				io.WriteString(w, "drip")
				w.(http.Flusher).Flush()
				time.Sleep(100 * time.Millisecond)
			}
			return
		}
		body, _ := io.ReadAll(r.Body)
		if wait, _ := time.ParseDuration(query.Get("wait")); wait > 0 {
			select {
			case <-r.Context().Done():
			case <-time.After(wait):
			}
		}
		fmt.Fprintf(w, "%s %s %d %q", r.Proto, r.Method, len(body), r.Header.Get("Sec-Ch-Ua-Platform"))
	})
	server := &http.Server{
		Handler:   handler,
		TLSConfig: &stdtls.Config{Certificates: []stdtls.Certificate{{Certificate: chain, PrivateKey: key}}},
		ErrorLog:  log.New(io.Discard, "", 0),
	}
	go server.ServeTLS(tcp, "", "")
	t.Cleanup(func() { server.Close() })
	if quicAnswers {
		config := &tlsx.Config{Certificates: []tlsx.Certificate{{Certificate: chain, PrivateKey: key}}}
		h3 := &http3.Server{Handler: handler, TLSConfig: http3.ConfigureTLSConfig(config), QUICConfig: &quic.Config{Allow0RTT: true}}
		go h3.Serve(udp)
		t.Cleanup(func() { h3.Close() })
	}

	return fmt.Sprintf("https://localhost:%d/", port), roots
}

func fetchText(t *testing.T, transport mimic.Transport, method, url, body string) (string, http.Header) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", "a=1; b=2")
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Request != req {
		t.Error("response carries another request")
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	return string(data), resp.Header
}

func newTransport(t *testing.T, config mimic.Config) mimic.Transport {
	t.Helper()
	profile, err := chromium.New(chromium.Config{Brand: chromium.Chrome, Version: "159", Platform: chromium.Windows})
	if err != nil {
		t.Fatal(err)
	}
	config.Profile = profile
	transport, err := mimic.NewTransport(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(transport.CloseIdleConnections)

	return transport
}

func TestHTTP3Upgrade(t *testing.T) {
	url, roots := http3Server(t, true)
	transport := newTransport(t, mimic.Config{TLS: &tlsx.Config{RootCAs: roots}})
	expect := func(method, body, want string) http.Header {
		t.Helper()
		got, header := fetchText(t, transport, method, url, body)
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
		return header
	}
	expect("GET", "", `HTTP/2.0 GET 0 "\"Windows\""`)
	header := expect("GET", "", `HTTP/3.0 GET 0 "\"Windows\""`)
	if got := header.Get("X-Cookies"); got != "a=1; b=2" && got != "a=1|b=2" {
		t.Errorf("cookies arrived as %q", got)
	}
	expect("POST", "abc", `HTTP/3.0 POST 3 "\"Windows\""`)
	expect("POST", strings.Repeat("z", 700000), `HTTP/3.0 POST 700000 "\"Windows\""`)
	time.Sleep(50 * time.Millisecond) // for the session ticket
	transport.CloseIdleConnections()
	expect("GET", "", `HTTP/3.0 GET 0 "\"Windows\""`)
	transport.CloseIdleConnections()
	expect("POST", "abc", `HTTP/3.0 POST 3 "\"Windows\""`)
}

func TestHTTP3Fallback(t *testing.T) {
	url, roots := http3Server(t, false)
	transport := newTransport(t, mimic.Config{TLS: &tlsx.Config{RootCAs: roots}})
	for _, body := range []string{"", "", "abc"} {
		method := "GET"
		if body != "" {
			method = "POST"
		}
		start := time.Now()
		got, _ := fetchText(t, transport, method, url, body)
		if want := fmt.Sprintf(`HTTP/2.0 %s %d "\"Windows\""`, method, len(body)); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("fallback took %v", elapsed)
		}
	}
}

func TestHTTP3Unused(t *testing.T) {
	for name, config := range map[string]mimic.Config{
		"disabled":      {DisableHTTP3: true},
		"custom dialer": {HTTP: &http.Transport{DialContext: (&net.Dialer{}).DialContext}},
		"proxy": {HTTP: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) {
			return url.Parse("http://" + connectProxy(t))
		}}},
	} {
		t.Run(name, func(t *testing.T) {
			url, roots := http3Server(t, true)
			config.TLS = &tlsx.Config{RootCAs: roots}
			transport := newTransport(t, config)
			for range 3 {
				if got, _ := fetchText(t, transport, "GET", url, ""); !strings.HasPrefix(got, "HTTP/2.0") {
					t.Fatalf("got %q", got)
				}
			}
		})
	}
}

func connectProxy(t *testing.T) string {
	t.Helper()
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstream, err := net.Dial("tcp4", strings.Replace(r.Host, "localhost", "127.0.0.1", 1))
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			upstream.Close()
			return
		}
		go func() { io.Copy(upstream, conn); upstream.Close() }()
		io.Copy(conn, upstream)
		conn.Close()
	})}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })

	return listener.Addr().String()
}

// TestHTTP3ECH checks that keys set by the caller hide the server's name over both
// protocols.
func TestHTTP3ECH(t *testing.T) {
	leaf, intermediate, private, roots := issue(t)
	chain := [][]byte{leaf, intermediate}
	key, list := newECHKey(t, 1)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Alt-Svc", fmt.Sprintf(`h3=":%d"`, udp.LocalAddr().(*net.UDPAddr).Port))
	})
	server := &http.Server{Handler: handler, TLSConfig: &stdtls.Config{
		Certificates:             []stdtls.Certificate{{Certificate: chain, PrivateKey: private}},
		EncryptedClientHelloKeys: []stdtls.EncryptedClientHelloKey{key},
	}}
	go server.ServeTLS(tcp, "", "")
	defer server.Close()
	h3 := &http3.Server{Handler: handler, TLSConfig: http3.ConfigureTLSConfig(&tlsx.Config{
		Certificates:             []tlsx.Certificate{{Certificate: chain, PrivateKey: private}},
		EncryptedClientHelloKeys: []tlsx.EncryptedClientHelloKey{tlsx.EncryptedClientHelloKey(key)},
	})}
	go h3.Serve(udp)
	defer h3.Close()

	transport := newTransport(t, mimic.Config{TLS: &tlsx.Config{RootCAs: roots, EncryptedClientHelloConfigList: list}})
	for _, major := range []int{2, 3} {
		resp, _, err := do(t, transport, "GET", fmt.Sprintf("https://localhost:%d/", tcp.Addr().(*net.TCPAddr).Port), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.ProtoMajor != major || !resp.TLS.ECHAccepted {
			t.Errorf("%s: ECH accepted %t, want HTTP/%d", resp.Proto, resp.TLS.ECHAccepted, major)
		}
	}
}
