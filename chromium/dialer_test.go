package chromium_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"

	tlsx "github.com/saucesteals/tlsx"

	"github.com/saucesteals/mimic/v2"
)

// TestDialer covers a local address and control function over TCP and UDP.
func TestDialer(t *testing.T) {
	url, roots := http3Server(t, true)
	networks := make(chan string, 10)
	transport := newTransport(t, mimic.Config{
		TLS: &tlsx.Config{RootCAs: roots},
		Dialer: &net.Dialer{
			LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)},
			Control: func(network, _ string, _ syscall.RawConn) error {
				networks <- network
				return nil
			},
		},
	})
	for i, protocol := range []string{"HTTP/2.0", "HTTP/3.0"} {
		text, header := fetchText(t, transport, "GET", url, "")
		if !strings.HasPrefix(text, protocol+" ") {
			t.Errorf("request %d: %s", i, text)
		}
		if host, _, _ := net.SplitHostPort(header.Get("X-Client")); host != "127.0.0.2" {
			t.Errorf("request %d came from %s", i, host)
		}
	}
	if first, second := <-networks, <-networks; first != "tcp4" || second != "udp4" {
		t.Errorf("control saw %s and %s", first, second)
	}
}

// TestDialerFailure covers a local address that HTTP/3 cannot use: requests still succeed.
func TestDialerFailure(t *testing.T) {
	url, roots := http3Server(t, true)
	transport := newTransport(t, mimic.Config{
		TLS: &tlsx.Config{RootCAs: roots},
		Dialer: &net.Dialer{Control: func(network, _ string, _ syscall.RawConn) error {
			if strings.HasPrefix(network, "udp") {
				return errors.New("no UDP here")
			}
			return nil
		}},
	})
	for range 3 {
		if text, _ := fetchText(t, transport, "GET", url, ""); !strings.HasPrefix(text, "HTTP/2.0 ") {
			t.Error(text)
		}
	}
}

func TestIPVersion(t *testing.T) {
	url, roots := http3Server(t, true)
	transport := newTransport(t, mimic.Config{TLS: &tlsx.Config{RootCAs: roots}, IPVersion: 4})
	for _, protocol := range []string{"HTTP/2.0", "HTTP/3.0"} {
		if text, _ := fetchText(t, transport, "GET", url, ""); !strings.HasPrefix(text, protocol+" ") {
			t.Error(text)
		}
	}
	// The server listens on IPv4 only.
	transport = newTransport(t, mimic.Config{TLS: &tlsx.Config{RootCAs: roots}, IPVersion: 6})
	req, _ := http.NewRequestWithContext(t.Context(), "GET", url, nil)
	if resp, err := transport.RoundTrip(req); err == nil {
		resp.Body.Close()
		t.Error("reached an IPv4 server over IPv6")
	}

	profile := recordedWebSockets(t)[0].profile(t)
	for name, config := range map[string]mimic.Config{
		"version": {Profile: profile, IPVersion: 5},
		"both": {Profile: profile, Dialer: new(net.Dialer), HTTP: &http.Transport{
			DialContext: new(net.Dialer).DialContext,
		}},
	} {
		if _, err := mimic.NewTransport(config); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// TestHTTP3HeaderTimeout covers ResponseHeaderTimeout, which must limit only the
// wait between the end of the request and the response.
func TestHTTP3HeaderTimeout(t *testing.T) {
	url, roots := http3Server(t, true)
	const timeout = 400 * time.Millisecond
	transport := newTransport(t, mimic.Config{
		TLS:  &tlsx.Config{RootCAs: roots},
		HTTP: &http.Transport{ResponseHeaderTimeout: timeout},
	})
	fetchText(t, transport, "GET", url, "")

	slowBody := func() io.Reader {
		reader, writer := io.Pipe()
		go func() {
			for range 6 {
				time.Sleep(timeout / 4)
				fmt.Fprint(writer, "part")
			}
			writer.Close()
		}()
		return reader
	}
	for _, test := range []struct {
		name, query string
		body        io.Reader
		timesOut    bool
	}{
		{"stalled", "?wait=3s", nil, true},
		{"stalled after upload", "?wait=3s", strings.NewReader("abc"), true},
		{"slow upload", "", slowBody(), false},
		{"slow download", "?drip=6", nil, false},
		{"slow download, longer upload", "?drip=6&early=1", slowBody(), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			method := "GET"
			if test.body != nil {
				method = "POST"
			}
			req, _ := http.NewRequestWithContext(ctx, method, url+test.query, test.body)
			start := time.Now()
			resp, err := transport.RoundTrip(req)
			if test.timesOut {
				var timeoutError net.Error
				if !errors.As(err, &timeoutError) || !timeoutError.Timeout() || time.Since(start) > 2*time.Second {
					t.Errorf("%v after %v", err, time.Since(start))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if body, err := io.ReadAll(resp.Body); err != nil || resp.ProtoMajor != 3 {
				t.Errorf("%s %q: %v", resp.Proto, body, err)
			}
		})
	}
}
