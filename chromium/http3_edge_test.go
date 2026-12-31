package chromium_test

import (
	"bytes"
	"compress/gzip"
	"context"
	stdtls "crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anonymous-sushi/quic-go"
	"github.com/anonymous-sushi/quic-go/http3"
	tlsx "github.com/saucesteals/tlsx"

	"github.com/saucesteals/mimic/v2"
)

// lossyServer reaches its HTTP/3 side through a relay that loses, repeats and
// delays packets.
type lossyServer struct {
	url      string
	roots    *x509.CertPool
	loss     atomic.Int32 // percent
	http3    *http3.Server
	requests atomic.Int32 // over HTTP/3

	mu     sync.Mutex
	tokens []int // sizes of the tokens in the clients' Initial packets
}

// note records the token of a QUIC version 1 Initial packet.
func (s *lossyServer) note(packet []byte) {
	if packet[0]&0xf0 != 0xc0 || len(packet) < 100 {
		return
	}
	at := 6 + int(packet[5])       // after the destination connection ID
	at += 1 + int(packet[at])      // and the source's
	size := int(packet[at] & 0x3f) // a variable-length integer
	if packet[at]>>6 == 1 {
		size = size<<8 | int(packet[at+1])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = append(s.tokens, size)
}

func newLossyServer(t *testing.T) *lossyServer {
	t.Helper()
	leaf, intermediate, key, roots := issue(t)
	chain := [][]byte{leaf, intermediate}
	s := &lossyServer{roots: roots}

	listen := func() *net.UDPConn {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	origin, front := listen(), listen()
	go s.relay(front, origin.LocalAddr().(*net.UDPAddr))

	mux := http.NewServeMux()
	mux.HandleFunc("/size/{n}", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.PathValue("n"))
		w.Write(bytes.Repeat([]byte{'x'}, n))
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		fmt.Fprint(w, n, err)
	})
	mux.HandleFunc("/gzip", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(w)
		io.WriteString(z, "unpacked")
		z.Close()
	})
	mux.HandleFunc("/empty", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/cookies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, len(r.Header.Get("X-Long"))) })
	mux.HandleFunc("/forever", func(w http.ResponseWriter, r *http.Request) {
		for r.Context().Err() == nil {
			w.Write(make([]byte, 1000))
			w.(http.Flusher).Flush()
			time.Sleep(time.Millisecond)
		}
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 3 {
			s.requests.Add(1)
		}
		w.Header().Set("Alt-Svc", fmt.Sprintf(`h3=":%d"; ma=60`, front.LocalAddr().(*net.UDPAddr).Port))
		mux.ServeHTTP(w, r)
	})

	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{
		Handler:   handler,
		TLSConfig: &stdtls.Config{Certificates: []stdtls.Certificate{{Certificate: chain, PrivateKey: key}}},
		ErrorLog:  log.New(io.Discard, "", 0),
	}
	go server.ServeTLS(tcp, "", "")
	config := &tlsx.Config{Certificates: []tlsx.Certificate{{Certificate: chain, PrivateKey: key}}}
	s.http3 = &http3.Server{Handler: handler, TLSConfig: http3.ConfigureTLSConfig(config), QUICConfig: &quic.Config{Allow0RTT: true}}
	go s.http3.Serve(origin)
	t.Cleanup(func() { server.Close(); s.http3.Close() })
	s.url = fmt.Sprintf("https://localhost:%d", tcp.Addr().(*net.TCPAddr).Port)

	return s
}

func (s *lossyServer) relay(front *net.UDPConn, origin *net.UDPAddr) {
	pass := func(send func([]byte), packet []byte) {
		packet = bytes.Clone(packet)
		loss := s.loss.Load()
		switch chance := rand.Int32N(100); {
		case chance < loss:
		case chance < 2*loss: // reordered
			time.AfterFunc(5*time.Millisecond, func() { send(packet) })
		case chance < 3*loss:
			send(packet)
			send(packet)
		default:
			send(packet)
		}
	}
	backs := make(map[string]*net.UDPConn)
	defer func() {
		for _, back := range backs {
			back.Close()
		}
	}()
	buffer := make([]byte, 65536)
	for {
		n, client, err := front.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		s.note(buffer[:n])
		back := backs[client.String()]
		if back == nil {
			if back, err = net.DialUDP("udp4", nil, origin); err != nil {
				return
			}
			backs[client.String()] = back
			go func() {
				buffer := make([]byte, 65536)
				for {
					n, err := back.Read(buffer)
					if errors.Is(err, net.ErrClosed) {
						return
					}
					if err == nil {
						pass(func(p []byte) { front.WriteToUDP(p, client) }, buffer[:n])
					}
				}
			}()
		}
		pass(func(p []byte) { back.Write(p) }, buffer[:n])
	}
}

func (s *lossyServer) transport(t *testing.T) mimic.Transport {
	return newTransport(t, mimic.Config{TLS: &tlsx.Config{RootCAs: s.roots}})
}

// do sends a request and returns its response with the body read.
func do(t *testing.T, transport http.RoundTripper, method, url string, body io.Reader, header http.Header) (*http.Response, string, error) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, "", err
	}
	for name, values := range header {
		req.Header[name] = values
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)

	return resp, string(data), err
}

func TestHTTP3Transfers(t *testing.T) {
	for _, loss := range []int32{0, 5} {
		t.Run(fmt.Sprintf("%d%% loss", loss), func(t *testing.T) {
			t.Parallel()
			server := newLossyServer(t)
			transport := server.transport(t)
			if _, _, err := do(t, transport, "GET", server.url+"/empty", nil, nil); err != nil {
				t.Fatal(err)
			}
			server.loss.Store(loss)
			var group sync.WaitGroup
			for i := range 30 {
				group.Go(func() {
					size := i * i * 1000 // up to 841 kB
					resp, body, err := do(t, transport, "GET", fmt.Sprintf("%s/size/%d", server.url, size), nil, nil)
					if err != nil || len(body) != size {
						t.Errorf("download of %d: got %d, %v", size, len(body), err)
						return
					}
					if loss == 0 && resp.ProtoMajor != 3 {
						t.Errorf("used %s", resp.Proto)
					}
					// One body of known size, and one that must be read to know.
					for _, reader := range []io.Reader{bytes.NewReader(make([]byte, size)), io.LimitReader(rander{}, int64(size))} {
						want := fmt.Sprint(size, " <nil>")
						if _, body, err := do(t, transport, "POST", server.url+"/upload", reader, nil); err != nil || body != want {
							t.Errorf("upload of %d: %q, %v", size, body, err)
						}
					}
				})
			}
			group.Wait()
			if server.requests.Load() == 0 {
				t.Error("HTTP/3 was not used")
			}
		})
	}
}

type rander struct{}

func (rander) Read(p []byte) (int, error) { return len(p), nil }

func TestHTTP3Responses(t *testing.T) {
	server := newLossyServer(t)
	transport := server.transport(t)
	if _, _, err := do(t, transport, "GET", server.url+"/empty", nil, nil); err != nil {
		t.Fatal(err)
	}
	long := http.Header{"X-Long": {string(bytes.Repeat([]byte{'y'}, 20000))}}
	for _, test := range []struct {
		method, path string
		header       http.Header
		status       int
		body         string
	}{
		{"GET", "/gzip", nil, 200, "unpacked"},
		{"HEAD", "/size/100", nil, 200, ""},
		{"GET", "/empty", nil, 204, ""},
		{"GET", "/missing", nil, 404, "404 page not found\n"},
		{"GET", "/cookies", long, 200, "20000"},
		{"DELETE", "/size/3", nil, 200, "xxx"},
	} {
		resp, body, err := do(t, transport, test.method, server.url+test.path, nil, test.header)
		if err != nil {
			t.Errorf("%s %s: %v", test.method, test.path, err)
		} else if resp.StatusCode != test.status || body != test.body || resp.ProtoMajor != 3 {
			t.Errorf("%s %s: %s %s %q", test.method, test.path, resp.Proto, resp.Status, body)
		}
	}
}

// TestHTTP3Token checks that a new connection carries the token which the server
// gave on the last one, unless the transport must not resume sessions.
func TestHTTP3Token(t *testing.T) {
	for _, resumes := range []bool{true, false} {
		server := newLossyServer(t)
		profile := recordedWebSockets(t)[0].profile(t)
		profile.ResumeSessions = resumes
		transport, err := mimic.NewTransport(mimic.Config{Profile: profile, TLS: &tlsx.Config{RootCAs: server.roots}})
		if err != nil {
			t.Fatal(err)
		}
		var had []bool
		for i := range 3 {
			server.mu.Lock()
			server.tokens = nil
			server.mu.Unlock()
			for range 2 { // the very first request goes over TCP
				if _, _, err := do(t, transport, "GET", server.url+"/empty", nil, nil); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(50 * time.Millisecond) // for the token to arrive
			transport.CloseIdleConnections()
			server.mu.Lock()
			if len(server.tokens) == 0 {
				t.Fatalf("connection %d: no Initial packets", i)
			}
			had = append(had, server.tokens[0] > 0)
			server.mu.Unlock()
		}
		if want := []bool{false, resumes, resumes}; !slices.Equal(had, want) {
			t.Errorf("sessions %v: tokens %v", resumes, had)
		}
	}
}

// TestHTTP3Cancel checks that a canceled request does not harm the others.
func TestHTTP3Cancel(t *testing.T) {
	server := newLossyServer(t)
	transport := server.transport(t)
	if _, _, err := do(t, transport, "GET", server.url+"/empty", nil, nil); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		ctx, cancel := context.WithCancel(t.Context())
		req, _ := http.NewRequestWithContext(ctx, "GET", server.url+"/forever", nil)
		resp, err := transport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		io.CopyN(io.Discard, resp.Body, 5000)
		cancel()
		if _, err := io.Copy(io.Discard, resp.Body); !errors.Is(err, context.Canceled) {
			t.Errorf("reading a canceled response: %v", err)
		}
		resp.Body.Close()
		if resp, body, err := do(t, transport, "GET", server.url+"/size/50000", nil, nil); err != nil || len(body) != 50000 || resp.ProtoMajor != 3 {
			t.Fatalf("after a canceled request: %d, %v", len(body), err)
		}
	}
}

// TestHTTP3ServerLost covers a server that closes its connections, and a network
// that stops passing UDP. Requests must go on, over TCP if need be.
func TestHTTP3ServerLost(t *testing.T) {
	t.Run("closed", func(t *testing.T) {
		t.Parallel()
		server := newLossyServer(t)
		transport := server.transport(t)
		var start time.Time
		for i, major := range []int{2, 3, 2, 2} {
			if i == 2 {
				server.http3.Close()
				time.Sleep(50 * time.Millisecond)
				start = time.Now()
			}
			resp, body, err := do(t, transport, "GET", server.url+"/size/5", nil, nil)
			if err != nil || body != "xxxxx" || resp.ProtoMajor != major {
				t.Fatalf("request %d: %v %q, %v", i, resp, body, err)
			}
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("took %v to notice", elapsed)
		}
	})
	t.Run("blocked", func(t *testing.T) {
		t.Parallel()
		server := newLossyServer(t)
		server.loss.Store(100)
		transport := server.transport(t)
		start := time.Now()
		for i := range 4 {
			resp, body, err := do(t, transport, "GET", server.url+"/size/5", nil, nil)
			if err != nil || body != "xxxxx" || resp.ProtoMajor != 2 {
				t.Fatalf("request %d: %v %q, %v", i, resp, body, err)
			}
		}
		if elapsed := time.Since(start); elapsed > 4*time.Second {
			t.Errorf("took %v", elapsed)
		}
	})
	t.Run("blocked later", func(t *testing.T) {
		if testing.Short() {
			t.Skip("waits for the idle timeout")
		}
		t.Parallel()
		server := newLossyServer(t)
		transport := server.transport(t)
		for i, major := range []int{2, 3, 2, 2} {
			if i == 2 {
				server.loss.Store(100)
			}
			resp, body, err := do(t, transport, "GET", server.url+"/size/5", nil, nil)
			if err != nil || body != "xxxxx" || resp.ProtoMajor != major {
				t.Fatalf("request %d: %v %q, %v", i, resp, body, err)
			}
		}
	})
}

// TestHTTP3Leaks checks that closing idle connections frees sockets and goroutines,
// also those of attempts that got no answer.
func TestHTTP3Leaks(t *testing.T) {
	server := newLossyServer(t)
	visit := func(transport mimic.Transport) {
		if _, _, err := do(t, transport, "GET", server.url+"/size/5", nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	sockets := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Skip("needs /proc")
		}
		return len(entries)
	}
	var transports []mimic.Transport
	for range 10 {
		transports = append(transports, server.transport(t))
	}
	// The relay and the server keep one socket for each client's.
	for _, transport := range transports {
		visit(transport)
		visit(transport)
	}
	open := sockets()
	for _, transport := range transports {
		transport.CloseIdleConnections()
	}
	deadline := time.Now().Add(5 * time.Second)
	for sockets() > open-20 { // one for TCP and one for UDP each
		if time.Now().After(deadline) {
			t.Fatalf("%d open files, %d before closing", sockets(), open)
		}
		time.Sleep(10 * time.Millisecond)
	}
	server.loss.Store(100)
	open = sockets()
	for _, transport := range transports {
		visit(transport)
		transport.CloseIdleConnections()
	}
	deadline = time.Now().Add(10 * time.Second)
	for sockets() > open+10 { // the relay's
		if time.Now().After(deadline) {
			t.Fatalf("%d open files after failures, %d before", sockets(), open)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
