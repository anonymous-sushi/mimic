package mimic_test

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	tlsx "github.com/saucesteals/tlsx"

	"github.com/saucesteals/mimic/v2"
	"github.com/saucesteals/mimic/v2/chromium"
	"github.com/saucesteals/mimic/v2/firefox"
	"github.com/saucesteals/mimic/v2/safari"
)

var profiles = map[string]func() (*mimic.Profile, error){
	"Chrome 159": func() (*mimic.Profile, error) {
		return chromium.New(chromium.Config{Brand: chromium.Chrome, Version: "159.0.0.0", Platform: chromium.Windows})
	},
	"Chrome 131 Android": func() (*mimic.Profile, error) {
		return chromium.New(chromium.Config{Brand: chromium.Chrome, Version: "131.0.0.0", Platform: chromium.Android})
	},
	"Chrome 107": func() (*mimic.Profile, error) {
		return chromium.New(chromium.Config{Brand: chromium.Chrome, Version: "107.0.0.0", Platform: chromium.Mac})
	},
	"Edge 159": func() (*mimic.Profile, error) {
		return chromium.New(chromium.Config{Brand: chromium.Edge, Version: "159.0.0.0", Platform: chromium.Windows})
	},
	"Brave 159": func() (*mimic.Profile, error) {
		return chromium.New(chromium.Config{Brand: chromium.Brave, Version: "159.0.0.0", Platform: chromium.Linux})
	},
	"Firefox 162": func() (*mimic.Profile, error) {
		return firefox.New(firefox.Config{Version: "162.0", Platform: firefox.Windows})
	},
	"Safari 26": func() (*mimic.Profile, error) {
		return safari.New(safari.Config{Version: "26.1", Platform: safari.Mac})
	},
	"Safari 26 iPhone": func() (*mimic.Profile, error) {
		return safari.New(safari.Config{Version: "26.0", Platform: safari.IPhone})
	},
}

// eachProfile runs a test with a client for every browser.
func eachProfile(t *testing.T, server *httptest.Server, configure func(*mimic.Config), run func(*testing.T, *http.Client)) {
	for name, profile := range profiles {
		t.Run(name, func(t *testing.T) {
			p, err := profile()
			if err != nil {
				t.Fatal(err)
			}
			config := mimic.Config{Profile: p, HTTP: &http.Transport{}, TLS: &tlsx.Config{RootCAs: x509.NewCertPool()}}
			if server != nil {
				config.TLS.RootCAs.AddCert(server.Certificate())
			}
			if configure != nil {
				configure(&config)
			}
			transport, err := mimic.NewTransport(config)
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Transport: transport, Timeout: 20 * time.Second}
			defer client.CloseIdleConnections()
			run(t, client)
		})
	}
}

func newServer(t *testing.T, handler http.Handler, configure func(*httptest.Server)) *httptest.Server {
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	if configure != nil {
		configure(server)
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	return server
}

func certificate(t *testing.T, usual bool, change func(*x509.Certificate)) tls.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
	}
	if change != nil {
		change(template)
	}
	var der []byte
	var err error
	out := tls.Certificate{}
	if usual {
		private, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, err = x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
		out.PrivateKey = private
	} else {
		private, _ := rsa.GenerateKey(rand.Reader, 2048)
		der, err = x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
		out.PrivateKey = private
	}
	if err != nil {
		t.Fatal(err)
	}
	out.Certificate = [][]byte{der}

	return out
}

func body(t *testing.T, resp *http.Response, err error) string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	return string(data)
}

// TestHandshakes covers what servers can choose, including retries for each curve.
func TestHandshakes(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s %s %t", r.Proto, tls.VersionName(r.TLS.Version), r.TLS.DidResume)
	})
	for name, test := range map[string]struct {
		config *tls.Config
		http1  bool
		want   string
	}{
		"TLS 1.3":         {want: "HTTP/2.0 TLS 1.3"},
		"TLS 1.3 HTTP/1":  {http1: true, want: "HTTP/1.1 TLS 1.3"},
		"TLS 1.2":         {config: &tls.Config{MaxVersion: tls.VersionTLS12}, want: "HTTP/2.0 TLS 1.2"},
		"TLS 1.2 HTTP/1":  {config: &tls.Config{MaxVersion: tls.VersionTLS12}, http1: true, want: "HTTP/1.1 TLS 1.2"},
		"X25519":          {config: &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}, want: "HTTP/2.0 TLS 1.3"},
		"P-256":           {config: &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}, want: "HTTP/2.0 TLS 1.3"},
		"P-384":           {config: &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384}}, want: "HTTP/2.0 TLS 1.3"},
		"P-384 TLS 1.2":   {config: &tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP384}}, want: "HTTP/2.0 TLS 1.2"},
		"CBC":             {config: &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}}, http1: true, want: "HTTP/1.1 TLS 1.2"},
		"no tickets":      {config: &tls.Config{SessionTicketsDisabled: true}, want: "HTTP/2.0 TLS 1.3"},
		"ChaCha20 TLS1.2": {config: &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256}}, http1: true, want: "HTTP/1.1 TLS 1.2"},
	} {
		t.Run(name, func(t *testing.T) {
			server := newServer(t, handler, func(s *httptest.Server) {
				s.EnableHTTP2 = !test.http1
				if test.config != nil {
					s.TLS = test.config.Clone()
				}
				s.TLS.Certificates = []tls.Certificate{certificate(t, false, nil)}
			})
			eachProfile(t, server, nil, func(t *testing.T, client *http.Client) {
				for i := range 3 {
					resp, err := client.Get(server.URL)
					got := body(t, resp, err)
					if !strings.HasPrefix(got, test.want) {
						t.Fatalf("connection %d: got %q, want %q", i, got, test.want)
					}
					client.CloseIdleConnections()
				}
			})
		})
	}
}

// TestCertificates checks that nothing about a profile weakens verification.
func TestCertificates(t *testing.T) {
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for name, change := range map[string]func(*x509.Certificate){
		"expired": func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Hour) },
		"not yet": func(c *x509.Certificate) {
			c.NotBefore = time.Now().Add(time.Hour)
			c.NotAfter = time.Now().Add(2 * time.Hour)
		},
		"wrong name": func(c *x509.Certificate) { c.IPAddresses, c.DNSNames = nil, []string{"other.test"} },
		"untrusted":  nil,
	} {
		t.Run(name, func(t *testing.T) {
			server := newServer(t, ok, func(s *httptest.Server) {
				s.TLS.Certificates = []tls.Certificate{certificate(t, true, change)}
			})
			trusted := server
			if change == nil {
				trusted = nil
			}
			eachProfile(t, trusted, nil, func(t *testing.T, client *http.Client) {
				resp, err := client.Get(server.URL)
				if err == nil {
					resp.Body.Close()
					t.Fatal("accepted the certificate")
				}
				var bad *tlsx.CertificateVerificationError
				if !errors.As(err, &bad) {
					t.Errorf("got %v, want a verification error", err)
				}
			})
		})
	}
	t.Run("client", func(t *testing.T) {
		mine := certificate(t, true, nil)
		leaf, _ := x509.ParseCertificate(mine.Certificate[0])
		server := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, r.TLS.PeerCertificates[0].Equal(leaf))
		}), func(s *httptest.Server) { s.TLS.ClientAuth = tls.RequireAnyClientCert })
		eachProfile(t, server, func(c *mimic.Config) {
			c.TLS.Certificates = []tlsx.Certificate{{Certificate: mine.Certificate, PrivateKey: mine.PrivateKey}}
		}, func(t *testing.T, client *http.Client) {
			resp, err := client.Get(server.URL)
			if got := body(t, resp, err); got != "true" {
				t.Errorf("got %q", got)
			}
		})
	})
}

func pattern(n int) []byte {
	return bytes.Repeat([]byte("0123456789abcde\n"), n/16)
}

// TestTransfers covers bodies, compression, redirects and headers over both protocols.
func TestTransfers(t *testing.T) {
	large := pattern(24 << 20)
	mux := http.NewServeMux()
	mux.HandleFunc("/large", func(w http.ResponseWriter, _ *http.Request) { w.Write(large) })
	mux.HandleFunc("/sum", func(w http.ResponseWriter, r *http.Request) {
		hash := sha256.New()
		io.Copy(hash, r.Body)
		fmt.Fprintf(w, "%x", hash.Sum(nil))
	})
	mux.HandleFunc("/encoded/{encoding}", func(w http.ResponseWriter, r *http.Request) {
		encoding := r.PathValue("encoding")
		if !strings.Contains(r.Header.Get("Accept-Encoding"), encoding) {
			fmt.Fprint(w, "not offered")
			return
		}
		w.Header().Set("Content-Encoding", encoding)
		var writer io.WriteCloser
		switch encoding {
		case "gzip":
			writer = gzip.NewWriter(w)
		case "deflate":
			writer = zlib.NewWriter(w)
		case "br":
			writer = brotli.NewWriter(w)
		case "zstd":
			writer, _ = zstd.NewWriter(w)
		}
		writer.Write(large[:1<<20])
		writer.Close()
	})
	mux.HandleFunc("/redirect/{n}", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.PathValue("n"))
		if n == 0 {
			io.Copy(w, r.Body)
			return
		}
		http.Redirect(w, r, fmt.Sprintf("/redirect/%d", n-1), http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/headers", func(w http.ResponseWriter, r *http.Request) {
		for i := range 60 {
			w.Header().Set(fmt.Sprintf("X-Big-%d", i), strings.Repeat("v", 3000))
		}
		w.Header().Set("Trailer", "X-End")
		w.WriteHeader(http.StatusEarlyHints)
		fmt.Fprint(w, len(r.Header.Get("X-Large")), len(r.Header["Cookie"]))
		w.Header().Set("X-End", "done")
	})
	for _, http1 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP1=%t", http1), func(t *testing.T) {
			server := newServer(t, mux, func(s *httptest.Server) { s.EnableHTTP2 = !http1 })
			eachProfile(t, server, nil, func(t *testing.T, client *http.Client) {
				resp, err := client.Get(server.URL + "/large")
				if got := body(t, resp, err); got != string(large) {
					t.Errorf("download: got %d bytes", len(got))
				}
				resp, err = client.Post(server.URL+"/sum", "text/plain", bytes.NewReader(large))
				if got, want := body(t, resp, err), fmt.Sprintf("%x", sha256.Sum256(large)); got != want {
					t.Errorf("upload: got %q, want %q", got, want)
				}
				for _, encoding := range []string{"gzip", "deflate", "br", "zstd"} {
					resp, err = client.Get(server.URL + "/encoded/" + encoding)
					if got := body(t, resp, err); got != "not offered" && got != string(large[:1<<20]) {
						t.Errorf("%s: got %d bytes", encoding, len(got))
					}
				}
				resp, err = client.Post(server.URL+"/redirect/3", "text/plain", strings.NewReader("kept"))
				if got := body(t, resp, err); got != "kept" {
					t.Errorf("redirect: got %q", got)
				}
				req, _ := http.NewRequest(http.MethodGet, server.URL+"/headers", nil)
				req.Header.Set("X-Large", strings.Repeat("h", 100000))
				req.Header.Set("Cookie", "a=1; b=2")
				resp, err = client.Do(req)
				if got := body(t, resp, err); got != "100000 1" || resp.Header.Get("X-Big-59") == "" || resp.Trailer.Get("X-End") != "done" {
					t.Errorf("headers: got %q, trailer %v", got, resp.Trailer)
				}
			})
		})
	}
}

// TestProxies reaches a server through each kind of proxy.
func TestProxies(t *testing.T) {
	server := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.Proto) }), nil)
	var tunnels atomic.Int64
	splice := func(client net.Conn, addr string) {
		defer client.Close()
		origin, err := net.Dial("tcp", addr)
		if err != nil {
			return
		}
		defer origin.Close()
		tunnels.Add(1)
		go func() { io.Copy(origin, client); origin.Close() }()
		io.Copy(client, origin)
	}
	connect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Header.Get("Proxy-Authorization") != "Basic dXNlcjpwYXNz" {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		conn, _, _ := http.NewResponseController(w).Hijack()
		io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
		splice(conn, r.Host)
	})
	plain := httptest.NewServer(connect)
	defer plain.Close()
	secure := newServer(t, connect, func(s *httptest.Server) { s.EnableHTTP2 = false })
	socks, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socks.Close()
	go func() {
		for {
			conn, err := socks.Accept()
			if err != nil {
				return
			}
			go func() {
				read := func(n int) []byte { b := make([]byte, n); io.ReadFull(conn, b); return b }
				read(int(read(2)[1]))
				conn.Write([]byte{5, 2})
				user := read(int(read(2)[1]))
				if pass := read(int(read(1)[0])); string(user) != "user" || string(pass) != "pass" {
					conn.Write([]byte{1, 1})
					conn.Close()
					return
				}
				conn.Write([]byte{1, 0})
				var host string
				switch head := read(4); head[3] {
				case 1:
					host = net.IP(read(4)).String()
				case 3:
					host = string(read(int(read(1)[0])))
				}
				port := read(2)
				conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				splice(conn, net.JoinHostPort(host, strconv.Itoa(int(port[0])<<8|int(port[1]))))
			}()
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(secure.Certificate())
	for scheme, addr := range map[string]string{
		"http": plain.Listener.Addr().String(), "https": secure.Listener.Addr().String(),
		"socks5": socks.Addr().String(), "socks5h": socks.Addr().String(),
	} {
		for _, password := range []string{"pass", "wrong"} {
			t.Run(scheme+" "+password, func(t *testing.T) {
				through := &url.URL{Scheme: scheme, Host: addr, User: url.UserPassword("user", password)}
				eachProfile(t, server, func(c *mimic.Config) {
					c.HTTP.Proxy = http.ProxyURL(through)
					c.HTTP.TLSClientConfig = &tls.Config{RootCAs: roots}
				}, func(t *testing.T, client *http.Client) {
					before := tunnels.Load()
					resp, err := client.Get(server.URL)
					if password == "wrong" {
						if err == nil {
							resp.Body.Close()
							t.Fatal("reached the server without the proxy's consent")
						}
						return
					}
					if got := body(t, resp, err); got != "HTTP/2.0" || tunnels.Load() == before {
						t.Errorf("got %q, %d tunnels", got, tunnels.Load()-before)
					}
				})
			})
		}
	}
}

// TestInterruptions cancels, drops and overlaps requests on shared connections, and
// checks that nothing is left running.
func TestInterruptions(t *testing.T) {
	var dropped atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NewResponseController(w).EnableFullDuplex()
		io.Copy(w, r.Body)
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		w.Write(pattern(64 << 10))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		panic(http.ErrAbortHandler)
	})
	mux.HandleFunc("/drop", func(w http.ResponseWriter, r *http.Request) {
		if dropped.Add(1)%15 == 1 {
			w.Header().Set("Connection", "close") // GOAWAY in HTTP/2
		}
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/abort", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("partial"))
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	for _, http1 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP1=%t", http1), func(t *testing.T) {
			server := newServer(t, mux, func(s *httptest.Server) { s.EnableHTTP2 = !http1 })
			eachProfile(t, server, nil, func(t *testing.T, client *http.Client) {
				before := runtime.NumGoroutine()
				var group sync.WaitGroup
				for i := range 60 {
					group.Go(func() {
						switch i % 4 {
						case 0:
							ctx, cancel := context.WithTimeout(t.Context(), time.Duration(5+i)*time.Millisecond)
							defer cancel()
							req, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/slow", nil)
							if resp, err := client.Do(req); err == nil {
								if _, err := io.ReadAll(resp.Body); err == nil {
									t.Error("a cancelled response ended normally")
								}
								resp.Body.Close()
							}
						case 1:
							resp, err := client.Get(server.URL + "/drop")
							if err != nil {
								t.Errorf("drop: %v", err)
								return
							}
							io.Copy(io.Discard, resp.Body)
							resp.Body.Close()
						case 2:
							resp, err := client.Get(server.URL + "/abort")
							if err == nil {
								if _, err := io.ReadAll(resp.Body); err == nil {
									t.Error("an aborted response ended normally")
								}
								resp.Body.Close()
							}
						case 3:
							want := string(pattern(16 * (i + 1) * 500))
							resp, err := client.Post(server.URL, "text/plain", strings.NewReader(want))
							if err != nil {
								t.Errorf("echo: %v", err)
								return
							}
							defer resp.Body.Close()
							if got, err := io.ReadAll(resp.Body); err != nil || string(got) != want {
								t.Errorf("echo: got %d of %d bytes, %v", len(got), len(want), err)
							}
						}
					})
				}
				group.Wait()
				client.CloseIdleConnections()
				server.CloseClientConnections()
				for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before+2; time.Sleep(10 * time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatalf("%d goroutines, %d before", runtime.NumGoroutine(), before)
					}
				}
			})
		})
	}
}
