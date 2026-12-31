package chromium_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"

	tlsx "github.com/saucesteals/tlsx"

	"github.com/saucesteals/mimic/v2"
	"github.com/saucesteals/mimic/v2/chromium"
)

func newECHKey(t *testing.T, id byte) (tls.EncryptedClientHelloKey, []byte) {
	t.Helper()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := append([]byte{id, 0, 0x20, 0, 32}, private.PublicKey().Bytes()...)
	body = append(body, 0, 4, 0, 1, 0, 1, 0, byte(len("public.test")))
	body = append(append(body, "public.test"...), 0, 0)
	config := append(binary.BigEndian.AppendUint16([]byte{0xfe, 0x0d}, uint16(len(body))), body...)
	list := append(binary.BigEndian.AppendUint16(nil, uint16(len(config))), config...)

	return tls.EncryptedClientHelloKey{Config: config, PrivateKey: private.Bytes(), SendAsRetry: true}, list
}

// TestECH checks that real ECH works, looks like any other connection from
// outside, and recovers from outdated keys.
func TestECH(t *testing.T) {
	key, list := newECHKey(t, 1)
	_, outdated := newECHKey(t, 2)
	unusable := append([]byte(nil), list...)
	unusable[8] = 0x10 // an unsupported KEM
	for name, test := range map[string]struct {
		list     []byte
		keys     []tls.EncryptedClientHelloKey
		curves   []tls.CurveID
		names    []string // visible server names, one per connection
		accepted bool
	}{
		"accepted":   {list, []tls.EncryptedClientHelloKey{key}, nil, []string{"public.test"}, true},
		"retried":    {list, []tls.EncryptedClientHelloKey{key}, []tls.CurveID{tls.CurveP384}, []string{"public.test"}, true},
		"outdated":   {outdated, []tls.EncryptedClientHelloKey{key}, nil, []string{"public.test", "public.test"}, true},
		"turned off": {list, nil, nil, []string{"public.test", "cap.test"}, false},
		"unusable":   {unusable, []tls.EncryptedClientHelloKey{key}, nil, []string{"cap.test"}, false},
		"none":       {nil, []tls.EncryptedClientHelloKey{key}, nil, []string{"cap.test"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			server := newRecorder(t)
			server.config.EncryptedClientHelloKeys = test.keys
			server.config.CurvePreferences = test.curves
			root, err := x509.ParseCertificate(server.config.Certificates[0].Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(root)
			profile, err := chromium.New(chromium.Config{Brand: chromium.Chrome, Version: latest, Platform: chromium.Windows})
			if err != nil {
				t.Fatal(err)
			}
			transport, err := mimic.NewTransport(mimic.Config{
				Profile: profile,
				TLS:     &tlsx.Config{RootCAs: roots},
				HTTP: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return new(net.Dialer).DialContext(ctx, network, server.listener.Addr().String())
				}},
				ECH: func(_ context.Context, host string) ([]byte, error) {
					if host != "cap.test" {
						t.Errorf("asked for %q", host)
					}
					return test.list, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer transport.CloseIdleConnections()
			resp, err := transport.RoundTrip(fetch(t, "/", "u=1, i", nil))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.TLS.ECHAccepted != test.accepted || resp.TLS.ServerName != "cap.test" {
				t.Errorf("ECH accepted %t for %q", resp.TLS.ECHAccepted, resp.TLS.ServerName)
			}

			// Apart from the name, nothing may differ from a connection without ECH.
			plain := newRecorder(t)
			get(t, newClient(t, latest, chromium.Windows, plain.listener.Addr().String()), fetch(t, "/", "u=1, i", nil))
			server.mu.Lock()
			defer server.mu.Unlock()
			var names []string
			for _, hello := range server.hellos {
				got, want := describeHello(t, hello), describeHello(t, plain.got.ClientHello)
				_, extensions := parseHello(t, hello)
				i := slices.IndexFunc(extensions, func(e extension) bool { return e.id == 0 })
				names = append(names, string(extensions[i].data[5:]))
				delete(got, "extension 0")
				delete(want, "extension 0")
				if !maps.Equal(got, want) {
					t.Errorf("ClientHello:\n got %v\nwant %v", got, want)
				}
			}
			if !slices.Equal(names, test.names) {
				t.Errorf("visible names %q, want %q", strings.Join(names, " "), strings.Join(test.names, " "))
			}
		})
	}
}

// TestResumption checks that later connections resume without configuration.
func TestResumption(t *testing.T) {
	server := newRecorder(t)
	client := newClient(t, latest, chromium.Windows, server.listener.Addr().String())
	for i := range 2 {
		resp, err := client.Do(fetch(t, "/", "u=1, i", nil))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.TLS.DidResume != (i == 1) {
			t.Errorf("connection %d: resumed %t", i, resp.TLS.DidResume)
		}
		client.CloseIdleConnections()
	}
}
