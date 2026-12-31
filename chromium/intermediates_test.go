package chromium_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	tlsx "github.com/saucesteals/tlsx"

	"github.com/saucesteals/mimic/v2/chromium"
)

// issue returns a certificate for localhost, its issuer and a pool with the root.
func issue(t *testing.T) (leaf, intermediate []byte, key *ecdsa.PrivateKey, roots *x509.CertPool) {
	t.Helper()
	create := func(name string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: name != "leaf", BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			DNSNames: []string{"localhost"},
		}
		if parent == nil {
			parent, parentKey = template, key
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return certificate, key
	}
	root, rootKey := create("root", nil, nil)
	middle, middleKey := create("intermediate", root, rootKey)
	end, key := create("leaf", middle, middleKey)
	roots = x509.NewCertPool()
	roots.AddCert(root)

	return end.Raw, middle.Raw, key, roots
}

// TestMissingIntermediate covers servers that leave out a certificate because the
// client named it as a trust anchor.
func TestMissingIntermediate(t *testing.T) {
	leaf, intermediate, key, roots := issue(t)
	issuer, err := x509.ParseCertificate(intermediate)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := chromium.New(chromium.Config{Brand: chromium.Chrome, Version: "159", Platform: chromium.Windows})
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		intermediates []*x509.Certificate
		chain         [][]byte
		roots         *x509.CertPool
		ok            bool
	}{
		"left out, known":     {[]*x509.Certificate{issuer}, [][]byte{leaf}, roots, true},
		"left out, unknown":   {nil, [][]byte{leaf}, roots, false},
		"sent":                {[]*x509.Certificate{issuer}, [][]byte{leaf, intermediate}, roots, true},
		"known but untrusted": {[]*x509.Certificate{issuer}, [][]byte{leaf}, x509.NewCertPool(), false},
	} {
		hello, err := profile.ClientHello()
		if err != nil {
			t.Fatal(err)
		}
		if len(hello.Intermediates) != 15 {
			t.Fatalf("profile knows %d intermediates", len(hello.Intermediates))
		}
		hello.Intermediates = test.intermediates
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			server, err := listener.Accept()
			listener.Close()
			if err != nil {
				return
			}
			defer server.Close()
			_ = tlsx.Server(server, &tlsx.Config{Certificates: []tlsx.Certificate{{Certificate: test.chain, PrivateKey: key}}}).Handshake()
		}()
		client, err := net.Dial("tcp4", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		client.SetDeadline(time.Now().Add(5 * time.Second))
		err = tlsx.Client(client, &tlsx.Config{
			ServerName: "localhost", RootCAs: test.roots,
			CurvePreferences: slices.Clone(hello.Groups), Compatibility: hello.Compatibility,
		}).HandshakeContext(t.Context())
		client.Close()
		if (err == nil) != test.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
