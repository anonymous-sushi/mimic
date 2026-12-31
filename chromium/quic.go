package chromium

import (
	"crypto/rand"
	"encoding/binary"
	mathrand "math/rand/v2"
	"time"

	tlsx "github.com/saucesteals/tlsx"

	"github.com/saucesteals/mimic/v2"
	"github.com/saucesteals/mimic/v2/wire"
)

// quicClientHello returns the ClientHello of an HTTP/3 connection. Unlike the one
// for TCP it has no GREASE, no TLS 1.2 fields and no session ID.
func quicClientHello(anchors []byte) (*wire.ClientHelloProfile, error) {
	ech, err := wire.GREASEEncryptedClientHello([]uint16{144, 176, 208, 240}, []uint16{1})
	if err != nil {
		return nil, err
	}
	extensions := []wire.ClientHelloExtension{
		{ID: 0},
		{ID: 10},
		{ID: 13},
		{ID: 16},
		{ID: 27, Data: []byte{2, 0, 2}},
		{ID: 42}, // only with 0-RTT data
		{ID: 43},
		{ID: 44}, // only when a server asks for its cookie
		{ID: 45},
		{ID: 51},
		{ID: 57},
		{ID: 17613, Data: []byte{0, 3, 2, 'h', '3'}},
		{ID: 65037, Data: ech},
	}
	if anchors != nil {
		extensions = append(extensions, wire.ClientHelloExtension{ID: 0xca34, Data: anchors})
	}
	mathrand.Shuffle(len(extensions), func(i, j int) {
		extensions[i], extensions[j] = extensions[j], extensions[i]
	})

	p := &wire.ClientHelloProfile{
		CipherSuites: []uint16{0x1301, 0x1302, 0x1303},
		Groups:       []tlsx.CurveID{tlsx.X25519MLKEM768, tlsx.X25519, tlsx.CurveP256, tlsx.CurveP384},
		SignatureSchemes: []tlsx.SignatureScheme{
			tlsx.ECDSAWithP256AndSHA256,
			tlsx.PSSWithSHA256,
			tlsx.PKCS1WithSHA256,
			tlsx.ECDSAWithP384AndSHA384,
			tlsx.PSSWithSHA384,
			tlsx.PKCS1WithSHA384,
			tlsx.PSSWithSHA512,
			tlsx.PKCS1WithSHA512,
			tlsx.PKCS1WithSHA1,
		},
		KeyShares:             []tlsx.CurveID{tlsx.X25519MLKEM768, tlsx.X25519},
		ApplicationSettings:   map[string][]byte{"h3": nil},
		DecompressCertificate: wire.DecompressCertificate,
		Extensions:            extensions,
	}
	if anchors != nil {
		p.Intermediates = anchorCertificates()
	}

	return p, nil
}

// The limits that Chromium announces to HTTP/3 servers.
const (
	quicStreamWindow     = 6291456
	quicConnectionWindow = 15728640
	quicStreams          = 100
	quicUniStreams       = 103
	quicIdleTimeout      = 30 * time.Second
	quicPacketSize       = 1250
)

// http3Profile returns nil for versions too far from the recorded ones, 158 and 159.
func http3Profile(majorVersion int, anchors []byte) *mimic.HTTP3Profile {
	if majorVersion < 152 {
		return nil
	}

	return &mimic.HTTP3Profile{
		ClientHello:         func() (*wire.ClientHelloProfile, error) { return quicClientHello(anchors) },
		TransportParameters: transportParameters,
		Settings: []mimic.HTTP3Setting{
			{ID: 1, Value: 65536},  // QPACK table capacity
			{ID: 6, Value: 262144}, // field section size
			{ID: 7, Value: 100},    // QPACK blocked streams
			{ID: 0x33, Value: 1},   // datagrams
		},
		PseudoHeaderOrder:       []string{":method", ":authority", ":scheme", ":path"},
		StreamReceiveWindow:     quicStreamWindow,
		ConnectionReceiveWindow: quicConnectionWindow,
		MaxIncomingUniStreams:   quicUniStreams,
		IdleTimeout:             quicIdleTimeout,
		PacketSize:              quicPacketSize,
		Chromium:                true,
	}
}

// transportParameters serializes Chromium's QUIC transport parameters, which it
// shuffles. The round-trip time comes from an earlier connection; zero is unknown.
func transportParameters(rtt time.Duration) []byte {
	number := func(v uint64) []byte { return appendVarint(nil, v) }
	type parameter struct {
		id    uint64
		value []byte
	}
	var random [24]byte
	rand.Read(random[:])
	reserved := 31*(binary.BigEndian.Uint64(random[:])>>2/31-1) + 27
	version := func(b []byte) []byte { // 0x?a?a?a?a
		out := make([]byte, 4)
		for i := range out {
			out[i] = b[i]&0xf0 | 0x0a
		}
		return out
	}
	const v1 = "\x00\x00\x00\x01"
	versions := []string{v1, string(version(random[8:]))}
	if random[12]&1 == 1 {
		versions[0], versions[1] = versions[1], versions[0]
	}
	parameters := []parameter{
		{0x01, number(uint64(quicIdleTimeout / time.Millisecond))},
		{0x03, number(1472)}, // max_udp_payload_size
		{0x04, number(quicConnectionWindow)},
		{0x05, number(quicStreamWindow)},
		{0x06, number(quicStreamWindow)},
		{0x07, number(quicStreamWindow)},
		{0x08, number(quicStreams)},
		{0x09, number(quicUniStreams)},
		{0x0f, nil}, // initial_source_connection_id
		{0x11, []byte(v1 + versions[0] + versions[1])},
		{0x20, number(65536)}, // max_datagram_frame_size
		{0x3128, []byte("ORIG")},
	}
	if rtt > 0 {
		parameters = append(parameters, parameter{0x3127, number(uint64(rtt / time.Microsecond))})
	}
	value := make([]byte, random[13]%16)
	rand.Read(value)
	parameters = append(parameters, parameter{reserved, value})
	mathrand.Shuffle(len(parameters), func(i, j int) {
		parameters[i], parameters[j] = parameters[j], parameters[i]
	})
	var out []byte
	for _, p := range parameters {
		out = appendVarint(out, p.id)
		out = appendVarint(out, uint64(len(p.value)))
		out = append(out, p.value...)
	}

	return out
}

// appendVarint appends a QUIC variable-length integer.
func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return binary.BigEndian.AppendUint16(b, uint16(v)|1<<14)
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(b, uint32(v)|2<<30)
	}

	return binary.BigEndian.AppendUint64(b, v|3<<62)
}
