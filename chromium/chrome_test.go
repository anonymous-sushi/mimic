package chromium_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math/big"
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
)

// The recordings come from real browsers; see their "browser" fields.
//
//go:embed testdata/chrome158.json
var chrome158 []byte

//go:embed testdata/chrome159.json
var chrome159 []byte

// latest is the version used where one is enough.
const latest = "159.0.0.0"

type recording struct {
	ClientHello  string
	Settings     []string
	WindowUpdate uint32
	Requests     []recordedRequest
}

type recordedRequest struct {
	Weight  uint8
	Headers []string
	Block   string // raw HPACK
	parent  uint32
	stream  uint32
}

// platforms lists what the recording says on Linux and what replaces it elsewhere.
var platforms = map[chromium.Platform][2]string{
	chromium.Windows: {"Windows NT 10.0; Win64; x64", `"Windows"`},
	chromium.Mac:     {"Macintosh; Intel Mac OS X 10_15_7", `"macOS"`},
	chromium.Linux:   {"X11; Linux x86_64", `"Linux"`},
}

func newClient(t *testing.T, version string, platform chromium.Platform, addr string) *http.Client {
	t.Helper()
	profile, err := chromium.New(chromium.Config{Brand: chromium.Chrome, Version: version, Platform: platform})
	if err != nil {
		t.Fatal(err)
	}
	config := mimic.Config{Profile: profile, HTTP: &http.Transport{}}
	if addr != "" {
		config.HTTP.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, addr)
		}
		config.TLS = &tlsx.Config{InsecureSkipVerify: true}
	} else {
		config.TLS = &tlsx.Config{ClientSessionCache: tlsx.NewLRUClientSessionCache(0)}
	}
	transport, err := mimic.NewTransport(config)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	t.Cleanup(client.CloseIdleConnections)

	return client
}

// TestRecordings replays every recorded request and compares the bytes that matter.
func TestRecordings(t *testing.T) {
	t.Run("158", func(t *testing.T) { testRecording(t, "158.0.0.0", chrome158) })
	t.Run("159", func(t *testing.T) { testRecording(t, "159.0.0.0", chrome159) })
}

func testRecording(t *testing.T, version string, data []byte) {
	var want recording
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	for platform, names := range platforms {
		t.Run(string(platform), func(t *testing.T) {
			server := newRecorder(t)
			client := newClient(t, version, platform, server.listener.Addr().String())
			for _, recorded := range want.Requests {
				resp, err := client.Do(replay(t, recorded))
				if err != nil {
					t.Fatal(err)
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}

			server.mu.Lock()
			defer server.mu.Unlock()
			got := server.got
			wantHello, gotHello := describeHello(t, want.ClientHello), describeHello(t, got.ClientHello)
			for _, key := range slices.Sorted(maps.Keys(wantHello)) {
				if wantHello[key] != gotHello[key] {
					t.Errorf("ClientHello %s:\n got %s\nwant %s", key, gotHello[key], wantHello[key])
				}
			}
			if len(gotHello) != len(wantHello) {
				t.Errorf("ClientHello has %d parts, want %d", len(gotHello), len(wantHello))
			}
			if !slices.Equal(got.Settings, want.Settings) || got.WindowUpdate != want.WindowUpdate {
				t.Errorf("HTTP/2 preface: got %v %d, want %v %d", got.Settings, got.WindowUpdate, want.Settings, want.WindowUpdate)
			}
			if len(got.Requests) != len(want.Requests) {
				t.Fatalf("got %d requests, want %d", len(got.Requests), len(want.Requests))
			}
			localize := strings.NewReplacer("X11; Linux x86_64", names[0], `"Linux"`, names[1])
			for i, recorded := range want.Requests {
				if got.Requests[i].Weight != recorded.Weight {
					t.Errorf("%s: weight %d, want %d", recorded.Headers[3], got.Requests[i].Weight, recorded.Weight)
				}
				headers := make([]string, len(recorded.Headers))
				for j, header := range recorded.Headers {
					headers[j] = localize.Replace(header)
				}
				if !slices.Equal(got.Requests[i].Headers, headers) {
					t.Errorf("%s:\n got %q\nwant %q", recorded.Headers[3], got.Requests[i].Headers, headers)
				}
			}
		})
	}
}

// TestExtensionOrder checks that extensions are shuffled between GREASE bookends.
func TestExtensionOrder(t *testing.T) {
	orders := make(map[string]bool)
	for range 5 {
		server := newRecorder(t)
		resp, err := newClient(t, latest, chromium.Windows, server.listener.Addr().String()).Get("https://cap.test/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		server.mu.Lock()
		orders[describeOrder(t, server.got.ClientHello)] = true
		server.mu.Unlock()
	}
	if len(orders) < 2 {
		t.Error("extension order does not change between connections")
	}
}

// replay rebuilds a request, leaving out everything the profile should supply.
func replay(t *testing.T, recorded recordedRequest) *http.Request {
	t.Helper()
	fields, length := make(map[string]string), 0
	header := make(http.Header)
	for _, line := range recorded.Headers {
		name, value, _ := strings.Cut(line, ": ")
		switch name {
		case ":method", ":scheme", ":authority", ":path":
			fields[name] = value
		case "user-agent", "accept-encoding", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform":
		case "content-length":
			fmt.Sscan(value, &length)
		case "cookie":
			if cookies := header.Get("Cookie"); cookies != "" {
				value = cookies + "; " + value
			}
			header.Set("Cookie", value)
		default:
			header.Set(name, value)
		}
	}
	var body io.Reader
	if length > 0 {
		body = strings.NewReader(strings.Repeat("x", length))
	}
	req, err := http.NewRequest(fields[":method"], "https://"+fields[":authority"]+fields[":path"], body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = header

	return req
}

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func values(data []byte) string {
	var out []string
	for ; len(data) >= 2; data = data[2:] {
		if v := binary.BigEndian.Uint16(data); isGREASE(v) {
			out = append(out, "GREASE")
		} else {
			out = append(out, fmt.Sprintf("%04x", v))
		}
	}

	return strings.Join(out, " ")
}

type extension struct {
	id   uint16
	data []byte
}

func parseHello(t *testing.T, raw string) (ciphers []byte, extensions []extension) {
	t.Helper()
	hello, err := hex.DecodeString(raw)
	if err != nil || len(hello) < 40 {
		t.Fatalf("bad ClientHello %q: %v", raw, err)
	}
	hello = hello[39+int(hello[38]):]
	n := int(binary.BigEndian.Uint16(hello))
	ciphers, hello = hello[2:2+n], hello[2+n:]
	hello = hello[1+int(hello[0])+2:]
	for len(hello) > 0 {
		n := int(binary.BigEndian.Uint16(hello[2:]))
		extensions = append(extensions, extension{binary.BigEndian.Uint16(hello), hello[4 : 4+n]})
		hello = hello[4+n:]
	}

	return ciphers, extensions
}

func describeOrder(t *testing.T, raw string) string {
	_, extensions := parseHello(t, raw)
	var ids []byte
	for _, ext := range extensions {
		ids = binary.BigEndian.AppendUint16(ids, ext.id)
	}
	order := values(ids)
	if !strings.HasPrefix(order, "GREASE ") || !strings.HasSuffix(order, " GREASE") {
		t.Errorf("extensions are not bracketed by GREASE: %s", order)
	}

	return order
}

// describeHello keeps what identifies a browser and drops per-connection randomness.
func describeHello(t *testing.T, raw string) map[string]string {
	ciphers, extensions := parseHello(t, raw)
	out := map[string]string{"ciphers": values(ciphers)}
	for i, ext := range extensions {
		key, value := fmt.Sprintf("extension %d", ext.id), hex.EncodeToString(ext.data)
		switch {
		case isGREASE(ext.id):
			key = fmt.Sprintf("GREASE extension at %d", i)
		case ext.id == 10 || ext.id == 13:
			value = values(ext.data[2:])
		case ext.id == 43:
			value = values(ext.data[1:])
		case ext.id == 51:
			value = ""
			for data := ext.data[2:]; len(data) > 0; {
				n := int(binary.BigEndian.Uint16(data[2:]))
				value += fmt.Sprintf("%s:%d ", values(data[:2]), n)
				data = data[4+n:]
			}
		case ext.id == 65037:
			// The payload length is one of four random choices.
			n := int(binary.BigEndian.Uint16(ext.data[6:]))
			payload := binary.BigEndian.Uint16(ext.data[8+n:])
			value = fmt.Sprintf("%x key:%d payload:%d", ext.data[:5], n, payload)
			if slices.Contains([]uint16{144, 176, 208, 240}, payload) {
				value = fmt.Sprintf("%x key:%d payload ok", ext.data[:5], n)
			}
		case ext.id == 41:
			value = "pre-shared key"
		}
		out[key] = value
	}

	return out
}

// recorder is a TLS and HTTP/2 server that keeps what the client sent.
type recorder struct {
	listener net.Listener
	mu       sync.Mutex
	got      recording
	frames   []string // PING, RST_STREAM and DATA
	hellos   []string // every ClientHello, including those of failed handshakes
	config   *tls.Config
	settings []http2.Setting // what the server announces; guarded by mu
}

type teeConn struct {
	net.Conn
	read bytes.Buffer
}

func (c *teeConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.read.Len() < 1<<16 {
		c.read.Write(p[:n])
	}

	return n, err
}

func newRecorder(t *testing.T) *recorder {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"cap.test", "public.test"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	config := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"h2"}}
	r := &recorder{listener: listener, config: config}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go r.serve(conn, config)
		}
	}()

	return r
}

func (r *recorder) serve(conn net.Conn, config *tls.Config) {
	defer conn.Close()
	tee := &teeConn{Conn: conn}
	server := tls.Server(tee, config)
	handshakeErr := server.Handshake()
	var hello []byte
	for raw := tee.read.Bytes(); len(raw) >= 5 && raw[0] == 22; {
		n := int(binary.BigEndian.Uint16(raw[3:]))
		hello = append(hello, raw[5:5+n]...)
		raw = raw[5+n:]
		if len(hello) >= 4+int(hello[1])<<16+int(hello[2])<<8+int(hello[3]) {
			break
		}
	}
	r.mu.Lock()
	r.got.ClientHello = hex.EncodeToString(hello)
	r.hellos = append(r.hellos, r.got.ClientHello)
	r.mu.Unlock()
	if handshakeErr != nil {
		return
	}
	if _, err := io.ReadFull(server, make([]byte, len(http2.ClientPreface))); err != nil {
		return
	}
	framer := http2.NewFramer(server, server)
	decoder := hpack.NewDecoder(4096, nil)
	respond := func(stream uint32, end bool) {
		var block bytes.Buffer
		hpack.NewEncoder(&block).WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
		framer.WriteHeaders(http2.HeadersFrameParam{StreamID: stream, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: end})
	}
	r.mu.Lock()
	settings := r.settings
	r.mu.Unlock()
	framer.WriteSettings(settings...)
	for _, setting := range settings {
		if setting.ID == http2.SettingHeaderTableSize {
			decoder.SetAllowedMaxDynamicTableSize(max(setting.Val, 4096))
		}
	}
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			return
		}
		r.mu.Lock()
		switch frame := frame.(type) {
		case *http2.SettingsFrame:
			if !frame.IsAck() {
				frame.ForeachSetting(func(s http2.Setting) error {
					r.got.Settings = append(r.got.Settings, fmt.Sprintf("%d=%d", s.ID, s.Val))
					return nil
				})
				framer.WriteSettingsAck()
			}
		case *http2.WindowUpdateFrame:
			if frame.StreamID == 0 && r.got.WindowUpdate == 0 {
				r.got.WindowUpdate = frame.Increment
			}
		case *http2.PingFrame:
			if !frame.IsAck() {
				r.frames = append(r.frames, fmt.Sprintf("PING %x", frame.Data))
				framer.WritePing(true, frame.Data)
			}
		case *http2.HeadersFrame:
			request := recordedRequest{
				Weight: frame.Priority.Weight, parent: frame.Priority.StreamDep, stream: frame.StreamID,
			}
			block, ended := slices.Clone(frame.HeaderBlockFragment()), frame.HeadersEnded()
			for !ended {
				next, err := framer.ReadFrame()
				if err != nil {
					break
				}
				more := next.(*http2.ContinuationFrame)
				block, ended = append(block, more.HeaderBlockFragment()...), more.HeadersEnded()
			}
			request.Block = hex.EncodeToString(block)
			fields, err := decoder.DecodeFull(block)
			if err != nil {
				request.Headers = append(request.Headers, err.Error())
			}
			for _, field := range fields {
				request.Headers = append(request.Headers, field.Name+": "+field.Value)
			}
			r.got.Requests = append(r.got.Requests, request)
			var path string
			for _, field := range request.Headers {
				if value, ok := strings.CutPrefix(field, ":path: "); ok {
					path = value
				}
			}
			if u, err := url.Parse(path); err == nil && u.Path == "/redirect" {
				var block bytes.Buffer
				encoder := hpack.NewEncoder(&block)
				encoder.WriteField(hpack.HeaderField{Name: ":status", Value: u.Query().Get("code")})
				encoder.WriteField(hpack.HeaderField{Name: "location", Value: u.Query().Get("to")})
				framer.WriteHeaders(http2.HeadersFrameParam{StreamID: frame.StreamID, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: true})
				r.mu.Unlock()
				continue
			}
			// A response to /hold never ends, and one to /silent never starts.
			if frame.StreamEnded() && !slices.Contains(request.Headers, ":path: /silent") {
				respond(frame.StreamID, !slices.Contains(request.Headers, ":path: /hold"))
			}
		case *http2.DataFrame:
			r.frames = append(r.frames, fmt.Sprintf("DATA %d", len(frame.Data())))
			if n := uint32(len(frame.Data())); n > 0 {
				framer.WriteWindowUpdate(0, n)
				framer.WriteWindowUpdate(frame.StreamID, n)
			}
			if frame.StreamEnded() {
				respond(frame.StreamID, true)
			}
		case *http2.RSTStreamFrame:
			r.frames = append(r.frames, fmt.Sprintf("RST_STREAM %d %v", frame.StreamID, frame.ErrCode))
		}
		r.mu.Unlock()
	}
}
