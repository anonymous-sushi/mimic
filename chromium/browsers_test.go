package chromium_test

import (
	"context"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/http2/hpack"

	tlsx "github.com/saucesteals/tlsx"

	"github.com/saucesteals/mimic/v2"
	"github.com/saucesteals/mimic/v2/chromium"
	"github.com/saucesteals/mimic/v2/firefox"
)

//go:embed testdata/browsers.json
var browsers []byte

// TestBrowsers compares other versions and brands with their recordings, on a new
// connection and a resumed one.
func TestBrowsers(t *testing.T) {
	var recorded struct {
		Browsers []struct {
			Brand, Version string
			ClientHellos   []string
			Settings       []string
			WindowUpdate   uint32
			Requests       []struct {
				Weight uint8
				Block  string
				First  bool // on its connection
			}
		}
	}
	if err := json.Unmarshal(browsers, &recorded); err != nil {
		t.Fatal(err)
	}
	for _, want := range recorded.Browsers {
		t.Run(want.Brand+" "+want.Version, func(t *testing.T) {
			var profile *mimic.Profile
			var err error
			if want.Brand == "Firefox" {
				profile, err = firefox.New(firefox.Config{Version: want.Version, Platform: firefox.Linux})
			} else {
				profile, err = chromium.New(chromium.Config{Brand: chromium.Brand(want.Brand), Version: want.Version, Platform: chromium.Linux})
			}
			if err != nil {
				t.Fatal(err)
			}
			server := newRecorder(t)
			transport, err := mimic.NewTransport(mimic.Config{
				Profile: profile,
				TLS:     &tlsx.Config{InsecureSkipVerify: true},
				HTTP: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return new(net.Dialer).DialContext(ctx, network, server.listener.Addr().String())
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Transport: transport}
			t.Cleanup(client.CloseIdleConnections)

			var headers [][]string
			var decoder *hpack.Decoder
			for _, request := range want.Requests {
				if request.First {
					client.CloseIdleConnections()
					decoder = hpack.NewDecoder(4096, nil)
				}
				block, _ := hex.DecodeString(request.Block)
				fields, err := decoder.DecodeFull(block)
				if err != nil {
					t.Fatal(err)
				}
				var lines, script []string
				for _, field := range fields {
					lines = append(lines, field.Name+": "+field.Value)
					if field.Name == "content-type" || field.Name == "authorization" {
						script = append(script, field.Name)
					}
				}
				headers = append(headers, lines)
				replayed := replay(t, recordedRequest{Headers: lines})
				replayed.Header.Del("Sec-Gpc")
				replayed.Header.Del("Te")
				if want.Brand == "Firefox" && len(script) > 0 {
					// Firefox keeps the order in which the script set these.
					replayed.Header[mimic.HeaderOrderKey] = slices.Concat(
						[]string{"user-agent", "accept", "accept-language", "accept-encoding", "referer"}, script)
				}
				get(t, client, replayed)
			}

			server.mu.Lock()
			defer server.mu.Unlock()
			if len(server.hellos) != 2 || len(server.got.Requests) != len(want.Requests) {
				t.Fatalf("got %d connections and %d requests", len(server.hellos), len(server.got.Requests))
			}
			for i, name := range []string{"new", "resumed"} {
				wantHello, gotHello := comparableHello(t, want.ClientHellos[i]), comparableHello(t, server.hellos[i])
				keys := maps.Clone(wantHello)
				maps.Copy(keys, gotHello)
				for _, key := range slices.Sorted(maps.Keys(keys)) {
					if wantHello[key] != gotHello[key] {
						t.Errorf("%s ClientHello %s:\n got %q\nwant %q", name, key, gotHello[key], wantHello[key])
					}
				}
				if want.Brand == "Firefox" {
					if got, want := extensionIDs(t, server.hellos[i]), extensionIDs(t, want.ClientHellos[i]); got != want {
						t.Errorf("%s ClientHello order:\n got %s\nwant %s", name, got, want)
					}
				}
			}
			if got := server.got.Settings[:len(want.Settings)]; !slices.Equal(got, want.Settings) || server.got.WindowUpdate != want.WindowUpdate {
				t.Errorf("HTTP/2 preface: got %v %d, want %v %d", got, server.got.WindowUpdate, want.Settings, want.WindowUpdate)
			}
			first := uint32(1)
			if want.Brand == "Firefox" {
				first = 3
			}
			if got := server.got.Requests[0].stream; got != first {
				t.Errorf("first stream %d, want %d", got, first)
			}
			for i, request := range want.Requests {
				got, path := server.got.Requests[i], headers[i][1]
				for j, line := range headers[i] {
					// These recordings do not name Google Chrome.
					if want.Brand == string(chromium.Chrome) && strings.HasPrefix(line, "sec-ch-ua: ") && j < len(got.Headers) {
						headers[i][j] = got.Headers[j]
					}
				}
				if !slices.Equal(got.Headers, headers[i]) {
					t.Errorf("request %d %s:\n got %q\nwant %q", i, path, got.Headers, headers[i])
				}
				if got.Block != request.Block && (!request.First || want.Brand != string(chromium.Chrome)) {
					t.Errorf("request %d %s header block:\n got %s\nwant %s", i, path, got.Block, request.Block)
				}
				// Before 124 the weight depends on more than a request's headers say.
				stylesheet := strings.HasPrefix(want.Version, "1") && want.Version < "124" && slices.Contains(headers[i], "sec-fetch-dest: style")
				if got.Weight != request.Weight && !stylesheet {
					t.Errorf("request %d %s: weight %d, want %d", i, path, got.Weight, request.Weight)
				}
			}
		})
	}
}

// comparableHello also drops choices that these browsers make at random.
func comparableHello(t *testing.T, raw string) map[string]string {
	hello := describeHello(t, raw)
	// Padding depends on the random size of the ECH placeholder.
	delete(hello, "extension 21")
	// Firefox picks between two ciphers for its placeholder.
	hello["extension 65037"] = strings.Replace(hello["extension 65037"], "0000010003", "0000010001", 1)
	if anchors, _ := hex.DecodeString(hello["extension 51764"]); len(anchors) > 2 {
		var ids []string
		for rest := anchors[2:]; len(rest) > 0; rest = rest[1+rest[0]:] {
			ids = append(ids, hex.EncodeToString(rest[1:1+rest[0]]))
		}
		slices.Sort(ids)
		hello["extension 51764"] = strings.Join(ids, " ")
	}

	return hello
}

func extensionIDs(t *testing.T, raw string) string {
	_, extensions := parseHello(t, raw)
	var ids []byte
	for _, ext := range extensions {
		ids = binary.BigEndian.AppendUint16(ids, ext.id)
	}

	return values(ids)
}
