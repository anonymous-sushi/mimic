package chromium_test

import (
	"context"
	"maps"
	"net"
	"net/http"
	"slices"
	"testing"

	tlsx "github.com/saucesteals/tlsx"

	"github.com/saucesteals/mimic/v2"
	"github.com/saucesteals/mimic/v2/safari"
)

// safari27 is the top-level navigation of Safari 27.3.1 on macOS, as tls.peet.ws
// reported it. The ClientHello is in the form of describeHello. A later visit on a new
// connection looked the same: Safari did not resume the session, where Chrome does.
// Safari 27.2 on an iPhone differs only as listed in safariDevices.
var safari27 = struct {
	hello      map[string]string
	extensions string
	recording
}{
	hello: map[string]string{
		"ciphers": "GREASE 1302 1303 1301 c02c c02b cca9 c030 c02f cca8 c00a c009 c014 c013 " +
			"009d 009c 0035 002f c008 c012 000a",
		"GREASE extension at 0":  "",
		"extension 0":            "000e00000b746c732e706565742e7773",
		"extension 23":           "",
		"extension 65281":        "00",
		"extension 10":           "GREASE 11ec 001d 0017 0018 0019",
		"extension 11":           "0100",
		"extension 16":           "000c02683208687474702f312e31",
		"extension 5":            "0100000000",
		"extension 13":           "0403 0804 0401 0503 0805 0805 0501 0806 0601 0201",
		"extension 18":           "",
		"extension 51":           "GREASE:1 11ec:1216 001d:32 ",
		"extension 45":           "0101",
		"extension 43":           "GREASE 0304 0303",
		"extension 27":           "020001",
		"GREASE extension at 14": "00",
	},
	extensions: "GREASE 0000 0017 ff01 000a 000b 0010 0005 000d 0012 0033 002d 002b 001b GREASE",
	recording: recording{
		Settings:     []string{"2=0", "3=100", "4=2097152", "9=1"},
		WindowUpdate: 10420225,
		Requests: []recordedRequest{{Headers: []string{
			":method: GET",
			":scheme: https",
			":authority: tls.peet.ws",
			":path: /api/all",
			"sec-fetch-dest: document",
			"user-agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.3.1 Safari/605.1.15",
			"accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
			"sec-fetch-site: none",
			"sec-fetch-mode: navigate",
			"accept-language: en-US,en;q=0.9",
			"priority: u=0, i",
			"accept-encoding: gzip, deflate, br, zstd",
		}}},
	},
}

var safariDevices = []struct {
	safari.Config
	userAgent   string
	blockLength int // of the compressed headers
}{
	{
		safari.Config{Version: "27.3.1", Platform: safari.Mac},
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.3.1 Safari/605.1.15",
		263,
	},
	{
		safari.Config{Version: "27.2", Platform: safari.IPhone},
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Mobile/15E148 Safari/604.1",
		275,
	},
}

func newSafariClient(t *testing.T, browser safari.Config, addr string) *http.Client {
	t.Helper()
	profile, err := safari.New(browser)
	if err != nil {
		t.Fatal(err)
	}
	config := mimic.Config{Profile: profile}
	if addr != "" {
		config.TLS = &tlsx.Config{InsecureSkipVerify: true}
		config.HTTP = &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, addr)
		}}
	}
	transport, err := mimic.NewTransport(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(transport.CloseIdleConnections)

	return &http.Client{Transport: transport}
}

func TestSafari(t *testing.T) {
	for _, device := range safariDevices {
		t.Run(string(device.Platform), func(t *testing.T) {
			testSafari(t, device.Config, device.userAgent, device.blockLength)
		})
	}
}

func testSafari(t *testing.T, browser safari.Config, userAgent string, blockLength int) {
	server := newRecorder(t)
	client := newSafariClient(t, browser, server.listener.Addr().String())
	want := safari27.Requests[0]
	want.Headers = slices.Clone(want.Headers)
	want.Headers[5] = "user-agent: " + userAgent
	for range 2 {
		get(t, client, replay(t, want))
		client.CloseIdleConnections()
	}

	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.hellos) != 2 || len(server.got.Requests) != 2 {
		t.Fatalf("got %d connections and %d requests, want 2 of each", len(server.hellos), len(server.got.Requests))
	}
	for i, visit := range []string{"first", "second"} {
		hello := describeHello(t, server.hellos[i])
		keys := maps.Clone(safari27.hello)
		maps.Copy(keys, hello)
		for _, key := range slices.Sorted(maps.Keys(keys)) {
			got, inGot := hello[key]
			want, inWant := safari27.hello[key]
			if got != want || inGot != inWant {
				t.Errorf("%s ClientHello %s:\n got %q (sent: %v)\nwant %q (sent: %v)", visit, key, got, inGot, want, inWant)
			}
		}
		if got := describeOrder(t, server.hellos[i]); got != safari27.extensions {
			t.Errorf("%s extension order:\n got %s\nwant %s", visit, got, safari27.extensions)
		}
		got := server.got.Requests[i]
		if !slices.Equal(got.Headers, want.Headers) {
			t.Errorf("%s headers:\n got %q\nwant %q", visit, got.Headers, want.Headers)
		}
		if len(got.Block)/2 != blockLength || got.stream != 1 || got.Weight != 0 {
			t.Errorf("%s HEADERS: %d bytes on stream %d with weight %d, want %d bytes on stream 1 without a priority",
				visit, len(got.Block)/2, got.stream, got.Weight, blockLength)
		}
	}
	settings := slices.Concat(safari27.Settings, safari27.Settings)
	if !slices.Equal(server.got.Settings, settings) || server.got.WindowUpdate != safari27.WindowUpdate {
		t.Errorf("HTTP/2 prefaces: got %v %d, want %v %d", server.got.Settings, server.got.WindowUpdate, settings, safari27.WindowUpdate)
	}
}
