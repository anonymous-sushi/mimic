//go:build live

// Live checks against public services. Run with: go test -tags live ./chromium
package chromium_test

import (
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/saucesteals/mimic/v2/chromium"
)

// Reported for real Chrome 158 on Linux. Chrome 159 on macOS reports the same Akamai
// hash, and the resumed values below when it resumes a TLS session.
const (
	chromeJA4        = "t13d1517h2_8daaf6152771_cb7bf5808d99"
	chromeAkamai     = "52d84b11737d980aef856699f885ca86"
	chromePeetPrint  = "fc97c1cdfb1409c9a9326c1b726d1dee"
	chromeJA3Ordered = "bd4930bd9b000ee684830e44bab76fdf"

	chromeResumedJA4       = "t13d1518h2_8daaf6152771_e2d80978ab2e"
	chromeResumedPeetPrint = "5fa343c29062ede7d0e28fd46c1052a7"
)

// navigate fetches a page with the headers Chrome sends for a typed-in URL.
func navigate(t *testing.T, client *http.Client, url, userAgent string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"Upgrade-Insecure-Requests": "1",
		"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp," +
			"image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
		"Sec-Fetch-Site":  "none",
		"Sec-Fetch-Mode":  "navigate",
		"Sec-Fetch-User":  "?1",
		"Sec-Fetch-Dest":  "document",
		"Accept-Language": "en-US,en;q=0.9",
		"Priority":        "u=0, i",
	} {
		req.Header.Set(name, value)
	}
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	return resp.StatusCode, string(body)
}

func TestLiveFingerprint(t *testing.T) {
	services := map[string]map[string]string{
		"https://tls.peet.ws/api/all": {
			"tls.ja4":                       chromeJA4,
			"tls.peetprint_hash":            chromePeetPrint,
			"http2.akamai_fingerprint_hash": chromeAkamai,
		},
		"https://tls.browserleaks.com/json": {
			"ja4":         chromeJA4,
			"ja3n_hash":   chromeJA3Ordered,
			"akamai_hash": chromeAkamai,
		},
		"https://h2.tls.but.sh/api/network": {
			"tls.ja4.hash": chromeJA4,
		},
	}
	for platform := range platforms {
		for url, want := range services {
			t.Run(string(platform)+"/"+strings.Split(url, "/")[2], func(t *testing.T) {
				t.Parallel()
				status, body := navigate(t, newClient(t, latest, platform, ""), url, "")
				var report map[string]any
				if err := json.Unmarshal([]byte(body), &report); err != nil {
					t.Fatalf("status %d: %v", status, err)
				}
				for path, value := range want {
					var got any = report
					for _, key := range strings.Split(path, ".") {
						object, _ := got.(map[string]any)
						got = object[key]
					}
					if got != value {
						t.Errorf("%s = %v, want %s", path, got, value)
					}
				}
			})
		}
	}
}

// TestLiveSafari compares the values reported for Safari 27 on macOS and iPhone.
func TestLiveSafari(t *testing.T) {
	for _, device := range safariDevices {
		t.Run(string(device.Platform), func(t *testing.T) {
			resp, err := newSafariClient(t, device.Config, "").Do(replay(t, safari27.Requests[0]))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var report struct {
				UserAgent string `json:"user_agent"`
				TLS       struct {
					JA3       string `json:"ja3_hash"`
					JA4       string
					PeetPrint string `json:"peetprint_hash"`
				}
				HTTP2 struct {
					Akamai string `json:"akamai_fingerprint_hash"`
				}
			}
			if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
				t.Fatal(err)
			}
			if report.UserAgent != device.userAgent ||
				report.TLS.JA3 != "ecdf4f49dd59effc439639da29186671" ||
				report.TLS.JA4 != "t13d2013h2_a09f3c656075_7f0f34a4126d" ||
				report.TLS.PeetPrint != "62b834de729e78a9f0ebd1dd099314a7" ||
				report.HTTP2.Akamai != "c52879e43202aeb92740be6e8c86ea96" {
				t.Errorf("got %+v", report)
			}
		})
	}
}

// TestLiveResumption checks the fingerprint of a second, resumed connection, which
// is what most page loads in a browser that is already running look like.
func TestLiveResumption(t *testing.T) {
	for platform := range platforms {
		t.Run(string(platform), func(t *testing.T) {
			t.Parallel()
			client := newClient(t, latest, platform, "")
			navigate(t, client, "https://tls.peet.ws/api/all", "")
			client.CloseIdleConnections()
			_, body := navigate(t, client, "https://tls.peet.ws/api/all", "")
			var report struct {
				TLS struct {
					JA4       string
					PeetPrint string `json:"peetprint_hash"`
				}
				HTTP2 struct {
					Akamai string `json:"akamai_fingerprint_hash"`
				}
			}
			if err := json.Unmarshal([]byte(body), &report); err != nil {
				t.Fatal(err)
			}
			if report.TLS.JA4 != chromeResumedJA4 || report.TLS.PeetPrint != chromeResumedPeetPrint || report.HTTP2.Akamai != chromeAkamai {
				t.Errorf("got %+v", report)
			}
		})
	}
}

// TestLiveHTTP3 checks that real servers of several makes accept HTTP/3.
func TestLiveHTTP3(t *testing.T) {
	for _, url := range []string{
		"https://www.google.com/robots.txt",
		"https://www.cloudflare.com/robots.txt",
		"https://www.facebook.com/robots.txt",
		"https://quic.nginx.org/",
	} {
		t.Run(strings.Split(url, "/")[2], func(t *testing.T) {
			t.Parallel()
			client := newClient(t, latest, chromium.Windows, "")
			for range 3 { // the first may use TCP to learn about HTTP/3
				response, err := client.Get(url)
				if err != nil {
					t.Fatal(err)
				}
				_, err = io.Copy(io.Discard, response.Body)
				response.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				if response.ProtoMajor == 3 {
					return
				}
			}
			t.Error("never answered over HTTP/3")
		})
	}
}

var sitePlatform = flag.String("platform", string(chromium.Windows), "platform for TestLiveSites: win, mac or linux")

// TestLiveSites loads sites that refuse Go's own TLS client even when it sends
// Chrome's headers. The plain client is a control: if a site lets it in too, the
// site no longer tells clients apart and the test is skipped.
//
// These sites also score the IP address. Running this test many times in a row
// gets the address flagged, after which even real Chrome is refused at first, so
// it makes few requests and covers one platform per run. Do not add sites that
// compare the claimed OS with the TCP stack (www.aa.com does).
func TestLiveSites(t *testing.T) {
	sites := []struct {
		url string
		// text appears only in the real page. When it is empty the site answers
		// even real browsers with a JavaScript challenge first, so only the
		// absence of an outright refusal is checked.
		text string
	}{
		{"https://www.stubhub.com/", ">Buy sports, concert and theater tickets"},
		{"https://www.etsy.com/", ">Etsy - Shop for handmade"},
		{"https://seatgeek.com/", ">SeatGeek | "},
		{"https://www.macys.com/", ""},
		{"https://www.adidas.com/us", ""},
	}
	for _, site := range sites {
		t.Run(strings.Split(site.url, "/")[2], func(t *testing.T) {
			t.Parallel()
			platform := chromium.Platform(*sitePlatform)
			load := func() (bool, int, int) {
				status, body := navigate(t, newClient(t, latest, platform, ""), site.url, "")
				return status == http.StatusOK && strings.Contains(body, site.text), status, len(body)
			}
			ok, status, size := load()
			if !ok {
				t.Logf("first attempt got status %d", status)
				time.Sleep(5 * time.Second)
				ok, status, size = load()
			}

			profile, err := chromium.New(chromium.Config{Brand: chromium.Chrome, Version: latest, Platform: platform})
			if err != nil {
				t.Fatal(err)
			}
			plain := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true}, Timeout: 30 * time.Second}
			defer plain.CloseIdleConnections()
			control, _ := navigate(t, plain, site.url, profile.Headers.Get("User-Agent"))
			switch {
			case !ok:
				t.Errorf("status %d, %d bytes (plain Go: %d). If TestLiveFingerprint passes, this IP address "+
					"is probably flagged: check that real Chrome gets 200 on its first request from here", status, size, control)
			case control != http.StatusForbidden:
				t.Skipf("plain Go client got %d, not 403: site no longer tells clients apart", control)
			case site.text == "":
				t.Logf("not refused (challenge or page), %d bytes; plain Go refused", size)
			default:
				t.Logf("full page, %d bytes; plain Go refused", size)
			}
		})
	}
}
