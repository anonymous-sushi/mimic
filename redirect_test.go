package mimic

import (
	"net/http"
	"testing"
)

// TestInsecureHop checks that a Referer does not return after a hop over HTTP.
func TestInsecureHop(t *testing.T) {
	const page = "https://a.test/page"
	var last *http.Request
	for _, url := range []string{"https://a.test/r", "http://b.test/", "https://c.test/"} {
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Referer", page)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		if last != nil {
			req.Response = &http.Response{Request: last}
		}
		last = req
	}
	sent := last.Clone(t.Context())
	redirect(sent, last)
	if referer, site := sent.Header.Get("Referer"), sent.Header.Get("Sec-Fetch-Site"); referer != "" || site != "cross-site" {
		t.Errorf("Referer %q, Sec-Fetch-Site %q", referer, site)
	}
}
