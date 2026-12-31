package mimic

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// redirect corrects the headers of a request with which http.Client follows a
// redirect. The client repeats those of the first request and adds the previous URL
// as Referer; browsers work out what changes with each hop. It reports whether an
// Origin header was added. Fields that the caller did not set to begin with stay
// absent, apart from that.
func redirect(r, req *http.Request) (originAdded bool) {
	hops := []*http.Request{req} // from last to first
	for last := req; last.Response != nil && last.Response.Request != nil && len(hops) < 100; {
		last = last.Response.Request
		hops = append(hops, last)
	}
	slices.Reverse(hops)
	first := hops[0]
	if first == req {
		return false
	}
	crossed := false // between any two hops
	for i, hop := range hops[1:] {
		crossed = crossed || origin(hops[i].URL) != origin(hop.URL)
	}

	given := first.Header.Get("Referer")
	referer, err := url.Parse(given)
	switch {
	case given == "":
		if r.Header.Get("Referer") == refererOf(hops[len(hops)-2].URL) {
			r.Header.Del("Referer")
		}
	case err != nil || referer.Host == "":
	case referer.Scheme == "https" && r.URL.Scheme == "http":
		r.Header.Del("Referer")
	case crossed:
		r.Header.Set("Referer", origin(referer)+"/")
	}

	site := first.Header.Get("Sec-Fetch-Site")
	initiator := first.Header.Get("Origin")
	if initiator == "" && site == "same-origin" {
		initiator = origin(first.URL)
	}
	relations := []string{"same-origin", "same-site", "cross-site"}
	if rank := slices.Index(relations, site); rank >= 0 && r.Header.Get("Sec-Fetch-Site") == site {
		for _, hop := range hops[1:] {
			rank = max(rank, slices.Index(relations, fetchSite(origin(first.URL), hop.URL)))
		}
		r.Header.Set("Sec-Fetch-Site", relations[rank])
	}

	simple := func(method string) bool { return method == "" || method == http.MethodGet || method == http.MethodHead }
	if simple(r.Method) && !simple(first.Method) {
		r.Header.Del("Origin")
		r.Header.Del("Content-Type")
	}
	mode := first.Header.Get("Sec-Fetch-Mode")
	switch {
	case mode == "cors" && initiator != "":
		// A server that redirects elsewhere must not pass for the page.
		tainted := initiator == "null"
		for i, hop := range hops[1:] {
			from := origin(hops[i].URL)
			tainted = tainted || from != origin(hop.URL) && from != initiator
		}
		switch {
		case tainted:
			r.Header.Set("Origin", "null")
		case initiator != origin(r.URL) || !simple(r.Method):
			r.Header.Set("Origin", initiator)
		default:
			r.Header.Del("Origin")
		}
	case mode != "cors" && crossed && r.Header.Get("Origin") != "":
		r.Header.Set("Origin", "null")
	}

	return first.Header.Get("Origin") == "" && r.Header.Get("Origin") != ""
}

// refererOf is the Referer that http.Client derives from the previous request.
func refererOf(previous *url.URL) string {
	u := *previous
	u.User = nil

	return u.String()
}

// origin serializes the origin of an HTTP URL without its default port.
func origin(u *url.URL) string {
	host := strings.ToLower(u.Host)
	if port := u.Port(); port == "443" && u.Scheme == "https" || port == "80" && u.Scheme == "http" {
		host = strings.TrimSuffix(host, ":"+port)
	}

	return u.Scheme + "://" + host
}

// fetchSite is the value of Sec-Fetch-Site for a request from a page of an origin.
func fetchSite(origin string, target *url.URL) string {
	from, err := url.Parse(origin)
	if err != nil || from.Host == "" {
		return "cross-site"
	}
	if from.Scheme == target.Scheme && hostPort(from) == hostPort(target) {
		return "same-origin"
	}
	site := func(u *url.URL) string {
		host := strings.ToLower(u.Hostname())
		if domain, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
			return domain
		}
		return host
	}
	if from.Scheme == target.Scheme && site(from) == site(target) {
		return "same-site"
	}

	return "cross-site"
}

// escapeQuery escapes what browsers do in the query of an HTTP URL, and no more.
func escapeQuery(query string) string {
	special := func(b byte) bool { return b <= ' ' || b >= 0x7f || strings.IndexByte("\"#<>'", b) >= 0 }
	var out strings.Builder
	for i := range len(query) {
		if b := query[i]; special(b) {
			const digits = "0123456789ABCDEF"
			out.Write([]byte{'%', digits[b>>4], digits[b&15]})
		} else {
			out.WriteByte(b)
		}
	}

	return out.String()
}
