package mimic

import (
	"net/http"
	"testing"
	"time"
)

func TestParseAltSvc(t *testing.T) {
	for value, want := range map[string]struct {
		port string
		age  time.Duration
	}{
		`h3=":443"; ma=2592000,h3-29=":443"; ma=2592000`: {"443", 2592000 * time.Second},
		`h2=":443"; ma=5, h3=":8443"`:                    {"8443", 24 * time.Hour},
		`h3=":443"; ma="60"; persist=1`:                  {"443", time.Minute},
		`h3=":443"; ma=0`:                                {"443", 0},
		`h3="other.test:443"`:                            {},
		`h3-29=":443"`:                                   {},
		`h3=":0"`:                                        {},
		`h3=":99999"`:                                    {},
		`h3`:                                             {},
		`clear`:                                          {},
	} {
		if port, age := parseAltSvc(value); port != want.port || age != want.age {
			t.Errorf("%s: got %q for %v", value, port, age)
		}
	}
}

func TestHTTP3Memory(t *testing.T) {
	transport := &http3Transport{servers: make(map[string]*http3Server)}
	const addr = "site.example:443"
	check := func(step string, wantAnnounced, wantUsable bool) {
		t.Helper()
		if announced, usable := transport.supported(addr); announced != wantAnnounced || usable != wantUsable {
			t.Errorf("%s: announced %v, usable %v", step, announced, usable)
		}
	}
	check("unknown", false, true)
	transport.learn(addr, http.Header{"Alt-Svc": {`h3=":443"`}})
	check("announced", true, true)
	transport.learn(addr, http.Header{})
	check("not mentioned", true, true)
	transport.report(addr, false)
	check("failed", true, false)
	transport.report(addr, false) // by another request that was under way
	if left := time.Until(transport.servers[addr].broken); left > http3Broken {
		t.Errorf("one failure seen by two requests avoids it for %v", left)
	}
	transport.servers[addr].broken = time.Now()
	transport.report(addr, false)
	if left := time.Until(transport.servers[addr].broken); left < 9*time.Minute {
		t.Errorf("second failure avoids it for only %v", left)
	}
	transport.report(addr, true)
	check("recovered", true, true)
	transport.learn(addr, http.Header{"Alt-Svc": {"clear"}})
	check("cleared", false, true)
}

func TestOffersHTTP3(t *testing.T) {
	for protocols, want := range map[string]bool{
		"\x02h3\x02h2": true, "\x02h2\x05h3-29\x02h3": true, "\x02h2": false, "": false, "\x09h3": false, "\x02h": false,
	} {
		if got := offersHTTP3([]byte(protocols)); got != want {
			t.Errorf("%q: got %v", protocols, got)
		}
	}
}
