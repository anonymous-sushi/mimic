// Package firefox constructs current Firefox desktop and Android profiles.
package firefox

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/saucesteals/mimic/v2"
)

// Platform selects Firefox's default User-Agent.
type Platform string

const (
	Windows Platform = "win"
	Mac     Platform = "mac"
	Linux   Platform = "linux"
	Android Platform = "android"
)

// Config selects a Firefox profile. All fields are required.
type Config struct {
	Version  string
	Platform Platform
}

// ErrUnsupportedVersion identifies versions without a supported snapshot.
var ErrUnsupportedVersion = errors.New("firefox: unsupported version")

// New returns a Firefox 157+ profile using normal (ticket-enabled) browsing.
// Newer versions reuse the Firefox 157 wire snapshot. User-Agent versions use
// the requested major version; callers own request semantics.
func New(config Config) (*mimic.Profile, error) {
	version, platform := config.Version, config.Platform
	parts := strings.Split(version, ".")
	if len(parts) > 3 {
		return nil, ErrUnsupportedVersion
	}
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 16)
		if err != nil || i == 0 && n < 157 {
			return nil, ErrUnsupportedVersion
		}
	}
	userAgentVersion := parts[0] + ".0"
	var agent string
	switch platform {
	case Windows:
		agent = "Windows NT 10.0; Win64; x64"
	case Mac:
		agent = "Macintosh; Intel Mac OS X 10.15"
	case Linux:
		agent = "X11; Linux x86_64"
	case Android:
		agent = "Android 10; Mobile"
	default:
		return nil, fmt.Errorf("firefox: unsupported platform: %s", platform)
	}
	gecko := "20100101"
	if platform == Android {
		gecko = userAgentVersion
	}
	return &mimic.Profile{
		ClientHello: clientHello,
		HTTP2: &mimic.HTTP2Profile{
			Settings: []mimic.HTTP2Setting{
				{ID: 1, Val: 65536},
				{ID: 2, Val: 0},
				{ID: 4, Val: 131072},
				{ID: 5, Val: 16384},
			},
			PseudoHeaderOrder: []string{
				":method",
				":path",
				":authority",
				":scheme",
			},
			Config: http.HTTP2Config{
				MaxReceiveBufferPerConnection: 12517377,
				MaxEncoderHeaderTableSize:     65536,
				SendPingTimeout:               58 * time.Second,
			},
			StreamReceiveWindow: 12582912,
			Priority:            &mimic.HTTP2Priority{Weight: 41},
			PriorityWeight:      priorityWeight,
			Firefox:             true,
		},
		WebSocket: &mimic.WebSocketProfile{
			Headers: http.Header{
				"Accept":         {"*/*"},
				"Sec-Fetch-Dest": {"empty"},
				"Sec-Fetch-Mode": {"websocket"},
				"Pragma":         {"no-cache"},
				"Cache-Control":  {"no-cache"},
			},
			HeaderOrder:    slices.Clone(webSocketHeaderOrder),
			FetchSite:      true,
			OmitExtensions: []uint16{27},
		},
		Headers: http.Header{
			"Accept-Encoding": {"gzip, deflate, br, zstd"},
			"User-Agent": {fmt.Sprintf(
				"Mozilla/5.0 (%s; rv:%s) Gecko/%s Firefox/%s",
				agent, userAgentVersion, gecko, userAgentVersion,
			)},
		},
		HeaderOrder:        headerOrder(nil, false),
		RequestHeaderOrder: requestHeaderOrder,
		ResumeSessions:     true,
	}, nil
}

var webSocketHeaderOrder = []string{
	"host",
	"user-agent",
	"accept",
	"accept-language",
	"accept-encoding",
	"sec-websocket-version",
	"origin",
	"sec-websocket-protocol",
	"sec-websocket-extensions",
	"sec-websocket-key",
	"connection",
	"cookie",
	"sec-fetch-dest",
	"sec-fetch-mode",
	"sec-fetch-site",
	"pragma",
	"cache-control",
	"upgrade",
}

// priorityWeight returns the HTTP/2 weight (minus one) of a request.
func priorityWeight(fetchMode, priority string) uint8 {
	urgency, _, _ := strings.Cut(priority, ",")
	switch {
	case (fetchMode == "" || fetchMode == "navigate") && (urgency == "" || urgency == "u=0"):
		return 41
	case fetchMode == "no-cors" && urgency >= "u=4": // images
		return 13
	}

	return 21
}

// requestHeaderOrder places headers that a script set. Firefox keeps the script's
// own order, which http.Header does not: callers can state it with HeaderOrderKey.
func requestHeaderOrder(header http.Header) []string {
	known := headerOrder(nil, false)
	var script []string
	for name, values := range header {
		name = strings.ToLower(name)
		value := strings.Join(values, ", ")
		network := slices.Contains(known, name)
		if name == "pragma" || name == "cache-control" {
			network = value == "no-cache" || value == "max-age=0"
		}
		if !network && !strings.HasSuffix(name, ":") {
			script = append(script, name)
		}
	}
	slices.Sort(script)

	return headerOrder(script, header.Get("X-Requested-With") != "")
}

// headerOrder lists a request's headers around those a script set. XMLHttpRequest
// sets them before the referrer is known, fetch after.
func headerOrder(script []string, xhr bool) []string {
	content := slices.Concat(script, []string{"content-type", "content-length", "origin"})
	order := []string{"host", "user-agent", "accept", "accept-language", "accept-encoding"}
	if xhr {
		order = append(append(order, content...), "referer")
	} else {
		order = append(append(order, "referer"), content...)
	}

	return append(order,
		"connection",
		"cookie",
		"upgrade-insecure-requests",
		"sec-fetch-dest",
		"sec-fetch-mode",
		"sec-fetch-site",
		"sec-fetch-user",
		"dnt",
		"sec-gpc",
		"priority",
		"pragma",
		"cache-control",
		"te",
	)
}
