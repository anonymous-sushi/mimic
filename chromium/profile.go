// Package chromium constructs Chromium-family browser profiles.
package chromium

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/saucesteals/mimic/v2"
	"github.com/saucesteals/mimic/v2/wire"
)

// Platform identifies the browser operating system.
type Platform string

const (
	Windows Platform = "win"
	Mac     Platform = "mac"
	Linux   Platform = "linux"
	Android Platform = "android"
)

// Brand identifies a Chromium-based browser.
type Brand string

const (
	Chrome Brand = "Google Chrome"
	Brave  Brand = "Brave"
	Edge   Brand = "Microsoft Edge"
)

// Config selects a Chromium profile. All fields are required.
type Config struct {
	Brand    Brand
	Version  string
	Platform Platform
}

// ErrUnsupportedVersion identifies versions without a supported profile.
var ErrUnsupportedVersion = errors.New("chromium: unsupported version")

func http2Profile(majorVersion int) *mimic.HTTP2Profile {
	const tableSize, streamWindow = 65536, 6291456
	settings := []mimic.HTTP2Setting{{ID: 1, Val: tableSize}, {ID: 2, Val: 0}}
	if majorVersion < 120 {
		settings = append(settings, mimic.HTTP2Setting{ID: 3, Val: 1000})
	}
	settings = append(settings,
		mimic.HTTP2Setting{ID: 4, Val: streamWindow},
		mimic.HTTP2Setting{ID: 6, Val: 262144},
	)

	profile := &mimic.HTTP2Profile{
		PseudoHeaderOrder: []string{
			":method",
			":authority",
			":scheme",
			":path",
		},
		Settings: settings,
		Config: http.HTTP2Config{
			MaxReceiveBufferPerConnection: 15663105,
			MaxEncoderHeaderTableSize:     tableSize,
		},
		Priority: &mimic.HTTP2Priority{
			Exclusive: true,
			Weight:    255,
		},
		Chromium: true,
	}
	// Chromium 124 introduced the Priority header, which exposes the urgency.
	profile.PriorityWeight = priorityWeight
	if majorVersion < 124 {
		profile.PriorityWeight = func(fetchMode, _ string) uint8 {
			switch fetchMode {
			case "cors", "same-origin": // fetch and XMLHttpRequest
				return 219
			case "no-cors", "websocket": // images and asynchronous scripts
				return 146
			}

			return 255
		}
	}

	return profile
}

// priorityWeight maps a request's urgency to Chromium's HTTP/2 weight (minus one).
// Chromium omits the default urgency of 3 from the Priority header. Requests with
// neither a Priority header nor a subresource fetch mode are treated as navigations.
func priorityWeight(fetchMode, priority string) uint8 {
	if priority == "" && (fetchMode == "" || fetchMode == "navigate") {
		return 255
	}
	urgency := 3
	for param := range strings.SplitSeq(priority, ",") {
		value, ok := strings.CutPrefix(strings.TrimSpace(param), "u=")
		if n, err := strconv.Atoi(value); ok && err == nil && n >= 0 && n <= 7 {
			urgency = n
		}
	}

	return uint8((7 - urgency) * 25599 / 700)
}

// New returns a fresh profile for Chromium 107+, excluding draft-Kyber versions.
// Newer versions reuse the latest implemented wire behavior.
// Brand selects the default headers; platform also selects TLS key shares.
func New(config Config) (*mimic.Profile, error) {
	brand, version, platform := config.Brand, config.Version, config.Platform
	majorVersion, _, _ := strings.Cut(version, ".")
	majorVersionNumber, err := strconv.Atoi(majorVersion)
	if err != nil {
		return nil, err
	}

	if majorVersionNumber < 107 {
		return nil, ErrUnsupportedVersion
	}

	if majorVersionNumber >= 115 && majorVersionNumber < 120 || majorVersionNumber >= 124 && majorVersionNumber < 131 {
		return nil, fmt.Errorf(
			"%w: Chromium %d requires obsolete draft-Kyber not implemented by native Go",
			ErrUnsupportedVersion, majorVersionNumber,
		)
	}

	anchors := trustAnchors(brand, majorVersionNumber)
	getSpec := func() (*wire.ClientHelloProfile, error) {
		return clientHello(majorVersionNumber, platform, anchors)
	}

	var agent, platformName string
	mobile, suffix := "?0", ""
	switch platform {
	case Windows:
		agent, platformName = "Windows NT 10.0; Win64; x64", "Windows"
	case Mac:
		agent, platformName = "Macintosh; Intel Mac OS X 10_15_7", "macOS"
	case Android:
		agent, platformName = "Linux; Android 10; K", "Android"
		mobile, suffix = "?1", " Mobile"
	case Linux:
		agent, platformName = "X11; Linux x86_64", "Linux"
	default:
		return nil, fmt.Errorf("chromium: unsupported platform: %s", platform)
	}

	if brand != Chrome && brand != Brave && brand != Edge {
		return nil, fmt.Errorf("chromium: unsupported brand: %s", brand)
	}
	// The User-Agent has carried only the major version since Chromium 101.
	version = majorVersion + ".0.0.0"
	userAgent := fmt.Sprintf(
		"Mozilla/5.0 (%s) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s%s Safari/537.36",
		agent, version, suffix,
	)
	if brand == Edge {
		token := "Edg"
		if platform == Android {
			token = "EdgA"
		}
		userAgent += " " + token + "/" + version
	}
	acceptEncoding := "gzip, deflate, br"
	if majorVersionNumber >= 123 {
		acceptEncoding += ", zstd"
	}
	headers := http.Header{
		"Accept-Encoding":    {acceptEncoding},
		"Sec-Ch-Ua":          {clientHintUA(brand, majorVersion, majorVersionNumber)},
		"Sec-Ch-Ua-Mobile":   {mobile},
		"Sec-Ch-Ua-Platform": {fmt.Sprintf("%q", platformName)},
		"User-Agent":         {userAgent},
	}
	if brand == Brave {
		headers.Set("Sec-Gpc", "1")
	}

	return &mimic.Profile{
		ClientHello: getSpec,
		HTTP2:       http2Profile(majorVersionNumber),
		HTTP3:       http3Profile(majorVersionNumber, anchors),
		WebSocket: &mimic.WebSocketProfile{
			Headers:         http.Header{"Pragma": {"no-cache"}, "Cache-Control": {"no-cache"}},
			HeaderOrder:     slices.Clone(webSocketHeaderOrder),
			CloseEndsStream: true,
			WindowBits:      true,
		},
		Headers:             headers,
		HeaderOrder:         slices.Clone(chromeHeaderOrder),
		ResourceHeaderOrder: slices.Clone(chromeResourceHeaderOrder),
		RedirectHeaderOrder: slices.Clone(chromeRedirectHeaderOrder),
		RequestHeaderOrder: func(header http.Header) []string {
			return requestHeaderOrder(header, majorVersionNumber)
		},
		ResumeSessions: true,
		ECH:            majorVersionNumber >= 120,
	}, nil
}

var webSocketHeaderOrder = []string{
	"host",
	"connection",
	"pragma",
	"cache-control",
	"user-agent",
	"upgrade",
	"origin",
	"sec-websocket-version",
	"accept-encoding",
	"accept-language",
	"cookie",
	"sec-websocket-key",
	"sec-websocket-extensions",
	"sec-websocket-protocol",
}

var chromeHeaderOrder = []string{
	"host",
	"connection",
	"content-length",
	"pragma",
	"cache-control",
	"device-memory",
	"dpr",
	"viewport-width",
	"sec-ch-viewport-height",
	"rtt",
	"downlink",
	"ect",
	"sec-ch-ua",
	"sec-ch-ua-mobile",
	"sec-ch-ua-full-version",
	"sec-ch-ua-arch",
	"sec-ch-ua-platform",
	"sec-ch-ua-platform-version",
	"sec-ch-ua-model",
	"sec-ch-ua-bitness",
	"sec-ch-ua-wow64",
	"sec-ch-ua-full-version-list",
	"sec-ch-ua-form-factors",
	"sec-ch-prefers-color-scheme",
	"sec-ch-prefers-reduced-motion",
	"upgrade-insecure-requests",
	"content-type",
	"user-agent",
	"origin",
	"accept",
	"sec-gpc",
	"sec-fetch-site",
	"sec-fetch-mode",
	"sec-fetch-user",
	"sec-fetch-dest",
	"sec-fetch-storage-access",
	"referer",
	"accept-encoding",
	"accept-language",
	"cookie",
	"available-dictionary",
	"dictionary-id",
	"range",
	"if-none-match",
	"if-modified-since",
	"priority",
}

// chromeRedirectHeaderOrder is the order of a page load after a redirect: the client
// hints come later.
var chromeRedirectHeaderOrder = func() []string {
	first := slices.Index(chromeHeaderOrder, "device-memory")
	last := slices.Index(chromeHeaderOrder, "upgrade-insecure-requests")
	to := slices.Index(chromeHeaderOrder, "sec-fetch-dest") + 1

	return slices.Concat(chromeHeaderOrder[:first], chromeHeaderOrder[last:to], chromeHeaderOrder[first:last], chromeHeaderOrder[to:])
}()

var chromeResourceHeaderOrder = []string{
	"host",
	"connection",
	"content-length",
	"pragma",
	"cache-control",
	"sec-ch-ua-platform",
	"authorization",
	"x-requested-with",
	"user-agent",
	"sec-ch-ua",
	"content-type",
	"sec-ch-ua-mobile",
	"accept",
	"sec-gpc",
	"origin",
	"sec-fetch-site",
	"sec-fetch-mode",
	"sec-fetch-dest",
	"sec-fetch-storage-access",
	"referer",
	"accept-encoding",
	"accept-language",
	"cookie",
	"available-dictionary",
	"dictionary-id",
	"range",
	"if-none-match",
	"if-modified-since",
	"priority",
}
