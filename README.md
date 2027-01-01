# Mimic

[![Go Reference](https://pkg.go.dev/badge/github.com/saucesteals/mimic/v2.svg)](https://pkg.go.dev/github.com/saucesteals/mimic/v2)

Browser impersonation for Go's `net/http`. Chromium, Firefox and Safari profiles
for TLS, HTTP/2, HTTP/3 and request headers, behind a standard `http.RoundTripper`.
Go's `http.Transport` still owns connection pooling, flow control, retries and
cancellation. Keep your `http.Client`, cookie jar, middleware and `httptrace`.

[API reference](https://pkg.go.dev/github.com/saucesteals/mimic/v2) · [Usage](#usage) · [Configuration](#configuration)

## Install

Requires Go 1.27.5 or later.

```sh
go get github.com/saucesteals/mimic/v2@v2.0.0
```

From v1.1 betas, add `/v2` to Mimic import paths. From v1.0.x, also switch
from `fhttp` to `net/http` and replace `TransportOptions` with `mimic.Config`.

## Usage

Create a browser profile, then use its transport with `http.Client`:

```go
package main

import (
	"net/http"

	"github.com/saucesteals/mimic/v2"
	"github.com/saucesteals/mimic/v2/chromium"
)

func main() {
	// Firefox and Safari profiles are available via firefox.New and safari.New.
	profile, err := chromium.New(chromium.Config{
		Brand:    chromium.Chrome, // or chromium.Brave, chromium.Edge
		Version:  "159.0.0.0",
		Platform: chromium.Mac, // or chromium.Windows, chromium.Linux, chromium.Android
	})
	if err != nil {
		panic(err)
	}

	transport, err := mimic.NewTransport(mimic.Config{
		Profile: profile,
		HTTP: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
		},
	})
	if err != nil {
		panic(err)
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport}
	resp, err := client.Get("https://h2.tls.but.sh/api/network")
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
}
```

## Browser profiles

Each browser package provides `New(Config)`. Set the version and platform
explicitly, and the brand for Chromium.

- `chromium`: Chrome, Brave and Edge 107+ on Windows, macOS, Linux and Android.
  Versions 115–119 and 124–130 require obsolete draft-Kyber and are rejected.
- `firefox`: Firefox 157+ on Windows, macOS, Linux and Android.
- `safari`: Safari 26+ on macOS, iPhone and iPad desktop mode.
  The initial 26.0 TLS snapshots differ by platform; later versions use the hybrid snapshot,
  which matches readings of Safari 27.3.1 on macOS and 27.2 on an iPhone. Safari has no HTTP/3 profile.

Profiles supply User-Agent, Accept-Encoding and other header defaults, including
Chromium client hints and Brave's `Sec-GPC`.
For Chrome or Firefox on iOS, use Safari's wire profile and set the appropriate
request headers.

Newer versions reuse the latest implemented wire behavior with the requested
major version in headers, as browsers do. This does not guarantee an exact
fingerprint for unmodeled releases. Request semantics remain the caller's responsibility.

## Configuration

`mimic.NewTransport` accepts a `mimic.Config` with these fields:

- `Profile`: required. Defines headers, header order, HTTP/2 settings and the
  `ClientHello` factory. Finish configuring it before use; do not mutate it afterward.
- `HTTP`: a `*http.Transport` to clone. Defaults to `http.DefaultTransport`.
- `TLS`: a `*tlsx.Config` for origin TLS, including root CAs, client certificates,
  verification callbacks and session caching. Nil uses defaults.
- `ECH`: finds an origin's Encrypted Client Hello keys. See [below](#encrypted-client-hello).
- `DisableHTTP3`: keeps to TCP. See [below](#http3).
- `Dialer`: a `*net.Dialer` for a local address, resolver or socket options. Unlike
  `HTTP.DialContext`, it keeps HTTP/3 and the lookup of ECH keys.
- `IPVersion`: 4 or 6 to use only that version of IP.

HTTP and TLS configurations are cloned, not modified. Reuse the transport across
requests and call `CloseIdleConnections` when retiring it. The profile controls
ALPN and TLS compatibility; custom TLS dialers are not supported.

`HTTP.TLSClientConfig` configures HTTPS proxies, not origin TLS. Proxies are chosen
at dial time, and pooled tunnels keep their original proxy. Use separate
transports when proxy isolation matters.

Chromium and Firefox introduce themselves to the proxy as the browser would,
unless `ProxyConnectHeader` says otherwise. Over plain `http://`, requests carry
no client hints or fetch metadata, except to this machine: browsers omit them too.

### Connections

Unless your `HTTP` settings say otherwise, Chromium transports behave like Chrome: at most
six connections to a server (raise `MaxConnsPerHost` for many parallel requests over
HTTP/1.1; there is no limit if `Proxy` is set, so with a single proxy set it to 6), its TCP keep-alive interval, and TLS 1.2 renegotiation when a server asks for it.
A `GET`, `HEAD` or `OPTIONS` request without a body is repeated once if the server had
closed the connection it was sent on. Chrome repeats `POST` requests too; Mimic does not.

### Session resumption

Chromium and Firefox transports remember TLS sessions and resume them on later connections,
as the browsers do. A server can link resumed connections, so give each identity
or proxy its own transport, or set your own `TLS.ClientSessionCache`.
A TLS 1.3 session is used once, like in browsers; `tlsx.NewLRUClientSessionCache` does
not keep to that.
Safari 27 did not resume a session in our readings, so its transports do not either;
setting a cache makes them, which Safari has not been seen to do.

### Encrypted Client Hello

Chromium 120+ profiles use real ECH for origins that publish it, and the usual
placeholder otherwise. Keys come from the origin's DNS `HTTPS` record, requested
from the system's DNS server while connecting. That lookup happens only for direct
connections to port 443 with the default dialer: names reached through a proxy or a
custom `DialContext` are never looked up locally. Supply `Config.ECH` to provide
keys in those cases, or to turn the lookup off:

```go
config.ECH = func(ctx context.Context, host string) ([]byte, error) {
	return nil, nil // always send the placeholder
}
```

### HTTP/3

Chromium 152+ profiles use HTTP/3 like the browser does: for origins that announce it
in DNS or in an `Alt-Svc` header, falling back to TCP when UDP does not get through.
The packets are checked against recordings of Chrome 158 on Linux, and the fingerprints
match those of Chrome 159 on Windows, macOS and Linux.

It is used only for direct connections, and not with a custom `HTTP.DialContext`; set
`Config.Dialer` to choose a local address instead. HTTP proxies cannot carry it, for
browsers either, and SOCKS5 proxies are not used for it. If the network stops passing
UDP while a connection is open, requests on it wait for the 30-second idle timeout.

### WebSockets

A `GET` with the headers `Connection: Upgrade` and `Upgrade: websocket` opens a WebSocket
like the browser does: on a connection of its own with HTTP/1.1, or as a stream of an open
HTTP/2 connection if the server supports that. Either way the response has status 101 and
a body that is an `io.ReadWriteCloser`, so libraries that take an `http.Client` work:

```go
conn, _, err := websocket.Dial(ctx, "wss://example.com/feed", &websocket.DialOptions{ // github.com/coder/websocket
	HTTPClient:      &http.Client{Transport: transport},
	HTTPHeader:      http.Header{"Origin": {"https://example.com"}, "Accept-Language": {"en-US,en;q=0.9"}},
	CompressionMode: websocket.CompressionContextTakeover, // browsers always offer it
})
```

Chromium and Firefox handshakes match recordings of Chrome 159 and Firefox 162. Safari's
have not been recorded. Frames are up to the library.

### Certificates servers leave out

Chrome 152+ names the certificates it already has, and some servers, such as Google's,
then send chains without their intermediate. The profiles bring Chromium's copies of
those. They only complete a chain: your root certificates still decide what is trusted.

### Compression

Profiles set `Accept-Encoding`; Mimic transparently decodes gzip, deflate, Brotli
and Zstandard responses. A nonempty request `Accept-Encoding` overrides the
profile and leaves decoding to you. Use `Accept-Encoding: identity` to request
an uncompressed response.

`HTTP.DisableCompression`, `HEAD` and range requests skip automatic negotiation
and decoding. Unknown encodings and partial-content responses pass through unchanged.

### Header order

Set the headers a page would set, including `Sec-Fetch-*` and `Priority`; the profile
puts them where the browser does. Two things only the caller knows: Firefox sends
script headers in the order the script set them (use `HeaderOrderKey` below), and over
HTTP/1.1 browsers keep a script's capitalization (assign `req.Header["x-token"]` directly).

When `http.Client` follows a redirect, Mimic corrects what the client copies from the first
request to what a browser sends: `Referer`, `Origin`, `Sec-Fetch-Site` and Chromium's order
of a page load. If you follow redirects yourself, set the new request's `Response` field to
the response that caused it, as `http.Client` does, and carry over the headers.

Chrome sends further client hints, such as `Sec-Ch-Ua-Platform-Version`, to servers that ask
for them with `Accept-CH`. Mimic puts them in the right place, but neither remembers who asked
nor makes up values. Note that `net/http/cookiejar` sorts cookies by path length and
age like browsers, but knows nothing of `SameSite` or partitioned cookies.

### Explicit header order

Use the profile's ordering by default, or override regular headers per request:

```go
req.Header[mimic.HeaderOrderKey] = []string{
	"user-agent", "accept", "x-custom",
}
```

Listed headers come first, then profile order, then lexical order. For requests
with a `Sec-Fetch-Mode` other than `navigate`, Chromium 131+ profiles compute the
order from the headers present, including custom ones, like the browser does. HTTP/2
pseudoheaders keep their profile order. The ordering key is local metadata,
removed before transmission. Its invalid header name makes stock `net/http`
reject it if the request accidentally bypasses Mimic.

## TLS implementation

The TLS dependency, [`tlsx`](https://github.com/saucesteals/tlsx), is maintained
as a single commit over Go's `crypto/tls`. Its browser-compatibility layer is
**280 lines of code changes**: 56 added or removed in upstream files and 224 in
`tlsx.go`. That count excludes imports, comments, blank lines and portability
helpers; it is not the size of the entire fork. Browser profiles and protocol
extensions live in Mimic, while Go's TLS implementation handles certificate
verification, key exchange and handshake transcripts.

HTTP/3 uses [a fork](https://github.com/anonymous-sushi/quic-go) of
[quic-go](https://github.com/quic-go/quic-go) that runs on `tlsx`.

## Tests

```sh
go test ./...                       # offline, against Chrome 158 and 159 recordings
go test -tags live -v ./chromium    # fingerprint services and protected sites
```

HTTP/3 is implemented for Chromium only. Not covered: TCP/IP traits such as window size
and TTL, which come from the operating system (or proxy) that opens the connection.

## Contributing

All pull requests are welcome. I aim to keep Mimic as slim as possible: small,
focused changes, minimal dependencies, and standard-library behavior wherever
possible. For a larger change, open an issue first so we can agree on the approach.

## License

[MIT](LICENSE). The `tlsx` dependency retains Go's BSD license.
