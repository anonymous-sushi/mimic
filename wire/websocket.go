package wire

import (
	"encoding/binary"
	"slices"

	"golang.org/x/net/http2/hpack"
)

// WebSocketPath is request metadata that turns an HTTP/2 CONNECT request into the
// extended one of RFC 8441, which net/http cannot express. Its value is the path.
const WebSocketPath = "Mimic-Websocket-Path"

// extendConnect replaces the metadata by the pseudo-headers it stands for.
func extendConnect(fields []hpack.HeaderField) ([]hpack.HeaderField, bool) {
	i := slices.IndexFunc(fields, func(f hpack.HeaderField) bool { return f.Name == "mimic-websocket-path" })
	if i < 0 {
		return fields, false
	}
	path := fields[i].Value

	return append(slices.Delete(fields, i, i+1),
		hpack.HeaderField{Name: ":scheme", Value: "https"},
		hpack.HeaderField{Name: ":path", Value: path},
		hpack.HeaderField{Name: ":protocol", Value: "websocket"},
	), true
}

// AllowsWebSockets reports whether the server takes WebSockets on this connection
// and the connection still takes new streams.
func (c *http2Conn) AllowsWebSockets() bool {
	return c.webSockets.Load() && !c.closing.Load() && !c.closed.Load()
}

// WebSocketFrames finds the Close frame in the bytes that one side sends.
type WebSocketFrames struct {
	head    []byte
	left    uint64
	closing bool
	closed  bool
}

// Closed consumes data and reports whether the Close frame has ended.
func (f *WebSocketFrames) Closed(p []byte) bool {
	for len(p) > 0 && !f.closed {
		if f.left > 0 {
			n := min(f.left, uint64(len(p)))
			f.left -= n
			p = p[n:]
			f.closed = f.left == 0 && f.closing
			continue
		}
		f.head = append(f.head, p[0])
		p = p[1:]
		if len(f.head) < 2 {
			continue
		}
		size, extended := 2, 0
		switch f.head[1] & 127 {
		case 126:
			extended = 2
		case 127:
			extended = 8
		}
		size += extended
		if f.head[1]&128 != 0 {
			size += 4
		}
		if len(f.head) < size {
			continue
		}
		switch extended {
		case 0:
			f.left = uint64(f.head[1] & 127)
		case 2:
			f.left = uint64(binary.BigEndian.Uint16(f.head[2:]))
		case 8:
			f.left = binary.BigEndian.Uint64(f.head[2:])
		}
		f.closing = f.head[0]&15 == 8
		f.closed = f.closing && f.left == 0
		f.head = f.head[:0]
	}

	return f.closed
}
