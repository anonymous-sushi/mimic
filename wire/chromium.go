package wire

import (
	"encoding/binary"
	"sync"
	"time"

	"golang.org/x/net/http2/hpack"
)

const (
	// Chromium verifies a connection that has been silent this long when reusing it.
	chromiumPingAfter = 10 * time.Second
	// Chromium returns even a small amount of receive window after this long.
	chromiumWindowAfter = 5 * time.Second
)

// chromiumSession reproduces how Chromium schedules frames within a connection.
// Reads and writes run concurrently, so mu guards every field.
type chromiumSession struct {
	pingACKs
	mu           sync.Mutex
	streamWindow uint32
	window       receiveWindow
	streams      []*chromiumStream // in the order they were opened
	lastRead     time.Time
	pingID       uint64
	pinging      bool
}

type chromiumStream struct {
	id                      uint32
	weight                  uint8
	localClosed, peerClosed bool
	window                  receiveWindow
}

type receiveWindow struct {
	size, pending uint32
	updated       time.Time
}

func newChromiumSession(settings []Setting) *chromiumSession {
	s := &chromiumSession{streamWindow: 65535, lastRead: time.Now()}
	s.window.size = 65535
	for _, setting := range settings {
		if setting.ID == 4 {
			s.streamWindow = setting.Val
		}
	}

	return s
}

// open registers a request and returns the stream it depends on: the newest open
// stream of the closest priority that is at least as urgent. It also returns the
// payload of a PING to send after the request, or zero.
func (s *chromiumSession) open(id uint32, weight uint8, end bool) (parent uint32, ping uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	closest := 256
	for _, stream := range s.streams {
		if w := int(stream.weight); w >= int(weight) && w <= closest {
			closest, parent = w, stream.id
		}
	}
	now := time.Now()
	s.streams = append(s.streams, &chromiumStream{
		id: id, weight: weight, localClosed: end,
		window: receiveWindow{size: s.streamWindow, updated: now},
	})
	if !s.pinging && now.Sub(s.lastRead) > chromiumPingAfter {
		s.pinging = true
		s.pingID++
		ping = s.pingID
	}

	return parent, ping
}

// sent and received track stream lifetimes from frame headers.
func (s *chromiumSession) sent(kind, flags byte, id uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.update(kind, flags, id, func(stream *chromiumStream) { stream.localClosed = true })
}

func (s *chromiumSession) received(kind, flags byte, id uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if kind == 6 && flags&1 != 0 {
		s.pinging = false
	}
	s.update(kind, flags, id, func(stream *chromiumStream) { stream.peerClosed = true })
}

func (s *chromiumSession) update(kind, flags byte, id uint32, end func(*chromiumStream)) {
	if kind != 3 && (kind > 1 || flags&1 == 0) {
		return
	}
	for i, stream := range s.streams {
		if stream.id != id {
			continue
		}
		if kind != 3 {
			end(stream)
		}
		if kind == 3 || stream.localClosed && stream.peerClosed {
			s.streams = append(s.streams[:i], s.streams[i+1:]...)
		}

		return
	}
}

func (s *chromiumSession) read() {
	s.mu.Lock()
	s.lastRead = time.Now()
	s.mu.Unlock()
}

// credit delays net/http's frequent window updates until more than half of a
// window is owed. Holding back at most half can never stall the peer. It returns
// the increment to send now, or zero.
func (s *chromiumSession) credit(id, increment uint32) uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	window := &s.window
	if id != 0 {
		window = nil
		for _, stream := range s.streams {
			if stream.id == id && !stream.peerClosed {
				window = &stream.window
			}
		}
		if window == nil {
			return 0 // Nothing more can arrive on this stream.
		}
	} else if window.updated.IsZero() {
		// The first connection update enlarges the window right after SETTINGS.
		window.size += increment
		window.updated = time.Now()

		return increment
	}
	window.pending += increment
	if window.pending <= window.size/2 && time.Since(window.updated) < chromiumWindowAfter {
		return 0
	}
	increment, window.pending, window.updated = window.pending, 0, time.Now()

	return increment
}

// pingACKs holds PING ACK frames owed to net/http.
type pingACKs struct {
	mu   sync.Mutex
	acks []byte
}

// absorbPing answers net/http's PING locally. net/http sends one with every
// RST_STREAM to count cancelled requests; browsers do not.
func (s *pingACKs) absorbPing(payload []byte) {
	s.mu.Lock()
	s.acks = append(s.acks, 0, 0, 8, 6, 1, 0, 0, 0, 0)
	s.acks = append(s.acks, payload...)
	s.mu.Unlock()
}

func (s *pingACKs) takeACKs() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	acks := s.acks
	s.acks = nil

	return acks
}

// appendUnindexed encodes pseudo-headers that Chromium keeps out of the HPACK
// dynamic table: all but :authority. It reports false for fields the regular
// encoder already represents identically.
func appendUnindexed(dst []byte, field hpack.HeaderField) ([]byte, bool) {
	var index byte
	switch field.Name + " " + field.Value {
	case ":method GET", ":method POST", ":path /", ":path /index.html", ":scheme http", ":scheme https":
		return dst, false
	}
	switch field.Name {
	case ":method":
		index = 2
	case ":path":
		index = 4
	case ":scheme":
		index = 6
	case ":protocol":
		dst = hpack.AppendHuffmanString(append(dst, 0, 0x80|byte(hpack.HuffmanEncodeLength(field.Name))), field.Name)
	default:
		return dst, false
	}
	if index != 0 {
		dst = append(dst, index)
	}
	size, huffman := uint64(len(field.Value)), byte(0)
	if n := hpack.HuffmanEncodeLength(field.Value); n < size {
		size, huffman = n, 0x80
	}
	if size < 127 {
		dst = append(dst, huffman|byte(size))
	} else {
		dst = binary.AppendUvarint(append(dst, huffman|127), size-127)
	}
	if huffman != 0 {
		return hpack.AppendHuffmanString(dst, field.Value), true
	}

	return append(dst, field.Value...), true
}
