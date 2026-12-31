package wire

import (
	"encoding/binary"
	"net"
)

// shiftedStreams renumbers streams for browsers that skip the first ones.
// It carries HTTP/2 frames; each Write must hold the preface or whole frames.
type shiftedStreams struct {
	net.Conn
	offset  uint32
	header  [13]byte // frame header, and the last stream of a GOAWAY
	filled  int
	pending []byte // rest of the header to deliver
	left    int    // rest of the payload to pass through
}

func (c *shiftedStreams) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return c.Conn.Read(p)
	}
	if len(c.pending) == 0 && c.left > 0 {
		n, err := c.Conn.Read(p[:min(len(p), c.left)])
		c.left -= n

		return n, err
	}
	for len(c.pending) == 0 {
		want := 9
		if c.filled >= 9 && c.header[3] == 7 {
			want = 13
		}
		if c.filled < want {
			n, err := c.Conn.Read(c.header[c.filled:want])
			c.filled += n
			if n == 0 && err != nil {
				return 0, err
			}

			continue
		}
		size := int(c.header[0])<<16 | int(c.header[1])<<8 | int(c.header[2])
		if want == 13 && size < 8 {
			// An invalid GOAWAY; the peer's next bytes are of no use either.
			size = 4
		}
		c.unshift(c.header[5:9])
		if want == 13 {
			c.unshift(c.header[9:13])
		}
		c.pending, c.left, c.filled = c.header[:want], size-(want-9), 0
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]

	return n, nil
}

func (c *shiftedStreams) unshift(id []byte) {
	// The highest identifier in a GOAWAY only announces a later one.
	if stream := binary.BigEndian.Uint32(id) &^ (1 << 31); stream > c.offset && stream != 1<<31-1 {
		binary.BigEndian.PutUint32(id, stream-c.offset)
	}
}

func (c *shiftedStreams) Write(p []byte) (int, error) {
	if len(p) >= 3 && string(p[:3]) == "PRI" {
		return c.Conn.Write(p)
	}
	for rest := p; len(rest) >= 9; {
		if stream := binary.BigEndian.Uint32(rest[5:]); stream != 0 {
			binary.BigEndian.PutUint32(rest[5:], stream+c.offset)
		}
		size := 9 + (int(rest[0])<<16 | int(rest[1])<<8 | int(rest[2]))
		rest = rest[min(size, len(rest)):]
	}

	return c.Conn.Write(p)
}
