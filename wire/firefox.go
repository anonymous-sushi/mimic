package wire

import (
	"sync"

	"golang.org/x/net/http2/hpack"
)

// firefoxWindowUpdate is how much receive window Firefox lets accumulate.
const firefoxWindowUpdate = 4 << 20

// firefoxSession reproduces Firefox's flow control. Reads and writes run
// concurrently, so mu guards every field.
type firefoxSession struct {
	pingACKs
	mu      sync.Mutex
	pending map[uint32]uint32 // window owed, by stream; zero is the connection
}

func newFirefoxSession() *firefoxSession {
	return &firefoxSession{pending: map[uint32]uint32{0: 0}}
}

func (s *firefoxSession) open(id uint32) {
	s.mu.Lock()
	s.pending[id] = 0
	s.mu.Unlock()
}

func (s *firefoxSession) read() {}

func (s *firefoxSession) sent(kind, _ byte, id uint32) {
	if kind == 3 {
		s.close(id)
	}
}

func (s *firefoxSession) received(kind, flags byte, id uint32) {
	if kind == 3 || kind <= 1 && flags&1 != 0 {
		s.close(id)
	}
}

func (s *firefoxSession) close(id uint32) {
	s.mu.Lock()
	delete(s.pending, id)
	s.mu.Unlock()
}

// credit holds back window updates until enough is owed. That is a third of the
// window, so it can never stall the peer.
func (s *firefoxSession) credit(id, increment uint32) uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	owed, ok := s.pending[id]
	if !ok {
		return 0 // Nothing more can arrive on this stream.
	}
	owed += increment
	if owed < firefoxWindowUpdate {
		s.pending[id] = owed

		return 0
	}
	s.pending[id] = 0

	return owed
}

// firefoxEncoder writes header fields the way Firefox's Http2Compressor does.
type firefoxEncoder struct {
	table     []hpack.HeaderField // newest last
	size, max uint32
	update    bool // owes the peer a table size update
	lowest    uint32
}

// staticTable is the HPACK static table.
var staticTable = func() []hpack.HeaderField {
	table := make([]hpack.HeaderField, 61)
	decoder := hpack.NewDecoder(0, nil)
	for i := range table {
		field, _ := decoder.DecodeFull([]byte{0x80 | byte(i+1)})
		table[i] = field[0]
	}

	return table
}()

func (e *firefoxEncoder) setMax(size uint32) {
	if !e.update || size < e.lowest {
		e.lowest = size
	}
	e.max, e.update = size, true
	e.evict(0)
}

func (e *firefoxEncoder) evict(room uint32) {
	n := 0
	for ; n < len(e.table) && e.size+room > e.max; n++ {
		e.size -= e.table[n].Size()
	}
	if n > 0 {
		rest := copy(e.table, e.table[n:])
		clear(e.table[rest:])
		e.table = e.table[:rest]
	}
}

// find returns the index of an identical field or else of the last field with
// its name, which is the oldest one in the dynamic table.
func (e *firefoxEncoder) find(field hpack.HeaderField) (index uint64, exact bool) {
	for i := range len(staticTable) + len(e.table) {
		var known hpack.HeaderField
		if i < len(staticTable) {
			known = staticTable[i]
		} else {
			known = e.table[len(e.table)-1-(i-len(staticTable))]
		}
		if known.Name != field.Name {
			continue
		}
		index = uint64(i + 1)
		if known.Value == field.Value {
			return index, true
		}
	}

	return index, false
}

func (e *firefoxEncoder) append(dst []byte, field hpack.HeaderField) []byte {
	if e.update {
		if e.lowest < e.max {
			dst = appendInteger(dst, 0x20, 5, uint64(e.lowest))
		}
		dst = appendInteger(dst, 0x20, 5, uint64(e.max))
		e.update = false
	}
	index, exact := e.find(field)
	field.Sensitive = false
	switch {
	case field.Name == "authorization" || field.Name == "cookie" && len(field.Value) < 20:
		dst = appendInteger(dst, 0x10, 4, index)
	case field.Name == ":path" || !exact && (field.Size() > e.max/2 || e.max < 128):
		dst = appendInteger(dst, 0, 4, index)
	case exact:
		return appendInteger(dst, 0x80, 7, index)
	default:
		dst = appendInteger(dst, 0x40, 6, index)
		e.evict(field.Size())
		e.table = append(e.table, field)
		e.size += field.Size()
	}
	if index == 0 {
		dst = appendHuffman(dst, field.Name)
	}

	return appendHuffman(dst, field.Value)
}

func appendHuffman(dst []byte, s string) []byte {
	return hpack.AppendHuffmanString(appendInteger(dst, 0x80, 7, hpack.HuffmanEncodeLength(s)), s)
}

// appendInteger appends an HPACK integer with an n-bit prefix below the given bits.
func appendInteger(dst []byte, bits byte, n int, v uint64) []byte {
	limit := uint64(1)<<n - 1
	if v < limit {
		return append(dst, bits|byte(v))
	}
	dst = append(dst, bits|byte(limit))
	for v -= limit; v >= 128; v >>= 7 {
		dst = append(dst, byte(v)|128)
	}

	return append(dst, byte(v))
}
