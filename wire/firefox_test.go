package wire

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestFirefoxWindow(t *testing.T) {
	s := newFirefoxSession()
	if got := s.credit(0, 12517377); got != 12517377 {
		t.Errorf("first connection update %d", got)
	}
	s.open(1)
	for range 4194304/4096 - 1 {
		if got := s.credit(1, 4096); got != 0 {
			t.Fatalf("sent %d early", got)
		}
	}
	if got := s.credit(1, 4100); got != 4194308 {
		t.Errorf("got %d, want 4194308", got)
	}
	s.received(0, 1, 1)
	if got := s.credit(1, firefoxWindowUpdate); got != 0 {
		t.Errorf("sent %d on a finished stream", got)
	}
}

// TestFirefoxEncoder checks that a standard decoder reads back every field while the
// peer changes the table size.
func TestFirefoxEncoder(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	names := []string{":method", ":path", ":authority", "cookie", "authorization", "accept", "x-one", "x-two", "te"}
	encoder := firefoxEncoder{max: 4096}
	decoder := hpack.NewDecoder(4096, nil)
	decoder.SetAllowedMaxDynamicTableSize(1 << 20)
	for range 3000 {
		if random.IntN(20) == 0 {
			encoder.setMax([]uint32{0, 64, 127, 128, 500, 4096, 65536}[random.IntN(7)])
		}
		var want []hpack.HeaderField
		var block []byte
		for range 1 + random.IntN(12) {
			field := hpack.HeaderField{
				Name:  names[random.IntN(len(names))],
				Value: strings.Repeat(string(rune('a'+random.IntN(3))), random.IntN(5)*random.IntN(60)),
			}
			want = append(want, field)
			block = encoder.append(block, field)
		}
		got, err := decoder.DecodeFull(block)
		if err != nil {
			t.Fatal(err)
		}
		for i := range got {
			got[i].Sensitive = false
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
		if encoder.size > encoder.max {
			t.Fatalf("table holds %d bytes of %d", encoder.size, encoder.max)
		}
	}
}

// TestFirefoxTableSize checks that a size lowered in between is also announced.
func TestFirefoxTableSize(t *testing.T) {
	encoder := firefoxEncoder{max: 4096}
	encoder.setMax(0)
	encoder.setMax(100)
	field := hpack.HeaderField{Name: ":method", Value: "GET"}
	if got, want := encoder.append(nil, field), []byte{0x20, 0x3f, 69, 0x82}; !bytes.Equal(got, want) {
		t.Errorf("got %x, want %x", got, want)
	}
	if got := encoder.append(nil, field); !bytes.Equal(got, []byte{0x82}) {
		t.Errorf("then got %x", got)
	}
}

type pipe struct {
	net.Conn
	io.Reader
	bytes.Buffer
}

func (p *pipe) Read(b []byte) (int, error)  { return p.Reader.Read(b) }
func (p *pipe) Write(b []byte) (int, error) { return p.Buffer.Write(b) }

func TestShiftedStreams(t *testing.T) {
	var in bytes.Buffer
	framer := http2.NewFramer(&in, nil)
	framer.WriteSettings(http2.Setting{ID: 3, Val: 100})
	framer.WriteData(3, false, bytes.Repeat([]byte("x"), 5000))
	framer.WriteRSTStream(5, http2.ErrCodeCancel)
	framer.WriteWindowUpdate(0, 7)
	framer.WriteGoAway(3, http2.ErrCodeNo, []byte("bye"))
	framer.WriteGoAway(1<<31-1, http2.ErrCodeNo, nil)
	framer.WriteGoAway(0, http2.ErrCodeNo, nil)
	for name, wrap := range map[string]func(io.Reader) io.Reader{
		"whole": func(r io.Reader) io.Reader { return r }, "byte": iotest.OneByteReader, "eof": iotest.DataErrReader,
	} {
		t.Run(name, func(t *testing.T) {
			conn := &shiftedStreams{Conn: &pipe{Reader: wrap(bytes.NewReader(in.Bytes()))}, offset: 2}
			data, err := io.ReadAll(conn)
			if err != nil {
				t.Fatal(err)
			}
			var got []uint32
			for framer := http2.NewFramer(nil, bytes.NewReader(data)); ; {
				frame, err := framer.ReadFrame()
				if err == io.EOF {
					break
				} else if err != nil {
					t.Fatal(err)
				}
				got = append(got, frame.Header().StreamID)
				if goAway, ok := frame.(*http2.GoAwayFrame); ok {
					got = append(got, goAway.LastStreamID)
				}
			}
			if want := []uint32{0, 1, 3, 0, 0, 1, 0, 1<<31 - 1, 0, 0}; !slices.Equal(got, want) {
				t.Errorf("streams %v, want %v", got, want)
			}
		})
	}
	out := &pipe{}
	conn := &shiftedStreams{Conn: out, offset: 2}
	io.WriteString(conn, http2.ClientPreface)
	conn.Write([]byte{0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 9})
	if got := out.Bytes()[24:]; binary.BigEndian.Uint32(got[5:]) != 0 || binary.BigEndian.Uint32(got[18:]) != 3 {
		t.Errorf("wrote %x", got)
	}
}

// FuzzRead feeds arbitrary bytes from a peer to both adapters. However they are
// split, what net/http sees must not depend on it.
func FuzzRead(f *testing.F) {
	f.Add([]byte{0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 1, 0, 0, 16, 0, 0, 0, 4, 7, 0, 0, 0, 0, 0, 1, 2, 3, 4})
	f.Add([]byte{0, 0, 1, 0, 1, 0, 0, 0, 3, 'x', 0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, config := range []HTTP2Config{{EncoderLimit: 65536, Chromium: true}, {EncoderLimit: 65536, Firefox: true}} {
			read := func(r io.Reader) []byte {
				out, err := io.ReadAll(NewHTTP2(&pipe{Reader: r}, config))
				if err != nil {
					t.Fatal(err)
				}

				return out
			}
			whole, split := read(bytes.NewReader(data)), read(iotest.OneByteReader(bytes.NewReader(data)))
			if !bytes.Equal(whole, split) {
				t.Fatalf("whole %x, split %x", whole, split)
			}
			if len(whole) > len(data) {
				t.Fatalf("%d bytes became %d", len(data), len(whole))
			}
		}
	})
}
