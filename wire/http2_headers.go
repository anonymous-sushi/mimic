package wire

import (
	"encoding/binary"
	"slices"
	"strings"

	"golang.org/x/net/http2/hpack"
)

func (c *http2Conn) sendHeaders() error {
	defer func() {
		// Reuse ordinary header blocks without retaining old header strings.
		clear(c.fields)
		clear(c.order)
		c.fields = c.fields[:0]
		c.order = c.order[:0]
		if cap(c.fields) > 256 {
			c.fields = nil
		}
		if cap(c.order) > 256 {
			c.order = nil
		}
	}()
	if _, err := c.decoder.Write(c.headerBlock); err != nil {
		return err
	}
	if err := c.decoder.Close(); err != nil {
		return err
	}
	fields := c.fields
	fetchMode, priority := "", ""
	var explicit []string
	kept := fields[:0]
	for _, field := range fields {
		if strings.EqualFold(field.Name, headerOrderKey) {
			explicit = append(explicit, headerOrder(field.Value)...)
			continue
		}
		if field.Name == "sec-fetch-mode" {
			fetchMode = field.Value
		}
		if field.Name == "priority" {
			priority = field.Value
		}
		kept = append(kept, field)
	}
	fields, webSocket := extendConnect(kept)
	if webSocket {
		fetchMode = "websocket"
	}
	if c.firefox != nil && !webSocket && slices.ContainsFunc(fields, func(f hpack.HeaderField) bool { return f.Name == ":method" }) &&
		!slices.ContainsFunc(fields, func(f hpack.HeaderField) bool { return f.Name == "te" }) {
		fields = append(fields, hpack.HeaderField{Name: "te", Value: "trailers"})
	}
	c.order = append(c.order[:0], c.config.PseudoHeaderOrder...)
	c.order = append(c.order, ":protocol")
	c.order = append(c.order, explicit...)
	c.order = append(c.order, c.config.HeaderOrder(fetchMode)...)
	slices.SortStableFunc(fields, func(a, b hpack.HeaderField) int {
		return compareHeaderNames(c.order, a.Name, b.Name)
	})
	c.tableMu.Lock()
	c.encoded.Reset()
	for i, field := range fields {
		if c.firefox != nil {
			c.encoded.Write(c.firefoxEncoder.append(c.encoded.AvailableBuffer(), field))
			continue
		}
		// A table size update must come first, which only the encoder can write.
		if c.chromium != nil && (i > 0 || !c.resized) {
			if literal, ok := appendUnindexed(c.encoded.AvailableBuffer(), field); ok {
				c.encoded.Write(literal)
				continue
			}
		}
		if c.chromium != nil && field.Size() > c.tableSize && (i > 0 || !c.resized) {
			c.writeOversized(field)
			continue
		}
		// The encoder writes only to bytes.Buffer, whose Write cannot fail.
		_ = c.encoder.WriteField(field)
	}
	c.resized = false
	c.tableMu.Unlock()

	request := len(fields) > 0 && strings.HasPrefix(fields[0].Name, ":")
	var ping uint64
	if c.firefox != nil && request {
		c.firefox.open(c.headerStream)
	}
	if c.chromium != nil && !request {
		c.chromium.sent(1, c.headerFlags, c.headerStream)
	}
	limit := 16384
	if c.chromium != nil {
		limit = 16374 // so that a frame fits into one TLS record
	}
	first := true
	for first || c.encoded.Len() > 0 {
		kind, flags, size := byte(9), byte(0), limit
		payload := c.payload[:0]
		if first {
			kind = 1
			flags = c.headerFlags
			if request && c.config.Priority != nil {
				flags |= 32
				size -= 5
				weight := c.config.Priority.Weight
				if c.config.PriorityWeight != nil {
					weight = c.config.PriorityWeight(fetchMode, priority)
				}
				dep := c.config.Priority.StreamDep
				if c.chromium != nil {
					dep, ping = c.chromium.open(c.headerStream, weight, c.headerFlags&1 != 0)
				}
				if c.config.Priority.Exclusive {
					dep |= 1 << 31
				}
				payload = binary.BigEndian.AppendUint32(payload, dep)
				payload = append(payload, weight)
			}
		}
		n := min(size, c.encoded.Len())
		payload = append(payload, c.encoded.Next(n)...)
		c.payload = payload
		if c.encoded.Len() == 0 {
			flags |= 4
		}
		if err := c.writeFrame(kind, flags, c.headerStream, payload); err != nil {
			return err
		}
		first = false
	}
	if ping != 0 {
		if err := c.writeFrame(6, 0, 0, binary.BigEndian.AppendUint64(nil, ping)); err != nil {
			return err
		}
	}

	if c.config.StreamWindowIncrement != 0 && slices.ContainsFunc(fields, func(f hpack.HeaderField) bool {
		return f.Name == ":method"
	}) {
		return c.writeFrame(8, 0, c.headerStream, binary.BigEndian.AppendUint32(nil, c.config.StreamWindowIncrement))
	}
	return nil
}

// writeOversized encodes a field larger than the dynamic table. Chromium asks
// the peer to index it all the same, which empties the table on both sides.
// The caller holds tableMu.
func (c *http2Conn) writeOversized(field hpack.HeaderField) {
	start := c.encoded.Len()
	_ = c.encoder.WriteField(field)
	if c.encoded.Bytes()[start]&0xf0 != 0 {
		return // in the static table, or never to be indexed
	}
	literal := slices.Clone(c.encoded.Bytes()[start:])
	c.encoded.Truncate(start)
	// The rest are literals without indexing: a name index in four bits.
	index, n := uint64(literal[0]&15), 1
	if index == 15 {
		more, size := binary.Uvarint(literal[1:])
		index, n = index+more, 1+size
	}
	c.encoded.Write(appendInteger(c.encoded.AvailableBuffer(), 0x40, 6, index))
	c.encoded.Write(literal[n:])

	c.encoder = hpack.NewEncoder(&c.encoded)
	c.encoder.SetMaxDynamicTableSizeLimit(uint32(c.config.EncoderLimit))
	if c.tableSize != 4096 {
		// The peer knows the size already: discard the announcement, which
		// comes with the next field, here one that is never indexed.
		start = c.encoded.Len()
		c.encoder.SetMaxDynamicTableSize(c.tableSize)
		_ = c.encoder.WriteField(hpack.HeaderField{Name: "x", Sensitive: true})
		c.encoded.Truncate(start)
	}
}
