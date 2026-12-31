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
	fields = kept
	if c.firefox != nil && slices.ContainsFunc(fields, func(f hpack.HeaderField) bool { return f.Name == ":method" }) &&
		!slices.ContainsFunc(fields, func(f hpack.HeaderField) bool { return f.Name == "te" }) {
		fields = append(fields, hpack.HeaderField{Name: "te", Value: "trailers"})
	}
	c.order = append(c.order[:0], c.config.PseudoHeaderOrder...)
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
	first := true
	for first || c.encoded.Len() > 0 {
		kind, flags, size := byte(9), byte(0), 16384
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
