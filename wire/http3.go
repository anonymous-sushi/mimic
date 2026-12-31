package wire

import (
	"slices"
	"strings"

	"github.com/quic-go/qpack"
)

// OrderHTTP3Fields puts the fields of an HTTP/3 request in a browser's order: pseudo
// first, then any order requested by the caller, then the profile's for the request's
// fetch mode. Browsers send each cookie on its own, which compresses better.
func OrderHTTP3Fields(fields []qpack.HeaderField, pseudo []string, profile func(fetchMode string) []string) []qpack.HeaderField {
	out := make([]qpack.HeaderField, 0, len(fields)+8)
	order, fetchMode := slices.Clone(pseudo), ""
	for _, field := range fields {
		switch field.Name {
		case strings.ToLower(headerOrderKey):
			order = append(order, headerOrder(field.Value)...)
			continue
		case "cookie":
			for cookie := range strings.SplitSeq(field.Value, ";") {
				if cookie = strings.TrimPrefix(cookie, " "); cookie != "" {
					out = append(out, qpack.HeaderField{Name: field.Name, Value: cookie})
				}
			}
			continue
		case "sec-fetch-mode":
			fetchMode = field.Value
		}
		out = append(out, field)
	}
	order = append(order, profile(fetchMode)...)
	slices.SortStableFunc(out, func(a, b qpack.HeaderField) int {
		return compareHeaderNames(order, a.Name, b.Name)
	})

	return out
}
