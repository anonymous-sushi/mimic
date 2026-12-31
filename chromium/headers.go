package chromium

import (
	"math/bits"
	"net/http"
	"slices"
	"strings"
)

// blinkHeaders are the fields Blink itself adds to a page's request, in the order it
// adds them, after any the script set. An insecure page has no hints, and most are
// sent only to servers that asked for them.
var blinkHeaders = []string{
	"device-memory",
	"rtt",
	"downlink",
	"ect",
	"sec-ch-ua",
	"sec-ch-ua-mobile",
	"sec-ch-ua-arch",
	"sec-ch-ua-platform",
	"sec-ch-ua-platform-version",
	"sec-ch-ua-model",
	"sec-ch-ua-full-version",
	"sec-ch-ua-full-version-list",
	"sec-ch-ua-bitness",
	"sec-ch-ua-wow64",
	"sec-ch-ua-form-factors",
	"save-data",
	"sec-ch-prefers-reduced-transparency",
	"sec-ch-prefers-reduced-motion",
	"sec-ch-prefers-color-scheme",
	"dpr",
	"viewport-width",
	"sec-ch-viewport-height",
	"user-agent",
}

// requestHeaderOrder returns the order of a subresource request's headers.
//
// Blink keeps the headers known to a page in a hash table and sends them in table
// order, so the position of each depends on which others are present. The network
// stack adds the rest around them in a fixed order. Versions before 124 hash names
// differently and copy the table before sending it.
func requestHeaderOrder(header http.Header, major int) []string {
	mode := header.Get("Sec-Fetch-Mode")
	if mode == "" || mode == "navigate" {
		return nil
	}
	first := slices.Index(chromeResourceHeaderOrder, "sec-ch-ua-platform")
	last := slices.Index(chromeResourceHeaderOrder, "accept")
	before, after := chromeResourceHeaderOrder[:first], chromeResourceHeaderOrder[last:]
	var script, network []string
	for name, values := range header {
		name = strings.ToLower(name)
		value := strings.Join(values, ", ")
		switch {
		case slices.Contains(blinkHeaders, name) || strings.HasSuffix(name, ":"):
			continue
		case name == "accept":
			// Without a value from the script, the network stack adds the default.
			if value == "*/*" || mode != "cors" && mode != "same-origin" {
				continue
			}
		case name == "range" || value == "no-store" && header.Get("If-None-Match") != "":
			// The network stack places these, but they still take up a slot.
			network = append(network, name)
		case name == "cache-control" || name == "pragma":
			// These values come from reloads and cache modes, not from scripts.
			if value == "no-cache" || value == "max-age=0" {
				continue
			}
		case strings.HasPrefix(name, "if-") && header.Get("Cache-Control") != "":
			// A script's validators bypass the cache, unlike those the cache adds.
		case slices.Contains(before, name) || slices.Contains(after, name):
			continue
		}
		script = append(script, name)
	}
	slices.Sort(script)

	hash, copies := nameHash, 0
	if major < 124 {
		hash, copies = oldNameHash, 1
	}
	for _, name := range blinkHeaders {
		set := func(values []string) bool { return len(values) > 0 && values[0] != "" }
		if name == "user-agent" || set(header[http.CanonicalHeaderKey(name)]) || set(header[name]) {
			script = append(script, name)
		}
	}
	table := tableOrder(script, hash, copies)
	table = slices.DeleteFunc(table, func(name string) bool { return slices.Contains(network, name) })
	known := func(name string) bool { return slices.Contains(table, name) }
	before = slices.DeleteFunc(slices.Clone(before), known)
	after = slices.DeleteFunc(slices.Clone(after), known)

	return slices.Concat(before, table, after)
}

// tableOrder inserts names into Blink's open-addressing hash table and lists them
// by bucket. Quadratic probing and doubling at half load follow WTF::HashTable.
// Copying a table inserts its names again in bucket order.
func tableOrder(names []string, hash func(string) int, copies int) []string {
	table := make([]string, 8)
	insert := func(name string) {
		i := hash(name)
		for step := 1; table[i&(len(table)-1)] != ""; step++ {
			i += step
		}
		table[i&(len(table)-1)] = name
	}
	rebuild := func(size int) {
		old := table
		table = make([]string, size)
		for _, name := range old {
			if name != "" {
				insert(name)
			}
		}
	}
	for n, name := range names {
		insert(name)
		if (n+1)*2 >= len(table) {
			rebuild(2 * len(table))
		}
	}
	for range copies {
		rebuild(len(table))
	}

	return slices.DeleteFunc(table, func(name string) bool { return name == "" })
}

// oldNameHash is the string hash of earlier versions, Paul Hsieh's SuperFastHash
// reduced to 24 bits.
func oldNameHash(name string) int {
	hash := uint32(0x9e3779b9)
	for ; len(name) >= 2; name = name[2:] {
		hash += uint32(name[0])
		hash = hash<<16 ^ uint32(name[1])<<11 ^ hash
		hash += hash >> 11
	}
	if len(name) == 1 {
		hash += uint32(name[0])
		hash ^= hash << 11
		hash += hash >> 17
	}
	hash ^= hash << 3
	hash += hash >> 5
	hash ^= hash << 2
	hash += hash >> 15
	hash ^= hash << 10
	if hash &= 0xffffff; hash == 0 {
		return 0x800000
	}

	return int(hash)
}

// nameHash is Blink's case-insensitive string hash: rapidhash of the UTF-16 text,
// reduced to 24 bits. Header names are ASCII and already lowercase here.
func nameHash(name string) int {
	const s0, s1, s2 = 0x2d358dccaa6c78a5, 0x8bb84b93962eacc9, 0x4b33a62ed433d4a3
	key := make([]byte, 2*len(name))
	for i := range len(name) {
		key[2*i] = name[i]
	}
	mix := func(a, b uint64) uint64 {
		hi, lo := bits.Mul64(a, b)
		return hi ^ lo
	}
	read := func(at, size int) (v uint64) {
		for i := range size {
			v |= uint64(key[at+i]) << (8 * i)
		}
		return v
	}
	size := len(key)
	seed := uint64(0xbdd89aa982704029)
	seed ^= mix(seed^s0, s1) ^ uint64(size)
	var a, b uint64
	switch {
	case size > 16:
		at, left := 0, size
		if left > 48 {
			see1, see2 := seed, seed
			for ; left >= 48; at, left = at+48, left-48 {
				seed = mix(read(at, 8)^s0, read(at+8, 8)^seed)
				see1 = mix(read(at+16, 8)^s1, read(at+24, 8)^see1)
				see2 = mix(read(at+32, 8)^s2, read(at+40, 8)^see2)
			}
			seed ^= see1 ^ see2
		}
		if left > 16 {
			seed = mix(read(at, 8)^s2, read(at+8, 8)^seed^s1)
			if left > 32 {
				seed = mix(read(at+16, 8)^s2, read(at+24, 8)^seed)
			}
		}
		a, b = read(size-16, 8), read(size-8, 8)
	case size >= 4:
		delta := (size & 24) >> (size >> 3)
		a = read(0, 4)<<32 | read(size-4, 4)
		b = read(delta, 4)<<32 | read(size-4-delta, 4)
	case size > 0:
		a = read(0, 2) // One character: longer names use the branches above.
	}
	hi, lo := bits.Mul64(a^s1, b^seed)
	hash := int(mix(lo^s0^uint64(size), hi^s1) & 0xffffff)
	if hash == 0 {
		return 0x800000
	}

	return hash
}
