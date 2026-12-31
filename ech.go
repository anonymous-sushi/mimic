package mimic

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	// echGrace bounds how long a finished TCP connection waits for the HTTPS record.
	echGrace      = 50 * time.Millisecond
	echTimeout    = 5 * time.Second
	echMaxEntries = 1000
)

// echResolver finds ECH configurations in DNS HTTPS records, as browsers do. It
// asks the system's own DNS server and never contacts any other.
type echResolver struct {
	mu      sync.Mutex
	entries map[string]*echEntry
}

type echEntry struct {
	done    chan struct{}
	list    []byte
	http3   bool      // whether the record announces HTTP/3
	expires time.Time // set before done is closed
}

// lookup starts or joins a lookup. Failures are cached briefly and yield no list.
func (r *echResolver) lookup(host string) *echEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	fresh := func(e *echEntry) bool {
		select {
		case <-e.done:
			return now.Before(e.expires)
		default:
			return true
		}
	}
	if e := r.entries[host]; e != nil && fresh(e) {
		return e
	}
	if r.entries == nil {
		r.entries = make(map[string]*echEntry)
	}
	if len(r.entries) >= echMaxEntries {
		for name, e := range r.entries {
			if !fresh(e) || len(r.entries) >= echMaxEntries {
				delete(r.entries, name)
			}
		}
	}
	e := &echEntry{done: make(chan struct{})}
	r.entries[host] = e
	go func() {
		defer close(e.done)
		// Outlive the first caller so that the next connection benefits.
		ctx, cancel := context.WithTimeout(context.Background(), echTimeout)
		defer cancel()
		record, ttl, err := lookupECH(ctx, host)
		if err != nil {
			ttl = 30 * time.Second
		}
		e.list, e.http3, e.expires = record.ech, record.http3, time.Now().Add(ttl)
	}()

	return e
}

// wait returns the ECH configuration list and whether the server speaks HTTP/3.
func (e *echEntry) wait(ctx context.Context) ([]byte, bool) {
	timer := time.NewTimer(echGrace)
	defer timer.Stop()
	select {
	case <-e.done:
		return e.list, e.http3
	case <-timer.C:
	case <-ctx.Done():
	}

	return nil, false
}

// systemDNS learns the address of the system's DNS server from Go's resolver,
// which reads the native configuration on every platform.
func systemDNS(ctx context.Context) (string, error) {
	var mu sync.Mutex
	var server string
	resolver := &net.Resolver{PreferGo: true, Dial: func(_ context.Context, _, address string) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		if server == "" {
			server = address
		}

		return nil, errors.New("mimic: address recorded")
	}}
	_, _ = resolver.LookupTXT(ctx, "invalid.")
	mu.Lock()
	defer mu.Unlock()
	if server == "" {
		return "", errors.New("mimic: no system DNS server")
	}

	return server, nil
}

// httpsRecord is the part of an HTTPS record that matters here.
type httpsRecord struct {
	ech   []byte
	http3 bool
}

func lookupECH(ctx context.Context, host string) (httpsRecord, time.Duration, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return httpsRecord{}, 0, err
	}
	server, err := systemDNS(ctx)
	if err != nil {
		return httpsRecord{}, 0, err
	}
	var id [2]byte
	rand.Read(id[:])
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}},
	}
	packed, err := query.Pack()
	if err != nil {
		return httpsRecord{}, 0, err
	}
	reply, err := exchangeDNS(ctx, "udp", server, packed)
	if err == nil && reply.Truncated {
		reply, err = exchangeDNS(ctx, "tcp", server, packed)
	}
	if err != nil {
		return httpsRecord{}, 0, err
	}

	return selectECH(reply)
}

func exchangeDNS(ctx context.Context, network, server string, query []byte) (*dnsmessage.Message, error) {
	conn, err := new(net.Dialer).DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	framed := query
	if network == "tcp" {
		framed = append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)
	}
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}
	var sent dnsmessage.Message
	if err := sent.Unpack(query); err != nil {
		return nil, err
	}
	buffer := make([]byte, 65535)
	for {
		n := 0
		if network == "tcp" {
			var size [2]byte
			if _, err := io.ReadFull(conn, size[:]); err != nil {
				return nil, err
			}
			n, err = io.ReadFull(conn, buffer[:binary.BigEndian.Uint16(size[:])])
		} else {
			n, err = conn.Read(buffer)
		}
		if err != nil {
			return nil, err
		}
		var reply dnsmessage.Message
		if err := reply.Unpack(buffer[:n]); err == nil && reply.Response && reply.ID == sent.ID &&
			len(reply.Questions) == 1 && reply.Questions[0].Type == dnsmessage.TypeHTTPS &&
			strings.EqualFold(reply.Questions[0].Name.String(), sent.Questions[0].Name.String()) {
			return &reply, nil
		}
		// Ignore datagrams that do not answer this question; a stream cannot recover.
		if network == "tcp" {
			return nil, errors.New("mimic: invalid DNS reply")
		}
	}
}

// selectECH returns the contents of the most preferred record that describes
// the origin itself, and how long to remember the answer.
func selectECH(reply *dnsmessage.Message) (httpsRecord, time.Duration, error) {
	if reply.RCode != dnsmessage.RCodeSuccess && reply.RCode != dnsmessage.RCodeNameError {
		return httpsRecord{}, 0, errors.New("mimic: DNS server failure")
	}
	var selected httpsRecord
	priority, ttl := 1<<16, uint32(60)
	for _, answer := range reply.Answers {
		record, ok := answer.Body.(*dnsmessage.HTTPSResource)
		// Priority zero is an alias; other targets are alternative endpoints.
		if !ok || record.Priority == 0 || record.Target.String() != "." || int(record.Priority) >= priority {
			continue
		}
		value, _ := record.GetParam(dnsmessage.SVCParamECH)
		if !usableECH(value) {
			value = nil
		}
		protocols, _ := record.GetParam(dnsmessage.SVCParamALPN)
		priority, ttl = int(record.Priority), answer.Header.TTL
		selected = httpsRecord{value, offersHTTP3(protocols)}
	}

	return selected, time.Duration(min(max(ttl, 1), 86400)) * time.Second, nil
}

// offersHTTP3 searches the length-prefixed protocol names of an HTTPS record.
func offersHTTP3(protocols []byte) bool {
	for len(protocols) > 0 {
		n := int(protocols[0])
		if n >= len(protocols) {
			return false
		}
		if string(protocols[1:1+n]) == "h3" {
			return true
		}
		protocols = protocols[1+n:]
	}

	return false
}

// echHost reports whether browsers would look for ECH at this address. They ask
// ordinary DNS only for names on the default port.
func echHost(addr string) (string, bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port != "443" || !strings.Contains(host, ".") {
		return "", false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", false
	}

	return strings.TrimSuffix(host, "."), true
}

// usableECH reports whether a list holds a configuration native TLS can use:
// X25519 with HKDF-SHA256 and no mandatory extensions. TLS fails the connection
// otherwise, but a browser ignores such a list.
func usableECH(list []byte) bool {
	input := cryptobyte.String(list)
	var configs cryptobyte.String
	if !input.ReadUint16LengthPrefixed(&configs) || !input.Empty() {
		return false
	}
	usable := false
	for !configs.Empty() {
		var version, kem uint16
		var id, maxName uint8
		var config, key, suites, name, extensions cryptobyte.String
		if !configs.ReadUint16(&version) || !configs.ReadUint16LengthPrefixed(&config) {
			return false
		}
		if version != 0xfe0d {
			continue
		}
		if !config.ReadUint8(&id) || !config.ReadUint16(&kem) || !config.ReadUint16LengthPrefixed(&key) ||
			!config.ReadUint16LengthPrefixed(&suites) || !config.ReadUint8(&maxName) ||
			!config.ReadUint8LengthPrefixed(&name) || !config.ReadUint16LengthPrefixed(&extensions) || !config.Empty() {
			return false
		}
		mandatory := false
		for !extensions.Empty() {
			var kind uint16
			var data cryptobyte.String
			if !extensions.ReadUint16(&kind) || !extensions.ReadUint16LengthPrefixed(&data) {
				return false
			}
			mandatory = mandatory || kind&0x8000 != 0
		}
		supported := false
		for !suites.Empty() {
			var kdf, aead uint16
			if !suites.ReadUint16(&kdf) || !suites.ReadUint16(&aead) {
				return false
			}
			supported = supported || kdf == 1 && aead >= 1 && aead <= 3
		}
		usable = usable || kem == 0x20 && len(key) == 32 && supported && !mandatory && strings.Contains(string(name), ".")
	}

	return usable
}
