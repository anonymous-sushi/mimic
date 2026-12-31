package mimic

import (
	"encoding/binary"
	"sync"

	tlsx "github.com/saucesteals/tlsx"
)

const (
	ticketsPerServer = 2
	ticketServers    = 1000
)

// ticketCache remembers TLS sessions like browsers do. A TLS 1.3 ticket is used
// once, newest first, since servers can recognize one that comes back. Sessions of
// older versions are reused.
type ticketCache struct {
	mu      sync.Mutex
	servers map[string][]ticket // by address and name
}

type ticket struct {
	session *tlsx.ClientSessionState
	single  bool
}

func newTicketCache() *ticketCache { return &ticketCache{servers: make(map[string][]ticket)} }

func (c *ticketCache) Get(key string) (*tlsx.ClientSessionState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	tickets := c.servers[key]
	if len(tickets) == 0 {
		return nil, false
	}
	last := tickets[len(tickets)-1]
	if last.single {
		if c.servers[key] = tickets[:len(tickets)-1]; len(tickets) == 1 {
			delete(c.servers, key)
		}
	}

	return last.session, true
}

func (c *ticketCache) Put(key string, session *tlsx.ClientSessionState) {
	single := false
	if _, state, err := session.ResumptionState(); err == nil && state != nil {
		if data, err := state.Bytes(); err == nil && len(data) >= 2 {
			single = binary.BigEndian.Uint16(data) == tlsx.VersionTLS13
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if session == nil {
		delete(c.servers, key)
		return
	}
	tickets := c.servers[key]
	if len(tickets) > 0 && (!single || !tickets[0].single) {
		tickets = nil
	}
	if tickets == nil && len(c.servers) >= ticketServers {
		for other := range c.servers {
			delete(c.servers, other) // any
			break
		}
	}
	tickets = append(tickets, ticket{session, single})
	c.servers[key] = tickets[max(0, len(tickets)-ticketsPerServer):]
}

// serverTickets separates the sessions of servers that share a name.
type serverTickets struct {
	*ticketCache
	addr string
}

func (c serverTickets) Get(key string) (*tlsx.ClientSessionState, bool) {
	return c.ticketCache.Get(c.addr + " " + key)
}

func (c serverTickets) Put(key string, session *tlsx.ClientSessionState) {
	c.ticketCache.Put(c.addr+" "+key, session)
}

// ticketsFor limits our own cache to one server. Any other cache stays as it is.
func ticketsFor(cache tlsx.ClientSessionCache, addr string) tlsx.ClientSessionCache {
	if own, ok := cache.(*ticketCache); ok {
		return serverTickets{own, addr}
	}

	return cache
}
