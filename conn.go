package mimic

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	tlsx "github.com/saucesteals/tlsx"
)

type browserConn struct {
	net.Conn
	handshake func(context.Context) error
	state     func() tls.ConnectionState
	wrap      func(net.Conn, string) net.Conn
	timeout   time.Duration
	http1     bool
	wrapOnce  sync.Once
}

// chromiumTLS closes connections without a TLS alert, as Chromium does.
type chromiumTLS struct {
	*tlsx.Conn
	close func() error // called more than once
}

func (c chromiumTLS) Close() error { return c.close() }

// chromiumRaw sends a lone change_cipher_spec record, which precedes the second
// ClientHello after a HelloRetryRequest, along with what follows it.
type chromiumRaw struct {
	net.Conn
	held []byte
}

func (c *chromiumRaw) Write(p []byte) (int, error) {
	if len(p) == 6 && p[0] == 20 {
		c.held = append(c.held, p...)
		return len(p), nil
	}
	if len(c.held) == 0 {
		return c.Conn.Write(p)
	}
	held := len(c.held)
	n, err := c.Conn.Write(append(c.held, p...))
	c.held = nil

	return max(0, n-held), err
}

func (c *browserConn) ConnectionState() tls.ConnectionState {
	return c.state()
}

func (c *browserConn) Begin(order []string) {
	if h, ok := c.Conn.(interface{ Begin([]string) }); ok {
		h.Begin(order)
	}
}

func (c *browserConn) HandshakeContext(ctx context.Context) error {
	ctx, cancel := handshakeContext(ctx, c.timeout)
	defer cancel()
	if err := c.handshake(ctx); err != nil {
		return err
	}
	protocol := c.state().NegotiatedProtocol
	if protocol != "h2" && !c.http1 {
		return errors.New("mimic: server did not negotiate required HTTP/2")
	}
	c.wrapOnce.Do(func() { c.Conn = c.wrap(c.Conn, protocol) })

	return nil
}

func handshaker(
	c net.Conn,
	handshake func(context.Context) error,
	state func() tls.ConnectionState,
	tr *http.Transport,
	wrap func(net.Conn, string) net.Conn,
) *browserConn {
	return &browserConn{
		Conn:      c,
		handshake: handshake,
		state:     state,
		timeout:   tr.TLSHandshakeTimeout,
		http1:     tr.Protocols == nil || tr.Protocols.HTTP1(),
		wrap:      wrap,
	}
}

func handshakeContext(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout > 0 {
		return context.WithTimeout(ctx, timeout)
	}

	return context.WithCancel(ctx)
}
