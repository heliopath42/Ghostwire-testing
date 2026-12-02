package relay

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const MaxPacketBytes = 2048

type Client struct {
	conn           net.Conn
	reader         *bufio.Reader
	maxPacketBytes int
	writeMu        sync.Mutex
	closed         atomic.Bool
}
type authMessage struct {
	Ticket string `json:"ticket"`
}

func Dial(endpoint, ticket string) (*Client, error) {
	if endpoint == "" || ticket == "" {
		return nil, errors.New("relay endpoint and ticket are required")
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}, "tcp", endpoint, &tls.Config{MinVersion: tls.VersionTLS13, ServerName: hostName(endpoint)})
	if err != nil {
		return nil, fmt.Errorf("connect to relay: %w", err)
	}
	if state := conn.ConnectionState(); !state.HandshakeComplete || state.Version < tls.VersionTLS13 {
		conn.Close()
		return nil, errors.New("relay TLS handshake did not meet TLS 1.3 requirement")
	}
	b, err := json.Marshal(authMessage{Ticket: ticket})
	if err != nil {
		conn.Close()
		return nil, err
	}
	if len(b) > 4096 {
		conn.Close()
		return nil, errors.New("relay ticket is too large")
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(b)))
	if err = writeAll(conn, hdr[:]); err == nil {
		err = writeAll(conn, b)
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("authenticate with relay: %w", err)
	}
	return &Client{conn: conn, reader: bufio.NewReaderSize(conn, 4096), maxPacketBytes: configuredPacketLimit()}, nil
}

func configuredPacketLimit() int {
	n, err := strconv.Atoi(os.Getenv("GHOSTWIRE_RELAY_MAX_PACKET_BYTES"))
	if err != nil || n < 32 {
		return MaxPacketBytes
	}
	if n > 65507 {
		return 65507
	}
	return n
}
func (c *Client) packetLimit() int {
	if c.maxPacketBytes < 32 {
		return MaxPacketBytes
	}
	return c.maxPacketBytes
}
func hostName(endpoint string) string {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		return ""
	}
	return host
}
func (c *Client) WritePacket(payload []byte) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	if len(payload) < 4 || len(payload) > c.packetLimit() {
		return fmt.Errorf("invalid relay packet size %d", len(payload))
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(payload)))
	if err := writeAll(c.conn, h[:]); err != nil {
		c.closed.Store(true)
		return err
	}
	if err := writeAll(c.conn, payload); err != nil {
		c.closed.Store(true)
		return err
	}
	return nil
}
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
func (c *Client) ReadPacket() ([]byte, error) {
	if c.closed.Load() {
		return nil, net.ErrClosed
	}
	var h [4]byte
	if _, err := io.ReadFull(c.reader, h[:]); err != nil {
		c.closed.Store(true)
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n < 4 || n > uint32(c.packetLimit()) {
		c.closed.Store(true)
		return nil, fmt.Errorf("invalid relay packet frame size %d", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(c.reader, b); err != nil {
		c.closed.Store(true)
		return nil, err
	}
	return b, nil
}
func (c *Client) Closed() bool { return c == nil || c.closed.Load() }
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.closed.Store(true)
	return c.conn.Close()
}
