package server

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/devlup-labs/Ghostwire/shared/relayticket"
)

func testRelay(t *testing.T, max int) (*Server, string, ed25519.PrivateKey, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDir := t.TempDir()
	certPath, keyPath := filepath.Join(certDir, "cert.pem"), filepath.Join(certDir, "key.pem")
	tlsCert, pool := testCertificate(t, certPath, keyPath)
	_ = tlsCert
	key := make([]byte, ed25519.PrivateKeySize)
	copy(key, priv)
	s, err := New(Config{Address: "127.0.0.1:0", Certificate: certPath, PrivateKey: keyPath, PublicKey: base64.StdEncoding.EncodeToString(pub), RelayID: "relay-test", MaxSessions: max, MaxPacketBytes: 2048, MaxBytesPerSecond: 1024 * 1024, IdleTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.ServeListener(listener) }()
	deadline := time.Now().Add(time.Second)
	for {
		s.mu.Lock()
		ready := s.listener != nil
		s.mu.Unlock()
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("relay listener did not start")
		}
		time.Sleep(time.Millisecond)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, listener.Addr().String(), key, pool
}

func testCertificate(t *testing.T, certPath, keyPath string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := pemEncode("CERTIFICATE", der)
	key, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(certPath, cert, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyPath, pemEncode("PRIVATE KEY", key), 0600); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return pair, pool
}

func pemEncode(kind string, b []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b})
}

func authClient(t *testing.T, address string, pool *x509.CertPool, ticket string) *tls.Conn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13})
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(authMessage{Ticket: ticket})
	var h [2]byte
	binary.BigEndian.PutUint16(h[:], uint16(len(body)))
	writeAll(t, conn, h[:])
	writeAll(t, conn, body)
	return conn
}
func issue(t *testing.T, key ed25519.PrivateKey, device, peer string) string {
	t.Helper()
	id := relayticket.SessionID("relay-test", device, peer)
	ticket, err := relayticket.Sign(relayticket.Claims{RelayID: "relay-test", DeviceID: device, PeerID: peer, SessionID: id, Expires: time.Now().Add(time.Minute).Unix()}, key)
	if err != nil {
		t.Fatal(err)
	}
	return ticket
}
func waitSessions(t *testing.T, s *Server, want int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if s.sessionCount() == want {
			return
		}
		time.Sleep(time.Millisecond * 5)
	}
	t.Fatalf("sessions=%d want=%d", s.sessionCount(), want)
}
func waitPairDevices(t *testing.T, s *Server, pairID string, want int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		n := len(s.pairs[pairID])
		s.mu.Unlock()
		if n == want {
			return
		}
		time.Sleep(time.Millisecond * 5)
	}
	t.Fatalf("pair devices did not reach %d", want)
}
func writeAll(t *testing.T, c net.Conn, b []byte) {
	t.Helper()
	for len(b) > 0 {
		n, err := c.Write(b)
		if err != nil {
			t.Fatal(err)
		}
		b = b[n:]
	}
}
func writePacket(t *testing.T, c net.Conn, b []byte) {
	t.Helper()
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(b)))
	writeAll(t, c, h[:])
	writeAll(t, c, b)
}

func TestRelayTLSAuthenticationForwardsOpaqueWireGuardPacketAndCleansUp(t *testing.T) {
	s, address, key, pool := testRelay(t, 4)
	a := authClient(t, address, pool, issue(t, key, "device-a", "device-b"))
	b := authClient(t, address, pool, issue(t, key, "device-b", "device-a"))
	defer a.Close()
	defer b.Close()
	waitSessions(t, s, 1)
	waitPairDevices(t, s, relayticket.SessionID("relay-test", "device-a", "device-b"), 2)
	packet := make([]byte, 48)
	binary.LittleEndian.PutUint32(packet, 4)
	for i := 4; i < len(packet); i++ {
		packet[i] = byte(i)
	}
	writePacket(t, a, packet)
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	frame := bufio.NewReader(b)
	var h [4]byte
	if _, err := io.ReadFull(frame, h[:]); err != nil {
		t.Fatal(err)
	}
	n := binary.BigEndian.Uint32(h[:])
	got := make([]byte, n)
	if _, err := io.ReadFull(frame, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(packet) {
		t.Fatalf("forwarded packet mismatch")
	}
	_ = a.Close()
	_ = b.Close()
	waitSessions(t, s, 0)
}

func TestRelayRejectsBadAndReplayedTickets(t *testing.T) {
	s, address, key, pool := testRelay(t, 4)
	bad := authClient(t, address, pool, "not-a-valid-ticket")
	_ = bad.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := bad.Read(b[:]); err == nil {
		t.Fatal("invalid ticket connection remained open")
	}
	_ = bad.Close()
	waitSessions(t, s, 0)
	ticket := issue(t, key, "device-a", "device-b")
	first := authClient(t, address, pool, ticket)
	waitSessions(t, s, 1)
	second := authClient(t, address, pool, ticket)
	_ = second.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := second.Read(b[:]); err == nil {
		t.Fatal("replayed ticket connection remained open")
	}
	_ = first.Close()
	_ = second.Close()
	waitSessions(t, s, 0)
}

func TestRelayBoundsSessionCountAndPacketShapes(t *testing.T) {
	s, address, key, pool := testRelay(t, 1)
	one := authClient(t, address, pool, issue(t, key, "device-a", "device-b"))
	waitSessions(t, s, 1)
	other := authClient(t, address, pool, issue(t, key, "device-c", "device-d"))
	_ = other.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := other.Read(b[:]); err == nil {
		t.Fatal("session limit was not enforced")
	}
	_ = other.Close()
	_ = one.Close()
	waitSessions(t, s, 0)
	if validWireGuardPacket([]byte{4, 0, 0, 0}) {
		t.Fatal("accepted undersized transport packet")
	}
	if !validWireGuardPacket(append([]byte{4, 0, 0, 0}, make([]byte, 28)...)) {
		t.Fatal("rejected valid keepalive-sized transport packet")
	}
}

func TestRelaySupportsMultipleAuthorizedDevicePairs(t *testing.T) {
	s, address, key, pool := testRelay(t, 4)
	a := authClient(t, address, pool, issue(t, key, "device-a", "device-b"))
	b := authClient(t, address, pool, issue(t, key, "device-b", "device-a"))
	c := authClient(t, address, pool, issue(t, key, "device-c", "device-d"))
	d := authClient(t, address, pool, issue(t, key, "device-d", "device-c"))
	defer a.Close()
	defer b.Close()
	defer c.Close()
	defer d.Close()
	waitSessions(t, s, 2)
	waitPairDevices(t, s, relayticket.SessionID("relay-test", "device-a", "device-b"), 2)
	waitPairDevices(t, s, relayticket.SessionID("relay-test", "device-c", "device-d"), 2)
}

func TestRelayPerPairRateLimitAndPerIPConnectionLimit(t *testing.T) {
	s, err := New(Config{Address: "127.0.0.1:0", Certificate: "cert", PrivateKey: "key", PublicKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), RelayID: "r", MaxBytesPerSecond: 32, MaxConnectionsPerIP: 2})
	if err != nil {
		t.Fatal(err)
	}
	s.pairs["pair"] = map[string]*peerConn{"a": {}}
	if !s.allowBytes("pair", 32) {
		t.Fatal("first packet should fit rate window")
	}
	if s.allowBytes("pair", 1) {
		t.Fatal("exceeded configured bytes-per-second limit")
	}
	if !s.admit("203.0.113.5") || !s.admit("203.0.113.5") || s.admit("203.0.113.5") {
		t.Fatal("per-IP concurrent connection limit was not enforced")
	}
}

func TestRelayRejectsOversizedFrame(t *testing.T) {
	var frame [4]byte
	binary.BigEndian.PutUint32(frame[:], 33)
	if _, err := readFrame(bytes.NewReader(frame[:]), 32); err == nil {
		t.Fatal("accepted oversized relay frame")
	}
}
