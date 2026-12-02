package server

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/devlup-labs/Ghostwire/shared/relayticket"
)

const authLimit = 4096

type Config struct {
	Address             string
	HealthAddress       string
	Certificate         string
	PrivateKey          string
	PublicKey           string
	RelayID             string
	MaxSessions         int
	MaxPacketBytes      int
	MaxBytesPerSecond   int
	MaxConnectionsPerIP int
	IdleTimeout         time.Duration
}

type Server struct {
	cfg        Config
	listener   net.Listener
	mu         sync.Mutex
	pairs      map[string]map[string]*peerConn
	limits     map[string]rateWindow
	connSem    chan struct{}
	perIP      map[string]int
	usedNonces map[string]int64
	closed     bool
}
type peerConn struct {
	device  string
	peerID  string
	pair    string
	expires int64
	conn    net.Conn
	writeMu sync.Mutex
	server  *Server
}
type authMessage struct {
	Ticket string `json:"ticket"`
}
type packetFrame struct{ payload []byte }

func New(cfg Config) (*Server, error) {
	if cfg.Address == "" || cfg.Certificate == "" || cfg.PrivateKey == "" || cfg.PublicKey == "" || cfg.RelayID == "" {
		return nil, errors.New("relay address, TLS certificate/key, public key, and relay ID are required")
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 512
	}
	if cfg.MaxSessions > 10000 {
		cfg.MaxSessions = 10000
	}
	if cfg.MaxPacketBytes <= 0 {
		cfg.MaxPacketBytes = 2048
	}
	if cfg.MaxPacketBytes > 65507 {
		cfg.MaxPacketBytes = 65507
	}
	if cfg.MaxBytesPerSecond <= 0 {
		cfg.MaxBytesPerSecond = 2 * 1024 * 1024
	}
	if cfg.MaxBytesPerSecond > 1<<30 {
		cfg.MaxBytesPerSecond = 1 << 30
	}
	if cfg.MaxConnectionsPerIP <= 0 {
		cfg.MaxConnectionsPerIP = 64
	}
	if cfg.MaxConnectionsPerIP > 1000 {
		cfg.MaxConnectionsPerIP = 1000
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 2 * time.Minute
	}
	if _, err := decodePublicKey(cfg.PublicKey); err != nil {
		return nil, err
	}
	return &Server{cfg: cfg, pairs: make(map[string]map[string]*peerConn), limits: make(map[string]rateWindow), connSem: make(chan struct{}, cfg.MaxSessions*2), perIP: make(map[string]int), usedNonces: make(map[string]int64)}, nil
}

func (s *Server) Serve() error {
	cert, err := tls.LoadX509KeyPair(s.cfg.Certificate, s.cfg.PrivateKey)
	if err != nil {
		return fmt.Errorf("load relay TLS certificate: %w", err)
	}
	ln, err := tls.Listen("tcp", s.cfg.Address, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		return err
	}
	return s.serveListener(ln)
}

func (s *Server) ServeListener(ln net.Listener) error {
	cert, err := tls.LoadX509KeyPair(s.cfg.Certificate, s.cfg.PrivateKey)
	if err != nil {
		return fmt.Errorf("load relay TLS certificate: %w", err)
	}
	return s.serveListener(tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}))
}

func (s *Server) serveListener(ln net.Listener) error {
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()
	if s.cfg.HealthAddress != "" {
		go s.serveHealth()
	}
	log.Printf("relay %s listening on TLS %s", s.cfg.RelayID, s.cfg.Address)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.isClosed() {
				return nil
			}
			log.Printf("relay accept failed: %v", err)
			continue
		}
		ip := remoteIP(conn.RemoteAddr())
		if !s.admit(ip) {
			_ = conn.Close()
			continue
		}
		select {
		case s.connSem <- struct{}{}:
			go func() { defer func() { <-s.connSem; s.releaseIP(ip) }(); s.handle(conn) }()
		default:
			s.releaseIP(ip)
			_ = conn.Close()
		}
	}
}

func (s *Server) handle(raw net.Conn) {
	conn := raw.(*tls.Conn)
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if err := conn.Handshake(); err != nil {
		conn.Close()
		return
	}
	reader := bufio.NewReaderSize(conn, 4096)
	var size uint16
	if err := binary.Read(reader, binary.BigEndian, &size); err != nil || size == 0 || size > authLimit {
		conn.Close()
		return
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(reader, b); err != nil {
		conn.Close()
		return
	}
	var msg authMessage
	if json.Unmarshal(b, &msg) != nil {
		conn.Close()
		return
	}
	pub, err := decodePublicKey(s.cfg.PublicKey)
	if err != nil {
		log.Printf("invalid ticket verification key: %v", err)
		conn.Close()
		return
	}
	claims, err := relayticket.Verify(msg.Ticket, pub, time.Now())
	if err != nil || claims.RelayID != s.cfg.RelayID {
		log.Printf("relay auth rejected: %v", err)
		conn.Close()
		return
	}
	if !s.consumeNonce(claims.Nonce, claims.Expires) {
		log.Printf("relay auth rejected: ticket replay")
		conn.Close()
		return
	}
	peer := &peerConn{device: claims.DeviceID, peerID: claims.PeerID, pair: claims.SessionID, expires: claims.Expires, conn: conn, server: s}
	if err = s.add(peer); err != nil {
		log.Printf("relay session rejected for device %s: %v", claims.DeviceID, err)
		conn.Close()
		return
	}
	defer s.remove(peer)
	log.Printf("relay session connected: pair=%s device=%s", peer.pair, peer.device)
	_ = conn.SetDeadline(time.Time{})
	for {
		if time.Now().Unix() >= peer.expires {
			return
		}
		deadline := time.Now().Add(s.cfg.IdleTimeout)
		if expires := time.Unix(peer.expires, 0); expires.Before(deadline) {
			deadline = expires
		}
		_ = conn.SetReadDeadline(deadline)
		payload, err := readFrame(reader, s.cfg.MaxPacketBytes)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
				log.Printf("relay session read ended: pair=%s device=%s: %v", peer.pair, peer.device, err)
			}
			return
		}
		if !validWireGuardPacket(payload) {
			log.Printf("relay rejected malformed packet: pair=%s device=%s", peer.pair, peer.device)
			return
		}
		target := s.other(peer)
		if target == nil {
			continue
		}
		if !s.allowBytes(peer.pair, len(payload)) {
			log.Printf("relay rate limit reached: pair=%s", peer.pair)
			return
		}
		if err := target.write(payload); err != nil {
			log.Printf("relay forward failed: pair=%s: %v", peer.pair, err)
			return
		}
	}
}

func (s *Server) add(p *peerConn) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	pair := s.pairs[p.pair]
	if pair == nil {
		if len(s.pairs) >= s.cfg.MaxSessions {
			return errors.New("maximum relay sessions reached")
		}
		pair = make(map[string]*peerConn, 2)
		s.pairs[p.pair] = pair
	}
	if len(pair) >= 2 && pair[p.device] == nil {
		return errors.New("session already has two devices")
	}
	for id, other := range pair {
		if id != p.device && (other.peerID != p.device || p.peerID != id) {
			return errors.New("relay peer association mismatch")
		}
	}
	if old := pair[p.device]; old != nil {
		_ = old.conn.Close()
	}
	pair[p.device] = p
	return nil
}

func (s *Server) admit(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.perIP[ip] >= s.cfg.MaxConnectionsPerIP {
		return false
	}
	s.perIP[ip]++
	return true
}
func (s *Server) releaseIP(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perIP[ip] <= 1 {
		delete(s.perIP, ip)
	} else {
		s.perIP[ip]--
	}
}
func remoteIP(addr net.Addr) string {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}
func (s *Server) consumeNonce(nonce string, expires int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	for token, exp := range s.usedNonces {
		if exp <= now {
			delete(s.usedNonces, token)
		}
	}
	if nonce == "" || expires <= now || len(s.usedNonces) >= s.cfg.MaxSessions*4 {
		return false
	}
	if _, ok := s.usedNonces[nonce]; ok {
		return false
	}
	s.usedNonces[nonce] = expires
	return true
}

func (s *Server) remove(p *peerConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pair := s.pairs[p.pair]
	if pair != nil && pair[p.device] == p {
		delete(pair, p.device)
		if len(pair) == 0 {
			delete(s.pairs, p.pair)
			delete(s.limits, p.pair)
		}
	}
	_ = p.conn.Close()
}
func (s *Server) other(p *peerConn) *peerConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	for device, other := range s.pairs[p.pair] {
		if device != p.device {
			return other
		}
	}
	return nil
}

type rateWindow struct {
	start time.Time
	bytes int
}

func (s *Server) allowBytes(pair string, n int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pairs[pair] == nil {
		return false
	}
	now := time.Now()
	w := s.limits[pair]
	if now.Sub(w.start) >= time.Second {
		w = rateWindow{start: now}
	}
	if w.bytes+n > s.cfg.MaxBytesPerSecond {
		return false
	}
	w.bytes += n
	s.limits[pair] = w
	return true
}
func (p *peerConn) write(b []byte) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if err := writeAllConn(p.conn, hdr[:]); err != nil {
		return err
	}
	return writeAllConn(p.conn, b)
}
func writeAllConn(w io.Writer, b []byte) error {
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
func readFrame(r io.Reader, max int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n < 4 || n > uint32(max) {
		return nil, fmt.Errorf("invalid packet frame size %d", n)
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}
func validWireGuardPacket(p []byte) bool {
	if len(p) < 4 {
		return false
	}
	typ := binary.LittleEndian.Uint32(p[:4])
	switch typ {
	case 1:
		return len(p) == 148
	case 2:
		return len(p) == 92
	case 3:
		return len(p) == 64
	case 4:
		return len(p) >= 32
	default:
		return false
	}
}

func decodePublicKey(v string) ([]byte, error) {
	b, err := decodeBase64(v)
	if err != nil || len(b) != 32 {
		return nil, errors.New("relay public key must be base64 Ed25519 key")
	}
	return b, nil
}
func decodeBase64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

func (s *Server) serveHealth() {
	addr := s.cfg.HealthAddress
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"status": "ok", "relayId": s.cfg.RelayID, "sessions": s.sessionCount()})
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 3 * time.Second}
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("relay health server failed: %v", err)
	}
}
func (s *Server) sessionCount() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.pairs) }
func (s *Server) isClosed() bool    { s.mu.Lock(); defer s.mu.Unlock(); return s.closed }
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	ln := s.listener
	for _, p := range s.pairs {
		for _, c := range p {
			_ = c.conn.Close()
		}
	}
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func getenv(k string) string { return os.Getenv(k) }
func getenvDefault(k, d string) string {
	if v := getenv(k); v != "" {
		return v
	}
	return d
}
func ConfigFromEnv() Config {
	intEnv := func(k string, d int) int {
		v, e := strconv.Atoi(strings.TrimSpace(getenv(k)))
		if e != nil || v <= 0 {
			return d
		}
		return v
	}
	idle := 2 * time.Minute
	if value := strings.TrimSpace(getenv("GHOSTWIRE_RELAY_IDLE_TIMEOUT")); value != "" {
		if parsed, err := time.ParseDuration(value); err == nil && parsed >= 10*time.Second && parsed <= 30*time.Minute {
			idle = parsed
		}
	}
	return Config{Address: getenvDefault("GHOSTWIRE_RELAY_LISTEN_ADDR", ":8443"), HealthAddress: getenvDefault("GHOSTWIRE_RELAY_HEALTH_ADDR", ":8081"), Certificate: getenv("GHOSTWIRE_RELAY_TLS_CERT"), PrivateKey: getenv("GHOSTWIRE_RELAY_TLS_KEY"), PublicKey: getenv("GHOSTWIRE_RELAY_PUBLIC_KEY"), RelayID: getenv("GHOSTWIRE_RELAY_ID"), MaxSessions: intEnv("GHOSTWIRE_RELAY_MAX_SESSIONS", 512), MaxPacketBytes: intEnv("GHOSTWIRE_RELAY_MAX_PACKET_BYTES", 2048), MaxBytesPerSecond: intEnv("GHOSTWIRE_RELAY_MAX_BYTES_PER_SECOND", 2*1024*1024), MaxConnectionsPerIP: intEnv("GHOSTWIRE_RELAY_MAX_CONNECTIONS_PER_IP", 64), IdleTimeout: idle}
}
