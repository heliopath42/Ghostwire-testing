// Package relayticket defines the signed, short-lived authorization passed to
// the relay. Tickets identify both sides of one already-authorized peer pair.
package relayticket

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type Claims struct {
	RelayID   string `json:"relayId"`
	DeviceID  string `json:"deviceId"`
	PeerID    string `json:"peerId"`
	SessionID string `json:"sessionId"`
	Expires   int64  `json:"exp"`
	Nonce     string `json:"nonce"`
}

func GenerateKeypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func SessionID(relayID, a, b string) string {
	if b < a {
		a, b = b, a
	}
	h := sha256.Sum256([]byte(relayID + "\x00" + a + "\x00" + b))
	return base64.RawURLEncoding.EncodeToString(h[:18])
}

func Sign(c Claims, key ed25519.PrivateKey) (string, error) {
	if len(key) != ed25519.PrivateKeySize || c.RelayID == "" || c.DeviceID == "" || c.PeerID == "" || c.SessionID == "" || c.Expires <= time.Now().Unix() {
		return "", errors.New("invalid relay ticket claims or signing key")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	c.Nonce = base64.RawURLEncoding.EncodeToString(nonce)
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(b)
	sig := ed25519.Sign(key, []byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func Verify(token string, key ed25519.PublicKey, now time.Time) (Claims, error) {
	var c Claims
	parts := strings.Split(token, ".")
	if len(parts) != 2 || len(key) != ed25519.PublicKeySize {
		return c, errors.New("invalid relay ticket")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !ed25519.Verify(key, []byte(parts[0]), sig) {
		return c, errors.New("invalid relay ticket signature")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(b) > 2048 {
		return c, errors.New("invalid relay ticket payload")
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if c.RelayID == "" || c.DeviceID == "" || c.PeerID == "" || c.SessionID == "" || c.Nonce == "" || c.Expires <= now.Unix() || c.Expires > now.Add(3*time.Minute).Unix() {
		return Claims{}, fmt.Errorf("expired or invalid relay ticket claims")
	}
	if SessionID(c.RelayID, c.DeviceID, c.PeerID) != c.SessionID {
		return Claims{}, errors.New("relay ticket session mismatch")
	}
	return c, nil
}
