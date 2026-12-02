package relayticket

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func TestTicketSignatureExpiryAndPeerBinding(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sid := SessionID("relay-a", "device-a", "device-b")
	ticket, err := Sign(Claims{RelayID: "relay-a", DeviceID: "device-a", PeerID: "device-b", SessionID: sid, Expires: time.Now().Add(time.Minute).Unix()}, priv)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := Verify(ticket, pub, time.Now())
	if err != nil || claims.DeviceID != "device-a" || claims.PeerID != "device-b" || claims.SessionID != sid {
		t.Fatalf("Verify() claims=%+v err=%v", claims, err)
	}
	parts := strings.Split(ticket, ".")
	tampered := parts[0] + "x." + parts[1]
	if _, err := Verify(tampered, pub, time.Now()); err == nil {
		t.Fatal("accepted ticket with invalid signature")
	}
	if _, err := Verify(ticket, pub, time.Now().Add(2*time.Minute)); err == nil {
		t.Fatal("accepted expired ticket")
	}
	if SessionID("relay-a", "device-a", "device-b") != SessionID("relay-a", "device-b", "device-a") {
		t.Fatal("peer pair session ID must be symmetric")
	}
}
