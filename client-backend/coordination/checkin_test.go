package coordination

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRefreshSessionUsesRefreshCredentialAndRotatesTokens(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/login" || r.Method != http.MethodPost {
			t.Fatalf("request = %s %s", r.Method, r.URL.Path)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body["deviceId"] != "device-1" || body["refreshToken"] != "refresh-secret" || body["isHealthy"] != true {
			t.Fatalf("request body = %#v", body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accessToken":"new-access","refreshToken":"new-refresh"}`))
	}))
	defer server.Close()

	result, err := RefreshSession(server.URL, "device-1", "refresh-secret")
	if err != nil {
		t.Fatal(err)
	}
	if result.AccessToken != "new-access" || result.RefreshToken != "new-refresh" {
		t.Fatalf("rotated tokens = %#v", result)
	}
}

func TestUnauthorizedPeerRefreshReturnsTypedStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer server.Close()
	_, err := FetchPeers(server.URL, "expired-token")
	var statusErr *HTTPStatusError
	if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("FetchPeers error = %#v, want typed 401", err)
	}
}

func TestCheckinAndFetchPeersUseBearerTokenAndDecodePeers(t *testing.T) {
	const accessToken = "local-test-access-token"
	var checkinSeen, peersSeen bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+accessToken {
			t.Errorf("authorization header = %q", r.Header.Get("Authorization"))
		}
		switch r.URL.Path {
		case "/api/v1/checkin":
			checkinSeen = true
			var request CheckinRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode checkin: %v", err)
			}
			if request.DeviceID != "device-a" || len(request.PublicKey) != 32 {
				t.Errorf("checkin request = %#v", request)
			}
			if request.PeerEndpoints["device-b"] != "198.51.100.2:43000" {
				t.Errorf("peer endpoints = %#v", request.PeerEndpoints)
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"allowlist":{},"blocklist":{}}`))
		case "/api/v1/peers":
			peersSeen = true
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"deviceId":"device-a","peers":[{"deviceId":"device-b","publicKey":"MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=","virtualIp":"10.77.0.3","endpoint":"192.168.10.3:51820","allowedIPs":["10.77.0.3/32"],"persistentKeepaliveSeconds":25,"online":true,"relay":{"relayId":"edge-1","endpoint":"relay.example.test:8443","sessionId":"session-a","ticket":"signed-ticket"}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	_, err := Checkin(server.URL, CheckinRequest{
		DeviceID:      "device-a",
		GwIp:          "10.77.0.2",
		GwPort:        51820,
		PublicIp:      "192.168.10.2:51820",
		PublicKey:     []byte("01234567890123456789012345678901"),
		IsHealthy:     true,
		AccessToken:   accessToken,
		PeerEndpoints: map[string]string{"device-b": "198.51.100.2:43000"},
	})
	if err != nil {
		t.Fatalf("Checkin() error: %v", err)
	}
	peers, err := FetchPeers(server.URL, accessToken)
	if err != nil {
		t.Fatalf("FetchPeers() error: %v", err)
	}
	if !checkinSeen || !peersSeen {
		t.Fatalf("checkin request seen=%t peers request seen=%t", checkinSeen, peersSeen)
	}
	if peers.DeviceID != "device-a" || len(peers.Peers) != 1 || peers.Peers[0].DeviceID != "device-b" {
		t.Fatalf("decoded peers = %#v", peers)
	}
	if peers.Peers[0].Relay == nil || peers.Peers[0].Relay.RelayID != "edge-1" || peers.Peers[0].Relay.Ticket != "signed-ticket" {
		t.Fatalf("relay config not decoded: %+v", peers.Peers[0].Relay)
	}
}
