package general

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/devlup-labs/Ghostwire/coordination-server/database"
	"github.com/google/uuid"
)

func TestPeersHandlerReturnsOnlyAuthorizedDevicePeers(t *testing.T) {
	if err := database.InitializeDatabase("file::memory:?_foreign_keys=on"); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	source, _, accessToken := createTestDevice(t)
	owner, err := database.GetUser(source.UserId)
	if err != nil {
		t.Fatalf("load owner: %v", err)
	}
	ownerPeer, err := owner.CreateDevice(testPublicKeyBytes(t), "10.77.0.5", hashToken("owner-refresh"), hashToken("owner-access"), "test")
	if err != nil {
		t.Fatalf("create same-owner peer: %v", err)
	}

	sharedUserID, err := database.CreateUser("shared", "regular", "google", "shared-subject")
	if err != nil {
		t.Fatalf("create shared user: %v", err)
	}
	sharedUser, err := database.GetUser(sharedUserID)
	if err != nil {
		t.Fatalf("load shared user: %v", err)
	}
	peerKey := testPublicKeyBytes(t)
	sharedPeer, err := sharedUser.CreateDevice(peerKey, "10.77.0.3", hashToken("shared-refresh"), hashToken("shared-access"), "test")
	if err != nil {
		t.Fatalf("create shared peer: %v", err)
	}

	group, err := database.CreateGroup("shared-test", "")
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	if err := group.AddUser(owner); err != nil {
		t.Fatalf("add owner to group: %v", err)
	}
	if err := group.AddDevice(sharedPeer); err != nil {
		t.Fatalf("add peer to group: %v", err)
	}

	unrelatedID, err := database.CreateUser("unrelated", "regular", "google", "unrelated-subject")
	if err != nil {
		t.Fatalf("create unrelated user: %v", err)
	}
	unrelated, err := database.GetUser(unrelatedID)
	if err != nil {
		t.Fatalf("load unrelated user: %v", err)
	}
	if _, err := unrelated.CreateDevice(testPublicKeyBytes(t), "10.77.0.4", hashToken("unrelated-refresh"), hashToken("unrelated-access"), "test"); err != nil {
		t.Fatalf("create unrelated device: %v", err)
	}

	if err := sharedPeer.Update(database.Device{PublicIp: "192.168.10.3:51820", LastAccessTime: time.Now()}); err != nil {
		t.Fatalf("check in shared peer: %v", err)
	}
	if err := ownerPeer.Update(database.Device{PublicIp: "192.168.10.5:51820", LastAccessTime: time.Now()}); err != nil {
		t.Fatalf("check in same-owner peer: %v", err)
	}
	if err := database.ReplaceDevicePeerEndpoints(sharedPeer.DeviceId, map[string]string{source.DeviceId: "198.51.100.3:43000"}); err != nil {
		t.Fatalf("save peer-specific endpoint: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/peers", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	rec := httptest.NewRecorder()
	PeersHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var response peersResponse
	if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(response.Peers) != 2 {
		t.Fatalf("peer count = %d, want same-owner and shared-group peers: %#v", len(response.Peers), response.Peers)
	}
	found := map[string]peerResponse{}
	for _, peer := range response.Peers {
		found[peer.DeviceID] = peer
	}
	for _, expected := range []struct {
		device   database.Device
		endpoint string
	}{{sharedPeer, "198.51.100.3:43000"}, {ownerPeer, "192.168.10.5:51820"}} {
		peer, ok := found[expected.device.DeviceId]
		if !ok || !peer.Online || peer.Endpoint != expected.endpoint || peer.VirtualIP != expected.device.GwIp {
			t.Fatalf("peer data for %s = %#v", expected.device.DeviceId, peer)
		}
		if len(peer.PublicKey) != 32 || len(peer.AllowedIPs) != 1 || peer.AllowedIPs[0] != expected.device.GwIp+"/32" || peer.KeepaliveSeconds != 25 {
			t.Fatalf("peer tunnel config = %#v", peer)
		}
	}
	if strings.Contains(rec.Body.String(), accessToken) || strings.Contains(rec.Body.String(), "shared-access") || strings.Contains(rec.Body.String(), "unrelated-access") {
		t.Fatal("peer response exposed a token")
	}
}

func TestPeersHandlerRequiresBearerAndHonorsRevocation(t *testing.T) {
	device, _, accessToken := createTestDevice(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/peers", nil)
	rec := httptest.NewRecorder()
	PeersHandler(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}

	user, err := database.GetUser(device.UserId)
	if err != nil {
		t.Fatalf("load user: %v", err)
	}
	if err := database.SetUserEnabled(user.UserId, false); err != nil {
		t.Fatalf("revoke user: %v", err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/peers", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	rec = httptest.NewRecorder()
	PeersHandler(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked user status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestAuthorizedPeerDevicesAppliesAllowAndBlockPolicies(t *testing.T) {
	source, _, _ := createTestDevice(t)
	otherUserID, err := database.CreateUser("other", "regular", "google", "other-subject")
	if err != nil {
		t.Fatal(err)
	}
	otherUser, err := database.GetUser(otherUserID)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := otherUser.CreateDevice(testPublicKeyBytes(t), "10.77.0.9", hashToken("other-refresh"), hashToken("other-access"), "test")
	if err != nil {
		t.Fatal(err)
	}
	allow := database.Policy{PolicyType: "allow", PolicyName: "allow source to peer", SenderType: "user", SenderID: source.UserId, ReceiverType: "user", ReceiverID: otherUserID, Active: true}
	if _, err := database.CreatePolicyWithAction(allow); err != nil {
		t.Fatalf("create allow policy: %v", err)
	}
	peers, err := database.AuthorizedPeerDevices(source)
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || peers[0].DeviceId != peer.DeviceId {
		t.Fatalf("allow policy peers = %#v", peers)
	}
	block := database.Policy{PolicyType: "block", PolicyName: "block source to peer", SenderType: "user", SenderID: source.UserId, ReceiverType: "user", ReceiverID: otherUserID, Active: true}
	if _, err := database.CreatePolicyWithAction(block); err != nil {
		t.Fatalf("create block policy: %v", err)
	}
	if _, err := database.RawDB.Exec(`UPDATE policies SET priority=999 WHERE policyType='block'`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.RawDB.Exec(`UPDATE policies SET priority=1 WHERE policyType='allow'`); err != nil {
		t.Fatal(err)
	}
	peers, err = database.AuthorizedPeerDevices(source)
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 0 {
		t.Fatalf("block policy failed to override allow policy: %#v", peers)
	}
}

func TestGroupScopedPolicyControlsDefaultDeniedPeer(t *testing.T) {
	source, _, _ := createTestDevice(t)
	peerUserID, err := database.CreateUser("group-peer", "USER", "google", "group-peer-sub")
	if err != nil {
		t.Fatal(err)
	}
	peerUser, err := database.GetUser(peerUserID)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := peerUser.CreateDevice(testPublicKeyBytes(t), "10.77.0.10", hashToken("group-refresh"), hashToken("group-access"), "test")
	if err != nil {
		t.Fatal(err)
	}
	peers, err := database.AuthorizedPeerDevices(source)
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 0 {
		t.Fatalf("default policy should deny unrelated device: %#v", peers)
	}
	group, err := database.CreateGroup("policy-sources", "")
	if err != nil {
		t.Fatal(err)
	}
	sourceUser, err := database.GetUser(source.UserId)
	if err != nil {
		t.Fatal(err)
	}
	if err := group.AddUser(sourceUser); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreatePolicyWithAction(database.Policy{PolicyType: "allow", PolicyName: "group to device", SenderType: "group", SenderID: group.GroupId, ReceiverType: "device", ReceiverID: peer.DeviceId, Active: true}); err != nil {
		t.Fatal(err)
	}
	peers, err = database.AuthorizedPeerDevices(source)
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || peers[0].DeviceId != peer.DeviceId {
		t.Fatalf("group-scoped policy did not authorize target: %#v", peers)
	}
}

func testPublicKeyBytes(t *testing.T) []byte {
	t.Helper()
	return []byte(uuid.NewString() + "-public-key-marker-xxxxx")[:32]
}

func TestValidPeerEndpointRejectsLoopbackAndMalformedAddresses(t *testing.T) {
	for _, endpoint := range []string{"127.0.0.1:51820", "localhost:51820", "192.168.10.2", "0.0.0.0:51820", "192.168.10.2:70000"} {
		if _, ok := validPeerEndpoint(endpoint); ok {
			t.Errorf("validPeerEndpoint(%q) unexpectedly accepted", endpoint)
		}
	}
	if got, ok := validPeerEndpoint("192.168.10.2:51820"); !ok || got != "192.168.10.2:51820" {
		t.Fatalf("validPeerEndpoint returned %q, %t for a valid LAN endpoint", got, ok)
	}
}
