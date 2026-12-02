package database

import (
	"testing"
)

func TestRelayRegistrationHeartbeatSelectionAndAdminAudit(t *testing.T) {
	if err := InitializeDatabase("file::memory:?_foreign_keys=on"); err != nil {
		t.Fatal(err)
	}
	r, err := SaveAdminRelay(AdminRelay{RelayID: "test-relay", Name: "Test Relay", Endpoint: "relay.example.test:8443", Enabled: true}, "admin-1", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = AvailableRelay(); err == nil {
		t.Fatal("relay without heartbeat must not be selected")
	}
	if err = UpdateRelayHeartbeat(r.RelayID, r.Endpoint, 3); err != nil {
		t.Fatal(err)
	}
	got, err := AvailableRelay()
	if err != nil || got.RelayID != r.RelayID || got.Sessions != 3 {
		t.Fatalf("AvailableRelay()=%+v err=%v", got, err)
	}
	peerSelectionA, err := SelectRelayForPair("device-a", "device-b")
	if err != nil {
		t.Fatal(err)
	}
	if err = UpdateRelayHeartbeat(r.RelayID, r.Endpoint, 100); err != nil {
		t.Fatal(err)
	}
	peerSelectionB, err := SelectRelayForPair("device-b", "device-a")
	if err != nil {
		t.Fatal(err)
	}
	if peerSelectionA.RelayID != peerSelectionB.RelayID {
		t.Fatal("opposite devices selected different relays")
	}
	items, err := ListAdminRelays()
	if err != nil || len(items) != 1 || items[0].Status != "healthy" {
		t.Fatalf("ListAdminRelays()=%+v err=%v", items, err)
	}
	if err = UpdateRelayHeartbeat(r.RelayID, "wrong.example.test:8443", 1); err == nil {
		t.Fatal("accepted heartbeat with endpoint mismatch")
	}
	if err = DeleteAdminRelay(r.RelayID, "admin-1", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if _, err = AvailableRelay(); err == nil {
		t.Fatal("deleted relay remained available")
	}
	events, err := ListAudit(50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range events {
		if e.ResourceType == "relay" && (e.Action == "relay.save" || e.Action == "relay.delete") {
			found = true
		}
	}
	if !found {
		t.Fatal("relay management was not audited")
	}
}
