package database

import "testing"

func TestPolicyFlowEvaluationKeepsExplicitScopeAndDenyPrecedence(t *testing.T) {
	source := Device{DeviceId: "src", UserId: "u1"}
	target := Device{DeviceId: "dst", UserId: "u2"}
	policies := []AdminPolicy{
		{Enabled: true, Action: "allow", SourceType: "device", SourceID: "src", DestinationType: "device", DestinationID: "dst", Protocol: "tcp", Port: 443},
		{Enabled: true, Action: "block", SourceType: "device", SourceID: "src", DestinationType: "device", DestinationID: "dst", Protocol: "tcp", Port: 443},
	}
	out, in := evaluatePeerFlows(source, target, policies, false)
	if out.permitsAnything() {
		t.Fatal("matching deny did not override allow")
	}
	if in.permitsAnything() {
		t.Fatal("one-way policy unexpectedly granted reverse access")
	}
}

func TestPolicyFlowDefaultDenyAndBaseRelationship(t *testing.T) {
	source, target := Device{DeviceId: "a", UserId: "u"}, Device{DeviceId: "b", UserId: "u"}
	if f, _ := evaluatePeerFlows(source, target, nil, false); f.permitsAnything() {
		t.Fatal("no-match default unexpectedly permits")
	}
	if f, _ := evaluatePeerFlows(source, target, nil, true); !f.permitsAnything() {
		t.Fatal("existing shared-owner relationship was not preserved")
	}
}

func TestDenyAllCannotBeOverriddenByLaterSpecificAllow(t *testing.T) {
	source, target := Device{DeviceId: "src", UserId: "u1"}, Device{DeviceId: "dst", UserId: "u2"}
	policies := []AdminPolicy{
		{Enabled: true, Action: "block", SourceType: "device", SourceID: "src", DestinationType: "device", DestinationID: "dst"},
		{Enabled: true, Action: "allow", SourceType: "device", SourceID: "src", DestinationType: "device", DestinationID: "dst", Protocol: "tcp", Port: 443},
	}
	out, _ := evaluatePeerFlows(source, target, policies, false)
	if out.permitsAnything() || len(out.export().Allow) > 0 || out.export().AllowAll {
		t.Fatal("later specific allow bypassed deny-all")
	}
}
