//go:build linux

package firewall

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

type fakeRunner struct {
	calls     []string
	failApply bool
}

func (f *fakeRunner) Run(_ context.Context, name, input string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " ")+"\n"+input)
	if name == "nft" && len(args) > 0 && args[0] == "list" {
		return nil, errors.New("missing")
	}
	if f.failApply && name == "nft" && input != "" && strings.Contains(input, "flush chain") {
		return nil, errors.New("invalid rule")
	}
	return []byte("table inet ghostwire"), nil
}

func TestRenderIsInterfaceScopedAndDenyPrecedesAllow(t *testing.T) {
	runner := &fakeRunner{}
	m, err := NewWithRunner("gw0", "10.77.0.2", "nft", runner)
	if err != nil {
		t.Fatal(err)
	}
	text, _, _, err := m.render([]Peer{{IP: net.ParseIP("10.77.0.3"), Ingress: Flow{AllowAll: true, Deny: []Rule{{Protocol: "tcp", Port: 22}}}, Egress: Flow{Allow: []Rule{{Protocol: "tcp", Port: 443}}}}})
	if err != nil {
		t.Fatal(err)
	}
	deny := strings.Index(text, "tcp dport 22 drop")
	allow := strings.Index(text, "ip saddr 10.77.0.3 accept")
	if deny < 0 || allow < 0 || deny > allow {
		t.Fatalf("deny should precede broad allow:\n%s", text)
	}
	if strings.Contains(text, "flush ruleset") || strings.Contains(text, "delete table") {
		t.Fatalf("renderer touches unrelated firewall state:\n%s", text)
	}
	if !strings.Contains(text, `iifname "gw0"`) || !strings.Contains(text, `oifname "gw0"`) {
		t.Fatalf("rules are not scoped to the Ghostwire interface:\n%s", text)
	}
}

func TestInvalidFirewallRulesAreRejected(t *testing.T) {
	m, _ := NewWithRunner("gw0", "10.77.0.2", "nft", &fakeRunner{})
	_, _, _, err := m.render([]Peer{{IP: net.ParseIP("10.77.0.3"), Egress: Flow{Allow: []Rule{{Protocol: "icmp", Port: 0}}}}})
	if err == nil {
		t.Fatal("unsupported protocol accepted")
	}
}

func TestFirstReconcileFlushesOldTunnelConntrack(t *testing.T) {
	runner := &fakeRunner{}
	m, err := NewWithRunner("gw0", "10.77.0.2", "nft", runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(runner.calls, "\n")
	if !strings.Contains(joined, "conntrack -D --orig-src 10.77.0.2") || !strings.Contains(joined, "conntrack -D --orig-dst 10.77.0.2") {
		t.Fatalf("first reconciliation did not clear stale local flow state:\n%s", joined)
	}
}

func TestReconcileFailsClosedWhenRuleApplicationFails(t *testing.T) {
	runner := &fakeRunner{failApply: true}
	m, _ := NewWithRunner("gw0", "10.77.0.2", "nft", runner)
	err := m.Reconcile(context.Background(), []Peer{{IP: net.ParseIP("10.77.0.3"), Egress: Flow{AllowAll: true}}})
	if err == nil {
		t.Fatal("expected nft failure")
	}
	joined := strings.Join(runner.calls, "\n")
	if !strings.Contains(joined, "ghostwire-default-deny") {
		t.Fatal("failure path did not attempt fail-closed drop rules")
	}
}
