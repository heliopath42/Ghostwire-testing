//go:build linux

// Package firewall manages only the Ghostwire-owned nftables table for one
// agent interface. It never flushes the host ruleset or edits other tables.
package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
)

type Rule struct {
	Protocol  string
	Port      int
	Direction string
}
type Flow struct {
	AllowAll bool
	Allow    []Rule
	Deny     []Rule
}
type Peer struct {
	IP      net.IP
	Ingress Flow
	Egress  Flow
}
type Runner interface {
	Run(context.Context, string, string, ...string) ([]byte, error)
}
type execRunner struct{}

func (execRunner) Run(ctx context.Context, name, input string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	return cmd.CombinedOutput()
}

type Manager struct {
	mu                         sync.Mutex
	iface, table, nft, localIP string
	runner                     Runner
	lastHash                   string
	lastIPs                    []string
	created                    bool
	initialized                bool
}

var ifacePattern = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

func New(interfaceName, localIP string) (*Manager, error) {
	return NewWithRunner(interfaceName, localIP, "nft", execRunner{})
}
func NewWithRunner(interfaceName, localIP, nft string, runner Runner) (*Manager, error) {
	if !ifacePattern.MatchString(interfaceName) {
		return nil, fmt.Errorf("invalid WireGuard interface name")
	}
	if net.ParseIP(localIP).To4() == nil {
		return nil, fmt.Errorf("invalid Ghostwire local IPv4 address")
	}
	if nft == "" || runner == nil {
		return nil, fmt.Errorf("nft command and runner are required")
	}
	digest := sha256.Sum256([]byte(interfaceName))
	return &Manager{iface: interfaceName, table: "gw_" + hex.EncodeToString(digest[:6]), localIP: localIP, nft: nft, runner: runner}, nil
}

func (m *Manager) Reconcile(ctx context.Context, peers []Peer) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	script, hash, ips, err := m.render(peers)
	if err != nil {
		return err
	}
	if err = m.ensureTable(ctx); err != nil {
		return err
	}
	if !m.initialized {
		if err = m.flushLocalConntrack(ctx); err != nil {
			_ = m.installDropAll(ctx)
			return fmt.Errorf("clear stale Ghostwire conntrack state: %w", err)
		}
		m.initialized = true
	}
	if m.lastHash != "" && m.lastHash != hash {
		if err = m.flushConntrack(ctx, append(ips, m.lastIPs...)); err != nil {
			_ = m.installDropAll(ctx)
			return fmt.Errorf("flush stale Ghostwire flows: %w", err)
		}
	}
	if _, err = m.runner.Run(ctx, m.nft, script, "-f", "-"); err != nil {
		_ = m.installDropAll(ctx)
		return fmt.Errorf("apply Ghostwire nftables rules: %w", err)
	}
	m.lastHash = hash
	m.lastIPs = ips
	return nil
}

func (m *Manager) flushLocalConntrack(ctx context.Context) error {
	for _, flag := range []string{"--orig-src", "--orig-dst"} {
		if err := runConntrackDelete(ctx, m.runner, "-D", flag, m.localIP); err != nil {
			return err
		}
	}
	return nil
}

func runConntrackDelete(ctx context.Context, runner Runner, args ...string) error {
	allArgs := append([]string(nil), args...)
	out, err := runner.Run(ctx, "conntrack", "", allArgs...)
	if err == nil || strings.Contains(string(out), "0 flow entries have been deleted") {
		// conntrack-tools exits with status 1 when a valid delete matches no
		// entries. No matches means there is no stale state to invalidate.
		return nil
	}
	return fmt.Errorf("conntrack %s: %w (output: %s)", strings.Join(allArgs, " "), err, strings.TrimSpace(string(out)))
}

func (m *Manager) ensureTable(ctx context.Context) error {
	out, err := m.runner.Run(ctx, m.nft, "", "list", "table", "inet", m.table)
	marker := `comment "ghostwire:` + m.iface + `"`
	if err == nil {
		if !strings.Contains(string(out), marker) {
			return fmt.Errorf("nftables table %s exists but is not owned by Ghostwire", m.table)
		}
		m.created = true
		return nil
	}
	batch := fmt.Sprintf("add table inet %s { comment %q; }\nadd chain inet %s input { type filter hook input priority filter; policy accept; }\nadd chain inet %s output { type filter hook output priority filter; policy accept; }\n", m.table, "ghostwire:"+m.iface, m.table, m.table)
	if _, createErr := m.runner.Run(ctx, m.nft, batch, "-f", "-"); createErr != nil {
		return fmt.Errorf("create Ghostwire-owned nftables table: %w", createErr)
	}
	m.created = true
	return nil
}

func (m *Manager) render(peers []Peer) (string, string, []string, error) {
	ordered := append([]Peer(nil), peers...)
	for i := range ordered {
		if v := ordered[i].IP.To4(); v == nil {
			return "", "", nil, fmt.Errorf("firewall peer must have an IPv4 address")
		}
		ordered[i].IP = ordered[i].IP.To4()
	}
	sort.Slice(ordered, func(i, j int) bool { return bytesCompare(ordered[i].IP, ordered[j].IP) < 0 })
	var b strings.Builder
	fmt.Fprintf(&b, "flush chain inet %s input\nflush chain inet %s output\n", m.table, m.table)
	fmt.Fprintf(&b, "add rule inet %s input iifname %q ct state established,related accept comment \"ghostwire-established\"\n", m.table, m.iface)
	fmt.Fprintf(&b, "add rule inet %s output oifname %q ct state established,related accept comment \"ghostwire-established\"\n", m.table, m.iface)
	ips := make([]string, 0, len(ordered))
	for _, p := range ordered {
		ip := p.IP.String()
		ips = append(ips, ip)
		if err := m.renderFlow(&b, "input", true, ip, p.Ingress); err != nil {
			return "", "", nil, err
		}
		if err := m.renderFlow(&b, "output", false, ip, p.Egress); err != nil {
			return "", "", nil, err
		}
	}
	fmt.Fprintf(&b, "add rule inet %s input iifname %q drop comment \"ghostwire-default-deny\"\n", m.table, m.iface)
	fmt.Fprintf(&b, "add rule inet %s output oifname %q drop comment \"ghostwire-default-deny\"\n", m.table, m.iface)
	checksum := sha256.Sum256([]byte(b.String()))
	return b.String(), hex.EncodeToString(checksum[:]), ips, nil
}

func (m *Manager) renderFlow(b *strings.Builder, chain string, ingress bool, ip string, flow Flow) error {
	addr := "daddr"
	ifaceKey := "oifname"
	if ingress {
		addr = "saddr"
		ifaceKey = "iifname"
	}
	// Clear protocol/port denials before adding any allows. This preserves deny
	// precedence even when an unrestricted relationship also grants access.
	for _, r := range flow.Deny {
		if err := m.addRule(b, chain, ifaceKey, addr, ip, r, "drop"); err != nil {
			return err
		}
	}
	if flow.AllowAll {
		fmt.Fprintf(b, "add rule inet %s %s %s %q ip %s %s accept comment \"ghostwire-allow\"\n", m.table, chain, ifaceKey, m.iface, addr, ip)
	}
	for _, r := range flow.Allow {
		if err := m.addRule(b, chain, ifaceKey, addr, ip, r, "accept"); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) addRule(b *strings.Builder, chain, ifaceKey, addr, ip string, r Rule, verdict string) error {
	proto := strings.ToLower(r.Protocol)
	if proto != "tcp" && proto != "udp" {
		return fmt.Errorf("unsupported firewall protocol %q", r.Protocol)
	}
	if r.Port < 0 || r.Port > 65535 {
		return fmt.Errorf("invalid firewall port %d", r.Port)
	}
	direction := r.Direction
	if direction == "" {
		direction = "dport"
	}
	if direction != "dport" && direction != "sport" {
		return fmt.Errorf("invalid firewall port direction")
	}
	fmt.Fprintf(b, "add rule inet %s %s %s %q ip %s %s meta l4proto %s ", m.table, chain, ifaceKey, m.iface, addr, ip, proto)
	if r.Port > 0 {
		fmt.Fprintf(b, "%s %d ", direction, r.Port)
	}
	fmt.Fprintf(b, "%s comment \"ghostwire-%s\"\n", verdict, verdict)
	return nil
}

func (m *Manager) flushConntrack(ctx context.Context, ips []string) error {
	if len(ips) == 0 {
		return nil
	}
	unique := map[string]bool{}
	for _, ip := range ips {
		if unique[ip] {
			continue
		}
		unique[ip] = true
		for _, pair := range [][2]string{{m.localIP, ip}, {ip, m.localIP}} {
			if err := runConntrackDelete(ctx, m.runner, "-D", "--orig-src", pair[0], "--orig-dst", pair[1]); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *Manager) installDropAll(ctx context.Context) error {
	if err := m.ensureTable(ctx); err != nil {
		return err
	}
	script := fmt.Sprintf("flush chain inet %s input\nflush chain inet %s output\nadd rule inet %s input iifname %q drop comment \"ghostwire-default-deny\"\nadd rule inet %s output oifname %q drop comment \"ghostwire-default-deny\"\n", m.table, m.table, m.table, m.iface, m.table, m.iface)
	_, err := m.runner.Run(ctx, m.nft, script, "-f", "-")
	return err
}
func (m *Manager) Close(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	out, err := m.runner.Run(ctx, m.nft, "", "list", "table", "inet", m.table)
	if err != nil {
		return nil
	}
	if !strings.Contains(string(out), `comment "ghostwire:`+m.iface+`"`) {
		return fmt.Errorf("refusing to remove nftables table not owned by Ghostwire")
	}
	if _, err = m.runner.Run(ctx, m.nft, "", "delete", "table", "inet", m.table); err != nil {
		return fmt.Errorf("remove Ghostwire nftables table: %w", err)
	}
	m.created = false
	return nil
}
func bytesCompare(a, b net.IP) int { return strings.Compare(string(a), string(b)) }
