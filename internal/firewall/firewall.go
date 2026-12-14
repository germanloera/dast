// Package firewall shows which connections this computer accepts and changes
// that through UFW or firewalld. Rules that people or other programs wrote
// directly for the kernel are shown, never changed.
package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/guard"
)

// Tools that DAST can control.
const (
	UFW       = "ufw"
	Firewalld = "firewalld"
)

// What a rule does.
const (
	Allow = "allow"
	Deny  = "deny"
	Limit = "limit" // allowed, but not too often
)

// Rule is one decision about incoming connections.
type Rule struct {
	Action string `json:"action"`
	// Proto is tcp, udp or "" for both. Ports are numbers, or ranges such as
	// 8000:8010; none means all.
	Proto string   `json:"proto,omitempty"`
	Ports []string `json:"ports,omitempty"`
	// From is an address or network, "" for everybody.
	From string `json:"from,omitempty"`
	// Service is the name of a firewalld service.
	Service string `json:"service,omitempty"`
	Zone    string `json:"zone,omitempty"`
	// Family is ipv4 or ipv6 for a rule that applies only there.
	Family string `json:"family,omitempty"`
	// Special says why DAST shows a rule but cannot change it.
	Special string `json:"special,omitempty"`
	Comment string `json:"comment,omitempty"`
}

// String describes the target of the rule in words.
func (r Rule) String() string {
	ports := strings.ReplaceAll(strings.Join(r.Ports, ", "), ":", "-")
	if ports == "" {
		ports = "all ports"
	} else {
		ports = "port " + ports
	}
	if r.Proto != "" {
		ports += "/" + r.Proto
	}
	if r.Service != "" {
		ports = r.Service + " (" + ports + ")"
	}
	from := "everybody"
	if r.From != "" {
		from = r.From
	}
	if r.Family != "" {
		from += " with " + map[string]string{"ipv4": "IPv4", "ipv6": "IPv6"}[r.Family]
	}
	return ports + " from " + from
}

// Fixed says why DAST cannot change the rule, or "".
func (r Rule) Fixed() string {
	if r.Special == "" && r.Family != "" {
		return "only for one kind of addresses"
	}
	return r.Special
}

// same tells whether two rules decide about the same connections.
func (r Rule) same(x Rule) bool {
	return r.Proto == x.Proto && slices.Equal(r.Ports, x.Ports) && r.From == x.From && r.Service == x.Service && r.Zone == x.Zone
}

// covers tells whether the rule decides about a connection.
func (r Rule) covers(from netip.Addr, port int, proto string) bool {
	if r.Proto != "" && r.Proto != proto || r.Family == "ipv4" && !from.Is4() || r.Family == "ipv6" && from.Is4() {
		return false
	}
	if r.From != "" {
		p, err := network(r.From)
		if err != nil || !p.Contains(from) {
			return false
		}
	}
	return len(r.Ports) == 0 || slices.ContainsFunc(r.Ports, func(s string) bool {
		lo, hi, err := ports(s)
		return err == nil && port >= lo && port <= hi
	})
}

func network(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("%q is not an address", s)
		}
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, fmt.Errorf("%q is not an address or a network, such as 192.0.2.0/24", s)
	}
	return p, nil
}

// ports reads "80" or "8000:8010".
func ports(s string) (lo, hi int, err error) {
	a, b, two := strings.Cut(s, ":")
	if !two {
		b = a
	}
	x, err1 := strconv.ParseUint(a, 10, 16)
	y, err2 := strconv.ParseUint(b, 10, 16)
	if err1 != nil || err2 != nil || x == 0 || y < x || two && x == y {
		return 0, 0, fmt.Errorf("%q is not a port from 1 to 65535 or a range such as 8000:8010", s)
	}
	return int(x), int(y), nil
}

// ValidPort checks a port or a range.
func ValidPort(s string) error { _, _, err := ports(s); return err }

// ValidFrom checks an address or a network.
func ValidFrom(s string) error {
	p, err := network(s)
	if err == nil && p != p.Masked() {
		err = fmt.Errorf("%s is not a network; did you mean %s?", s, p.Masked())
	}
	if err == nil && (p.Bits() == 0 || p.Addr().IsLoopback() || p.Addr().Is4In6()) {
		err = fmt.Errorf("%s cannot be used here", s)
	}
	return err
}

// View is the state of the firewall.
type View struct {
	Tool      string   `json:"tool,omitempty"` // in charge, or the one DAST would switch on
	Active    bool     `json:"active"`
	Installed []string `json:"installed,omitempty"`
	// Incoming is what happens to connections without a rule.
	Incoming string `json:"incoming,omitempty"`
	Rules    []Rule `json:"rules,omitempty"`
	// Zones are those of firewalld that are in use, the main one first.
	Zones []string `json:"zones,omitempty"`
	// Foreign lists rules for incoming connections that neither tool made.
	Foreign []string `json:"foreign,omitempty"`
	// Beside names other programs with rules of their own.
	Beside []string `json:"beside,omitempty"`
	Docker bool     `json:"docker,omitempty"`
	Logs   bool     `json:"logs,omitempty"` // refused connections are noted
	Notes  []string `json:"notes,omitempty"`
}

// Decide tells what happens to a new connection. Without a firewall all are
// accepted.
func (v View) Decide(from netip.Addr, port int, proto string) string {
	if !v.Active {
		return Allow
	}
	from = from.Unmap()
	if v.Tool == Firewalld {
		// It looks at prohibitions first, whatever the order.
		for _, r := range v.Rules {
			if r.Action == Deny && r.Special == "" && r.covers(from, port, proto) {
				return Deny
			}
		}
	}
	for _, r := range v.Rules {
		if r.Special == "" && r.covers(from, port, proto) {
			return r.Action
		}
	}
	return v.Incoming
}

// Public says who can reach a port: everybody, some or nobody.
func (v View) Public(port int, proto string) string {
	// Only rules without an address are about everybody.
	all := v
	all.Rules = slices.DeleteFunc(slices.Clone(v.Rules), func(r Rule) bool { return r.From != "" })
	a, b := all.Decide(netip.MustParseAddr("203.0.113.77"), port, proto), all.Decide(netip.MustParseAddr("2001:db8::77"), port, proto)
	if a != Deny && b != Deny {
		return "everybody"
	}
	var some []string
	if a != Deny {
		some = append(some, "everybody with IPv4")
	}
	if b != Deny {
		some = append(some, "everybody with IPv6")
	}
	for _, r := range v.Rules {
		if r.From == "" || r.Action == Deny || r.Special != "" || slices.Contains(some, r.From) {
			continue
		}
		if p, err := network(r.From); err == nil && r.covers(p.Addr(), port, proto) {
			some = append(some, r.From)
		}
	}
	if len(some) == 0 {
		return "nobody"
	}
	return strings.Join(some, ", ")
}

// Closed tells whether really nobody reaches a port. A rule that DAST does not
// understand completely, such as one for a single link, may let somebody in.
func (v View) Closed(port int, proto string) bool {
	return v.Public(port, proto) == "nobody" && !slices.ContainsFunc(v.Rules, func(r Rule) bool {
		if r.Special == "" || r.Action == Deny || r.Action == "" {
			return false
		}
		r.From, r.Family = "", ""
		return r.covers(netip.MustParseAddr("203.0.113.77"), port, proto)
	})
}

// System is where the firewall is read.
type System struct {
	FS  fsx.FS
	Run execx.Runner
}

func (s System) has(tool string) bool { _, err := s.Run.Look(tool); return err == nil }

func (s System) out(ctx context.Context, name string, args ...string) (string, error) {
	r, err := s.Run.Run(ctx, execx.Cmd{Name: name, Args: args, Timeout: time.Minute, Env: []string{"LC_ALL=C"}})
	return r.Stdout, err
}

// tool is a program that DAST controls the firewall with.
type tool interface {
	name() string
	active(ctx context.Context) bool
	// read fills in rules, zones and the rest.
	read(ctx context.Context, v *View) error
	// files are all that a change can touch.
	files() []string
	commands(c []Edit, active bool) [][]string
	// reload makes the program use the files as they are now.
	reload(ctx context.Context, active bool) error
	// power switches the firewall on or off, now and for later starts.
	power(ctx context.Context, on bool) error
}

func (s System) tools() (out []tool) {
	if s.has("ufw") {
		out = append(out, ufw{s})
	}
	if s.has("firewall-cmd") {
		out = append(out, firewalld{s})
	}
	return
}

// tool returns the one in charge: the active one, else the first.
func (s System) tool(ctx context.Context) tool {
	l := s.tools()
	for _, t := range l {
		if t.active(ctx) {
			return t
		}
	}
	if len(l) == 0 {
		return nil
	}
	return l[0]
}

// Look reads the state. It needs root.
func (s System) Look(ctx context.Context) (View, error) {
	var v View
	var active []string
	for _, t := range s.tools() {
		v.Installed = append(v.Installed, t.name())
		if t.active(ctx) {
			active = append(active, t.name())
		}
	}
	if len(active) > 1 {
		v.Notes = append(v.Notes, strings.Join(active, " and ")+" are both active. A connection must then be allowed in both; switch one of them off")
	}
	if t := s.tool(ctx); t != nil {
		v.Tool, v.Active = t.name(), len(active) > 0
		if err := t.read(ctx, &v); err != nil {
			return v, err
		}
	}
	o, err := s.Owners(ctx)
	if err != nil {
		v.Notes = append(v.Notes, "the rules in the kernel cannot be read: "+err.Error())
	}
	v.Foreign, v.Docker = s.words(ctx, o), o.Docker || s.FS.Exists("/run/docker.sock") || s.FS.Exists("/run/docker.pid")
	for _, n := range o.Names {
		// A firewall that is off leaves empty places behind.
		if n != UFW && n != Firewalld {
			v.Beside = append(v.Beside, n)
		}
	}
	return v, nil
}

// sshOpen tells whether someone at an address can still reach the SSH server.
func (v View) sshOpen(f fsx.FS, from netip.Addr) bool {
	return slices.ContainsFunc(guard.SSHPorts(f), func(p int) bool { return v.Decide(from, p, "tcp") != Deny })
}

// words shows rules by hand the way nft writes them.
func (s System) words(ctx context.Context, o Owners) (out []string) {
	if len(o.chains) == 0 {
		return o.Foreign
	}
	for _, c := range o.chains {
		text, err := s.out(ctx, "nft", append([]string{"list", "chain"}, strings.Fields(c)...)...)
		if err != nil {
			return o.Foreign
		}
		for _, l := range strings.Split(text, "\n") {
			l = strings.TrimSpace(l)
			if _, to, ok := strings.Cut(l, "jump "); l == "}" || l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "table ") || ok && chainOwner(to) != "" {
				continue
			}
			out = append(out, l)
		}
	}
	return
}
