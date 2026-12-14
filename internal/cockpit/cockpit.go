// Package cockpit manages the web console. Its package listens for everybody
// as soon as it is installed; DAST limits it before that to this computer, and
// later only to networks that a person names.
package cockpit

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/firewall"
	"github.com/germanloera/dast/internal/guard"
	"github.com/germanloera/dast/internal/network"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/services"
)

// Paths and names.
const (
	// Drop says where Cockpit listens.
	Drop = "/etc/systemd/system/cockpit.socket.d/90-dast.conf"
	// Conf is the configuration of Cockpit itself.
	Conf   = "/etc/cockpit/cockpit.conf"
	socket = "cockpit.socket"
	unit   = "cockpit.service"
	// Port is the usual one.
	Port = 9090
)

// Part is an extension that can be installed.
type Part struct {
	Package, Label, Help string
	Installed            bool
	// Offered is false if the repositories do not have it.
	Offered bool
	// Why says why DAST does not install it here.
	Why string
}

var parts = []Part{
	{Package: "cockpit-machines", Label: "Virtual machines", Help: "works with libvirt, and installs it if necessary"},
	{Package: "cockpit-storaged", Label: "Storage", Help: "disks and file systems"},
	{Package: "cockpit-networkmanager", Label: "Network", Help: "only with NetworkManager"},
	{Package: "cockpit-packagekit", Label: "Updates", Help: "system updates and applications"},
	{Package: "cockpit-podman", Label: "Podman containers", Help: "installs Podman if necessary; it does not show Docker"},
	{Package: "cockpit-files", Label: "Files", Help: "a file browser"},
}

// core are the packages without which there is no Cockpit.
var core = []string{"cockpit-ws", "cockpit-bridge", "cockpit-system"}

// Settings are all that DAST manages.
type Settings struct {
	Port int `json:"port"`
	// Networks may connect besides this computer itself.
	Networks []string `json:"networks,omitempty"`
	// Idle is in minutes; 0 means that nobody is logged out.
	Idle int `json:"idle"`
	// Plain accepts connections without encryption from other computers.
	Plain bool `json:"plain,omitempty"`
}

func (s Settings) words() string {
	if len(s.Networks) == 0 {
		return "only this computer"
	}
	return "this computer and " + strings.Join(s.Networks, ", ")
}

// View is what the screens show.
type View struct {
	Systemd   bool
	Installed bool
	Version   string
	Parts     []Part
	Active    bool // the socket is open
	Startup   string
	Settings  Settings
	// Managed is set if DAST decides where Cockpit listens. Conflict says why
	// it cannot do so.
	Managed  bool
	Conflict string
	Listen   []string
	// Reach says who can connect, Open whether that is not limited.
	Reach string
	Open  bool
	SSH   []int // ports of the SSH server, for a tunnel
	Notes []string
}

// --- the file of DAST

type dropIn struct {
	port  int
	nets  []netip.Prefix
	addrs []netip.Addr
	// wall are the networks for which DAST made a rule of the firewall.
	wall []string
}

const (
	header   = "# Written by DAST. Use DAST to change it; manual changes may be refused or lost.\n"
	wallLine = "# Firewall: "
)

func (d dropIn) render() string {
	var b strings.Builder
	b.WriteString(header)
	for _, n := range d.wall {
		b.WriteString(wallLine + n + "\n")
	}
	// The addresses are the first wall. The second one works without any
	// firewall: systemd drops packets from everywhere else.
	b.WriteString("[Socket]\nBindIPv6Only=ipv6-only\nFreeBind=yes\nListenStream=\n")
	for _, a := range d.addrs {
		fmt.Fprintf(&b, "ListenStream=%s\n", netip.AddrPortFrom(a, uint16(d.port)))
	}
	b.WriteString("IPAddressDeny=any\nIPAddressAllow=localhost\n")
	for _, n := range d.nets {
		fmt.Fprintf(&b, "IPAddressAllow=%s\n", n)
	}
	return b.String()
}

// managed reads DAST's own file. It returns nil if there is none.
func managed(env *operation.Env) (*dropIn, error) {
	if !env.FS.Exists(Drop) {
		return nil, nil
	}
	b, err := env.FS.ReadFile(Drop)
	if err != nil {
		return nil, err
	}
	d := &dropIn{}
	for _, l := range strings.Split(string(b), "\n") {
		if n, ok := strings.CutPrefix(l, wallLine); ok {
			d.wall = append(d.wall, n)
		}
		if s, ok := strings.CutPrefix(l, "ListenStream="); ok && s != "" {
			if a, err := netip.ParseAddrPort(s); err == nil {
				d.port, d.addrs = int(a.Port()), append(d.addrs, a.Addr())
			}
		}
		if s, ok := strings.CutPrefix(l, "IPAddressAllow="); ok && s != "localhost" {
			if n, err := netip.ParsePrefix(s); err == nil {
				d.nets = append(d.nets, n)
			}
		}
	}
	if d.render() != string(b) {
		return nil, fmt.Errorf("%s was edited by hand. Remove it, or move your own settings to another file there", Drop)
	}
	return d, nil
}

// CheckDropIn refuses files from a backup that DAST would not have written.
func CheckDropIn(env *operation.Env) error {
	_, err := managed(env)
	return err
}

func (d *dropIn) networks() (out []string) {
	for _, n := range d.nets {
		out = append(out, n.String())
	}
	return
}

// --- the configuration of Cockpit

// value reads a key of an INI file. Cockpit does not mind capital letters.
func value(text, section, key string) string {
	in := false
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "[") {
			in = strings.EqualFold(l, "["+section+"]")
			continue
		}
		if k, v, ok := strings.Cut(l, "="); in && ok && !strings.HasPrefix(l, "#") && strings.EqualFold(strings.TrimSpace(k), key) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// with changes one key and leaves everything else as it is.
func with(text, section, key, v string) string {
	var out []string
	in, done := false, false
	put := func() {
		if in && !done {
			out, done = append(out, key+" = "+v), true
		}
	}
	lines := []string{}
	if text != "" {
		lines = strings.Split(strings.TrimRight(text, "\n"), "\n")
	}
	for _, l := range lines {
		s := strings.TrimSpace(l)
		if strings.HasPrefix(s, "[") {
			put()
			in = strings.EqualFold(s, "["+section+"]")
		} else if k, _, ok := strings.Cut(s, "="); in && ok && !strings.HasPrefix(s, "#") && strings.EqualFold(strings.TrimSpace(k), key) {
			put()
			continue // an old line, or a second one
		}
		out = append(out, l)
	}
	put()
	if !done {
		out = append(out, "["+section+"]", key+" = "+v)
	}
	return strings.Join(out, "\n") + "\n"
}

// settings reads what Cockpit uses now.
func settings(env *operation.Env, d *dropIn) (s Settings, err error) {
	s.Port = Port
	if d != nil {
		s.Port, s.Networks = d.port, d.networks()
	}
	if !env.FS.Exists(Conf) {
		return s, nil
	}
	b, err := env.FS.ReadFile(Conf)
	if err != nil {
		return s, err
	}
	s.Idle, _ = strconv.Atoi(value(string(b), "Session", "IdleTimeout"))
	s.Plain = slices.Contains([]string{"true", "yes", "1"}, strings.ToLower(value(string(b), "WebService", "AllowUnencrypted")))
	return s, nil
}

// --- the state

func systemctl(ctx context.Context, env *operation.Env, args ...string) (string, error) {
	r, err := env.Run.Run(ctx, execx.Cmd{Name: "systemctl", Args: args, Timeout: time.Minute})
	return r.Stdout, err
}

// listens asks systemd for the addresses of the socket.
func listens(ctx context.Context, env *operation.Env) (out []string, err error) {
	s, err := systemctl(ctx, env, "show", "--property=Listen", socket)
	for _, l := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "Listen="); ok && v != "" {
			a, _, _ := strings.Cut(v, " ")
			out = append(out, a)
		}
	}
	slices.Sort(out)
	return out, err
}

func systemd(env *operation.Env) bool { return env.FS.Exists("/run/systemd/system") }

// Look reads the state. It does not start Cockpit.
func Look(ctx context.Context, env *operation.Env) (v View, err error) {
	v.Systemd = systemd(env)
	a := packages.APT{Run: env.Run, FS: env.FS}
	have, err := a.Installed(ctx)
	if err != nil {
		return v, err
	}
	var names []string
	for _, p := range parts {
		names = append(names, p.Package)
	}
	pol, err := a.Policies(ctx, names...)
	if err != nil {
		return v, err
	}
	for _, p := range parts {
		p.Installed, p.Offered = have[p.Package].Ready(), pol[p.Package].Candidate != ""
		if p.Package == "cockpit-networkmanager" && !have["network-manager"].Ready() {
			p.Why = "this computer does not use NetworkManager"
		}
		v.Parts = append(v.Parts, p)
	}
	v.Version, v.Installed = have["cockpit-ws"].Version, have["cockpit-ws"].Ready()
	v.SSH = guard.SSHPorts(env.FS)
	d, err := managed(env)
	if err != nil {
		v.Conflict = err.Error()
	}
	v.Managed = d != nil
	if v.Settings, err = settings(env, d); err != nil {
		return v, err
	}
	if !v.Installed || !v.Systemd {
		return v, nil
	}
	l, err := services.New(env.Run, env.FS).Get(ctx, socket)
	if err != nil {
		return v, err
	}
	v.Active, v.Startup = l[0].Active == "active", l[0].Startup
	if v.Listen, err = listens(ctx, env); err != nil {
		return v, err
	}
	for _, x := range v.Listen {
		if n, err := portOf(x); err == nil && d == nil {
			v.Settings.Port = n
		}
	}
	return v, v.reach(ctx, env, d)
}

// portOf reads "9090", "[::]:9090" or "127.0.0.1:9090".
func portOf(s string) (int, error) {
	return strconv.Atoi(s[strings.LastIndexByte(s, ':')+1:])
}

// local tells whether only this computer reaches a listening address.
func local(s string) bool {
	if strings.HasPrefix(s, "/") {
		return true // a socket file
	}
	a, err := netip.ParseAddrPort(s)
	return err == nil && a.Addr().IsLoopback()
}

func (v *View) reach(ctx context.Context, env *operation.Env, d *dropIn) error {
	outside := slices.DeleteFunc(slices.Clone(v.Listen), local)
	switch {
	case !v.Active:
		v.Reach = "nobody, because it is switched off"
		return nil
	case len(outside) == 0:
		v.Reach = "only this computer"
		return nil
	case d != nil && len(d.nets) > 0 && d.holds(v.Listen) == nil:
		v.Reach = v.Settings.words()
		return nil
	}
	w, err := firewall.System{FS: env.FS, Run: env.Run}.Look(ctx)
	if err != nil {
		v.Reach, v.Open = "not known, because the firewall cannot be read", true
		return nil
	}
	v.Reach = w.Public(v.Settings.Port, "tcp")
	v.Open = v.Reach != "nobody"
	return nil
}

// holds compares the addresses in use with those in the file.
func (d dropIn) holds(listen []string) error {
	var want []string
	for _, a := range d.addrs {
		want = append(want, netip.AddrPortFrom(a, uint16(d.port)).String())
	}
	slices.Sort(want)
	if !slices.Equal(want, listen) {
		return fmt.Errorf("Cockpit listens on %s instead of %s. Another file sets this too; see: systemctl cat %s", strings.Join(listen, ", "), strings.Join(want, ", "), socket)
	}
	return nil
}

// --- which network

var private = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7")}

// Private tells whether all addresses of a network belong to local networks.
func Private(n netip.Prefix) bool {
	return slices.ContainsFunc(private, func(p netip.Prefix) bool { return p.Bits() <= n.Bits() && p.Contains(n.Addr()) })
}

// ParseNetwork checks a network that may use Cockpit.
func ParseNetwork(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		s = netip.PrefixFrom(a, a.BitLen()).String()
	}
	if n, err := netip.ParsePrefix(s); err == nil && n.Bits() == 0 {
		return n, errors.New(noEverybody)
	}
	if err := firewall.ValidFrom(s); err != nil {
		return netip.Prefix{}, err
	}
	n, err := netip.ParsePrefix(s)
	if err != nil {
		return n, err
	}
	if most := map[bool]int{true: 24, false: 48}[n.Addr().Is4()]; !Private(n) && n.Bits() < most {
		return n, fmt.Errorf("%s is a large part of the public Internet. DAST does not open Cockpit that far: use a VPN, an SSH tunnel, or a reverse proxy with a login of its own", s)
	}
	return n, nil
}

// near is the address of this computer that a network uses, and its link.
func near(links []network.Link, n netip.Prefix) (netip.Addr, string, error) {
	for _, l := range links {
		for _, a := range l.Addresses {
			if l.Kind != "loopback" && a.Prefix.Addr().Is4() == n.Addr().Is4() && a.Prefix.Masked().Overlaps(n) {
				return a.Prefix.Addr(), l.Name, nil
			}
		}
	}
	return netip.Addr{}, "", fmt.Errorf("this computer has no address in %s. DAST opens Cockpit only for networks that it belongs to. Others can come in through a VPN or an SSH tunnel", n)
}

func loopbacks(env *operation.Env) []netip.Addr {
	out := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	if env.FS.Exists("/proc/net/if_inet6") {
		out = append(out, netip.IPv6Loopback())
	}
	return out
}

// compose works out the file for the wanted access.
func compose(ctx context.Context, env *operation.Env, s Settings) (d dropIn, links map[string]string, err error) {
	d = dropIn{port: s.Port, addrs: loopbacks(env)}
	links = map[string]string{}
	if len(s.Networks) == 0 {
		return d, links, nil
	}
	o, err := network.System{FS: env.FS, Run: env.Run}.Look(ctx)
	if err != nil {
		return d, nil, err
	}
	for _, x := range s.Networks {
		n, err := ParseNetwork(x)
		if err != nil {
			return d, nil, err
		}
		if slices.Contains(d.nets, n) {
			continue
		}
		a, l, err := near(o.Links, n)
		if err != nil {
			return d, nil, err
		}
		d.nets, links[n.String()] = append(d.nets, n), l
		if !slices.Contains(d.addrs, a) {
			d.addrs = append(d.addrs, a)
		}
	}
	slices.SortFunc(d.nets, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	slices.SortFunc(d.addrs, netip.Addr.Compare)
	return d, links, nil
}

// free makes sure that no other program has the port.
func free(env *operation.Env, port int, ours bool) error {
	if port < 1 || port > 65535 {
		return errors.New("a port is a number from 1 to 65535")
	}
	if slices.Contains(guard.SSHPorts(env.FS), port) {
		return fmt.Errorf("the SSH server uses port %d", port)
	}
	if ours {
		return nil
	}
	used, err := network.InUse(env.FS, port)
	if err != nil {
		return fmt.Errorf("it cannot be checked whether port %d is free: %w", port, err)
	}
	if used {
		return fmt.Errorf("another program already uses port %d. Choose another one for Cockpit", port)
	}
	return nil
}

// source is a network in the way firewalls write it: a single address has no
// length.
func source(s string) string {
	if n, err := netip.ParsePrefix(s); err == nil && n.IsSingleIP() {
		return n.Addr().String()
	}
	return s
}

// wall makes the rules of the firewall that go with a file: those DAST made
// before go, those that are needed come.
func wall(ctx context.Context, env *operation.Env, old *dropIn, d *dropIn, links map[string]string) (*firewall.Part, error) {
	rule := func(v firewall.View, port int, net, link string) firewall.Edit {
		r := firewall.Rule{Action: firewall.Allow, Proto: "tcp", Ports: []string{strconv.Itoa(port)}, From: source(net)}
		if v.Tool == firewall.UFW {
			r.Comment = "DAST: Cockpit"
		} else if r.Zone = firewall.ZoneOf(ctx, env, link); r.Zone == "" && len(v.Zones) > 0 {
			r.Zone = v.Zones[0]
		}
		return firewall.Edit{Rule: r}
	}
	return firewall.NewPart(ctx, env, func(v firewall.View) (l []firewall.Edit, err error) {
		keep := map[string]bool{}
		if d != nil {
			d.wall = nil
			for _, n := range d.nets {
				s := n.String()
				ours := old != nil && slices.Contains(old.wall, s)
				if ours && old.port == d.port {
					keep[s], d.wall = true, append(d.wall, s)
					continue
				}
				if v.Decide(n.Addr(), d.port, "tcp") != firewall.Deny && !ours {
					continue // a rule of somebody else allows it already
				}
				l, d.wall = append(l, rule(v, d.port, s, links[s])), append(d.wall, s)
			}
		}
		if old == nil {
			return l, nil
		}
		for _, s := range old.wall {
			if keep[s] {
				continue
			}
			// The zone may have changed since, so the rule is looked for.
			for _, r := range v.Rules {
				if r.Action == firewall.Allow && r.Fixed() == "" && r.Proto == "tcp" && r.From == source(s) && slices.Equal(r.Ports, []string{strconv.Itoa(old.port)}) {
					l = append(l, firewall.Edit{Rule: r, Remove: true})
				}
			}
		}
		return l, nil
	})
}
