// Package network shows who controls the network links of this computer and
// changes them through that program: NetworkManager, Netplan or ifupdown.
package network

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/guard"
)

// Programs that control links.
const (
	NetworkManager = "NetworkManager"
	Netplan        = "Netplan"
	Networkd       = "systemd-networkd"
	Ifupdown       = "ifupdown"
)

// Address is one address of a link.
type Address struct {
	Prefix netip.Prefix `json:"prefix"`
	// Dynamic is set for addresses with a limited life, from DHCP or a router.
	Dynamic bool `json:"dynamic,omitempty"`
	// Tentative is set while IPv6 still looks for others with this address.
	Tentative bool `json:"tentative,omitempty"`
	Failed    bool `json:"failed,omitempty"` // another computer has it
}

// Route is a route of the main table.
type Route struct {
	To     string `json:"to"` // "default" or a prefix
	Via    string `json:"via,omitempty"`
	Device string `json:"device"`
	Metric int    `json:"metric,omitempty"`
	// Origin is dhcp, ra (router), kernel, static or boot.
	Origin string `json:"origin,omitempty"`
}

// Link is a network link and who controls it.
type Link struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"` // ethernet, wifi, vlan, bridge, bond, loopback, ...
	Up      bool   `json:"up"`
	Carrier bool   `json:"carrier"` // a cable or partner is there
	MAC     string `json:"mac,omitempty"`
	MTU     int    `json:"mtu,omitempty"`
	// Parent is the link a VLAN is on; Master the bridge or bond it belongs to.
	Parent    string    `json:"parent,omitempty"`
	VLAN      int       `json:"vlan,omitempty"`
	Master    string    `json:"master,omitempty"`
	BondMode  string    `json:"bond_mode,omitempty"`
	Addresses []Address `json:"addresses,omitempty"`
	DNS       []string  `json:"dns,omitempty"`
	Search    []string  `json:"search,omitempty"`
	// Idle are DNS servers that NetworkManager keeps for the link. It uses
	// them only for links with the default route or a search domain.
	Idle []string `json:"idle_dns,omitempty"`
	// Manager controls the link; Others do so as well, which is a mistake.
	Manager string   `json:"manager,omitempty"`
	Others  []string `json:"others,omitempty"`
	// Profile is the name the manager uses, Source the file that says so.
	Profile string `json:"profile,omitempty"`
	UUID    string `json:"uuid,omitempty"`
	Source  string `json:"source,omitempty"`
	// Sessions are the other ends of SSH connections over this link.
	Sessions []string `json:"sessions,omitempty"`
}

// Profile is a stored connection of NetworkManager.
type Profile struct {
	Name, UUID, Type, Device, File string
}

// Overview is the state of the network.
type Overview struct {
	Links  []Link
	Routes []Route
	// DNS are the servers programs ask in the end, through Resolver.
	DNS      []string
	Resolver string
	// NM is set if NetworkManager runs. Profiles are then its connections.
	NM       bool
	Profiles []Profile
	Networkd bool
	Notes    []string
}

// Link returns the link with a name, or nil.
func (o *Overview) Link(name string) *Link {
	for i := range o.Links {
		if o.Links[i].Name == name {
			return &o.Links[i]
		}
	}
	return nil
}

// Over returns the link and those it depends on: the parent of a VLAN and the
// members of a bridge or bond.
func (o *Overview) Over(name string) []string {
	out := []string{name}
	for i := 0; i < len(out); i++ {
		for _, l := range o.Links {
			if (l.Master == out[i] || o.Link(out[i]) != nil && o.Link(out[i]).Parent == l.Name) && !slices.Contains(out, l.Name) {
				out = append(out, l.Name)
			}
		}
	}
	return out
}

// Sessions lists SSH connections that a change of name could cut, with the
// link that carries them.
func (o *Overview) Sessions(name string) (out []string) {
	for _, l := range o.Links {
		if len(l.Sessions) > 0 && slices.Contains(o.Over(l.Name), name) {
			for _, s := range l.Sessions {
				out = append(out, fmt.Sprintf("%s over %s", s, l.Name))
			}
		}
	}
	return
}

// System is where the overview is read.
type System struct {
	FS  fsx.FS
	Run execx.Runner
}

func (s System) out(ctx context.Context, name string, args ...string) (string, error) {
	r, err := s.Run.Run(ctx, execx.Cmd{Name: name, Args: args, Timeout: 20 * time.Second, Env: []string{"LC_ALL=C"}})
	return r.Stdout, err
}

// Look reads the state of the network. It needs no special rights.
func (s System) Look(ctx context.Context) (*Overview, error) {
	o := &Overview{}
	b, err := s.out(ctx, "ip", "-j", "-d", "address", "show")
	if err != nil {
		return nil, err
	}
	if o.Links, err = parseLinks(b); err != nil {
		return nil, err
	}
	for _, f := range []string{"-4", "-6"} {
		b, err := s.out(ctx, "ip", "-j", f, "route", "show", "table", "main")
		if err != nil {
			o.Notes = append(o.Notes, "routes: "+err.Error()) // IPv6 can be turned off
			continue
		}
		r, err := parseRoutes(b)
		if err != nil {
			return nil, err
		}
		o.Routes = append(o.Routes, r...)
	}
	for i := range o.Links {
		l := &o.Links[i]
		if l.Kind == "ethernet" && (s.FS.Exists("/sys/class/net/"+l.Name+"/wireless") || s.FS.Exists("/sys/class/net/"+l.Name+"/phy80211")) {
			l.Kind = "wifi"
		}
	}
	s.networkd(ctx, o)
	s.networkManager(ctx, o)
	s.ifupdown(o)
	s.resolver(ctx, o)
	s.sessions(o)
	sort.SliceStable(o.Links, func(i, j int) bool { return o.Links[i].Kind != "loopback" && o.Links[j].Kind == "loopback" })
	return o, nil
}

func parseLinks(s string) ([]Link, error) {
	var raw []struct {
		Name     string   `json:"ifname"`
		Parent   string   `json:"link"`
		Master   string   `json:"master"`
		Flags    []string `json:"flags"`
		MTU      int      `json:"mtu"`
		Type     string   `json:"link_type"`
		Address  string   `json:"address"`
		LinkInfo struct {
			Kind string `json:"info_kind"`
			Data struct {
				ID   int    `json:"id"`
				Mode string `json:"mode"`
			} `json:"info_data"`
		} `json:"linkinfo"`
		Addresses []struct {
			Local     string `json:"local"`
			Length    int    `json:"prefixlen"`
			Scope     string `json:"scope"`
			Dynamic   bool   `json:"dynamic"`
			Tentative bool   `json:"tentative"`
			Failed    bool   `json:"dadfailed"`
			Temporary bool   `json:"temporary"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal(loose(s), &raw); err != nil {
		return nil, fmt.Errorf("the answer of ip cannot be read: %w", err)
	}
	var out []Link
	for _, r := range raw {
		if r.Name == "" {
			continue // ip prints {} for links that another filter left out
		}
		l := Link{Name: r.Name, Up: slices.Contains(r.Flags, "UP"), Carrier: slices.Contains(r.Flags, "LOWER_UP"), MTU: r.MTU, Master: r.Master}
		switch {
		case r.Type == "loopback":
			l.Kind = "loopback"
		case r.LinkInfo.Kind != "":
			l.Kind = r.LinkInfo.Kind
		case r.Type == "ether":
			l.Kind = "ethernet"
		default:
			l.Kind = r.Type
		}
		if r.Type == "ether" {
			l.MAC = r.Address
		}
		switch l.Kind {
		case "vlan":
			l.Parent, l.VLAN = r.Parent, r.LinkInfo.Data.ID
		case "bond":
			l.BondMode = r.LinkInfo.Data.Mode
		}
		for _, a := range r.Addresses {
			ip, err := netip.ParseAddr(a.Local)
			if err != nil || ip.Is6() && a.Scope == "link" || a.Temporary {
				continue // these come and go by themselves
			}
			l.Addresses = append(l.Addresses, Address{netip.PrefixFrom(ip, a.Length), a.Dynamic, a.Tentative, a.Failed})
		}
		out = append(out, l)
	}
	return out, nil
}

// loose accepts that ip prints nothing instead of an empty list.
func loose(s string) []byte {
	if strings.TrimSpace(s) == "" {
		return []byte("[]")
	}
	return []byte(s)
}

func parseRoutes(s string) ([]Route, error) {
	var raw []struct {
		Dst      string `json:"dst"`
		Gateway  string `json:"gateway"`
		Dev      string `json:"dev"`
		Protocol string `json:"protocol"`
		Metric   int    `json:"metric"`
		Type     string `json:"type"`
		Hops     []struct {
			Gateway string `json:"gateway"`
			Dev     string `json:"dev"`
		} `json:"nexthops"`
	}
	if err := json.Unmarshal(loose(s), &raw); err != nil {
		return nil, fmt.Errorf("the answer of ip cannot be read: %w", err)
	}
	var out []Route
	for _, r := range raw {
		if strings.HasPrefix(r.Dst, "fe80::") || strings.HasPrefix(r.Dst, "ff00::") || r.Type != "" && r.Type != "unicast" {
			continue
		}
		x := Route{To: r.Dst, Via: r.Gateway, Device: r.Dev, Metric: r.Metric, Origin: r.Protocol}
		if len(r.Hops) == 0 {
			out = append(out, x)
		}
		for _, h := range r.Hops {
			x.Via, x.Device = h.Gateway, h.Dev
			out = append(out, x)
		}
	}
	return out, nil
}

// claim names m as controlling l. The first claim wins, but a general rule
// that came with the system does not win against real settings.
func claim(l *Link, m, profile, source string) {
	if l.Manager == Networkd && m != Networkd && !strings.HasPrefix(l.Source, "/etc/") {
		l.Manager, l.Others = "", append(l.Others, Networkd)
	}
	if l.Manager != "" {
		l.Others = append(l.Others, m)
		return
	}
	l.Manager, l.Profile, l.Source = m, profile, source
}

func (s System) networkd(ctx context.Context, o *Overview) {
	if !s.FS.Exists("/run/systemd/netif/state") {
		return // it does not run
	}
	b, err := s.out(ctx, "networkctl", "list", "--no-pager", "--json=short")
	if err != nil {
		o.Notes = append(o.Notes, "networkd: "+err.Error())
		return
	}
	var raw struct {
		Interfaces []struct {
			Name, AdministrativeState, NetworkFile string
		}
	}
	if err := json.Unmarshal([]byte(b), &raw); err != nil {
		o.Notes = append(o.Notes, "networkd: "+err.Error())
		return
	}
	for _, i := range raw.Interfaces {
		l := o.Link(i.Name)
		if l == nil || i.NetworkFile == "" || i.AdministrativeState == "unmanaged" {
			continue
		}
		o.Networkd = true
		if id, ok := strings.CutPrefix(path.Base(i.NetworkFile), "10-netplan-"); ok && strings.HasPrefix(i.NetworkFile, "/run/") {
			claim(l, Netplan, strings.TrimSuffix(id, ".network"), "/etc/netplan")
		} else {
			claim(l, Networkd, "", i.NetworkFile)
		}
	}
}

// split cuts a line of nmcli's terse output, where \: is a colon.
func split(l string) (out []string) {
	var b strings.Builder
	for i := 0; i < len(l); i++ {
		switch {
		case l[i] == '\\' && i+1 < len(l):
			i++
			b.WriteByte(l[i])
		case l[i] == ':':
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteByte(l[i])
		}
	}
	return append(out, b.String())
}

func (s System) nmcli(ctx context.Context, fields string, args ...string) ([][]string, error) {
	b, err := s.out(ctx, "nmcli", append([]string{"--terse", "--colors", "no", "--fields", fields}, args...)...)
	if err != nil {
		return nil, err
	}
	var out [][]string
	for _, l := range strings.Split(strings.TrimRight(b, "\n"), "\n") {
		if x := split(l); len(x) == strings.Count(fields, ",")+1 {
			out = append(out, x)
		}
	}
	return out, nil
}

func (s System) networkManager(ctx context.Context, o *Overview) {
	if _, err := s.Run.Look("nmcli"); err != nil || !s.FS.Exists("/run/NetworkManager") {
		return
	}
	devs, err := s.nmcli(ctx, "DEVICE,TYPE,STATE,CONNECTION,CON-UUID", "device")
	if err != nil {
		return // it is installed but does not run
	}
	o.NM = true
	conns, err := s.nmcli(ctx, "NAME,UUID,TYPE,DEVICE,FILENAME", "connection")
	if err != nil {
		o.Notes = append(o.Notes, "NetworkManager: "+err.Error())
	}
	for _, c := range conns {
		o.Profiles = append(o.Profiles, Profile{c[0], c[1], strings.TrimPrefix(strings.TrimPrefix(c[2], "802-11-"), "802-3-"), c[3], c[4]})
	}
	if b, err := s.out(ctx, "nmcli", "--terse", "--colors", "no", "--fields", "GENERAL.DEVICE,IP4.DNS,IP6.DNS", "device", "show"); err == nil {
		var l *Link
		for _, x := range strings.Split(b, "\n") {
			if k, v, _ := strings.Cut(strings.ReplaceAll(x, `\:`, ":"), ":"); k == "GENERAL.DEVICE" {
				l = o.Link(v)
			} else if l != nil && strings.Contains(k, ".DNS[") {
				l.Idle = append(l.Idle, v)
			}
		}
	}
	for _, d := range devs {
		l := o.Link(d[0])
		// "connected (externally)" means that it only watches.
		if l == nil || d[2] == "unmanaged" || strings.Contains(d[2], "externally") {
			continue
		}
		file := ""
		for _, p := range o.Profiles {
			if p.UUID == d[4] {
				file = p.File
			}
		}
		if id, ok := strings.CutPrefix(path.Base(file), "netplan-"); ok && strings.HasPrefix(file, "/run/") {
			id = strings.TrimSuffix(id, ".nmconnection")
			if l.Manager == Netplan {
				l.Others = append(l.Others, NetworkManager)
				continue
			}
			claim(l, Netplan, id, "/etc/netplan")
			l.UUID = d[4]
			continue
		}
		claim(l, NetworkManager, d[3], file)
		if l.Manager == NetworkManager {
			l.UUID = d[4]
		}
	}
}

func (s System) ifupdown(o *Overview) {
	if _, err := s.Run.Look("ifup"); err != nil {
		return
	}
	for _, st := range readInterfaces(s.FS).stanzas {
		if l := o.Link(st.name); st.kind == "iface" && l != nil && l.Kind != "loopback" && l.Manager != Ifupdown && !slices.Contains(l.Others, Ifupdown) {
			claim(l, Ifupdown, st.name, st.file)
		}
	}
}

func (s System) resolver(ctx context.Context, o *Overview) {
	o.Resolver = "/etc/resolv.conf"
	conf := s.FS.ReadString("/etc/resolv.conf")
	read := func(text string) (dns, search []string) {
		for _, l := range strings.Split(text, "\n") {
			if f := strings.Fields(l); len(f) > 1 && f[0] == "nameserver" {
				dns = append(dns, f[1])
			} else if len(f) > 1 && (f[0] == "search" || f[0] == "domain") {
				search = f[1:]
			}
		}
		return
	}
	var search []string
	o.DNS, search = read(conf)
	if slices.Contains(o.DNS, "127.0.0.53") {
		o.Resolver = "systemd-resolved"
		if d, _ := read(s.FS.ReadString("/run/systemd/resolve/resolv.conf")); len(d) > 0 {
			o.DNS = d
		}
		for _, what := range []string{"dns", "domain"} {
			b, err := s.out(ctx, "resolvectl", "--no-pager", what)
			if err != nil {
				o.Notes = append(o.Notes, "DNS of the links: "+err.Error())
				return
			}
			for name, v := range parseResolvectl(b) {
				if l := o.Link(name); l != nil && what == "dns" {
					l.DNS = v
				} else if l != nil {
					l.Search = v
				}
			}
		}
		return
	}
	// Without it there is one list for all links. It belongs to the link with
	// the default route.
	if r := o.Default(); r != nil {
		if l := o.Link(r.Device); l != nil {
			l.DNS, l.Search = o.DNS, search
		}
	}
}

// Default is the default route used first, or nil.
func (o *Overview) Default() *Route {
	var best *Route
	for i, r := range o.Routes {
		if r.To == "default" && (best == nil || r.Metric < best.Metric) {
			best = &o.Routes[i]
		}
	}
	return best
}

// parseResolvectl reads lines such as "Link 2 (eth0): 192.0.2.1 192.0.2.2".
func parseResolvectl(s string) map[string][]string {
	out := map[string][]string{}
	for _, l := range strings.Split(s, "\n") {
		head, rest, ok := strings.Cut(l, "):")
		_, name, ok2 := strings.Cut(head, "(")
		if ok && ok2 && strings.HasPrefix(l, "Link ") {
			out[name] = strings.Fields(rest)
		}
	}
	return out
}

// sessions finds open connections to the SSH server in the kernel's table.
func (s System) sessions(o *Overview) {
	ports := guard.SSHPorts(s.FS)
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		for i, l := range strings.Split(s.FS.ReadString(p), "\n") {
			f := strings.Fields(l)
			if i == 0 || len(f) < 4 || f[3] != "01" { // 01: established
				continue
			}
			local, err1 := socket(f[1])
			remote, err2 := socket(f[2])
			if err1 != nil || err2 != nil || !slices.Contains(ports, int(local.Port())) {
				continue
			}
			for j := range o.Links {
				for _, a := range o.Links[j].Addresses {
					if x := &o.Links[j]; a.Prefix.Addr() == local.Addr() && !slices.Contains(x.Sessions, remote.Addr().String()) {
						x.Sessions = append(x.Sessions, remote.Addr().String())
					}
				}
			}
		}
	}
}

// socket decodes an address of /proc/net/tcp: 32-bit words in the order of
// the processor, which is little-endian wherever DAST runs.
func socket(s string) (netip.AddrPort, error) {
	a, p, _ := strings.Cut(s, ":")
	b, err := hex.DecodeString(a)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for i := 0; i+4 <= len(b); i += 4 {
		binary.BigEndian.PutUint32(b[i:], binary.LittleEndian.Uint32(b[i:]))
	}
	ip, ok := netip.AddrFromSlice(b)
	port, err := strconv.ParseUint(p, 16, 16)
	if !ok || err != nil {
		return netip.AddrPort{}, fmt.Errorf("invalid address %q", s)
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)), nil
}
