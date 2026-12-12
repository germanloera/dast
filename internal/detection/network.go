package detection

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Network describes links, routing, name resolution and who manages them.
type Network struct {
	Interfaces []Interface `json:"interfaces"`
	Gateways   []Gateway   `json:"gateways"`
	DNS        []string    `json:"dns"`
	Search     []string    `json:"search,omitempty"`
	Resolver   string      `json:"resolver"`
	Managers   []Manager   `json:"managers"`
}

// Interface is a network link.
type Interface struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`
	State     string   `json:"state"`
	MAC       string   `json:"mac,omitempty"`
	MTU       int      `json:"mtu"`
	Driver    string   `json:"driver,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
}

// Gateway is a default route.
type Gateway struct {
	Address   string `json:"address"`
	Interface string `json:"interface"`
	Metric    uint64 `json:"metric"`
}

// Manager is a network configuration system found on this machine.
type Manager struct {
	Name   string `json:"name"`
	Active bool   `json:"active"`
	Detail string `json:"detail,omitempty"`
}

func probeNetwork(ctx context.Context, h *Host) (Network, Check) {
	c := Check{Status: OK}
	var n Network
	ifs, err := h.Interfaces()
	if err != nil {
		c.fail("interfaces", err)
	}
	for _, i := range ifs {
		p := "/sys/class/net/" + i.Name
		i.State = h.FS.ReadString(p + "/operstate")
		if l, err := h.FS.Readlink(p + "/device/driver"); err == nil {
			i.Driver = path.Base(l)
		}
		i.Kind = ifKind(h, p, i)
		n.Interfaces = append(n.Interfaces, i)
	}
	n.Gateways = append(gateways4(h.FS.ReadString("/proc/net/route")), gateways6(h.FS.ReadString("/proc/net/ipv6_route"))...)
	sort.SliceStable(n.Gateways, func(a, b int) bool { return n.Gateways[a].Metric < n.Gateways[b].Metric })

	n.Resolver = "resolv.conf"
	n.DNS, n.Search = parseResolv(h.FS.ReadString("/etc/resolv.conf"))
	if slices.Contains(n.DNS, "127.0.0.53") {
		n.Resolver = "systemd-resolved"
		// This file lists the servers behind the local stub.
		if dns, search := parseResolv(h.FS.ReadString("/run/systemd/resolve/resolv.conf")); len(dns) > 0 {
			n.DNS, n.Search = dns, search
		}
	}
	units, note := h.units(ctx, unitQuery{"NetworkManager", "NetworkManager"}, unitQuery{"systemd-networkd", "systemd-network"}, unitQuery{"networking", ""})
	if note != "" {
		c.note("%s", note)
	}
	if u := units["NetworkManager"]; u.Installed {
		n.Managers = append(n.Managers, Manager{"NetworkManager", u.Active, ""})
	}
	if files := append(h.FS.Glob("/etc/netplan/*.yaml"), h.FS.Glob("/run/netplan/*.yaml")...); len(files) > 0 {
		n.Managers = append(n.Managers, Manager{"netplan", true, fmt.Sprintf("%d configuration files", len(files))})
	}
	if u := units["systemd-networkd"]; u.Active || len(h.FS.Glob("/etc/systemd/network/*.network")) > 0 {
		n.Managers = append(n.Managers, Manager{"systemd-networkd", u.Active, ""})
	}
	if ifaces := ifupdown(h); len(ifaces) > 0 {
		n.Managers = append(n.Managers, Manager{"ifupdown", h.HasTool("ifup"), "configures " + strings.Join(ifaces, ", ")})
	}
	return n, c
}

func ifKind(h *Host, p string, i Interface) string {
	switch {
	case i.Name == "lo":
		return "loopback"
	case h.FS.Exists(p + "/wireless"), h.FS.Exists(p + "/phy80211"):
		return "wireless"
	case h.FS.Exists(p + "/bridge"):
		return "bridge"
	case h.FS.Exists(p + "/bonding"):
		return "bond"
	case h.FS.Exists(p + "/tun_flags"):
		return "tunnel"
	}
	if t := keyValues(h.FS.ReadString(p + "/uevent"))["DEVTYPE"]; t != "" {
		return t
	}
	if h.FS.Exists(p + "/device") {
		return "ethernet"
	}
	return "virtual"
}

func gateways4(s string) (out []Gateway) {
	for i, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if i == 0 || len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, _ := strconv.ParseUint(f[3], 16, 32)
		if flags&1 == 0 { // route is not up
			continue
		}
		a, err := kernelAddr(f[2])
		if err != nil {
			continue
		}
		g := Gateway{Interface: f[0], Address: a.String()}
		if flags&2 == 0 {
			g.Address = "directly connected"
		}
		g.Metric, _ = strconv.ParseUint(f[6], 10, 32)
		out = append(out, g)
	}
	return
}

func gateways6(s string) (out []Gateway) {
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		// destination, prefix, source, prefix, next hop, metric, refs, use, flags, device
		if len(f) < 10 || f[1] != "00" || strings.Trim(f[0], "0") != "" || strings.Trim(f[4], "0") == "" {
			continue
		}
		b, err := hex.DecodeString(f[4])
		if err != nil {
			continue
		}
		a, ok := netip.AddrFromSlice(b)
		if !ok {
			continue
		}
		m, _ := strconv.ParseUint(f[5], 16, 64)
		out = append(out, Gateway{Address: a.String(), Interface: f[9], Metric: m})
	}
	return
}

// kernelAddr decodes an address from /proc/net, stored as little-endian
// 32-bit words on all architectures DAST is built for.
func kernelAddr(s string) (netip.Addr, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b)%4 != 0 {
		return netip.Addr{}, fmt.Errorf("invalid address %q", s)
	}
	for i := 0; i < len(b); i += 4 {
		slices.Reverse(b[i : i+4])
	}
	a, ok := netip.AddrFromSlice(b)
	if !ok {
		return a, fmt.Errorf("invalid address %q", s)
	}
	return a.Unmap(), nil
}

func parseResolv(s string) (dns, search []string) {
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "nameserver":
			dns = append(dns, f[1])
		case "search", "domain":
			search = f[1:]
		}
	}
	return
}

// ifupdown returns the interfaces, other than loopback, that are configured
// in /etc/network/interfaces and interfaces.d.
func ifupdown(h *Host) []string {
	var out []string
	for _, p := range append([]string{"/etc/network/interfaces"}, h.FS.Glob("/etc/network/interfaces.d/*")...) {
		for _, l := range strings.Split(h.FS.ReadString(p), "\n") {
			if f := strings.Fields(l); len(f) >= 4 && f[0] == "iface" && f[1] != "lo" && !slices.Contains(out, f[1]) {
				out = append(out, f[1])
			}
		}
	}
	return out
}

// Port is a listening TCP socket or a bound UDP socket.
type Port struct {
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     uint16 `json:"port"`
	UID      string `json:"uid"`
	Process  string `json:"process,omitempty"`
}

// Local reports whether the port is reachable only from this machine.
func (p Port) Local() bool {
	a, err := netip.ParseAddr(p.Address)
	return err == nil && a.IsLoopback()
}

func probePorts(ctx context.Context, h *Host) ([]Port, Check) {
	c := Check{Status: OK}
	type key struct {
		proto, addr string
		port        uint16
	}
	found := map[key]Port{}
	inodes := map[string][]key{}
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		b, err := h.FS.ReadFile("/proc/net/" + proto)
		if err != nil {
			if !strings.HasSuffix(proto, "6") { // IPv6 can be turned off
				c.fail(proto, err)
			}
			continue
		}
		want := "0A" // listening
		if strings.HasPrefix(proto, "udp") {
			want = "07" // bound, not connected
		}
		for i, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if i == 0 || len(f) < 10 || f[3] != want {
				continue
			}
			ah, ph, _ := strings.Cut(f[1], ":")
			a, err := kernelAddr(ah)
			n, err2 := strconv.ParseUint(ph, 16, 16)
			if err != nil || err2 != nil {
				continue
			}
			k := key{strings.TrimSuffix(proto, "6"), a.String(), uint16(n)}
			found[k] = Port{Protocol: k.proto, Address: k.addr, Port: k.port, UID: f[7]}
			inodes["socket:["+f[9]+"]"] = append(inodes["socket:["+f[9]+"]"], k)
		}
	}
	for _, p := range h.FS.Glob("/proc/[0-9]*") {
		if ctx.Err() != nil {
			break
		}
		fds, err := h.FS.ReadDir(p + "/fd")
		if err != nil {
			continue
		}
		for _, fd := range fds {
			l, err := h.FS.Readlink(p + "/fd/" + fd.Name())
			if err != nil || inodes[l] == nil {
				continue
			}
			for _, k := range inodes[l] {
				e := found[k]
				// Several programs can share a port, for example for mDNS.
				if n := h.FS.ReadString(p + "/comm"); e.Process == "" {
					e.Process = n
				} else if !slices.Contains(strings.Split(e.Process, ", "), n) {
					e.Process += ", " + n
				}
				found[k] = e
			}
		}
	}
	var out []Port
	unnamed := 0
	for _, p := range found {
		if p.Process == "" {
			unnamed++
		}
		out = append(out, p)
	}
	if unnamed > 0 {
		c.note("the program behind %d of %d ports is visible only to root", unnamed, len(out))
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Address < b.Address
	})
	return out, c
}
