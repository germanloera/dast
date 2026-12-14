package docker

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/network"
	"github.com/germanloera/dast/internal/operation"
)

// Range is a range of addresses that something uses already.
type Range struct {
	Prefix netip.Prefix `json:"prefix"`
	What   string       `json:"what"`
	// Live ranges are in the kernel, where Docker looks for them as well.
	Live bool `json:"live,omitempty"`
}

// defaultPools are the ranges that Docker takes networks from by itself.
func defaultPools() (out []Pool) {
	for i := 17; i < 32; i++ {
		out = append(out, Pool{fmt.Sprintf("172.%d.0.0/16", i), 16})
	}
	return append(out, Pool{"192.168.0.0/16", 20})
}

// ranges lists what is in use, so that Docker does not take it: links and
// routes, networks of libvirt even while they are switched off, the other ends
// of SSH connections, DNS servers and the networks of Docker. Without the
// complete list no range can be called free, so every failure is an error.
func ranges(ctx context.Context, env *operation.Env, nets []Network) ([]Range, error) {
	var out []Range
	live := false
	add := func(p netip.Prefix, what string) {
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		// Such wide routes mean "everything else", not a network.
		if p = p.Masked(); p.IsValid() && p.Bits() >= 7 && !p.Addr().IsLoopback() && !p.Addr().IsLinkLocalUnicast() && !p.Addr().IsMulticast() {
			out = append(out, Range{p, what, live})
		}
	}
	own := map[string]bool{}
	for _, n := range nets {
		if n.Link != "" {
			own[n.Link] = true
		}
		for _, s := range n.Subnets {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("the range %q of the network %s cannot be read", s, n.Name)
			}
			add(p, "the Docker network "+n.Name)
		}
	}
	// What is left of networks that Docker no longer has.
	left := func(link string) bool { return own[link] || link == "docker0" }
	o, err := network.System{FS: env.FS, Run: env.Run}.Look(ctx)
	if err != nil {
		return nil, err
	}
	for _, l := range o.Links {
		for _, a := range l.Addresses {
			if live = true; !left(l.Name) {
				add(a.Prefix, "the link "+l.Name)
			}
		}
		live = false
		for _, s := range l.Sessions {
			if a, err := netip.ParseAddr(s); err == nil {
				add(netip.PrefixFrom(a, a.BitLen()), "an SSH connection from there")
			}
		}
	}
	for _, d := range o.DNS {
		if a, err := netip.ParseAddr(d); err == nil {
			add(netip.PrefixFrom(a, a.BitLen()), "a DNS server")
		}
	}
	for _, f := range []string{"-4", "-6"} {
		r, err := env.Run.Run(ctx, execx.Cmd{Name: "ip", Args: []string{"-j", f, "route", "show", "table", "all"}, Timeout: 20 * time.Second})
		if err != nil && f == "-6" {
			continue // IPv6 can be turned off
		} else if err != nil {
			return nil, err
		}
		var raw []struct{ Dst, Dev, Type string }
		if s := strings.TrimSpace(r.Stdout); s != "" {
			if err := json.Unmarshal([]byte(s), &raw); err != nil {
				return nil, fmt.Errorf("the routes cannot be read: %w", err)
			}
		}
		live = true
		for _, x := range raw {
			if left(x.Dev) || x.Type != "" && x.Type != "unicast" || x.Dst == "default" {
				continue
			}
			p, err := netip.ParsePrefix(x.Dst)
			if err != nil {
				a, err := netip.ParseAddr(x.Dst)
				if err != nil {
					continue
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			add(p, "a route over "+x.Dev)
		}
	}
	live = false
	v, err := libvirt(env)
	if err != nil {
		return nil, err
	}
	for _, r := range v {
		add(r.Prefix, r.What)
	}
	return out, nil
}

// Used lists the ranges of addresses that are in use on this computer, for
// those who make other networks. Networks of a Docker that is switched off
// would be missed, so that is an error.
func Used(ctx context.Context, env *operation.Env) ([]Range, error) {
	v, err := look(ctx, env, false)
	if err != nil {
		return nil, err
	}
	if v.Known && !v.Podman && v.Engine == nil && env.FS.Exists(root+"/network") {
		return nil, errors.New("Docker does not run, so the addresses of its networks are unknown. Start Docker first")
	}
	return ranges(ctx, env, v.Networks)
}

// libvirt reads its network definitions. Asking libvirt would start it.
func libvirt(env *operation.Env) (out []Range, err error) {
	for _, f := range env.FS.Glob("/etc/libvirt/qemu/networks/*.xml") {
		b, err := env.FS.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var n struct {
			Name string `xml:"name"`
			IPs  []struct {
				Address string `xml:"address,attr"`
				Netmask string `xml:"netmask,attr"`
				Prefix  int    `xml:"prefix,attr"`
				Family  string `xml:"family,attr"`
			} `xml:"ip"`
		}
		if err := xml.Unmarshal(b, &n); err != nil {
			return nil, fmt.Errorf("%s cannot be read: %w", f, err)
		}
		for _, i := range n.IPs {
			a, err := netip.ParseAddr(i.Address)
			if err != nil {
				return nil, fmt.Errorf("%s has an address that cannot be read", f)
			}
			bits := i.Prefix
			if i.Netmask != "" {
				m := net.ParseIP(i.Netmask).To4()
				if m == nil {
					return nil, fmt.Errorf("%s has a netmask that cannot be read", f)
				}
				bits, _ = net.IPMask(m).Size()
			}
			if bits == 0 {
				bits = map[bool]int{true: 24, false: 64}[a.Is4()] // the defaults of libvirt by class
			}
			out = append(out, Range{Prefix: netip.PrefixFrom(a, bits), What: "the libvirt network " + n.Name})
		}
	}
	return out, nil
}

// conflict finds what already uses a range.
func conflict(p netip.Prefix, used []Range) (Range, bool) {
	for _, u := range used {
		if u.Prefix.Overlaps(p) {
			return u, true
		}
	}
	return Range{}, false
}

// parseSubnet checks a range for a network of containers.
func parseSubnet(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		return p, fmt.Errorf("%q is not a range of addresses such as 172.20.0.0/24", s)
	case !p.Addr().Is4():
		return p, errors.New("DAST makes only IPv4 networks")
	case p != p.Masked():
		return p, fmt.Errorf("%s is not a range; did you mean %s?", s, p.Masked())
	case p.Bits() < 12 || p.Bits() > 29:
		return p, errors.New("the size must be from /12 to /29")
	case !p.Addr().IsPrivate():
		return p, errors.New("use private addresses: 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16. Others belong to somebody on the internet")
	}
	return p, nil
}

// ValidSubnet checks a range for a network of containers.
func ValidSubnet(s string) error { _, err := parseSubnet(s); return err }

// freeSubnet suggests a range that nothing uses.
func freeSubnet(used []Range, pools []Pool) (netip.Prefix, error) {
	for _, l := range pools {
		base, err := netip.ParsePrefix(l.Base)
		if err != nil || !base.Addr().Is4() {
			continue
		}
		a := base.Masked().Addr().As4()
		start := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
		for i := range uint32(1) << min(l.Size-base.Bits(), 12) {
			n := start + i<<(32-l.Size)
			p := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}), l.Size)
			if _, taken := conflict(p, used); !taken {
				return p, nil
			}
		}
	}
	return netip.Prefix{}, errors.New("no free range of addresses was found; enter one")
}

// hidden lists ranges in the usual pools of Docker that are in use although
// Docker does not notice it, and the pools without them.
func hidden(used []Range) (taken []Range, free []Pool) {
	used = slices.DeleteFunc(slices.Clone(used), func(r Range) bool { return r.Live })
	for _, l := range defaultPools() {
		if u, hit := conflict(netip.MustParsePrefix(l.Base), used); !hit {
			free = append(free, l)
		} else if !slices.Contains(taken, u) {
			taken = append(taken, u)
		}
	}
	return
}
