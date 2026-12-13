package network

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/validation"
)

// How a link gets its addresses.
const (
	Auto   = "auto"   // DHCP, and for IPv6 also the router
	Manual = "manual" // fixed addresses
	Off    = "off"
)

// Kinds of links that DAST can create.
const (
	VLAN   = "vlan"
	Bridge = "bridge"
	Bond   = "bond"
)

// BondModes that work without a word about them on the other side come first.
var BondModes = []string{"active-backup", "balance-alb", "802.3ad", "balance-rr", "balance-xor"}

// Family is the configuration of IPv4 or IPv6.
type Family struct {
	Method    string   `json:"method"`
	Addresses []string `json:"addresses,omitempty"` // with prefix length
	Gateway   string   `json:"gateway,omitempty"`
}

// StaticRoute is a fixed route.
type StaticRoute struct {
	To     string `json:"to"`
	Via    string `json:"via"`
	Metric int    `json:"metric,omitempty"`
}

// Settings describe one link, whichever program controls it.
type Settings struct {
	Name string `json:"name"`
	// Kind is set for a link that exists only in software.
	Kind    string        `json:"kind,omitempty"`
	Parent  string        `json:"parent,omitempty"`
	ID      int           `json:"id,omitempty"`
	Members []string      `json:"members,omitempty"`
	Mode    string        `json:"mode,omitempty"`
	STP     bool          `json:"stp,omitempty"`
	IPv4    Family        `json:"ipv4"`
	IPv6    Family        `json:"ipv6"`
	DNS     []string      `json:"dns,omitempty"`
	Search  []string      `json:"search,omitempty"`
	Routes  []StaticRoute `json:"routes,omitempty"`
}

// The kernel allows more, but every manager has trouble with the rest.
var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)

// ValidName checks the name of a new link.
func ValidName(s string) error {
	if !nameRE.MatchString(s) || s == "lo" || s == "all" || s == "default" {
		return fmt.Errorf("%q cannot be the name of a link: use up to 15 letters, digits, dots, dashes and underscores", s)
	}
	return nil
}

// ValidAddress checks an address with its prefix length, such as 192.0.2.5/24.
func ValidAddress(s string) error {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return fmt.Errorf("%q is not an address with a prefix length, such as 192.0.2.5/24", s)
	}
	a := p.Addr()
	switch {
	case a.IsUnspecified(), a.IsMulticast(), a.IsLoopback(), a.Is4In6(), p.Bits() == 0, a.Zone() != "":
		return fmt.Errorf("%s cannot be the address of a computer", s)
	case a.Is4() && p.Bits() < 31 && a == p.Masked().Addr():
		return fmt.Errorf("%s is the address of the network itself", s)
	case a.Is4() && p.Bits() < 31 && a == broadcast(p):
		return fmt.Errorf("%s is the broadcast address of its network", s)
	}
	return nil
}

func broadcast(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom4(b)
}

func (f Family) validate(what string, v4 bool) error {
	wrong := func(a netip.Addr) bool { return a.Is4() != v4 }
	switch f.Method {
	case Auto, Off:
		if f.Method == Off && len(f.Addresses) > 0 {
			return fmt.Errorf("%s is off, so it cannot have addresses", what)
		}
		if f.Gateway != "" {
			return fmt.Errorf("%s: a gateway can only be set together with fixed addresses", what)
		}
	case Manual:
		if len(f.Addresses) == 0 {
			return fmt.Errorf("%s: at least one address is needed", what)
		}
	default:
		return fmt.Errorf("%s: unknown method %q", what, f.Method)
	}
	var nets []netip.Prefix
	for _, s := range f.Addresses {
		if err := ValidAddress(s); err != nil {
			return err
		}
		p := netip.MustParsePrefix(s)
		if wrong(p.Addr()) {
			return fmt.Errorf("%s is not an address of %s", s, what)
		}
		if slices.Contains(nets, p) {
			return fmt.Errorf("%s is there twice", s)
		}
		nets = append(nets, p)
	}
	if f.Gateway == "" {
		return nil
	}
	g, err := netip.ParseAddr(f.Gateway)
	if err != nil || wrong(g) || g.Zone() != "" { // a zone may hold anything, even new lines
		return fmt.Errorf("%q is not an address of %s", f.Gateway, what)
	}
	if g.IsLinkLocalUnicast() && g.Is6() {
		return nil
	}
	near := false
	for _, n := range nets {
		if n.Addr() == g {
			return fmt.Errorf("the gateway %s is the address of this computer itself", g)
		}
		near = near || n.Contains(g)
	}
	if !near {
		return fmt.Errorf("the gateway %s is in none of the networks of this link, so it could not be reached", g)
	}
	return nil
}

// Validate checks everything that needs no look at the computer.
func (s Settings) Validate() error {
	if err := ValidName(s.Name); err != nil {
		return err
	}
	switch s.Kind {
	case "":
		if s.Parent != "" || s.ID != 0 || len(s.Members) > 0 || s.Mode != "" || s.STP {
			return errors.New("these settings belong to a VLAN, bridge or bond")
		}
	case VLAN:
		if s.ID < 1 || s.ID > 4094 {
			return errors.New("the number of a VLAN must be between 1 and 4094")
		}
		if err := ValidName(s.Parent); err != nil {
			return err
		}
		if s.Parent == s.Name || len(s.Members) > 0 || s.Mode != "" || s.STP {
			return errors.New("a VLAN needs another link below it and has no members")
		}
	case Bridge, Bond:
		if s.Parent != "" || s.ID != 0 {
			return errors.New("only a VLAN has a number and a link below it")
		}
		if s.Kind == Bond && (len(s.Members) == 0 || !slices.Contains(BondModes, s.Mode) || s.STP) {
			return errors.New("a bond needs members and a known mode")
		}
		if s.Kind == Bridge && s.Mode != "" {
			return errors.New("a bridge has no mode")
		}
		for i, m := range s.Members {
			if err := ValidName(m); err != nil {
				return err
			}
			if m == s.Name || slices.Contains(s.Members[:i], m) {
				return fmt.Errorf("%s cannot be a member twice or of itself", m)
			}
		}
	default:
		return fmt.Errorf("unknown kind %q", s.Kind)
	}
	if err := s.IPv4.validate("IPv4", true); err != nil {
		return err
	}
	if err := s.IPv6.validate("IPv6", false); err != nil {
		return err
	}
	for _, d := range s.DNS {
		if a, err := netip.ParseAddr(d); err != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
			return fmt.Errorf("%q is not the address of a DNS server", d)
		}
	}
	for _, d := range s.Search {
		if err := validation.Hostname(d); err != nil {
			return fmt.Errorf("search domain: %w", err)
		}
	}
	for _, r := range s.Routes {
		to, err := netip.ParsePrefix(r.To)
		if err != nil || to != to.Masked() || to.Bits() == 0 {
			return fmt.Errorf("%q is not a network, such as 192.0.2.0/24. The default route is set as gateway", r.To)
		}
		via, err := netip.ParseAddr(r.Via)
		if err != nil || via.Is4() != to.Addr().Is4() || via.Zone() != "" {
			return fmt.Errorf("the route to %s needs the address of a router of the same kind", r.To)
		}
		if r.Metric < 0 || r.Metric > 1<<30 {
			return errors.New("the priority of a route must not be negative")
		}
		if f := s.family(via); f.Method == Manual && !via.IsLinkLocalUnicast() && !slices.ContainsFunc(f.Addresses, func(a string) bool { return netip.MustParsePrefix(a).Contains(via) }) {
			return fmt.Errorf("the router %s is in none of the networks of this link", r.Via)
		} else if f.Method == Off {
			return fmt.Errorf("the route to %s needs an address of the same kind", r.To)
		}
	}
	return nil
}

func (s Settings) family(a netip.Addr) Family {
	if a.Is4() {
		return s.IPv4
	}
	return s.IPv6
}

// of returns those addresses that are IPv4, or those that are not.
func of(l []string, v4 bool) (out []string) {
	for _, s := range l {
		if strings.Contains(s, ":") != v4 {
			out = append(out, s)
		}
	}
	return
}

// Facts describes the settings for a plan.
func (s Settings) Facts() (out [][2]string) {
	add := func(k, v string) { out = append(out, [2]string{k, v}) }
	switch s.Kind {
	case VLAN:
		add("VLAN", fmt.Sprintf("number %d on %s", s.ID, s.Parent))
	case Bridge:
		add("Bridge", "members: "+orNone(strings.Join(s.Members, ", ")))
	case Bond:
		add("Bond", s.Mode+", members: "+strings.Join(s.Members, ", "))
	}
	family := func(name string, f Family, auto string) {
		v := map[string]string{Auto: auto, Off: "switched off", Manual: ""}[f.Method]
		if len(f.Addresses) > 0 {
			v = strings.TrimPrefix(v+", "+strings.Join(f.Addresses, ", "), ", ")
		}
		if f.Gateway != "" {
			v += ", gateway " + f.Gateway
		}
		add(name, v)
	}
	family("IPv4", s.IPv4, "from the network (DHCP)")
	family("IPv6", s.IPv6, "from the network (router, DHCP)")
	dns := strings.Join(s.DNS, ", ")
	if dns == "" {
		dns = "from the network, if it offers any"
	}
	add("DNS servers", dns)
	if len(s.Search) > 0 {
		add("Search domains", strings.Join(s.Search, ", "))
	}
	for _, r := range s.Routes {
		v := "through " + r.Via
		if r.Metric > 0 {
			v += fmt.Sprintf(", priority %d", r.Metric)
		}
		add("Route to "+r.To, v)
	}
	return
}
