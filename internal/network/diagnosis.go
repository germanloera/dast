package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/germanloera/dast/internal/packages/sources"
)

// Finding is one step of the diagnosis.
type Finding struct {
	What   string
	OK     bool
	Detail string
	// Hint says what to look at if the step failed.
	Hint string
}

// Probe is how the diagnosis reaches other computers. Tests replace it.
type Probe struct {
	Dial   func(ctx context.Context, address string) error
	Lookup func(ctx context.Context, host string) ([]string, error)
}

// RealProbe uses the network.
func RealProbe() Probe {
	return Probe{
		Dial: func(ctx context.Context, address string) error {
			c, err := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp", address)
			if err == nil {
				c.Close()
			}
			return err
		},
		Lookup: func(ctx context.Context, host string) ([]string, error) {
			ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			return net.DefaultResolver.LookupHost(ctx, host)
		},
	}
}

// Target is the server whose reachability counts: the configured source of
// packages, or the proxy that APT uses.
type Target struct{ Host, Port, Why string }

// Target finds it.
func (s System) Target(ctx context.Context) Target {
	if b, err := s.out(ctx, "apt-config", "dump", "--format", "%f=%v%n", "Acquire::http::Proxy", "Acquire::https::Proxy"); err == nil {
		for _, l := range strings.Split(b, "\n") {
			if _, v, ok := strings.Cut(l, "="); ok {
				if t, ok := target(v, "the proxy of APT"); ok {
					return t
				}
			}
		}
	}
	if files, err := sources.Load(s.FS); err == nil {
		for _, f := range files {
			for _, e := range f.Entries {
				if !e.Enabled {
					continue
				}
				for _, u := range e.URIs {
					if t, ok := target(u, "the source of packages"); ok {
						return t
					}
				}
			}
		}
	}
	return Target{"deb.debian.org", "80", "Debian's package server"}
}

func target(s, why string) (Target, bool) {
	u, err := url.Parse(strings.TrimPrefix(strings.TrimPrefix(s, "mirror+"), "tor+"))
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" {
		return Target{}, false
	}
	p := u.Port()
	if p == "" {
		p = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return Target{u.Hostname(), p, why}, true
}

// Diagnose follows the way of a connection step by step and stops where it
// breaks.
func (s System) Diagnose(ctx context.Context, o *Overview, t Target, p Probe) (out []Finding) {
	step := func(what string, ok bool, hint, format string, a ...any) bool {
		f := Finding{What: what, OK: ok, Detail: fmt.Sprintf(format, a...)}
		if !ok {
			f.Hint = hint
		}
		out = append(out, f)
		return ok
	}
	var carrier, address []string
	for _, l := range o.Links {
		if l.Kind == "loopback" || !l.Up {
			continue
		}
		if l.Carrier {
			carrier = append(carrier, l.Name)
		}
		for _, a := range l.Addresses {
			if l.Carrier && !a.Prefix.Addr().IsLinkLocalUnicast() {
				address = append(address, a.Prefix.Addr().String()+" on "+l.Name)
			}
		}
	}
	if !step("Link", len(carrier) > 0, "check the cable or the Wi-Fi connection, and whether the link is switched on", "%s", orNone(strings.Join(carrier, ", "))) {
		return
	}
	if !step("Address", len(address) > 0, "the link has no address: check the DHCP server, or set a fixed address", "%s", orNone(strings.Join(address, ", "))) {
		return
	}
	d := o.Default()
	if d == nil {
		step("Gateway", false, "there is no default route: other networks cannot be reached. Set a gateway", "none")
		return
	}
	if d.Via == "" {
		step("Gateway", true, "", "none needed on %s", d.Device)
	} else if !step("Gateway", s.near(ctx, p, d.Via, d.Device), "the gateway does not answer: check its address and the cable to it", "%s on %s", d.Via, d.Device) {
		return
	}
	ips := []string{t.Host}
	if net.ParseIP(t.Host) == nil {
		var err error
		ips, err = p.Lookup(ctx, t.Host)
		detail := strings.Join(ips, ", ")
		if err != nil {
			detail = err.Error()
		}
		if !step("Names (DNS)", err == nil && len(ips) > 0, "names cannot be resolved. Servers asked: "+orNone(strings.Join(o.DNS, ", ")), "%s: %s", t.Host, orNone(detail)) {
			return
		}
	}
	err := p.Dial(ctx, net.JoinHostPort(t.Host, t.Port))
	detail := "works"
	if err != nil {
		detail = err.Error()
	}
	step("Connection", err == nil, "the gateway works, but this server does not answer. A firewall or the provider may block it", "%s port %s, %s: %s", t.Host, t.Port, t.Why, detail)
	return
}

// near tells whether a neighbour answers. A refused connection is an answer,
// and so is an entry in the table of neighbours.
func (s System) near(ctx context.Context, p Probe, ip, dev string) bool {
	a := ip
	if strings.HasPrefix(ip, "fe80:") {
		a += "%" + dev
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := p.Dial(ctx, net.JoinHostPort(a, "53")); err == nil || errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	b, err := s.out(context.WithoutCancel(ctx), "ip", "-j", "neighbour", "show", "to", ip, "dev", dev)
	if err != nil {
		return false
	}
	var n []struct {
		State []string `json:"state"`
	}
	if json.Unmarshal(loose(b), &n) != nil {
		return false
	}
	for _, x := range n {
		for _, st := range []string{"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT"} {
			if slices.Contains(x.State, st) {
				return true
			}
		}
	}
	return false
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
