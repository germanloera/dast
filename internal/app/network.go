package app

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/network"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/validation"
)

func (a *App) net() network.System { return network.System{FS: a.Host.FS, Run: a.Host.Run} }

func (a *App) lookNetwork() (*network.Overview, bool) { return load(a, "Reading", a.net().Look) }

var kindNames = map[string]string{"ethernet": "network card", "wifi": "Wi-Fi", "vlan": "VLAN", "bridge": "bridge", "bond": "bond"}

func kindName(k string) string {
	if n := kindNames[k]; n != "" {
		return n
	}
	return k
}

func linkState(l network.Link) string {
	switch {
	case !l.Up:
		return "off"
	case !l.Carrier && l.Kind == "wifi":
		return "not connected"
	case !l.Carrier:
		return "no cable"
	case l.Master != "":
		return "member of " + l.Master
	case len(l.Addresses) == 0:
		return "no address"
	}
	var out []string
	for _, x := range l.Addresses {
		out = append(out, x.Prefix.String())
	}
	if len(out) > 2 {
		out = append(out[:2], fmt.Sprintf("and %d more", len(out)-2))
	}
	return strings.Join(out, ", ")
}

func noManager(s string) string {
	if s == "" {
		return "no program"
	}
	return s
}

func controlled(l network.Link) string {
	s := noManager(l.Manager)
	if len(l.Others) > 0 {
		s += " and also " + strings.Join(l.Others, ", ")
	}
	return s
}

func (a *App) network() {
	for {
		o, ok := a.lookNetwork()
		if !ok {
			return
		}
		var items []ui.Item
		var links []string
		for _, l := range o.Links {
			if l.Kind == "loopback" {
				continue
			}
			d := fmt.Sprintf("%-13s %s", kindName(l.Kind), linkState(l))
			if len(l.Sessions) > 0 {
				d += " (your SSH connection)"
			}
			items, links = append(items, ui.Item{Label: l.Name, Detail: d}), append(links, l.Name)
		}
		more := []struct {
			label, detail string
			run           func()
		}{
			{"Connection Test", "where a connection breaks, step by step", func() { a.diagnose(o) }},
			{"Routes and DNS", "", func() { a.routes(o) }},
		}
		if o.NM {
			more = append(more, struct {
				label, detail string
				run           func()
			}{"Stored Connections", "of NetworkManager", func() { a.profiles(o) }})
		}
		for _, m := range more {
			items = append(items, ui.Item{Label: m.label, Detail: m.detail})
		}
		for _, x := range a.newLinks(o) {
			items = append(items, x.Item)
			more = append(more, struct {
				label, detail string
				run           func()
			}{run: x.run})
		}
		gw := "none"
		if d := o.Default(); d != nil {
			gw = fmt.Sprintf("%s on %s", orDash(d.Via), d.Device)
		}
		n, ok := a.UI.Menu("Network Management", fmt.Sprintf("Gateway: %s. DNS: %s.", gw, orNone(o.DNS)), items, "Back")
		if !ok {
			return
		}
		if n < len(links) {
			a.oneLink(links[n])
		} else {
			more[n-len(links)].run()
		}
	}
}

func (a *App) oneLink(name string) {
	for {
		o, ok := a.lookNetwork()
		if !ok {
			return
		}
		l := o.Link(name)
		if l == nil {
			return // it was removed
		}
		items, act := []ui.Item{{Label: "Details"}}, []func(){func() { a.UI.Show(linkDocument(o, *l)) }}
		for _, x := range a.linkChanges(o, *l) {
			items, act = append(items, x.Item), append(act, x.run)
		}
		n, ok := a.UI.Menu(name, fmt.Sprintf("%s: %s. Controlled by: %s.", kindName(l.Kind), linkState(*l), controlled(*l)), items, "Back")
		if !ok {
			return
		}
		act[n]()
	}
}

func linkDocument(o *network.Overview, l network.Link) ui.Document {
	var b, c ui.Block
	b.Add("Kind", "%s", kindName(l.Kind))
	b.Add("State", "%s", linkState(l))
	if l.MAC != "" {
		b.Add("Hardware address", "%s", l.MAC)
	}
	b.Add("Packet size (MTU)", "%d", l.MTU)
	if l.Parent != "" {
		b.Add("VLAN", "%d on %s", l.VLAN, l.Parent)
	}
	if l.Master != "" {
		b.Add("Member of", "%s", l.Master)
	}
	if l.BondMode != "" {
		b.Add("Mode", "%s", l.BondMode)
	}
	var members []string
	for _, x := range o.Links {
		if x.Master == l.Name {
			members = append(members, x.Name)
		}
	}
	if len(members) > 0 {
		b.Add("Members", "%s", strings.Join(members, ", "))
	}
	for _, x := range l.Addresses {
		origin := "fixed"
		if x.Dynamic {
			origin = "from the network, for a limited time"
		}
		if x.Failed {
			origin += "; NOT USABLE, another computer has it"
		}
		b.Add("Address", "%s (%s)", x.Prefix, origin)
	}
	for _, r := range o.Routes {
		if r.Device == l.Name && r.Origin != "kernel" {
			b.Add("Route", "%s through %s", r.To, orDash(r.Via))
		}
	}
	b.Add("DNS servers", "%s", orNone(l.DNS))
	if len(l.DNS) == 0 && len(l.Idle) > 0 {
		b.Add("DNS, not in use", "%s", strings.Join(l.Idle, ", "))
	}
	if len(l.Search) > 0 {
		b.Add("Search domains", "%s", strings.Join(l.Search, ", "))
	}
	for _, s := range l.Sessions {
		b.Add("SSH connection", "from %s", s)
	}
	c.Heading = "Where the settings come from"
	c.Add("Controlled by", "%s", controlled(l))
	if l.Profile != "" {
		c.Add("Name there", "%s", l.Profile)
	}
	if l.Source != "" {
		c.Add("File", "%s", l.Source)
	}
	if len(l.Others) > 0 {
		c.Notes = append(c.Notes, "Several programs control this link. They can undo each other's settings, and it can get two addresses.")
	}
	return ui.Document{Title: l.Name, Blocks: []ui.Block{b, c}}
}

func (a *App) diagnose(o *network.Overview) {
	type result struct {
		t network.Target
		f []network.Finding
	}
	r, ok := load(a, "Testing the connection", func(ctx context.Context) (r result, err error) {
		r.t = a.net().Target(ctx)
		r.f = a.net().Diagnose(ctx, o, r.t, a.probe())
		return
	})
	if !ok {
		return
	}
	var b ui.Block
	for _, f := range r.f {
		state := "ok"
		if !f.OK {
			state = "FAILED"
		}
		b.Add(f.What, "%s: %s", state, f.Detail)
		if f.Hint != "" {
			b.Notes = append(b.Notes, f.Hint)
		}
	}
	if len(r.f) > 0 && r.f[len(r.f)-1].OK {
		b.Notes = append(b.Notes, "Connections to other computers work.")
	}
	a.UI.Show(ui.Document{Title: "Connection Test", Blocks: []ui.Block{b}})
}

func (a *App) probe() network.Probe {
	if a.Probe != nil {
		return *a.Probe
	}
	return network.RealProbe()
}

func (a *App) routes(o *network.Overview) {
	r := ui.Block{Heading: "Routes", Headers: []string{"To", "Through", "Link", "Priority", "Origin"}}
	origin := map[string]string{"kernel": "own address", "ra": "router", "static": "fixed", "boot": "by hand", "dhcp": "DHCP"}
	for _, x := range o.Routes {
		from := origin[x.Origin]
		if from == "" {
			from = x.Origin
		}
		r.Rows = append(r.Rows, []string{x.To, orDash(x.Via), x.Device, strconv.Itoa(x.Metric), orDash(from)})
	}
	r.Notes = []string{"of several routes to the same place, the one with the lowest priority number is used"}
	d := ui.Block{Heading: "DNS"}
	d.Add("Through", "%s", o.Resolver)
	d.Add("Servers", "%s", orNone(o.DNS))
	for _, l := range o.Links {
		if len(l.DNS) > 0 {
			d.Add("For "+l.Name, "%s", strings.Join(slices.Concat(l.DNS, l.Search), ", "))
		}
	}
	a.UI.Show(ui.Document{Title: "Routes and DNS", Blocks: []ui.Block{r, d}})
}

func (a *App) profiles(o *network.Overview) {
	b := ui.Block{Headers: []string{"Name", "Kind", "In use on", "Stored"}}
	for _, p := range o.Profiles {
		where := "permanently"
		if strings.HasPrefix(p.File, "/run/") {
			where = "until the next start"
			if strings.Contains(p.File, "/netplan-") {
				where = "in Netplan"
			}
		}
		b.Rows = append(b.Rows, []string{p.Name, p.Type, orDash(p.Device), where})
	}
	a.UI.Show(ui.Document{Title: "Stored Connections", Blocks: []ui.Block{b}})
}

// addresses splits what the user typed and adds nothing to it.
func words(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' })
}

func eachWord(check func(string) error) func(string) error {
	return func(s string) error {
		for _, w := range words(s) {
			if err := check(w); err != nil {
				return err
			}
		}
		return nil
	}
}

func optional(check func(string) error) func(string) error {
	return func(s string) error {
		if s == "" {
			return nil
		}
		return check(s)
	}
}

var (
	checkAddresses = eachWord(network.ValidAddress)
	checkServers   = eachWord(validation.IP)
)
